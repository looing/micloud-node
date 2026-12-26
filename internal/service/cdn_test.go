//go:build integration

package service

import (
	"bufio"

	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/looing/micloud-node/internal/relay"
	"golang.org/x/net/websocket"
)

func TestCDNSource(t *testing.T) {
	cert, tc := localTLS(t)
	for _, protocol := range []string{"vless", "vmess", "trojan"} {
		for _, transport := range []string{"ws", "httpupgrade"} {
			t.Run(protocol+"/"+transport, func(t *testing.T) {
				withLocalNode(t, "vless-ws", cert, func(c net.Conn) { io.Copy(c, c) }, func(t *testing.T, s *Service, addr string, port int) {
					n := *s.lastConfig
					n.Network = transport
					n.Protocol = protocol
					n.NetworkSettings = map[string]any{"path": "/echo", "realIp": map[string]any{"mode": "custom", "header": "X-Real-IP", "trusted": "127.0.0.2/32"}}
					if err := s.configureInbound(t.Context(), &n, s.lastUsers, cert, true); err != nil {
						t.Fatal(err)
					}
					defer s.stopKernel()
					m := relay.New(func(relay.Report) error { return nil })
					defer m.Close()
					rules := append(testRoute(t, 11, addr), testRoute(t, 12, addr)...)
					key := rules[2].Seed
					for i := 2; i < len(rules); i++ {
						r := &rules[i]
						r.Plain, r.AuthKey = true, key
						r.Seed, r.Peer, r.Certificate = "", "", ""
					}
					m.Sync(t.Context(), rules)
					for i, dst := range []string{addr, addr, fmt.Sprint("127.0.0.1:", rules[1].Listen), fmt.Sprint("127.0.0.1:", rules[3].Listen)} {
						ip := "127.0.0.2"
						if i == 0 {
							ip = "127.0.0.3"
						}
						d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}, Timeout: 3 * time.Second}
						raw, e := d.Dial("tcp4", dst)
						if e != nil {
							t.Fatal(e)
						}
						defer raw.Close()
						raw.SetDeadline(time.Now().Add(6 * time.Second))
						var c net.Conn = tls.Client(raw, tc)
						h := http.Header{"X-Forwarded-For": {"8.8.8.8"}, "X-Real-Ip": {fmt.Sprint("192.0.2.", i+1)}}
						if transport == "ws" {
							cfg, e := websocket.NewConfig("wss://"+dst+"/echo", "https://localhost")
							if e != nil {
								t.Fatal(e)
							}
							cfg.Header = h
							ws, e := websocket.NewClient(cfg, c)
							if e != nil {
								t.Fatal(e)
							}
							ws.PayloadType = websocket.BinaryFrame
							c = ws
						} else {
							req, _ := http.NewRequest("GET", "https://"+dst+"/echo", nil)
							req.Header = h
							h.Set("Connection", "Upgrade")
							h.Set("Upgrade", "websocket")
							if e = req.Write(c); e != nil {
								t.Fatal(e)
							}
							resp, e := http.ReadResponse(bufio.NewReader(c), req)
							if e != nil || resp.StatusCode != 101 {
								t.Fatalf("upgrade: %v %v", resp, e)
							}
						}
						stream := protocolStream(t, c, protocol, port, s.lastUsers[0].UUID)
						if e := exchange(stream, []byte("origin"), 3*time.Second); e != nil {
							t.Fatal(e)
						}
					}
					via := make(map[int]map[int][2]int64)
					_, ips, _, e := s.kernel.(routedKernel).GetRoutedTraffic(t.Context(), via)
					if e != nil || len(ips[1]) != 4 || !ips[1]["127.0.0.3"] || !ips[1]["192.0.2.2"] || !ips[1]["192.0.2.3"] || !ips[1]["192.0.2.4"] || via[11][1][0] == 0 || via[12][1][0] == 0 {
						t.Fatalf("peer/relay attribution %v %v %v", ips, via, e)
					}
				})
			})
		}
	}
}
