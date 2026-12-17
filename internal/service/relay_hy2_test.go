//go:build integration && with_quic

package service

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/looing/micloud-node/internal/relay"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Exercise an inner QUIC connection over the outer UDP DATAGRAM path.
func TestLocalRelayHysteria2(t *testing.T) {
	cert, _ := localTLS(t)
	withLocalNode(t, "hysteria", cert, func(c net.Conn) { io.Copy(c, c) }, func(t *testing.T, s *Service, addr string, port int) {
		m := relay.New(nil)
		defer m.Close()
		rules := testRoute(t, 44, addr)
		m.Sync(t.Context(), rules)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		tc, e := boxTLS.NewSTDClient(ctx, logger.NOP(), "localhost", option.OutboundTLSOptions{Enabled: true, ServerName: "localhost", Certificate: []string{string(cert.CertPEM)}})
		if e != nil {
			t.Fatal(e)
		}
		server := netip.MustParseAddr("127.0.0.1")
		d := &N.DefaultDialer{Dialer: net.Dialer{LocalAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}}}
		client, e := hysteria2.NewClient(hysteria2.ClientOptions{Context: ctx, Logger: logger.NOP(), Dialer: d, ServerAddress: M.SocksaddrFrom(server, uint16(rules[1].Listen)), Password: sUserOne, TLSConfig: tc})
		if e != nil {
			t.Fatal(e)
		}
		defer client.CloseWithError(nil)
		c, e := client.DialConn(ctx, M.SocksaddrFrom(server, uint16(port)))
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		if err := exchange(c, []byte("through Hysteria2"), 4*time.Second); err != nil {
			t.Fatal(err)
		}
		via := make(map[int]map[int][2]int64)
		total, ips, _, e := s.kernel.(routedKernel).GetRoutedTraffic(t.Context(), via)
		if e != nil || !ips[1]["127.0.0.2"] || via[44][1] != total[1] || total[1][0] == 0 || total[1][1] == 0 {
			t.Fatalf("HY2 peer=%v traffic=%v via=%v err=%v", ips, total, via, e)
		}

		c.Close()
		client.CloseWithError(nil)
		deadline := time.Now().Add(2 * time.Second)
		for {
			after, active, _, err := s.kernel.GetUserTraffic(t.Context())
			if err != nil || after[1] != total[1] {
				t.Fatalf("traffic after close %v %v", after, err)
			}
			if len(active[1]) == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("stale HY2 source %v", active)
			}
			time.Sleep(15 * time.Millisecond)
		}
	})
}
