//go:build integration

package service

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

func TestLocalUDP(t *testing.T) {
	withKernels(t, func(t *testing.T, s *Service, addr string, port int) {
		// Share the test destination port with the TCP fixture, on UDP only.
		echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		defer echo.Close()
		go func() {
			var buf [2048]byte
			for {
				n, src, e := echo.ReadFromUDP(buf[:])
				if e != nil {
					return
				}
				if n < 7 {
					continue
				}
				if _, e = echo.WriteToUDP(buf[:n-7], src); e != nil {
					return
				}
			}
		}()
		raw, e := net.DialTimeout("tcp4", addr, 2*time.Second)
		if e != nil {
			t.Fatal(e)
		}
		defer raw.Close()
		client, e := vless.NewClient(sUserOne, "", nil)
		if e != nil {
			t.Fatal(e)
		}
		// DialPacketConn writes an empty datagram. Send the first payload explicitly.
		c, e := client.DialEarlyPacketConn(raw, M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)))
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		extra := []model.UserSpec{{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"}}
		var sum int64
		for i := range 60 {
			if i == 20 {
				s.applyUserDelta(t.Context(), "add", extra)
			}
			if i == 40 {
				s.applyUserDelta(t.Context(), "remove", extra)
			}
			msg := bytes.Repeat([]byte{byte(i)}, []int{64, 512, 1200}[i%3])
			c.SetDeadline(time.Now().Add(2 * time.Second))
			if _, e := c.Write(msg); e != nil {
				t.Fatal(e)
			}
			var reply [2048]byte
			n, e := c.Read(reply[:])
			if e != nil || !bytes.Equal(reply[:n], msg[:len(msg)-7]) {
				t.Fatalf("datagram %d n=%d err=%v", i, n, e)
			}
			sum += int64(len(msg))
		}
		deadline := time.Now().Add(time.Second)
		for {
			traffic, _, _, err := s.kernel.GetUserTraffic(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if traffic[1] == [2]int64{sum, sum - 60*7} {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("UDP got %v, want %d up and %d down", traffic, sum, sum-60*7)
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
}
