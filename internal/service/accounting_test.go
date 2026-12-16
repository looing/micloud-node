//go:build integration

package service

import (
	"net"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/tracker"
)

func TestLocalAccounting(t *testing.T) {
	withKernels(t, func(t *testing.T, s *Service, addr string, port int) {
		c, e := openEcho(addr, port, 0x11)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		tr := tracker.New()
		sample := func() [2]int64 {
			m, ips, n, err := s.kernel.GetUserTraffic(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			tr.Process(m, ips, n)
			return tr.FlushTraffic()[1]
		}
		send := func(size int) {
			if err := exchange(c, make([]byte, size), time.Second); err != nil {
				t.Fatal(err)
			}
		}
		check := func(label string, size int) {
			t.Helper()
			var sum [2]int64
			want := [2]int64{int64(size), int64(size)}
			deadline := time.Now().Add(time.Second)
			for {
				v := sample()
				sum[0] += v[0]
				sum[1] += v[1]
				if sum == want || time.Now().After(deadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if sum != want {
				t.Fatalf("%s: up/down %v want %v", label, sum, want)
			}
			if v := sample(); v != [2]int64{} {
				t.Fatalf("duplicate %v", v)
			}
		}
		assertLive := func(want int) {
			t.Helper()
			// Xray allows a one-second downlink-only interval after TCP EOF.
			// Poll through that interval and allow for timer scheduling under -race.
			deadline := time.Now().Add(5 * time.Second)
			for {
				_, ips, n, err := s.kernel.GetUserTraffic(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if n == want && len(ips[1]) == 1 {
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("got %d live sockets and %v, want %d sockets at one address", n, ips, want)
				}
				time.Sleep(time.Millisecond * 10)
			}
		}
		check("opening bytes", 1)
		assertLive(1)
		send(32768)
		check("baseline", 32768)
		send(4096)
		next := *s.lastConfig
		next.CustomRoutes = nil
		if e = s.kernel.Reload(&next, s.lastUsers, kernel.TLSCert{}); e != nil {
			t.Fatal(e)
		}
		send(8192)
		check("across reload", 12288)
		assertLive(1)
		if e = s.kernel.Reload(s.lastConfig, s.lastUsers, kernel.TLSCert{}); e != nil {
			t.Fatal(e)
		}
		send(16384)
		check("draining instance", 16384)
		fresh, err := openEcho(addr, port, 0x11)
		if err != nil {
			t.Fatal(err)
		}
		defer fresh.Close()
		if err = exchange(fresh, make([]byte, 65536), time.Second); err != nil {
			t.Fatal(err)
		}
		send(1234)
		check("mixed instances", 65536+1+1234)
		assertLive(2)
		send(2345)
		c.Close()
		assertLive(1)
		check("after close", 2345)
		// Full replacement is used as a fallback when an in-place update fails.
		other := localListener(t)
		target := other.Addr().String()
		next = *s.lastConfig
		next.ServerPort = other.Addr().(*net.TCPAddr).Port
		other.Close()
		if err = exchange(fresh, make([]byte, 987), time.Second); err != nil {
			t.Fatal(err)
		}
		if err = s.kernel.Start(&next, s.lastUsers, kernel.TLSCert{}); err != nil {
			t.Fatal(err)
		}
		newer, err := openEcho(target, port, 0x11)
		if err != nil {
			t.Fatal(err)
		}
		defer newer.Close()
		if err = exchange(fresh, make([]byte, 111), time.Second); err != nil {
			t.Fatal(err)
		}
		if err = exchange(newer, make([]byte, 2233), time.Second); err != nil {
			t.Fatal(err)
		}
		check("full replacement", 987+111+2233+1)
		assertLive(2)
		fresh.Close()
		assertLive(1)
		check("after both retired streams closed", 0)
	})
}
