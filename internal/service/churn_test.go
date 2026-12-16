//go:build integration

package service

import (
	"runtime"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/kernel"
)

func TestLocalChurn(t *testing.T) {
	withKernels(t, func(t *testing.T, s *Service, addr string, port int) {
		sample := func() (int, uint64) {
			runtime.GC()
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			return runtime.NumGoroutine(), m.HeapAlloc
		}
		base, heap := sample()
		for i := range 20 {
			func() {
				for j := range 16 {
					c, e := openEcho(addr, port, 0x11)
					if e != nil {
						t.Fatal(i, j, e)
					}
					defer c.Close()
					if e = exchange(c, []byte("before"), time.Second); e != nil {
						t.Fatal(e)
					}
				}
				probe, e := openEcho(addr, port, 0x11)
				if e != nil {
					t.Fatal(e)
				}
				defer probe.Close()
				next := *s.lastConfig
				next.CustomRoutes = nil
				if e := s.kernel.Reload(&next, s.lastUsers, kernel.TLSCert{}); e != nil {
					t.Fatal(e)
				}
				if e := s.kernel.Reload(s.lastConfig, s.lastUsers, kernel.TLSCert{}); e != nil {
					t.Fatal(e)
				}
				if e := exchange(probe, []byte("after"), time.Second); e != nil {
					t.Fatal(e)
				}
			}()
			time.Sleep(150 * time.Millisecond)
		}
		deadline := time.Now().Add(8 * time.Second)
		for {
			_, _, active, err := s.kernel.GetUserTraffic(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if active == 0 && runtime.NumGoroutine() <= base+16 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("not drained: active=%d goroutines=%d baseline=%d", active, runtime.NumGoroutine(), base)
			}
			time.Sleep(100 * time.Millisecond)
		}
		end, after := sample()
		t.Logf("340 connections, 40 reloads, goroutines %d -> %d, heap %d -> %d bytes", base, end, heap, after)
	})
}
