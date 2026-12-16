//go:build integration

package service

import (
	"encoding/binary"
	"flag"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
)

var soakDuration = flag.Duration("soak-duration", time.Minute, "load duration per kernel")

// Keep each instance and its original TCP streams alive for the entire run.
func TestLocalSoak(t *testing.T) {
	if *soakDuration < 10*time.Second {
		t.Fatal("use at least 10s")
	}
	withKernels(t, func(t *testing.T, s *Service, addr string, port int) {
		const streams = 8
		var live [streams]net.Conn
		for i := range live {
			c, e := openEcho(addr, port, 0x11)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			live[i] = c
		}
		sample := func() (int, uint64) {
			runtime.GC()
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			return runtime.NumGoroutine(), m.HeapAlloc
		}
		start := time.Now()
		base, heap := sample()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		extra := []model.UserSpec{{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"}}
		cycles, probes := 0, 0
		next := *soakDuration / 6
		for time.Since(start) < *soakDuration {
			<-ticker.C
			cycles++
			var b [1024]byte
			for i, c := range live {
				binary.BigEndian.PutUint64(b[:], uint64(cycles*streams+i))
				if e := exchange(c, b[:], 3*time.Second); e != nil {
					t.Fatalf("cycle %d stream %d: %v", cycles, i, e)
				}
			}
			if cycles%20 == 0 {
				s.applyUserDelta(t.Context(), "add", extra)
				c, e := openEcho(addr, port, 0x22)
				if e != nil {
					t.Fatal(e)
				}
				c.Close()
				s.applyUserDelta(t.Context(), "remove", extra)
				probes++
			}
			if time.Since(start) >= next {
				traffic, _, _, err := s.kernel.GetUserTraffic(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				want := int64(streams * (1 + cycles*1024))
				if traffic[1] != [2]int64{want, want} {
					t.Fatalf("traffic=%v, want %d per direction", traffic[1], want)
				}
				g, h := sample()
				t.Logf("elapsed=%v frames=%d goroutines=%d heap=%d", time.Since(start).Round(time.Second), cycles*streams, g, h)
				next += *soakDuration / 6
			}
		}
		for _, c := range live {
			c.Close()
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			_, _, n, e := s.kernel.GetUserTraffic(t.Context())
			if e != nil {
				t.Fatal(e)
			}
			if n == 0 && runtime.NumGoroutine() <= base+8 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("not drained: connections=%d goroutines=%d", n, runtime.NumGoroutine())
			}
			time.Sleep(100 * time.Millisecond)
		}
		g, h := sample()
		t.Logf("%d verified frames, %d temporary users, goroutines %d -> %d, heap %d -> %d", cycles*streams, probes, base, g, heap, h)
	})
}
