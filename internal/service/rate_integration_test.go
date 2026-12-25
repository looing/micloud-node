//go:build integration

package service

import (
	"golang.org/x/time/rate"
	"testing"
	"time"
)

func TestLocalRate(t *testing.T) {
	withKernels(t, func(t *testing.T, s *Service, addr string, port int) {
		// Emptying one shared bucket in both directions should take ~0.47 s.
		// Missing either direction or using independent buckets finishes in ~0.22 s.
		lim := rate.NewLimiter(128*1024, 4096)
		s.kernel.SetSpeedLimitFunc(func(string) *rate.Limiter { return lim })
		c, err := openEcho(addr, port, 0x11)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		start := time.Now()
		payload := make([]byte, 32*1024)
		if err = exchange(c, payload, 4*time.Second); err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		if elapsed < 385*time.Millisecond {
			t.Fatalf("missing bidirectional limiting: %v", elapsed)
		}
		t.Logf("shared bucket, 32 KiB each direction in %v", elapsed)
		for range 2 {
			traffic, _, _, err := s.kernel.GetUserTraffic(t.Context())
			if err != nil || traffic[1] != [2]int64{32769, 32769} {
				t.Fatalf("limited traffic %v, err %v", traffic, err)
			}
		}
	})
}
