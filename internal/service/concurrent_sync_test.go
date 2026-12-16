//go:build integration

package service

import (
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
)

// Keep authenticating a retained user while a second account comes and goes.
func TestLocalConcurrentSync(t *testing.T) {
	withKernels(t, func(t *testing.T, s *Service, addr string, port int) {
		extra := []model.UserSpec{{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"}}
		var wg sync.WaitGroup
		begin := make(chan struct{})
		for range 3 {
			wg.Go(func() {
				<-begin
				for range 100 {
					c, err := openEcho(addr, port, 0x11)
					if err != nil {
						t.Error(err)
						return
					}
					err = exchange(c, []byte("retained"), time.Second)
					c.Close()
					if err != nil {
						t.Error(err)
						return
					}
				}
			})
		}
		close(begin)
		for range 80 {
			s.applyUserDelta(t.Context(), "add", extra)
			time.Sleep(time.Millisecond)
			s.applyUserDelta(t.Context(), "remove", extra)
		}
		wg.Wait()
	})
}
