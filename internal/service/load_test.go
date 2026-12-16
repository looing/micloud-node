//go:build integration

package service

import (
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
)

func TestLocalLoad(t *testing.T) {
	withKernels(t, func(t *testing.T, s *Service, addr string, port int) {
		const clients, rounds = 256, 20
		var conns [clients]net.Conn
		defer func() {
			for _, c := range conns {
				if c != nil {
					c.Close()
				}
			}
		}()
		var wg sync.WaitGroup
		slots := make(chan struct{}, 32)
		for i := range clients {
			wg.Go(func() {
				slots <- struct{}{}
				defer func() { <-slots }()
				c, e := openEcho(addr, port, 0x11)
				if e != nil {
					t.Errorf("dial %d: %v", i, e)
					return
				}
				conns[i] = c
			})
		}
		wg.Wait()
		if t.Failed() {
			return
		}
		extra := []model.UserSpec{{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"}}
		start := time.Now()
		for r := range rounds {
			gate := make(chan struct{})
			for i, c := range conns {
				wg.Go(func() {
					var msg [1024]byte
					binary.BigEndian.PutUint64(msg[:], uint64(i*rounds+r))
					<-gate
					if e := exchange(c, msg[:], 5*time.Second); e != nil {
						t.Errorf("round %d client %d: %v", r, i, e)
					}
				})
			}
			close(gate)
			action := "add"
			if r%2 == 1 {
				action = "remove"
			}
			s.applyUserDelta(t.Context(), action, extra)
			wg.Wait()
			if t.Failed() {
				return
			}
			if len(s.lastUsers) != 2-r%2 {
				t.Fatal("update not applied")
			}
		}
		t.Logf("%d concurrent connections, %d 1KiB echoes and %d updates in %v", clients, clients*rounds, rounds, time.Since(start))
	})
}
