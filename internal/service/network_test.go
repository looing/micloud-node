//go:build integration

package service

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/model"
)

func exchange(c net.Conn, msg []byte, timeout time.Duration) error {
	if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if _, err := c.Write(msg); err != nil {
		return err
	}
	reply := make([]byte, len(msg))
	if _, err := io.ReadFull(c, reply); err != nil {
		return err
	}
	if !bytes.Equal(msg, reply) {
		return fmt.Errorf("echo mismatch")
	}
	return nil
}

// One downstream relay read per request (the client waits for each reply).
// Model delayed delivery and a hard disconnect, not IP packet loss.
func TestLocalWeakLink(t *testing.T) {
	withKernels(t, func(t *testing.T, s *Service, addr string, port int) {
		l := localListener(t)
		defer l.Close()
		delays := []time.Duration{20, 150, 300, 50, 500, 1000, 3000, 10}
		ready := make(chan int, len(delays))
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			client, e := l.Accept()
			if e != nil {
				return
			}
			defer client.Close()
			upstream, e := net.DialTimeout("tcp4", addr, time.Second)
			if e != nil {
				return
			}
			defer upstream.Close()
			go io.Copy(upstream, client)
			if _, e = io.CopyN(client, upstream, 3); e != nil {
				return
			}
			for i, d := range delays {
				var b [8]byte
				if _, e = io.ReadFull(upstream, b[:]); e != nil {
					return
				}
				ready <- i
				select {
				case <-stop:
					return
				case <-time.After(d * time.Millisecond):
				}
				if _, e = client.Write(b[:]); e != nil {
					return
				}
			}
		}()
		c, e := openEcho(l.Addr().String(), port, 0x11)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		for i, d := range delays {
			start := time.Now()
			msg := []byte(fmt.Sprintf("%08d", i))
			result := make(chan error, 1)
			go func() { result <- exchange(c, msg, 5*time.Second) }()
			select {
			case n := <-ready:
				if n != i {
					t.Fatal("relay sequence")
				}
			case err := <-result:
				t.Fatalf("early completion %v", err)
			case <-time.After(2 * time.Second):
				t.Fatal("relay stalled")
			}
			if d >= 300 {
				u := s.lastUsers[0]
				u.SpeedLimit = 10 + i
				s.applyUserUpdate(t.Context(), []model.UserSpec{u}, "")
			}
			if e := <-result; e != nil {
				t.Fatalf("delay %d: %v", d, e)
			}
			if time.Since(start) < d*time.Millisecond {
				t.Fatal("delay not applied")
			}
		}
		if e := exchange(c, []byte("closed"), time.Second); e == nil {
			t.Fatal("disconnect missing")
		}
		fresh, e := openEcho(addr, port, 0x11)
		if e != nil {
			t.Fatal(e)
		}
		defer fresh.Close()
		if e = exchange(fresh, []byte("recovered"), time.Second); e != nil {
			t.Fatal(e)
		}
		t.Log("8 delayed replies, 4 updates, forced disconnect and fresh connection OK")
	})
}
