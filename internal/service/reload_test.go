//go:build integration

package service

import (
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

func TestLocalReload(t *testing.T) {
	withKernels(t, func(t *testing.T, s *Service, addr string, port int) {
		for _, mode := range []string{"same", "route", "occupied", "samePortFailure", "move", "retry"} {
			t.Run(mode, func(t *testing.T) {
				k := s.kernel
				original := s.lastConfig
				next := *original
				fresh := func(address string) net.Conn {
					c, e := openEcho(address, port, 0x11)
					if e != nil {
						t.Fatal(e)
					}
					return c
				}
				c := fresh(addr)
				defer c.Close()
				reload := func(n *model.NodeSpec) error { return k.Reload(n, s.lastUsers, kernel.TLSCert{}) }
				switch mode {
				case "retry":
					s.cfg = &config.Config{}
					s.appliedState.Config = original
					other := localListener(t)
					defer other.Close()
					target := other.Addr().String()
					next.ServerPort = other.Addr().(*net.TCPAddr).Port
					event := controlplane.Event{Type: controlplane.EventSyncConfig, Config: &next}
					s.handleWSEvent(t.Context(), event)
					fresh(addr).Close()
					if s.appliedState.Config != original {
						t.Fatal("failed config recorded as applied")
					}
					other.Close()
					s.handleWSEvent(t.Context(), event)
					fresh(target).Close()
					s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncConfig, Config: original})
				case "route":
					next.CustomRoutes = nil
					if e := reload(&next); e != nil {
						t.Fatal(e)
					}
					if p, e := openEcho(addr, port, 0x11); e == nil {
						p.Close()
						t.Error("route still open")
					}
					if e := reload(original); e != nil {
						t.Fatal(e)
					}
				case "samePortFailure":
					next.ListenIP = "127.0.0.2"
					other, e := net.Listen("tcp4", net.JoinHostPort(next.ListenIP, strconv.Itoa(next.ServerPort)))
					if e != nil {
						t.Fatal(e)
					}
					defer other.Close()
					if e := reload(&next); e == nil {
						t.Fatal("conflicting address accepted")
					}
				case "occupied", "move":
					other := localListener(t)
					target := other.Addr().String()
					next.ServerPort = other.Addr().(*net.TCPAddr).Port
					if mode == "occupied" {
						next.CustomRoutes = nil
						defer other.Close()
						if e := reload(&next); e == nil {
							t.Fatal("occupied port accepted")
						}
					} else {
						other.Close()
						if e := reload(&next); e != nil {
							t.Fatal(e)
						}
						fresh(target).Close()
						if p, e := net.DialTimeout("tcp4", addr, time.Second); e == nil {
							p.Close()
							t.Error("old listener still active")
						}
						if e := reload(original); e != nil {
							t.Fatal(e)
						}
					}
				default:
					if e := reload(&next); e != nil {
						t.Fatal(e)
					}
				}
				fresh(addr).Close()
				if e := exchange(c, []byte("existing"), 2*time.Second); e != nil {
					t.Errorf("existing stream: %v", e)
				}
			})
		}
	})
}
