//go:build integration

package service

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/looing/micloud-node/internal/config"
	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/kernel/singbox"
	"github.com/looing/micloud-node/internal/kernel/xray"
	"github.com/looing/micloud-node/internal/model"
)

func localListener(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// Send one VLESS TCP request to the local echo port. No reconnect logic.
func openEcho(addr string, port int, id byte) (net.Conn, error) {
	c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	req := make([]byte, 17)
	for i := 1; i <= 16; i++ {
		req[i] = id
	}
	req = append(req, 0, 1, byte(port>>8), byte(port), 1, 127, 0, 0, 1, 42)
	var reply [3]byte
	if _, err = c.Write(req); err == nil {
		_, err = io.ReadFull(c, reply[:])
	}
	if err != nil || reply != [3]byte{0, 0, 42} {
		c.Close()
		return nil, fmt.Errorf("echo handshake %v: %v", reply, err)
	}
	return c, nil
}

func withKernels(t *testing.T, run func(*testing.T, *Service, string, int)) {
	withLocalNode(t, "vless", kernel.TLSCert{}, func(c net.Conn) { io.Copy(c, c) }, run)
}

func withLocalNode(t *testing.T, protocol string, cert kernel.TLSCert, respond func(net.Conn), run func(*testing.T, *Service, string, int)) {
	for _, k := range []kernel.Kernel{xray.New(config.KernelConfig{Type: "xray"}), singbox.New(config.KernelConfig{Type: "singbox"})} {
		t.Run(k.Name(), func(t *testing.T) {
			echo := dualListener(t)
			defer echo.Close()
			go func() {
				for {
					c, e := echo.Accept()
					if e != nil {
						return
					}
					go func(c net.Conn) { defer c.Close(); respond(c) }(c)
				}
			}()
			port := echo.Addr().(*net.TCPAddr).Port
			slot := dualListener(t)
			addr := slot.Addr().String()
			nc := &model.NodeSpec{ListenIP: "127.0.0.1", ServerPort: slot.Addr().(*net.TCPAddr).Port, Protocol: protocol, Network: "tcp"}
			slot.Close()
			if protocol == "hysteria" {
				nc.Version = 2
				nc.Network = "udp"
			}
			if protocol == "vmess-ws" || protocol == "vmess-wss" {
				nc.Protocol = "vmess"
				nc.Network = "ws"
				path := "/"
				if protocol == "vmess-wss" {
					path = "/echo"
				}
				nc.NetworkSettings = map[string]any{"path": path, "headers": map[string]any{"Host": wsTestHost}}
			}
			if protocol == "vless-ws" {
				nc.Protocol = "vless"
				nc.Network = "ws"
				nc.NetworkSettings = map[string]any{"path": "/echo"}
			}
			if nc.Protocol == "vless" {
				nc.Decryption = "none"
			}
			if protocol == "shadowsocks" {
				nc.Cipher = "aes-128-gcm"
			}
			if cert.HasCert() {
				nc.TLS = 1
				nc.ServerName = "localhost"
			}
			// Only the test echo endpoint is exempt from the private address block.
			rule := map[string]any{"type": "field", "ip": []string{"127.0.0.1/32"}, "port": fmt.Sprint(port), "outboundTag": "direct"}
			if k.Name() == "sing-box" {
				rule = map[string]any{"ip_cidr": []string{"127.0.0.1/32"}, "port": port, "outbound": "direct"}
			}
			nc.CustomRoutes = []map[string]any{rule}
			// Xray 26.12 also filters private destinations at the outbound.
			// Limit the test exception to this fixture's one TCP/UDP echo endpoint.
			if k.Name() == "xray" {
				nc.CustomOutbounds = []model.OutboundConfig{{Tag: "direct", Protocol: "freedom", Settings: map[string]any{"firewall": []map[string]any{
					{"action": "allow", "ip": []string{"127.0.0.1/32"}, "port": fmt.Sprint(port)},
					{"action": "block"},
				}}}}
			}
			a := model.UserSpec{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}

			s := newTestService(k)
			s.lastConfig = nc
			s.updateUserState([]model.UserSpec{a})
			if err := k.Start(nc, s.lastUsers, cert); err != nil {
				t.Fatal(err)
			}
			defer k.Stop()
			run(t, s, addr, port)
		})
	}
}

func TestLocalContinuity(t *testing.T) {
	withKernels(t, func(t *testing.T, s *Service, addr string, port int) {
		a := s.lastUsers[0]
		b := model.UserSpec{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"}
		c, err := openEcho(addr, port, 0x11)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		var count atomic.Uint64
		var worst atomic.Int64
		failed := make(chan error, 1)
		done := make(chan struct{})
		stopped := make(chan struct{})
		defer func() {
			close(done)
			<-stopped
			select {
			case e := <-failed:
				t.Errorf("stream failed: %v", e)
			default:
			}
		}()
		go func() {
			defer close(stopped)
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			var send, recv [8]byte
			for {
				select {
				case <-done:
					return
				case <-ticker.C:
				}
				start := time.Now()
				c.SetDeadline(start.Add(2 * time.Second))
				binary.BigEndian.PutUint64(send[:], count.Load()+1)
				if _, e := c.Write(send[:]); e != nil {
					failed <- e
					return
				}
				if _, e := io.ReadFull(c, recv[:]); e != nil {
					failed <- e
					return
				}
				if send != recv {
					failed <- fmt.Errorf("sequence mismatch %x != %x", send, recv)
					return
				}
				worst.Store(max(worst.Load(), int64(time.Since(start))))
				count.Add(1)
			}
		}()
		check := func(step string) {
			t.Helper()
			before := count.Load()
			select {
			case e := <-failed:
				t.Fatalf("%s after %d frames: %v", step, before, e)
			case <-time.After(150 * time.Millisecond):
			}
			if count.Load() == before {
				t.Fatalf("%s: stalled", step)
			}
		}
		checkRemoved := func() {
			t.Helper()
			if probe, e := openEcho(addr, port, 0x22); e == nil {
				probe.Close()
				t.Fatal("removed user still accepted")
			}
			control, e := openEcho(addr, port, 0x11)
			if e != nil {
				t.Fatalf("retained user could not reconnect: %v", e)
			}
			control.Close()
		}
		check("baseline")
		for i := 0; i < 5; i++ {
			s.applyUserDelta(t.Context(), "add", []model.UserSpec{b})
			check("add")
			probe, e := openEcho(addr, port, 0x22)
			if e != nil {
				t.Fatalf("added user: %v", e)
			}
			probe.Close()
			a.SpeedLimit = 10 + i
			users := []model.UserSpec{b, a}
			s.applyUserUpdate(t.Context(), users, computeUserHash(users))
			check("limits")
			s.applyUserDelta(t.Context(), "remove", []model.UserSpec{b})
			check("remove")
			checkRemoved()
			users = []model.UserSpec{a, b}
			s.applyUserUpdate(t.Context(), users, computeUserHash(users))
			check("full add")
			probe, e = openEcho(addr, port, 0x22)
			if e != nil {
				t.Fatalf("full add: %v", e)
			}
			probe.Close()
			users = []model.UserSpec{a}
			s.applyUserUpdate(t.Context(), users, computeUserHash(users))
			check("full remove")
			checkRemoved()
		}
		check("final")
		t.Logf("25 updates, %d verified frames, max RTT %v", count.Load(), time.Duration(worst.Load()))
	})
}
