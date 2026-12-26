package singbox

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/looing/micloud-node/internal/config"
	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/model"
	quic "github.com/metacubex/jls-quic-go"
	tls "github.com/metacubex/jls-tls"
	C "github.com/metacubex/mihomo/constant"
	sq "github.com/metacubex/mihomo/transport/shadowquic"
)

func TestShadowQUICLocal(t *testing.T) {
	const host = "127.0.0.1"
	const name = "echo.example.org"
	const first = "11111111-1111-1111-1111-111111111111"
	const second = "22222222-2222-2222-2222-222222222222"
	slots := func() *net.UDPConn {
		p, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(host)})
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	slot := slots()
	bind := slot.LocalAddr().String()
	port := slot.LocalAddr().(*net.UDPAddr).Port
	slot.Close()
	echo, e := net.Listen("tcp4", host+":0")
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	go func() {
		for {
			c, e := echo.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	udp := slots()
	defer udp.Close()
	go func() {
		var data [1024]byte
		for {
			n, addr, err := udp.ReadFrom(data[:])
			if err != nil {
				return
			}
			udp.WriteTo(data[:n], addr)
		}
	}()
	machine := config.Config{Machine: &config.MachineConfig{}, Kernel: config.KernelConfig{Type: "xray", LogLevel: "warn"}}
	cfg := machine.ExpandMachineNode(11, "shadowquic")
	if cfg.Kernel.Type != "singbox" || machine.Kernel.Type != "xray" {
		t.Fatal("wrong kernel selection")
	}
	k := New(cfg.Kernel)
	n := model.NodeSpec{Protocol: "shadowquic", Network: "quic", TLS: 1, ServerName: name, Host: "127.0.0.1:1", ListenIP: host, ServerPort: port, CustomRoutes: []map[string]any{
		{"ip_cidr": []string{host + "/32"}, "port": []int{echo.Addr().(*net.TCPAddr).Port, udp.LocalAddr().(*net.UDPAddr).Port}, "outbound": "direct"},
	}}
	if e = k.Start(&n, []model.UserSpec{{ID: 7, UUID: first}}, kernel.TLSCert{}); e != nil {
		t.Fatal(e)
	}
	defer k.Stop()
	ctx, cancel := context.WithTimeout(t.Context(), 14*time.Second)
	defer cancel()
	client := func(id string) *sq.Client {
		sum := sha256.Sum256([]byte(id))
		c := sq.NewClient(&sq.ClientOption{Dial: func(ctx context.Context) (*quic.Conn, error) {
			return quic.DialAddr(ctx, bind, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"},
				JLSConfig: &tls.JLSConfig{Enable: true, User: tls.JLSUser{Username: fmt.Sprintf("sq-%x", sum[:12]), Password: id}}},
				&quic.Config{Versions: sq.DefaultQUICVersions(), EnableDatagrams: true, MaxDatagramFrameSize: 1400, HandshakeIdleTimeout: 3 * time.Second})
		}, CongestionController: "cubic", CWND: 32})
		return c
	}
	a := client(first)
	defer a.Close()
	msg := "shadowquic-echo"
	tcp := func(cl *sq.Client) error {
		c, e := cl.DialContext(ctx, &C.Metadata{DstIP: netip.MustParseAddr(host), DstPort: uint16(echo.Addr().(*net.TCPAddr).Port)})
		if e != nil {
			return e
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, e = io.WriteString(c, msg); e != nil {
			return e
		}
		data := make([]byte, len(msg))
		if _, e = io.ReadFull(c, data); e != nil {
			return e
		}
		if string(data) != msg {
			return fmt.Errorf("incorrect reply")
		}
		return nil
	}
	if e = tcp(a); e != nil {
		t.Fatal("first TCP", e)
	}
	pc, e := a.ListenPacket(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer pc.Close()
	pc.SetDeadline(time.Now().Add(4 * time.Second))
	if _, e = pc.WriteTo([]byte(msg), udp.LocalAddr()); e != nil {
		t.Fatal(e)
	}
	var reply [1024]byte
	count, _, e := pc.ReadFrom(reply[:])
	if e != nil || string(reply[:count]) != msg {
		t.Fatal("UDP", e, count)
	}
	for {
		traffic, ips, _, e := k.GetUserTraffic(ctx)
		if e == nil && traffic[7][0] >= int64(len(msg)*2) && traffic[7][1] >= int64(len(msg)*2) && ips[7][host] {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("tracking", traffic, ips, e)
		case <-time.After(15 * time.Millisecond):
		}
	}
	if _, e = k.AddUsers([]model.UserSpec{{ID: 8, UUID: second}}); e != nil {
		t.Fatal(e)
	}
	b := client(second)
	defer b.Close()
	if e = tcp(b); e != nil {
		t.Fatal("added user", e)
	}
	if e = tcp(a); e != nil {
		t.Fatal("original session disrupted", e)
	}
	if _, e = k.RemoveUsers([]model.UserSpec{{ID: 7, UUID: first}}); e != nil {
		t.Fatal(e)
	}
	if tcp(a) == nil {
		t.Fatal("removed user created a new stream")
	}
	if e = tcp(b); e != nil {
		t.Fatal("remaining user", e)
	}
}
