package singbox

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/looing/micloud-node/internal/config"
	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/kernel/singbox/mieru"
	"github.com/looing/micloud-node/internal/model"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	metadata "github.com/sagernet/sing/common/metadata"
)

func TestMieruTCPAccounting(t *testing.T) {
	listen := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	echo := listen()
	defer echo.Close()
	go func() {
		c, err := echo.Accept()
		if err == nil {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}
	}()
	slot := listen()
	port := slot.Addr().(*net.TCPAddr).Port
	slot.Close()
	const user = "11111111-1111-1111-1111-111111111111"
	k := New(config.KernelConfig{Type: "singbox", LogLevel: "warn"})
	n := model.NodeSpec{Protocol: "mieru", Transport: "TCP", ListenIP: "127.0.0.1", ServerPort: port, CustomRoutes: []map[string]any{
		{"ip_cidr": []string{"127.0.0.1/32"}, "port": echo.Addr().(*net.TCPAddr).Port, "outbound": "direct"},
	}}
	if err := k.Start(&n, []model.UserSpec{{ID: 7, UUID: user}}, kernel.TLSCert{}); err != nil {
		t.Fatal(err)
	}
	defer k.Stop()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	logger := log.NewNOPFactory().Logger()
	scope := adapter.NewScope(ctx, logger)
	defer scope.Close()
	outbound, err := mieru.NewOutbound(ctx, nil, logger, "client", mieru.MieruOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: uint16(port)},
		Transport:     "TCP", UserName: user, Password: user,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := outbound.(*mieru.Outbound).Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}
	c, err := outbound.DialContext(ctx, "tcp", metadata.SocksaddrFromNet(echo.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	const msg = "local-echo"
	if _, err = io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len(msg))
	if _, err = io.ReadFull(c, b); err != nil || string(b) != msg {
		t.Fatal(err, string(b))
	}
	for {
		data, _, _, err := k.GetUserTraffic(t.Context())
		if err == nil && data[7] == [2]int64{int64(len(msg)), int64(len(msg))} {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("missing mieru accounting", data, err)
		case <-time.After(time.Millisecond * 10):
		}
	}
}
