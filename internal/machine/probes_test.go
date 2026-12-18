package machine

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestLocalProbe(t *testing.T) {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := "tcp://" + l.Addr().String()
	defer l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	if !strings.HasSuffix(probe(ctx, addr), "ms") {
		t.Fatal("local probe")
	}
	cancel()
	if probe(ctx, addr) != "连接失败" || probe(ctx, "file:///test") != "配置无效" {
		t.Fatal("cancellation or scheme")
	}
}
