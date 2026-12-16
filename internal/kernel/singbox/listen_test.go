package singbox

import (
	"testing"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
)

func TestInboundListenIP(t *testing.T) {
	for ip, want := range map[string]string{"": "::", "127.0.0.1": "127.0.0.1", "::1": "::1"} {
		in := buildInbound(&model.NodeSpec{Protocol: "vless", ListenIP: ip}, nil, kernel.TLSCert{})
		if got := in["listen"]; got != want {
			t.Errorf("listen %q: got %v, want %s", ip, got, want)
		}
	}
}
