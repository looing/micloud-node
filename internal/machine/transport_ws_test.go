package machine

import (
	"github.com/looing/micloud-node/internal/config"
	"github.com/looing/micloud-node/internal/controlplane"
	"github.com/looing/micloud-node/internal/panel"
	"testing"
)

func TestWSConfigUsesEffectiveNodeKernel(t *testing.T) {
	for _, tt := range []struct{ name, defaultType, active, proto, network string }{
		{"initial concurrent XHTTP", "singbox", "", "vless", "xhttp"},
		{"running XHTTP", "singbox", "xray", "vless", "xhttp"},
		{"running split HTTP", "singbox", "xray", "vless", "splithttp"},
		{"other kernel on the same machine", "xray", "singbox", "shadowquic", "udp"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.Config{Kernel: config.KernelConfig{Type: tt.defaultType}, Machine: &config.MachineConfig{MachineID: 11}}
			o := New(cfg)
			mb := controlplane.NewNodeMailbox()
			mb.MarkReady()
			o.nodes[275] = &nodeHandle{mailbox: mb, kernel: config.KernelConfig{Type: tt.active}}
			o.onWSEvent(panel.WSEvent{Type: panel.WSEventSyncConfig, NodeID: 275, Config: &panel.NodeConfig{Protocol: tt.proto, Network: tt.network, ServerPort: 443, ConfigRevision: 9}})
			received := mb.DrainIfReady()
			if !received.HasConfig || received.Config == nil || received.Config.ConfigRevision != 9 || received.Config.Network != tt.network {
				t.Fatal("machine discarded a valid config for the selected kernel")
			}
			if cfg.Kernel.Type != tt.defaultType {
				t.Fatal("changed machine default")
			}
		})
	}
}
