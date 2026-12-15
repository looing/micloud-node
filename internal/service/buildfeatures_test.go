package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel/singbox"
	"github.com/cedar2025/xboard-node/internal/model"
)

func TestValidateKernelBuildFeatures_WireGuardWithoutTag(t *testing.T) {
	if singbox.WireGuardBuilt() {
		t.Skip("binary built with with_wireguard; the missing-tag path is unreachable")
	}
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	spec := &model.NodeSpec{
		CustomOutbounds: []model.OutboundConfig{{
			Tag:      "warp",
			Protocol: "wireguard",
			Settings: map[string]any{"private_key": "pk"},
		}},
	}

	err := validateKernelBuildFeatures(cfg, spec)
	if err == nil || !strings.Contains(err.Error(), "with_wireguard") {
		t.Fatalf("expected with_wireguard build hint, got %v", err)
	}
	if !strings.Contains(err.Error(), "custom_outbounds:warp") {
		t.Fatalf("error should name the offending outbound, got %v", err)
	}
}

func TestValidateKernelBuildFeatures_NoWireGuard(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	if err := validateKernelBuildFeatures(cfg, &model.NodeSpec{}); err != nil {
		t.Fatalf("expected nil for configs without wireguard, got %v", err)
	}
}

func TestValidateKernelBuildFeatures_GvisorWithoutTag(t *testing.T) {
	if !singbox.WireGuardBuilt() || singbox.GvisorBuilt() {
		t.Skip("requires a build with with_wireguard but without with_gvisor")
	}
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "singbox"}}
	spec := &model.NodeSpec{
		CustomOutbounds: []model.OutboundConfig{{Tag: "warp", Protocol: "wireguard"}},
	}
	err := validateKernelBuildFeatures(cfg, spec)
	if err == nil || !strings.Contains(err.Error(), "with_gvisor") {
		t.Fatalf("expected with_gvisor build hint, got %v", err)
	}
}

func TestValidateKernelBuildFeatures_XrayNotGated(t *testing.T) {
	cfg := &config.Config{Kernel: config.KernelConfig{Type: "xray"}}
	spec := &model.NodeSpec{
		CustomOutbounds: []model.OutboundConfig{{Tag: "warp", Protocol: "wireguard"}},
	}
	if err := validateKernelBuildFeatures(cfg, spec); err != nil {
		t.Fatalf("xray wireguard must not be gated by build tags, got %v", err)
	}
}

func TestValidateKernelBuildFeatures_StaticAndCustomConfig(t *testing.T) {
	if singbox.WireGuardBuilt() {
		t.Skip("binary built with with_wireguard; the missing-tag path is unreachable")
	}
	dir := t.TempDir()
	customPath := filepath.Join(dir, "custom.json")
	content := `{"endpoints":[{"type":"wireguard","tag":"warp-ep","address":["172.16.0.2/32"],"private_key":"pk"}]}`
	if err := os.WriteFile(customPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write custom config: %v", err)
	}
	cfg := &config.Config{Kernel: config.KernelConfig{
		Type:         "singbox",
		CustomConfig: customPath,
		CustomOutbound: []map[string]any{{
			"tag":      "warp-static",
			"protocol": "wireguard",
		}},
	}}

	err := validateKernelBuildFeatures(cfg, &model.NodeSpec{})
	if err == nil {
		t.Fatal("expected error for static/custom_config wireguard without build tag")
	}
	for _, want := range []string{"kernel.custom_outbound:warp-static", "kernel.custom_config.endpoints:warp-ep"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q: %v", want, err)
		}
	}
}
