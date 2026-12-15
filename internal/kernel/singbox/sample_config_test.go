package singbox

import (
	"reflect"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

const (
	sampleConfigPath     = "../../../config.example.warp.yml"
	sampleWarpPrivateKey = "U0FNUExFLVdBUlAtUFJJVkFURS1LRVktUkVQTEFDRS0wMDA="
	sampleWarpPeerPublic = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
)

// loadSampleKernelConfig loads the repository sample config, runs config-level
// validation (parse, defaults, startup layout) and returns its kernel section
// with the requested kernel type.
func loadSampleKernelConfig(t *testing.T, kernelType string) config.KernelConfig {
	t.Helper()
	root, err := config.LoadRoot(sampleConfigPath)
	if err != nil {
		t.Fatalf("load sample config: %v", err)
	}
	instances, err := root.NormalizeInstances()
	if err != nil {
		t.Fatalf("normalize sample config: %v", err)
	}
	if err := config.ValidateStartupLayout(instances); err != nil {
		t.Fatalf("validate startup layout: %v", err)
	}
	kcfg := instances[0].Kernel
	kcfg.Type = kernelType
	return kcfg
}

// TestSampleWarpConfig_Singbox loads config.example.warp.yml, runs the full
// node validation and asserts the generated sing-box config: the WARP outbound
// must become an endpoint and the unified route must target it.
func TestSampleWarpConfig_Singbox(t *testing.T) {
	kcfg := loadSampleKernelConfig(t, "singbox")

	nc := &panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 8388, Cipher: "aes-128-gcm"}
	spec, err := model.NodeSpecFromPanelValidated(nc, kcfg)
	if err != nil {
		t.Fatalf("full validation failed: %v", err)
	}

	users := model.UserSpecsFromPanel([]panel.User{{ID: 1, UUID: "aaaaaaaa-1111-2222-3333-444444444444"}})
	cfg := buildConfig(kcfg, spec, users, kernel.TLSCert{})

	endpoints, ok := cfg["endpoints"].([]M)
	if !ok || len(endpoints) != 1 {
		t.Fatalf("endpoints: got %#v, want 1 wireguard endpoint", cfg["endpoints"])
	}
	endpoint := endpoints[0]
	assertMapValue(t, endpoint, "type", "wireguard")
	assertMapValue(t, endpoint, "tag", "warp")
	assertMapValue(t, endpoint, "private_key", sampleWarpPrivateKey)
	assertMapValue(t, endpoint, "mtu", 1420)

	addresses, ok := endpoint["address"].([]any)
	if !ok || len(addresses) != 2 || addresses[0] != "172.16.0.2/32" {
		t.Errorf("address = %#v", endpoint["address"])
	}

	peers, ok := endpoint["peers"].([]any)
	if !ok || len(peers) != 1 {
		t.Fatalf("peers = %#v", endpoint["peers"])
	}
	peer := peers[0].(map[string]any)
	if peer["address"] != "engage.cloudflareclient.com" || peer["port"] != 2408 {
		t.Errorf("peer endpoint = %#v", peer)
	}
	if peer["public_key"] != sampleWarpPeerPublic {
		t.Errorf("peer public_key = %v", peer["public_key"])
	}
	if !reflect.DeepEqual(peer["allowed_ips"], []any{"0.0.0.0/0"}) {
		t.Errorf("allowed_ips = %#v", peer["allowed_ips"])
	}
	if peer["persistent_keepalive_interval"] != 30 {
		t.Errorf("persistent_keepalive_interval = %v", peer["persistent_keepalive_interval"])
	}

	for _, o := range cfg["outbounds"].([]M) {
		if o["tag"] == "warp" {
			t.Fatalf("wireguard must not be emitted as an outbound: %#v", o)
		}
	}

	rules, ok := cfg["route"].(M)["rules"].([]M)
	if !ok {
		t.Fatalf("route rules missing: %#v", cfg["route"])
	}
	// 1 unified config rule + 2 builtin private-IP block rules.
	if len(rules) != 3 {
		t.Fatalf("rules: got %d, want 3", len(rules))
	}
	if !reflect.DeepEqual(rules[0]["domain_suffix"], []string{"cloudflare.com"}) {
		t.Errorf("route rule = %#v", rules[0])
	}
	assertMapValue(t, rules[0], "outbound", "warp")
}
