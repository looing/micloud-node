package xray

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

// TestSampleWarpConfig_Xray loads config.example.warp.yml, runs the full node
// validation against the xray kernel and asserts the generated xray config:
// the unified WARP settings must be translated to secretKey/peers form and the
// unified route must compile to a field rule with outboundTag.
func TestSampleWarpConfig_Xray(t *testing.T) {
	kcfg := loadSampleKernelConfig(t, "xray")

	nc := &panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 8388, Cipher: "aes-128-gcm"}
	spec, err := model.NodeSpecFromPanelValidated(nc, kcfg)
	if err != nil {
		t.Fatalf("full validation failed: %v", err)
	}

	users := model.UserSpecsFromPanel([]panel.User{{ID: 1, UUID: "aaaaaaaa-1111-2222-3333-444444444444"}})
	cfg := buildConfig(kcfg, spec, users, kernel.TLSCert{})

	var warp M
	for _, o := range cfg["outbounds"].([]M) {
		if o["tag"] == "warp" {
			warp = o
		}
	}
	if warp == nil {
		t.Fatal("warp outbound missing")
	}
	if warp["protocol"] != "wireguard" {
		t.Errorf("protocol = %v", warp["protocol"])
	}
	if _, ok := warp["streamSettings"]; ok {
		t.Errorf("streamSettings must not be emitted for wireguard")
	}

	settings, ok := warp["settings"].(map[string]any)
	if !ok {
		t.Fatalf("settings missing: %#v", warp["settings"])
	}
	if settings["secretKey"] != sampleWarpPrivateKey {
		t.Errorf("secretKey = %v", settings["secretKey"])
	}
	if settings["mtu"] != 1420 {
		t.Errorf("mtu = %v", settings["mtu"])
	}
	addresses, ok := settings["address"].([]any)
	if !ok || len(addresses) != 2 || addresses[0] != "172.16.0.2/32" {
		t.Errorf("address = %#v", settings["address"])
	}

	peers, ok := settings["peers"].([]any)
	if !ok || len(peers) != 1 {
		t.Fatalf("peers = %#v", settings["peers"])
	}
	peer := peers[0].(map[string]any)
	if peer["publicKey"] != sampleWarpPeerPublic {
		t.Errorf("publicKey = %v", peer["publicKey"])
	}
	if peer["endpoint"] != "engage.cloudflareclient.com:2408" {
		t.Errorf("endpoint = %v", peer["endpoint"])
	}
	if peer["keepAlive"] != 30 {
		t.Errorf("keepAlive = %v", peer["keepAlive"])
	}
	if !reflect.DeepEqual(peer["allowedIPs"], []any{"0.0.0.0/0"}) {
		t.Errorf("allowedIPs = %#v", peer["allowedIPs"])
	}

	rules, ok := cfg["routing"].(M)["rules"].([]M)
	if !ok {
		t.Fatalf("routing rules missing: %#v", cfg["routing"])
	}
	// 1 unified config rule + 1 builtin private-IP block rule.
	if len(rules) != 2 {
		t.Fatalf("rules: got %d, want 2", len(rules))
	}
	domains, ok := rules[0]["domain"].([]string)
	if !ok || len(domains) != 1 || domains[0] != "domain:cloudflare.com" {
		t.Errorf("route rule domain = %#v", rules[0]["domain"])
	}
	if rules[0]["outboundTag"] != "warp" {
		t.Errorf("outboundTag = %v", rules[0]["outboundTag"])
	}
}
