package xray

import (
	"testing"

	"github.com/looing/micloud-node/internal/config"
	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/model"
)

func TestGroupRouteScope(t *testing.T) {
	m := model.GroupMatch{Domain: []string{"site.invalid"}, IPCIDR: []string{"192.0.2.0/24"}, Network: []string{"tcp"}}
	n := &model.NodeSpec{GroupRoutes: []model.GroupRoute{{GroupIDs: []int{1}, Action: "reject", Match: m}, {AllUsers: true, Action: "route", Protocol: "direct", Settings: M{"bind_interface": "eth1"}, Match: m}, {AllUsers: true, Action: "allow", Match: m}}}
	if err := n.ValidateGroupRoutes(nil); err != nil {
		t.Fatal(err)
	}
	route := M{"rules": []M{}}
	cfg := M{"outbounds": []M{}, "routing": route}
	applyGroupRoutes(cfg, n, nil)
	rules := route["rules"].([]M)
	if len(rules) != 4 || rules[1]["ip"] == nil || rules[0]["outboundTag"] != "panel-route-1" {
		t.Fatal(cfg)
	}
}

func TestSystemExitAfterPrivateBlocks(t *testing.T) {
	r := model.GroupRoute{Preset: "micloud-warp-v1", AllUsers: true, Action: "route", Protocol: "direct", Settings: M{"bind_interface": "CloudflareWARP"}, Match: model.GroupMatch{IPCIDR: []string{"0.0.0.0/0", "::/0"}}}
	n := &model.NodeSpec{Protocol: "vless", Network: "tcp", ListenIP: "127.0.0.1", ServerPort: 12345, GroupRoutes: []model.GroupRoute{r}}
	if err := n.ValidateGroupRoutes(nil); err != nil {
		t.Fatal(err)
	}
	cfg := buildConfig(config.KernelConfig{}, n, nil, kernel.TLSCert{})
	var out M
	for _, o := range cfg["outbounds"].([]M) {
		if o["tag"] == "panel-route-0" {
			out = o
		}
	}
	route := cfg["routing"].(M)
	rules := route["rules"].([]M)
	if out["streamSettings"].(M)["sockopt"].(M)["interface"] != "CloudflareWARP" || len(rules) < 2 || rules[0]["outboundTag"] != "block" ||
		rules[len(rules)-1]["network"] != "tcp,udp" || rules[len(rules)-1]["outboundTag"] != "panel-route-0" {
		t.Fatal(out, route)
	}
	n.GroupRoutes[0].Settings = M{"bind_interface": "bad name"}
	if n.ValidateGroupRoutes(nil) == nil {
		t.Fatal("accepted invalid interface")
	}
}
