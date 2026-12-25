package singbox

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
	cfg := M{"outbounds": []M{}, "route": route}
	applyGroupRoutes(cfg, n, nil, ".")
	rules := route["rules"].([]M)
	if len(rules) != 5 || rules[2]["ip_cidr"] == nil || rules[1]["outbound"] != "panel-route-1" {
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
	route := cfg["route"].(M)
	rules := route["rules"].([]M)
	if out["bind_interface"] != "CloudflareWARP" || route["final"] != "panel-route-0" || len(rules) < 2 || rules[0]["outbound"] != "block" {
		t.Fatal(out, route)
	}
	n.GroupRoutes[0].Settings = M{"bind_interface": "bad name"}
	if n.ValidateGroupRoutes(nil) == nil {
		t.Fatal("accepted invalid interface")
	}
}

func TestSniffOnlyMembersOfRestrictedGroup(t *testing.T) {
	n := &model.NodeSpec{Protocol: "vless", GroupRoutes: []model.GroupRoute{{Preset: "micloud-ai-v1", GroupIDs: []int{3}, Action: "reject", Match: model.GroupMatch{DomainSuffix: []string{"openai.com"}}}}}
	users := []model.UserSpec{{ID: 1, UUID: "restricted", GroupIDs: []int{3}}, {ID: 2, UUID: "other", GroupIDs: []int{4}}}
	for _, list := range [][]model.UserSpec{users, users[1:]} {
		route := M{"rules": []M{}}
		cfg := M{"outbounds": []M{}, "route": route}
		applyGroupRoutes(cfg, n, list, ".")
		rules := route["rules"].([]M)
		if len(list) == 1 {
			if len(rules) != 0 {
				t.Fatal(rules)
			}
			continue
		}
		if len(rules) != 2 || rules[0]["action"] != "sniff" {
			t.Fatal(rules)
		}
		for _, rule := range rules {
			ids, ok := rule["auth_user"].([]string)
			if !ok || len(ids) != 1 || ids[0] != "restricted" {
				t.Fatal(rule)
			}
		}
	}
}
