package singbox

import (
	"github.com/cedar2025/xboard-node/internal/model"
	"testing"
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
