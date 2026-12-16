package panel

import (
	"encoding/json"
	"testing"
)

func TestGroupRoutesWire(t *testing.T) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(`{"group_routes":[{"action":"route","groupIds":[0,9],"match":{"domain_suffix":["example.org"],"ip_cidr":["192.0.2.0/24"]},"protocol":"socks","settings":{"server":"127.0.0.1","server_port":1080}},{"allUsers":true,"action":"reject","match":{"rule_set":["sample"]}}]}`), &raw); err != nil {
		t.Fatal(err)
	}
	var config NodeConfig
	if err := decodeWeakRaw(raw, &config); err != nil {
		t.Fatal(err)
	}
	rules := config.GroupRoutes
	if len(rules) != 2 || !rules[1].AllUsers || rules[1].Match.RuleSets[0] != "sample" || rules[0].GroupIDs[1] != 9 || rules[0].Match.DomainSuffix[0] != "example.org" || rules[0].Match.IPCIDR[0] != "192.0.2.0/24" || rules[0].Settings["server_port"] != float64(1080) {
		t.Fatal("group route wire decoding failed")
	}
}
