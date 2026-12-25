package singbox

import (
	"path/filepath"
	"strconv"

	"github.com/looing/micloud-node/internal/model"
)

func applyGroupRoutes(cfg M, n *model.NodeSpec, users []model.UserSpec, dir string) {
	var rules []M
	sniffAll := false
	var sniffUsers []string
	route := cfg["route"].(M)
	sets, _ := route["rule_set"].([]M)
	seen := map[string]bool{}
	for i, r := range n.GroupRoutes {
		// Keep outbounds available when the first group member arrives on a user-only reload.
		m := r.Match
		o := model.RouteOutbound(i, r)

		switch r.Action {
		case "allow":
			cfg["outbounds"] = append(cfg["outbounds"].([]M), M{"type": "direct", "tag": o.Tag})
		case "route":
			if o.Protocol == "wireguard" {
				ep, _ := cfg["endpoints"].([]M)
				cfg["endpoints"] = append(ep, wireguardEndpointFromConfig(o))
			} else {
				cfg["outbounds"] = append(cfg["outbounds"].([]M), outboundConfigToSingbox(o))
			}
		}
		if model.IsDefaultExit(r) {
			if route["final"] == "direct" {
				route["final"] = o.Tag
			}
			continue
		}
		var ids []string
		if !r.AllUsers {
			for _, u := range model.MatchedUsers(r, users) {
				identity := u.UUID
				if n.Protocol == "naive" {
					identity = strconv.Itoa(u.ID)
				}
				ids = append(ids, identity)
			}
			// An empty user filter would match everyone.
			if len(ids) == 0 {
				continue
			}
		}
		// Leave unrelated users on the normal path for group-only domain rules.
		if len(m.Domain)+len(m.DomainSuffix)+len(m.RuleSets) > 0 {
			if r.AllUsers {
				sniffAll = true
			} else if !sniffAll {
				sniffUsers = append(sniffUsers, ids...)
			}
		}
		add := func(field string, values []string) {
			if len(values) == 0 {
				return
			}
			rule := M{field: values, "action": "reject"}
			if r.Action != "reject" {
				rule["action"] = "route"
				rule["outbound"] = o.Tag
			}
			if len(ids) > 0 {
				rule["auth_user"] = ids
			}
			if len(m.Network) > 0 {
				rule["network"] = m.Network
			}
			rules = append(rules, rule)
		}
		add("domain", m.Domain)
		add("domain_suffix", m.DomainSuffix)
		add("ip_cidr", m.IPCIDR)
		var tags []string
		for _, name := range m.RuleSets {
			tag := "panel-route-set-" + name
			if !seen[tag] {
				sets = append(sets, M{"tag": tag, "type": "local", "format": "binary", "path": filepath.Join(dir, name+".srs")})
				seen[tag] = true
			}
			tags = append(tags, tag)
		}
		add("rule_set", tags)
	}
	if len(sets) > 0 {
		route["rule_set"] = sets
	}
	if sniffAll || len(sniffUsers) > 0 {
		sniff := M{"action": "sniff", "sniffer": []string{"http", "tls", "quic"}, "timeout": "300ms"}
		if !sniffAll {
			sniff["auth_user"] = sniffUsers
		}
		rules = append([]M{sniff}, rules...)
	}

	route["rules"] = append(rules, route["rules"].([]M)...)
}
