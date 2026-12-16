package xray

import (
	"github.com/cedar2025/xboard-node/internal/model"
	"strings"
)

func applyGroupRoutes(cfg M, n *model.NodeSpec, users []model.UserSpec) {
	var rules []M
	sniff := false
	route := cfg["routing"].(M)
	for i, r := range n.GroupRoutes {
		var ids []string
		if !r.AllUsers {
			for _, u := range model.MatchedUsers(r, users) {
				ids = append(ids, userEmail(u.ID))
			}
			// An empty user filter would match everyone.
			if len(ids) == 0 {
				continue
			}
		}
		m := r.Match
		sniff = sniff || len(m.Domain)+len(m.DomainSuffix)+len(m.RuleSets) > 0
		o := model.RouteOutbound(i, r)

		var out M
		switch r.Action {
		case "allow":
			out = M{"tag": o.Tag, "protocol": "freedom"}
		case "reject":
			out = M{"tag": o.Tag, "protocol": "blackhole"}
		case "route":
			out = outboundConfigToXray(o)
		}
		cfg["outbounds"] = append(cfg["outbounds"].([]M), out)
		var domains []string
		for _, v := range m.Domain {
			domains = append(domains, "full:"+v)
		}
		for _, v := range m.DomainSuffix {
			domains = append(domains, "domain:"+v)
		}
		for _, v := range m.RuleSets {
			domains = append(domains, "geosite:"+v)
		}
		add := func(field string, values []string) {
			if len(values) == 0 {
				return
			}
			rule := M{"type": "field", field: values, "outboundTag": o.Tag}
			if len(ids) > 0 {
				rule["user"] = ids
			}
			if len(m.Network) > 0 {
				rule["network"] = strings.Join(m.Network, ",")
			}
			rules = append(rules, rule)
		}
		add("domain", domains)
		add("ip", m.IPCIDR)
	}
	if inbounds, ok := cfg["inbounds"].([]M); sniff && ok && len(inbounds) > 0 {
		inbounds[0]["sniffing"] = M{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}
	}

	route["rules"] = append(rules, route["rules"].([]M)...)
}
