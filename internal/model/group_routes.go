package model

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

var categoryPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func (n *NodeSpec) HasGroupRoutes() bool { return n != nil && len(n.GroupRoutes) > 0 }
func (n *NodeSpec) UsesRuleSets() bool {
	for _, r := range n.GroupRoutes {
		if len(r.Match.RuleSets) > 0 {
			return true
		}
	}
	return false
}
func (n *NodeSpec) ValidateGroupRoutes(tags []string) error {
	for _, tag := range tags {
		if strings.HasPrefix(strings.ToLower(tag), "panel-route-") {
			return fmt.Errorf("reserved route tag %q", tag)
		}
	}
	seen := make(map[string]bool)
	for i, r := range n.GroupRoutes {
		if r.Preset != "" {
			if seen[r.Preset] {
				return fmt.Errorf("duplicate preset %q", r.Preset)
			}
			seen[r.Preset] = true
		}
		m := r.Match
		switch r.Preset {
		case "":
		case "micloud-warp-v1":
			if !IsDefaultExit(r) {
				return fmt.Errorf("invalid WARP route %d", i)
			}
		case "micloud-ai-v1":
			if r.Action != "reject" || r.AllUsers || len(r.GroupIDs) == 0 || slices.Min(r.GroupIDs) <= 0 || len(m.DomainSuffix) == 0 ||
				len(m.Network)+len(m.RuleSets)+len(m.IPCIDR)+len(m.Domain) > 0 || len(r.Settings) > 0 || r.Protocol != "" {
				return fmt.Errorf("invalid AI scope %d", i)
			}
		default:
			return fmt.Errorf("unsupported route preset %q", r.Preset)
		}
		if r.AllUsers != (len(r.GroupIDs) == 0) || len(m.Domain)+len(m.DomainSuffix)+len(m.RuleSets)+len(m.IPCIDR) == 0 {
			return fmt.Errorf("invalid scope for route %d", i)
		}
		for _, v := range m.Network {
			if v != "tcp" && v != "udp" {
				return fmt.Errorf("invalid network %q", v)
			}
		}
		for _, v := range m.RuleSets {
			if !categoryPattern.MatchString(v) {
				return fmt.Errorf("invalid rule set %q", v)
			}
		}
		for _, v := range m.IPCIDR {
			if _, err := netip.ParsePrefix(v); err != nil {
				return err
			}
		}
		for _, list := range [][]string{m.Domain, m.DomainSuffix} {
			for _, v := range list {
				if v == "" || strings.ContainsAny(v, " :/") {
					return fmt.Errorf("invalid domain %q", v)
				}
			}
		}
		switch r.Action {
		case "allow", "reject":
		case "route":
			for kernel, support := range OutboundSupportMatrix() {
				if !slices.Contains(support.Protocols, r.Protocol) {
					return fmt.Errorf("unsupported group route protocol %q", r.Protocol)
				}
				if err := ValidateCustomOutboundsForKernel([]OutboundConfig{RouteOutbound(i, r)}, kernel, nil); err != nil {
					return fmt.Errorf("group route %d: %w", i, err)
				}
			}
		default:
			return fmt.Errorf("unknown route action %q", r.Action)
		}
	}
	return nil
}
func RouteOutbound(i int, r GroupRoute) OutboundConfig {
	return OutboundConfig{Tag: fmt.Sprintf("panel-route-%d", i), Protocol: r.Protocol, Settings: r.Settings}
}

func MatchedUsers(r GroupRoute, users []UserSpec) []UserSpec {
	allowed := make(map[int]bool)
	for _, g := range r.GroupIDs {
		allowed[g] = true
	}
	var out []UserSpec
	for _, u := range users {
		if u.UUID == "" || u.ID <= 0 {
			continue
		}
		for _, g := range u.GroupIDs {
			if allowed[g] {
				out = append(out, u)
				break
			}
		}
	}
	slices.SortFunc(out, func(a, b UserSpec) int { return a.ID - b.ID })
	return out
}

func (n *NodeSpec) GroupRoutesChanged(before, after []UserSpec) bool {
	if !n.HasGroupRoutes() {
		return false
	}
	for _, r := range n.GroupRoutes {
		if !r.AllUsers && !slices.EqualFunc(MatchedUsers(r, before), MatchedUsers(r, after), func(a, b UserSpec) bool { return a.ID == b.ID && a.UUID == b.UUID }) {
			return true
		}
	}
	return false
}

// IsDefaultExit is a node-scoped system interface, evaluated only after
// explicit rules and private-address blocks. Legacy CIDR rules are unchanged.
func IsDefaultExit(r GroupRoute) bool {
	m := r.Match
	iface, _ := r.Settings["bind_interface"].(string)
	return r.Preset == "micloud-warp-v1" && r.AllUsers && len(r.GroupIDs) == 0 && r.Action == "route" && r.Protocol == "direct" &&
		len(r.Settings) == 1 && warpInterface.MatchString(iface) &&
		len(m.Domain)+len(m.DomainSuffix)+len(m.RuleSets)+len(m.Network) == 0 && slices.Equal(m.IPCIDR, []string{"0.0.0.0/0", "::/0"})
}

var warpInterface = regexp.MustCompile("^[a-zA-Z0-9_.:-]{1,15}$")
