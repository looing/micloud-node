package model

import (
	"fmt"
	"sort"
	"strings"

	"github.com/cedar2025/xboard-node/internal/nlog"
)

var allowedRouteMatchKeys = map[string]bool{
	"domains":         true,
	"domain_suffixes": true,
	"ip_cidrs":        true,
	"ports":           true,
	"networks":        true,
	"source_cidrs":    true,
	"source_ports":    true,
}

type routeEntryStatus int

const (
	routeEntryNative routeEntryStatus = iota
	routeEntryStructured
	routeEntryDropped
)

// ParseCustomRouteEntries splits raw config.yml kernel.custom_route entries
// into unified structured rules and kernel-native passthrough rules.
//
// A unified entry uses the same shape as panel custom_route_rules:
//
//	{"name": "x", "match": {"domain_suffixes": ["a.com"]}, "action": {"type": "route", "target": "warp"}}
//
// Entries without a "match" key are treated as native kernel rules and pass
// through untouched (sing-box 1.11+ native rules may carry their own "action"
// key, so the presence of "match" is the discriminator). Entries whose "match"
// is present but malformed — not an object, missing/invalid action, unknown
// match keys, no supported conditions, or unsupported action type — are
// dropped with a warning instead of being forwarded as invalid kernel rules.
func ParseCustomRouteEntries(entries []map[string]any) ([]CustomRouteRule, []map[string]any) {
	if len(entries) == 0 {
		return nil, nil
	}
	structured := make([]CustomRouteRule, 0, len(entries))
	native := make([]map[string]any, 0, len(entries))
	for i, entry := range entries {
		rule, status := parseCustomRouteEntry(i, entry)
		switch status {
		case routeEntryStructured:
			structured = append(structured, rule)
		case routeEntryNative:
			native = append(native, entry)
		}
	}
	if len(structured) == 0 {
		structured = nil
	}
	if len(native) == 0 {
		native = nil
	}
	return structured, native
}

func parseCustomRouteEntry(index int, entry map[string]any) (CustomRouteRule, routeEntryStatus) {
	matchRaw, hasMatch := entry["match"]
	if !hasMatch {
		return CustomRouteRule{}, routeEntryNative
	}

	name := routeEntryString(entry["name"])
	match, matchOK := matchRaw.(map[string]any)
	action, actionOK := entry["action"].(map[string]any)
	if !matchOK || !actionOK {
		nlog.Core().Warn("kernel.custom_route: match and action must both be objects, entry dropped",
			"index", index, "name", name)
		return CustomRouteRule{}, routeEntryDropped
	}

	var unknown []string
	for key := range match {
		if !allowedRouteMatchKeys[key] {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		nlog.Core().Warn("kernel.custom_route: unknown match keys ignored",
			"index", index, "name", name, "keys", strings.Join(unknown, ","))
	}

	disabled, validDisabled := routeEntryBool(entry["disabled"])
	if !validDisabled && entry["disabled"] != nil {
		nlog.Core().Warn("kernel.custom_route: disabled must be a boolean, treated as false",
			"index", index, "name", name, "value", fmt.Sprintf("%v", entry["disabled"]))
	}

	rule := CustomRouteRule{
		Name:     name,
		Disabled: disabled,
		Match: RouteMatch{
			Domains:        routeEntryStrings(match["domains"]),
			DomainSuffixes: routeEntryStrings(match["domain_suffixes"]),
			IPCIDRs:        routeEntryStrings(match["ip_cidrs"]),
			Ports:          routeEntryStrings(match["ports"]),
			Networks:       routeEntryStrings(match["networks"]),
			SourceCIDRs:    routeEntryStrings(match["source_cidrs"]),
			SourcePorts:    routeEntryStrings(match["source_ports"]),
		},
		Action: RouteAction{
			Type:   strings.ToLower(routeEntryString(action["type"])),
			Target: routeEntryString(action["target"]),
		},
	}

	if rule.Disabled {
		return rule, routeEntryStructured
	}
	if !hasRouteMatch(rule.Match) {
		nlog.Core().Warn("kernel.custom_route: no supported match conditions, entry dropped",
			"index", index, "name", name)
		return CustomRouteRule{}, routeEntryDropped
	}
	switch rule.Action.Type {
	case "direct", "block":
		if rule.Action.Target != "" {
			nlog.Core().Warn("kernel.custom_route: action.target is ignored when action.type is direct/block",
				"index", index, "name", name)
			rule.Action.Target = ""
		}
	case "route":
		if rule.Action.Target == "" {
			nlog.Core().Warn("kernel.custom_route: action.target is required when action.type is route, entry dropped",
				"index", index, "name", name)
			return CustomRouteRule{}, routeEntryDropped
		}
	default:
		nlog.Core().Warn("kernel.custom_route: unsupported action.type, entry dropped (expected direct, block or route)",
			"index", index, "name", name, "type", rule.Action.Type)
		return CustomRouteRule{}, routeEntryDropped
	}
	return rule, routeEntryStructured
}

// MergeCustomRouteRules concatenates rule lists without sharing backing arrays.
func MergeCustomRouteRules(lists ...[]CustomRouteRule) []CustomRouteRule {
	total := 0
	for _, list := range lists {
		total += len(list)
	}
	if total == 0 {
		return nil
	}
	out := make([]CustomRouteRule, 0, total)
	for _, list := range lists {
		out = append(out, list...)
	}
	return out
}

func routeEntryString(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(v)
	default:
		return strings.TrimSpace(fmt.Sprintf("%v", v))
	}
}

// routeEntryBool reports the parsed value and whether the input was a
// recognized boolean representation.
func routeEntryBool(value any) (bool, bool) {
	switch v := value.(type) {
	case nil:
		return false, true
	case bool:
		return v, true
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "yes", "on", "1":
			return true, true
		case "false", "no", "off", "0", "":
			return false, true
		}
		return false, false
	case int:
		return v != 0, true
	case float64:
		return v != 0, true
	}
	return false, false
}

func routeEntryStrings(value any) []string {
	switch v := value.(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s := routeEntryString(item); s != "" {
				out = append(out, s)
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case []string:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case string:
		if s := strings.TrimSpace(v); s != "" {
			return []string{s}
		}
	}
	return nil
}
