package model

import (
	"reflect"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func TestParseCustomRouteEntries(t *testing.T) {
	structured, native := ParseCustomRouteEntries([]map[string]any{
		{
			"name": "cloudflare-via-warp",
			"match": map[string]any{
				"domain_suffixes": []any{"cloudflare.com"},
				"ports":           []any{443, "8000-9000"},
			},
			"action": map[string]any{"type": "Route", "target": "warp"},
		},
		{
			"domain_suffix": []any{"pass.example.com"},
			"outbound":      "warp",
		},
	})

	if len(structured) != 1 {
		t.Fatalf("structured: got %d, want 1", len(structured))
	}
	rule := structured[0]
	if rule.Name != "cloudflare-via-warp" {
		t.Errorf("name = %q", rule.Name)
	}
	if rule.Action.Type != "route" || rule.Action.Target != "warp" {
		t.Errorf("action = %#v", rule.Action)
	}
	if !reflect.DeepEqual(rule.Match.DomainSuffixes, []string{"cloudflare.com"}) {
		t.Errorf("domain_suffixes = %#v", rule.Match.DomainSuffixes)
	}
	if !reflect.DeepEqual(rule.Match.Ports, []string{"443", "8000-9000"}) {
		t.Errorf("ports = %#v", rule.Match.Ports)
	}
	if len(native) != 1 {
		t.Fatalf("native: got %d, want 1", len(native))
	}
}

func TestParseCustomRouteEntries_MalformedEntriesDropped(t *testing.T) {
	cases := []struct {
		name       string
		entry      map[string]any
		structured int
		native     int
	}{
		{
			name:  "match only",
			entry: map[string]any{"match": map[string]any{"domains": []any{"a.com"}}},
		},
		{
			name:  "match scalar",
			entry: map[string]any{"match": "a.com", "action": map[string]any{"type": "direct"}},
		},
		{
			name:  "action string",
			entry: map[string]any{"match": map[string]any{"domains": []any{"a.com"}}, "action": "block"},
		},
		{
			name:  "empty match",
			entry: map[string]any{"match": map[string]any{}, "action": map[string]any{"type": "direct"}},
		},
		{
			name:  "unknown match key only",
			entry: map[string]any{"match": map[string]any{"domain_suffix": []any{"a.com"}}, "action": map[string]any{"type": "direct"}},
		},
		{
			name:  "missing action type",
			entry: map[string]any{"match": map[string]any{"domains": []any{"a.com"}}, "action": map[string]any{"target": "warp"}},
		},
		{
			name:  "unknown action type",
			entry: map[string]any{"match": map[string]any{"domains": []any{"a.com"}}, "action": map[string]any{"type": "reject"}},
		},
		{
			name:  "route without target",
			entry: map[string]any{"match": map[string]any{"domains": []any{"a.com"}}, "action": map[string]any{"type": "route"}},
		},
		{
			name:   "native rule with sing-box action string",
			entry:  map[string]any{"domain_suffix": []any{"a.com"}, "action": "reject"},
			native: 1,
		},
		{
			name:       "disabled rule kept even with empty action",
			entry:      map[string]any{"disabled": true, "match": map[string]any{"domains": []any{"a.com"}}, "action": map[string]any{}},
			structured: 1,
		},
		{
			name:       "direct with stray target warns but compiles",
			entry:      map[string]any{"match": map[string]any{"domains": []any{"a.com"}}, "action": map[string]any{"type": "direct", "target": "warp"}},
			structured: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			structured, native := ParseCustomRouteEntries([]map[string]any{tc.entry})
			if len(structured) != tc.structured {
				t.Fatalf("structured: got %d, want %d", len(structured), tc.structured)
			}
			if len(native) != tc.native {
				t.Fatalf("native: got %d, want %d", len(native), tc.native)
			}
		})
	}
}

func TestParseCustomRouteEntries_DisabledAndStringValues(t *testing.T) {
	structured, native := ParseCustomRouteEntries([]map[string]any{
		{
			"disabled": "on",
			"match":    map[string]any{"domains": "single.example.com"},
			"action":   map[string]any{"type": "direct"},
		},
	})
	if len(native) != 0 {
		t.Fatalf("native: got %d, want 0", len(native))
	}
	if len(structured) != 1 {
		t.Fatalf("structured: got %d, want 1", len(structured))
	}
	if !structured[0].Disabled {
		t.Error("disabled flag lost")
	}
	if !reflect.DeepEqual(structured[0].Match.Domains, []string{"single.example.com"}) {
		t.Errorf("domains = %#v", structured[0].Match.Domains)
	}
}

func TestMergeCustomRouteRules(t *testing.T) {
	a := []CustomRouteRule{{Name: "a"}}
	b := []CustomRouteRule{{Name: "b"}, {Name: "c"}}
	merged := MergeCustomRouteRules(a, b)
	if len(merged) != 3 || merged[0].Name != "a" || merged[2].Name != "c" {
		t.Fatalf("unexpected merge: %#v", merged)
	}
	if len(MergeCustomRouteRules(nil, nil)) != 0 {
		t.Error("empty merge must be empty")
	}
	merged[0].Name = "changed"
	if a[0].Name != "a" {
		t.Error("merge must not share backing arrays")
	}
}

func TestNodeSpecFromPanelValidated_ValidatesKernelCustomRoute(t *testing.T) {
	_, err := NodeSpecFromPanelValidated(&panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 8388,
	}, config.KernelConfig{
		Type: "singbox",
		CustomRoute: []map[string]any{{
			"match":  map[string]any{"ports": []any{"0"}},
			"action": map[string]any{"type": "direct"},
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "kernel.custom_route[0].match.ports") {
		t.Fatalf("expected port validation error, got %v", err)
	}

	_, err = NodeSpecFromPanelValidated(&panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 8388,
	}, config.KernelConfig{
		Type: "singbox",
		CustomRoute: []map[string]any{{
			"match":  map[string]any{"domains": []any{"a.com"}},
			"action": map[string]any{"type": "route", "target": "missing"},
		}},
	})
	if err == nil || !strings.Contains(err.Error(), `kernel.custom_route[0].action.target references unknown outbound "missing"`) {
		t.Fatalf("expected unknown target error, got %v", err)
	}
}
