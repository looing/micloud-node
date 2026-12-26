package model

import (
	"strings"
	"testing"
)

func TestDualEntryOptIn(t *testing.T) {
	m := map[string]any{"path": "/one", "mode": "auto", "extra": map[string]any{"downloadSettings": map[string]any{"address": "manual.example.org"}}}
	n := NodeSpec{Network: "xhttp", NetworkSettings: m, ServerPort: 443, TLS: 2, Protocol: "vless"}
	if d, e := n.DualEntry(); e != nil || d != nil {
		t.Fatal("manual download settings must remain single inbound", e)
	}
	dual := map[string]any{"originPort": 8443, "domain": "dl.example.org", "originToken": strings.Repeat("a", 48)}
	m["dualEntry"] = dual
	delete(m, "extra")
	if d, e := n.DualEntry(); e != nil || d.OriginPort != 8443 {
		t.Fatal(d, e)
	}
	for _, pair := range []struct {
		key   string
		value any
	}{{"mode", "stream-one"}, {"path", "/bad?x"}, {"host", "other.example.org"}, {"acceptProxyProtocol", true}} {
		v, present := m[pair.key]
		m[pair.key] = pair.value
		if _, e := n.DualEntry(); e == nil {
			t.Error("accepted", pair.key)
		}
		if present {
			m[pair.key] = v
		} else {
			delete(m, pair.key)
		}
	}
	dual["originPort"] = 443
	if _, e := n.DualEntry(); e == nil {
		t.Fatal("port collision accepted")
	}
}
