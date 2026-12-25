package model

import "testing"

func TestRealityTarget(t *testing.T) {
	for _, tc := range []struct {
		dest   string
		legacy any
		host   string
		port   int
	}{
		{"", nil, "www.example.com", 443},
		{"", float64(0), "www.example.com", 443},
		{"", "9443", "www.example.com", 9443},
		{"origin.example.com", int64(8443), "origin.example.com", 8443},
		{"127.0.0.1:8443", float64(443), "127.0.0.1", 8443},
		{"[::1]:8443", 443, "::1", 8443},
		{"2001:db8::1", 8443, "2001:db8::1", 8443},
	} {
		nc := NodeSpec{TLSSettings: map[string]any{"server_name": "www.example.com", "dest": tc.dest, "server_port": tc.legacy}}
		host, port, err := nc.RealityTarget()
		if err != nil || host != tc.host || port != tc.port {
			t.Errorf("%+v: got %q %d %v", tc, host, port, err)
		}
	}
	for _, settings := range []map[string]any{
		{"dest": "site:0"}, {"dest": "site:-1"}, {"dest": "site:65536"}, {"dest": "site:abc"},
		{"dest": "https://example.com:443"}, {"dest": ":443"}, {"dest": "[::1]:-1"},
		{"dest": "example.com", "server_port": 1.5}, {"dest": "example.com", "server_port": "65536"},
	} {
		nc := NodeSpec{TLSSettings: settings}
		if _, _, err := nc.RealityTarget(); err == nil {
			t.Errorf("accepted %v", settings)
		}
	}
}
