package model

import (
	"reflect"
	"testing"
)

func TestTranslateOutboundFields_FlatSocksToXray(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag:      "local-socks",
		Protocol: "socks",
		Settings: map[string]any{"server": "127.0.0.1", "server_port": 1080, "username": "u", "password": "p"},
	}, "xray")

	settings, ok := fields["settings"].(map[string]any)
	if !ok {
		t.Fatalf("missing settings: %#v", fields)
	}
	servers, ok := settings["servers"].([]any)
	if !ok || len(servers) != 1 {
		t.Fatalf("unexpected servers: %#v", settings["servers"])
	}
	server := servers[0].(map[string]any)
	if server["address"] != "127.0.0.1" || server["port"] != 1080 {
		t.Errorf("unexpected server: %#v", server)
	}
	user := server["users"].([]any)[0].(map[string]any)
	if user["user"] != "u" || user["pass"] != "p" {
		t.Errorf("unexpected user: %#v", user)
	}
	if _, ok := fields["streamSettings"]; ok {
		t.Errorf("socks without tls/transport must not emit streamSettings")
	}
}

func TestTranslateOutboundFields_FlatSocksToSingbox(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag:      "local-socks",
		Protocol: "socks",
		Settings: map[string]any{"server": "127.0.0.1", "server_port": 1080},
	}, "singbox")
	if fields["server"] != "127.0.0.1" || fields["server_port"] != 1080 {
		t.Fatalf("unexpected fields: %#v", fields)
	}
	if _, ok := fields["settings"]; ok {
		t.Fatalf("singbox fields must stay flat: %#v", fields)
	}
}

func TestTranslateOutboundFields_NativeSocksToSingbox(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag:      "us-proxy",
		Protocol: "socks",
		Settings: map[string]any{
			"servers": []any{map[string]any{
				"address": "1.2.3.4",
				"port":    1080,
				"users":   []any{map[string]any{"user": "u", "pass": "p"}},
			}},
		},
	}, "singbox")
	if fields["server"] != "1.2.3.4" || fields["server_port"] != 1080 {
		t.Errorf("endpoint = %v:%v", fields["server"], fields["server_port"])
	}
	if fields["username"] != "u" || fields["password"] != "p" {
		t.Errorf("auth = %v/%v", fields["username"], fields["password"])
	}
}

func TestTranslateOutboundFields_NativePassthroughOnXray(t *testing.T) {
	settings := map[string]any{"vnext": []any{map[string]any{"address": "1.1.1.1", "port": 443}}}
	fields := TranslateOutboundFields(OutboundConfig{Tag: "t", Protocol: "vmess", Settings: settings}, "xray")
	if !reflect.DeepEqual(fields["settings"], settings) {
		t.Fatalf("xray-native settings must pass through unchanged")
	}
}

func TestTranslateOutboundFields_FlatVMessToXray(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "vm", Protocol: "vmess",
		Settings: map[string]any{"server": "a.com", "server_port": 443, "uuid": "uu"},
	}, "xray")
	settings := fields["settings"].(map[string]any)
	vnext := settings["vnext"].([]any)[0].(map[string]any)
	user := vnext["users"].([]any)[0].(map[string]any)
	if user["id"] != "uu" || user["security"] != "auto" || user["alterId"] != 0 {
		t.Errorf("unexpected user: %#v", user)
	}
}

func TestTranslateOutboundFields_TLSTransportToXray(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "tj", Protocol: "trojan",
		Settings: map[string]any{
			"server": "a.com", "server_port": 443, "password": "pwd",
			"tls":       map[string]any{"enabled": true, "server_name": "sni.com", "alpn": []any{"h2"}},
			"transport": map[string]any{"type": "ws", "path": "/ws", "host": "cdn.com"},
		},
	}, "xray")
	stream, ok := fields["streamSettings"].(map[string]any)
	if !ok || stream["security"] != "tls" || stream["network"] != "ws" {
		t.Fatalf("unexpected streamSettings: %#v", fields["streamSettings"])
	}
	server := fields["settings"].(map[string]any)["servers"].([]any)[0].(map[string]any)
	if server["password"] != "pwd" {
		t.Errorf("password = %v", server["password"])
	}
}

func TestTranslateOutboundFields_StreamSettingsToSingbox(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "vm", Protocol: "vmess",
		Settings: map[string]any{
			"server": "a.com", "server_port": 443, "uuid": "uu",
			"streamSettings": map[string]any{
				"security":    "tls",
				"tlsSettings": map[string]any{"serverName": "sni.com"},
				"network":     "ws",
				"wsSettings":  map[string]any{"path": "/ws"},
			},
		},
	}, "singbox")
	if _, ok := fields["streamSettings"]; ok {
		t.Fatalf("streamSettings must be translated for sing-box")
	}
	tls, _ := fields["tls"].(map[string]any)
	if tls == nil || tls["server_name"] != "sni.com" {
		t.Errorf("tls = %#v", fields["tls"])
	}
	transport, _ := fields["transport"].(map[string]any)
	if transport == nil || transport["type"] != "ws" || transport["path"] != "/ws" {
		t.Errorf("transport = %#v", fields["transport"])
	}
}

func TestTranslateOutboundFields_WireguardFlatToXray(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "warp", Protocol: "wireguard",
		Settings: map[string]any{
			"server": "162.159.195.1", "server_port": 2408,
			"private_key": "pk", "peer_public_key": "pub",
			"local_address":                 []any{"172.16.0.2/32"},
			"persistent_keepalive_interval": 5,
		},
	}, "xray")
	settings := fields["settings"].(map[string]any)
	if settings["secretKey"] != "pk" {
		t.Errorf("secretKey = %v", settings["secretKey"])
	}
	if !reflect.DeepEqual(settings["address"], []any{"172.16.0.2/32"}) {
		t.Errorf("address = %#v", settings["address"])
	}
	peer := settings["peers"].([]any)[0].(map[string]any)
	if peer["publicKey"] != "pub" || peer["endpoint"] != "162.159.195.1:2408" || peer["keepAlive"] != 5 {
		t.Errorf("peer = %#v", peer)
	}
}

func TestTranslateOutboundFields_WireguardFlatToSingbox(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "warp", Protocol: "wireguard",
		Settings: map[string]any{
			"server": "162.159.195.1", "server_port": 2408,
			"private_key": "pk", "peer_public_key": "pub",
			"local_address": []any{"172.16.0.2/32"},
			"reserved":      []any{0, 0, 0},
		},
	}, "singbox")
	if fields["private_key"] != "pk" {
		t.Errorf("private_key = %v", fields["private_key"])
	}
	if !reflect.DeepEqual(fields["address"], []any{"172.16.0.2/32"}) {
		t.Errorf("address = %#v", fields["address"])
	}
	if _, ok := fields["server"]; ok {
		t.Errorf("flat endpoint fields must be folded into peers: %#v", fields)
	}
	peer := fields["peers"].([]any)[0].(map[string]any)
	if peer["address"] != "162.159.195.1" || peer["port"] != 2408 || peer["public_key"] != "pub" {
		t.Errorf("peer = %#v", peer)
	}
	if !reflect.DeepEqual(peer["reserved"], []any{0, 0, 0}) {
		t.Errorf("reserved must move into peer: %#v", peer)
	}
	if allowed, ok := peer["allowed_ips"].([]any); !ok || len(allowed) != 2 {
		t.Errorf("allowed_ips default missing: %#v", peer["allowed_ips"])
	}
}

func TestTranslateOutboundFields_WireguardNativePeersToSingbox(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "warp", Protocol: "wireguard",
		Settings: map[string]any{
			"private_key": "pk",
			"address":     []any{"172.16.0.2/32"},
			"peers": []any{map[string]any{
				"endpoint":   "162.159.195.1:2408",
				"public_key": "pub",
				"reserved":   []any{0, 0, 0},
				"allowedIPs": []any{"0.0.0.0/0", "::/0"},
			}},
		},
	}, "singbox")
	peer := fields["peers"].([]any)[0].(map[string]any)
	if peer["address"] != "162.159.195.1" || peer["port"] != 2408 {
		t.Errorf("endpoint must split into address/port: %#v", peer)
	}
	if _, ok := peer["endpoint"]; ok {
		t.Errorf("endpoint key must not survive: %#v", peer)
	}
	if _, ok := peer["allowed_ips"]; !ok {
		t.Errorf("allowedIPs must be renamed to allowed_ips: %#v", peer)
	}
	if _, ok := peer["allowedIPs"]; ok {
		t.Errorf("allowedIPs must not survive: %#v", peer)
	}
}

func TestTranslateOutboundFields_WireguardXrayAliasesToSingbox(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "warp", Protocol: "wireguard",
		Settings: map[string]any{
			"secretKey": "pk",
			"address":   []any{"172.16.0.2/32"},
			"peers": []any{map[string]any{
				"publicKey": "pub",
				"endpoint":  "162.159.195.1:2408",
			}},
		},
	}, "singbox")
	if fields["private_key"] != "pk" {
		t.Errorf("private_key = %v", fields["private_key"])
	}
	if _, ok := fields["secretKey"]; ok {
		t.Errorf("secretKey must not survive: %#v", fields)
	}
	peer := fields["peers"].([]any)[0].(map[string]any)
	if peer["public_key"] != "pub" || peer["address"] != "162.159.195.1" || peer["port"] != 2408 {
		t.Errorf("peer = %#v", peer)
	}
}

func TestTranslateOutboundFields_TLSEnabledDefaultForSingbox(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "t", Protocol: "trojan",
		Settings: map[string]any{
			"server": "a.com", "server_port": 443, "password": "pwd",
			"tls": map[string]any{"server_name": "sni.com"},
		},
	}, "singbox")
	tls, _ := fields["tls"].(map[string]any)
	if tls == nil || tls["enabled"] != true {
		t.Fatalf("tls.enabled must default to true: %#v", fields["tls"])
	}

	explicitFalse := TranslateOutboundFields(OutboundConfig{
		Tag: "t", Protocol: "trojan",
		Settings: map[string]any{
			"server": "a.com", "server_port": 443, "password": "pwd",
			"tls": map[string]any{"enabled": false, "server_name": "sni.com"},
		},
	}, "singbox")
	tls, _ = explicitFalse["tls"].(map[string]any)
	if tls == nil || tls["enabled"] != false {
		t.Fatalf("explicit disabled must be preserved: %#v", explicitFalse["tls"])
	}
}

func TestTranslateOutboundFields_NativeXrayHoistsStreamSettings(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "t", Protocol: "vmess",
		Settings: map[string]any{
			"vnext": []any{map[string]any{"address": "1.1.1.1", "port": 443}},
			"streamSettings": map[string]any{
				"security":    "tls",
				"tlsSettings": map[string]any{"serverName": "sni.com"},
			},
		},
	}, "xray")
	settings := fields["settings"].(map[string]any)
	if _, ok := settings["streamSettings"]; ok {
		t.Errorf("streamSettings must not stay inside settings: %#v", settings)
	}
	stream, ok := fields["streamSettings"].(map[string]any)
	if !ok || stream["security"] != "tls" {
		t.Fatalf("unexpected streamSettings: %#v", fields["streamSettings"])
	}
}

func TestTranslateOutboundFields_TransportHTTPToXray(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "t", Protocol: "vmess",
		Settings: map[string]any{
			"server": "a.com", "server_port": 443, "uuid": "uu",
			"tls":       map[string]any{"enabled": true},
			"transport": map[string]any{"type": "http", "path": "/h2", "host": "cdn.com"},
		},
	}, "xray")
	stream, ok := fields["streamSettings"].(map[string]any)
	if !ok || stream["network"] != "http" {
		t.Fatalf("unexpected streamSettings: %#v", fields["streamSettings"])
	}
	httpSettings := stream["httpSettings"].(map[string]any)
	if !reflect.DeepEqual(httpSettings["host"], []any{"cdn.com"}) {
		t.Errorf("httpSettings.host = %#v", httpSettings["host"])
	}
}

func TestTranslateOutboundFields_WireguardLocalAddressStringToXray(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "warp", Protocol: "wireguard",
		Settings: map[string]any{
			"private_key": "pk", "peer_public_key": "pub",
			"server": "162.159.195.1", "server_port": "2408",
			"local_address": "172.16.0.2/32",
		},
	}, "xray")
	settings := fields["settings"].(map[string]any)
	if !reflect.DeepEqual(settings["address"], []any{"172.16.0.2/32"}) {
		t.Errorf("address = %#v", settings["address"])
	}
	peer := settings["peers"].([]any)[0].(map[string]any)
	if peer["endpoint"] != "162.159.195.1:2408" {
		t.Errorf("endpoint = %v", peer["endpoint"])
	}
}

func TestTranslateOutboundFields_BindInterfaceToXray(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "t", Protocol: "socks",
		Settings: map[string]any{
			"server": "1.2.3.4", "server_port": 1080,
			"bind_interface": "eth1",
		},
	}, "xray")
	settings := fields["settings"].(map[string]any)
	if _, ok := settings["bind_interface"]; ok {
		t.Errorf("bind_interface must not stay in settings: %#v", settings)
	}
	stream, ok := fields["streamSettings"].(map[string]any)
	if !ok {
		t.Fatalf("streamSettings missing: %#v", fields)
	}
	sockopt, ok := stream["sockopt"].(map[string]any)
	if !ok || sockopt["interface"] != "eth1" {
		t.Errorf("sockopt.interface = %#v", stream["sockopt"])
	}
}

func TestTranslateOutboundFields_BindInterfaceToSingbox(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "t", Protocol: "vmess",
		Settings: map[string]any{
			"server": "a.com", "server_port": 443, "uuid": "uu",
			"bindInterface": "eth1",
		},
	}, "singbox")
	if fields["bind_interface"] != "eth1" {
		t.Errorf("bind_interface = %v", fields["bind_interface"])
	}
	if _, ok := fields["bindInterface"]; ok {
		t.Errorf("camelCase alias must not survive: %#v", fields)
	}

	endpoint := TranslateOutboundFields(OutboundConfig{
		Tag: "warp", Protocol: "wireguard",
		Settings: map[string]any{
			"private_key": "pk", "server": "1.1.1.1", "server_port": 2408,
			"bind_interface": "eth1",
		},
	}, "singbox")
	if endpoint["bind_interface"] != "eth1" {
		t.Errorf("endpoint bind_interface = %v", endpoint["bind_interface"])
	}
}

func TestTranslateOutboundFields_BindInterfaceRespectsExplicitSockopt(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "t", Protocol: "vmess",
		Settings: map[string]any{
			"server": "a.com", "server_port": 443, "uuid": "uu",
			"bind_interface": "eth0",
			"streamSettings": map[string]any{
				"security": "tls",
				"sockopt":  map[string]any{"interface": "eth1"},
			},
		},
	}, "xray")
	stream := fields["streamSettings"].(map[string]any)
	sockopt := stream["sockopt"].(map[string]any)
	if sockopt["interface"] != "eth1" {
		t.Errorf("explicit sockopt.interface must win, got %v", sockopt["interface"])
	}
}

func TestTranslateOutboundFields_SockoptInterfaceToSingbox(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "t", Protocol: "vmess",
		Settings: map[string]any{
			"vnext": []any{map[string]any{"address": "1.1.1.1", "port": 443}},
			"streamSettings": map[string]any{
				"security":    "tls",
				"tlsSettings": map[string]any{"serverName": "sni.com"},
				"sockopt":     map[string]any{"interface": "eth2"},
			},
		},
	}, "singbox")
	if fields["bind_interface"] != "eth2" {
		t.Errorf("bind_interface = %v", fields["bind_interface"])
	}
}

func TestTranslateOutboundFields_DirectToSingbox(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "via-warp", Protocol: "direct",
		Settings: map[string]any{"bind_interface": "warp"},
	}, "singbox")
	if fields["bind_interface"] != "warp" {
		t.Errorf("bind_interface = %v", fields["bind_interface"])
	}
	if _, ok := fields["settings"]; ok {
		t.Errorf("singbox fields must stay flat: %#v", fields)
	}
	if len(fields) != 1 {
		t.Errorf("unexpected extra fields: %#v", fields)
	}
}

func TestTranslateOutboundFields_DirectToXray(t *testing.T) {
	fields := TranslateOutboundFields(OutboundConfig{
		Tag: "via-warp", Protocol: "direct",
		Settings: map[string]any{"bind_interface": "warp"},
	}, "xray")
	settings, ok := fields["settings"].(map[string]any)
	if !ok {
		t.Fatalf("settings missing: %#v", fields)
	}
	if _, exists := settings["bind_interface"]; exists {
		t.Errorf("bind_interface must not stay in settings: %#v", settings)
	}
	if len(settings) != 0 {
		t.Errorf("direct settings should be empty for xray: %#v", settings)
	}
	stream, ok := fields["streamSettings"].(map[string]any)
	if !ok {
		t.Fatalf("streamSettings missing: %#v", fields)
	}
	sockopt, ok := stream["sockopt"].(map[string]any)
	if !ok || sockopt["interface"] != "warp" {
		t.Errorf("sockopt.interface = %#v", stream["sockopt"])
	}
}
