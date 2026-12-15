package model

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/cedar2025/xboard-node/internal/nlog"
)

// TranslateOutboundFields converts a panel-provided outbound's settings into
// the fields of the target kernel's native outbound object. The kernel adapter
// is responsible for tag/type/protocol/proxy fields only.
//
// Unified input form (works on both kernels) is sing-box style flat settings:
//
//	{"server": "127.0.0.1", "server_port": 1080}
//
// Legacy Xray-native input ({"servers": [...]} or {"vnext": [...]}) remains
// supported: it passes through unchanged on Xray and is flattened on sing-box.
func TranslateOutboundFields(oc OutboundConfig, kernelType string) map[string]any {
	if len(oc.Settings) == 0 {
		return nil
	}
	proto := strings.ToLower(strings.TrimSpace(oc.Protocol))
	isXray := strings.EqualFold(strings.TrimSpace(kernelType), "xray")

	if server := outboundFirstServer(oc.Settings); server != nil {
		if isXray {
			// Xray-native nested settings: stream settings must live at the
			// outbound top level, lift them out of the settings object.
			settings := outboundCopyMap(oc.Settings)
			delete(settings, "streamSettings")
			delete(settings, "tls")
			delete(settings, "transport")
			delete(settings, "bind_interface")
			delete(settings, "bindInterface")
			stream := xrayStreamSettings(oc.Settings, oc.Tag)
			if iface := outboundBindInterface(oc.Settings); iface != "" {
				stream = ensureSockoptInterface(stream, iface)
			}
			fields := map[string]any{"settings": settings}
			if stream != nil {
				fields["streamSettings"] = stream
			}
			return fields
		}
		return flattenNativeSettings(proto, oc.Settings, server, oc.Tag)
	}

	if isXray {
		settings := xrayNativeSettings(proto, oc.Settings)
		delete(settings, "bind_interface")
		delete(settings, "bindInterface")
		stream := xrayStreamSettings(oc.Settings, oc.Tag)
		if iface := outboundBindInterface(oc.Settings); iface != "" {
			stream = ensureSockoptInterface(stream, iface)
		}
		fields := map[string]any{"settings": settings}
		if stream != nil {
			fields["streamSettings"] = stream
		}
		return fields
	}
	return singboxFlatSettings(proto, oc.Settings, oc.Tag)
}

func outboundFirstServer(settings map[string]any) map[string]any {
	for _, key := range []string{"servers", "vnext"} {
		if entry := outboundFirstMap(settings[key]); entry != nil {
			return entry
		}
	}
	return nil
}

func outboundFirstMap(value any) map[string]any {
	switch v := value.(type) {
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				return m
			}
		}
	case []map[string]any:
		if len(v) > 0 {
			return v[0]
		}
	case map[string]any:
		return v
	}
	return nil
}

// flattenNativeSettings converts Xray-native servers/vnext into sing-box flat fields.
func flattenNativeSettings(proto string, settings, server map[string]any, tag string) map[string]any {
	out := map[string]any{}
	for k, v := range settings {
		if k == "servers" || k == "vnext" {
			continue
		}
		out[k] = v
	}
	out["server"] = outboundString(server["address"])
	if port := outboundFirstNonNil(server["port"], server["server_port"]); port != nil {
		out["server_port"] = port
	}

	user := outboundFirstMap(server["users"])
	switch proto {
	case "socks", "http":
		if user != nil {
			out["username"] = outboundString(user["user"])
			out["password"] = outboundString(user["pass"])
		}
	case "vmess":
		if user != nil {
			out["uuid"] = outboundString(user["id"])
			if v := outboundFirstNonNil(user["alterId"], user["alter_id"]); v != nil {
				out["alter_id"] = v
			}
			if v := outboundString(user["security"]); v != "" {
				out["security"] = v
			}
		}
	case "vless":
		if user != nil {
			out["uuid"] = outboundString(user["id"])
			if flow := outboundString(user["flow"]); flow != "" {
				out["flow"] = flow
			}
		}
	case "trojan", "shadowsocks":
		if v, ok := server["password"]; ok {
			out["password"] = v
		}
		if proto == "shadowsocks" {
			if method := outboundFirstString(outboundString(server["method"]), outboundString(server["cipher"])); method != "" {
				out["method"] = method
			}
		}
	}

	convertStreamSettingsInto(out, tag)
	normalizeBindInterface(out)
	return out
}

func convertStreamSettingsInto(out map[string]any, tag string) {
	stream, ok := out["streamSettings"].(map[string]any)
	if !ok {
		return
	}
	delete(out, "streamSettings")
	tls, transport := streamSettingsToSingbox(stream, tag)
	if tls != nil {
		out["tls"] = tls
	}
	if transport != nil {
		out["transport"] = transport
	}
	// Xray socket option interface maps to sing-box bind_interface.
	if sockopt, ok := stream["sockopt"].(map[string]any); ok {
		if iface := outboundString(sockopt["interface"]); iface != "" {
			if outboundBindInterface(out) == "" {
				out["bind_interface"] = iface
			}
		}
	}
}

// singboxFlatSettings keeps the unified flat form and only normalizes
// protocol-specific aliases (wireguard endpoint shape, xray streamSettings).
func singboxFlatSettings(proto string, settings map[string]any, tag string) map[string]any {
	if proto == "wireguard" {
		return singboxWireguardEndpoint(settings)
	}
	out := outboundCopyMap(settings)
	convertStreamSettingsInto(out, tag)
	normalizeSingboxTLS(out)
	normalizeBindInterface(out)
	return out
}

// normalizeSingboxTLS mirrors the Xray semantics where a present tls object
// means TLS is on. sing-box treats a missing enabled flag as disabled, which
// would silently downgrade the outbound to plaintext; inject enabled=true so
// both kernels behave the same when the flag is omitted.
func normalizeSingboxTLS(out map[string]any) {
	tls, ok := out["tls"].(map[string]any)
	if !ok || tls == nil {
		return
	}
	if _, exists := tls["enabled"]; exists {
		return
	}
	copied := outboundCopyMap(tls)
	copied["enabled"] = true
	out["tls"] = copied
}

// singboxWireguardEndpoint folds the unified flat wireguard settings into the
// sing-box 1.11+ endpoint schema (address/private_key/peers). The WireGuard
// outbound was removed in sing-box 1.13, endpoints are the only option.
func singboxWireguardEndpoint(settings map[string]any) map[string]any {
	out := outboundCopyMap(settings)
	normalizeBindInterface(out)

	// Local interface addresses: address is required by the endpoint schema;
	// accept the legacy local_address alias and single-string values.
	if local := outboundFirstNonNil(out["local_address"], out["address"]); local != nil {
		out["address"] = outboundStringList(local)
	}
	delete(out, "local_address")

	// Private key: accept every alias the validation layer allows.
	if _, exists := out["private_key"]; !exists {
		if secret := outboundFirstString(
			outboundString(out["secret_key"]),
			outboundString(out["secretKey"]),
			outboundString(out["privateKey"]),
		); secret != "" {
			out["private_key"] = secret
		}
	}
	for _, key := range []string{"secret_key", "secretKey", "privateKey"} {
		delete(out, key)
	}

	allowed := outboundFirstNonNil(out["allowed_ips"], out["allowedIPs"])
	keepAlive := outboundFirstNonNil(out["persistent_keepalive_interval"], out["keep_alive"], out["keepAlive"])
	reserved, hasReserved := out["reserved"]

	peers := outboundSlice(out["peers"])
	if len(peers) == 0 {
		peer := map[string]any{}
		if address := outboundString(out["server"]); address != "" {
			peer["address"] = address
		}
		if port := outboundPortInt(outboundFirstNonNil(out["server_port"], out["port"])); port > 0 {
			peer["port"] = port
		}
		if public := outboundFirstString(
			outboundString(out["peer_public_key"]),
			outboundString(out["public_key"]),
			outboundString(out["peerPublicKey"]),
		); public != "" {
			peer["public_key"] = public
		}
		if allowed != nil {
			peer["allowed_ips"] = allowed
		}
		if hasReserved {
			peer["reserved"] = reserved
		}
		if keepAlive != nil {
			peer["persistent_keepalive_interval"] = keepAlive
		}
		if len(peer) > 0 {
			peers = []any{peer}
		}
	}
	if len(peers) > 0 {
		converted := convertSingboxPeers(peers)
		// Endpoint-level aliases degrade to every peer missing them.
		for _, item := range converted {
			peer, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if hasReserved {
				if _, exists := peer["reserved"]; !exists {
					peer["reserved"] = reserved
				}
			}
			if allowed != nil {
				if _, exists := peer["allowed_ips"]; !exists {
					peer["allowed_ips"] = allowed
				}
			}
			if keepAlive != nil {
				if _, exists := peer["persistent_keepalive_interval"]; !exists {
					peer["persistent_keepalive_interval"] = keepAlive
				}
			}
		}
		out["peers"] = converted
	}

	// Collapse flat aliases; what remains is endpoint-native
	// (address/private_key/mtu/workers/udp_timeout/detour/system/...).
	for _, key := range []string{
		"server", "server_port", "port",
		"peer_public_key", "public_key", "peerPublicKey",
		"allowed_ips", "allowedIPs", "reserved",
		"persistent_keepalive_interval", "keep_alive", "keepAlive",
	} {
		delete(out, key)
	}
	return out
}

func convertSingboxPeers(peers []any) []any {
	out := make([]any, 0, len(peers))
	for _, item := range peers {
		peer, ok := item.(map[string]any)
		if !ok {
			out = append(out, item)
			continue
		}
		converted := map[string]any{}
		for k, v := range peer {
			switch k {
			case "endpoint", "address", "port":
				continue // resolved deterministically below
			case "allowedIPs":
				converted["allowed_ips"] = v
			case "keepAlive":
				converted["persistent_keepalive_interval"] = v
			case "publicKey", "peer_public_key", "peerPublicKey":
				converted["public_key"] = v
			case "preSharedKey":
				converted["pre_shared_key"] = v
			default:
				converted[k] = v
			}
		}
		// Deterministic endpoint resolution: an explicit address wins over a
		// host:port endpoint string, so map iteration order never matters.
		if address := outboundString(peer["address"]); address != "" {
			converted["address"] = address
			if port := outboundPortInt(peer["port"]); port > 0 {
				converted["port"] = port
			}
		} else if raw := outboundString(peer["endpoint"]); raw != "" {
			if host, port, err := net.SplitHostPort(raw); err == nil {
				converted["address"] = host
				if parsed, parseErr := strconv.Atoi(port); parseErr == nil {
					converted["port"] = parsed
				}
			} else {
				converted["address"] = raw
			}
		}
		if _, ok := converted["allowed_ips"]; !ok {
			converted["allowed_ips"] = []any{"0.0.0.0/0", "::/0"}
		}
		out = append(out, converted)
	}
	return out
}

// xrayNativeSettings converts unified flat settings into Xray-native settings.
// Extra flat fields are preserved inside the settings object (Xray ignores
// unknown settings keys) so switching kernels does not silently drop options.
func xrayNativeSettings(proto string, settings map[string]any) map[string]any {
	address := outboundFirstString(outboundString(settings["server"]), outboundString(settings["address"]))
	port := outboundFirstNonNil(settings["server_port"], settings["serverPort"], settings["port"])

	switch proto {
	case "wireguard":
		return xrayWireguardSettings(settings)
	case "vmess", "vless":
		user := map[string]any{"id": outboundFirstString(outboundString(settings["uuid"]), outboundString(settings["id"]))}
		if proto == "vmess" {
			alterID := outboundFirstNonNil(settings["alter_id"], settings["alterId"])
			if alterID == nil {
				alterID = 0
			}
			user["alterId"] = alterID
			user["security"] = outboundFirstString(outboundString(settings["security"]), "auto")
		} else {
			user["encryption"] = "none"
			if flow := outboundString(settings["flow"]); flow != "" {
				user["flow"] = flow
			}
		}
		endpoint := outboundEndpoint(address, port)
		endpoint["users"] = []any{user}
		base := outboundCopyMap(settings)
		outboundDeleteKeys(base,
			"server", "server_port", "serverPort", "port", "address",
			"tls", "transport", "streamSettings",
			"uuid", "id", "alter_id", "alterId", "security", "flow")
		base["vnext"] = []any{endpoint}
		return base
	case "socks", "http":
		endpoint := outboundEndpoint(address, port)
		username := outboundFirstString(outboundString(settings["username"]), outboundString(settings["user"]))
		password := outboundFirstString(outboundString(settings["password"]), outboundString(settings["pass"]))
		if username != "" || password != "" {
			endpoint["users"] = []any{map[string]any{"user": username, "pass": password}}
		}
		base := outboundCopyMap(settings)
		outboundDeleteKeys(base,
			"server", "server_port", "serverPort", "port", "address",
			"tls", "transport", "streamSettings",
			"username", "user", "password", "pass")
		base["servers"] = []any{endpoint}
		return base
	case "trojan":
		endpoint := outboundEndpoint(address, port)
		endpoint["password"] = outboundFirstString(outboundString(settings["password"]), outboundString(settings["pass"]))
		base := outboundCopyMap(settings)
		outboundDeleteKeys(base,
			"server", "server_port", "serverPort", "port", "address",
			"tls", "transport", "streamSettings",
			"password", "pass")
		base["servers"] = []any{endpoint}
		return base
	case "shadowsocks":
		endpoint := outboundEndpoint(address, port)
		endpoint["method"] = outboundFirstString(outboundString(settings["method"]), outboundString(settings["cipher"]))
		endpoint["password"] = outboundFirstString(outboundString(settings["password"]), outboundString(settings["pass"]))
		base := outboundCopyMap(settings)
		outboundDeleteKeys(base,
			"server", "server_port", "serverPort", "port", "address",
			"tls", "transport", "streamSettings",
			"method", "cipher", "password", "pass")
		base["servers"] = []any{endpoint}
		return base
	default:
		return outboundCopyMap(settings)
	}
}

func outboundEndpoint(address string, port any) map[string]any {
	endpoint := map[string]any{}
	if address != "" {
		endpoint["address"] = address
	}
	if port != nil {
		if portNumber := outboundPortInt(port); portNumber > 0 {
			endpoint["port"] = portNumber
		} else {
			endpoint["port"] = port
		}
	}
	return endpoint
}

// xrayWireguardSettings converts unified (or legacy Xray-native) WireGuard
// settings into the Xray outbound schema (secretKey/address/peers top-level).
func xrayWireguardSettings(settings map[string]any) map[string]any {
	out := map[string]any{}
	if secret := outboundFirstString(
		outboundString(settings["private_key"]),
		outboundString(settings["secret_key"]),
		outboundString(settings["privateKey"]),
		outboundString(settings["secretKey"]),
	); secret != "" {
		out["secretKey"] = secret
	}
	if local := outboundFirstNonNil(settings["local_address"], settings["address"]); local != nil {
		out["address"] = outboundStringList(local)
	}
	if reserved, ok := settings["reserved"]; ok {
		out["reserved"] = reserved
	}
	if peers := outboundSlice(settings["peers"]); len(peers) > 0 {
		converted, hoisted := xrayWireguardPeers(peers)
		out["peers"] = converted
		for key, value := range hoisted {
			if _, exists := out[key]; !exists {
				out[key] = value
			}
		}
	} else {
		peer := map[string]any{"allowedIPs": []any{"0.0.0.0/0", "::/0"}}
		if public := outboundFirstString(
			outboundString(settings["peer_public_key"]),
			outboundString(settings["public_key"]),
			outboundString(settings["peerPublicKey"]),
		); public != "" {
			peer["publicKey"] = public
		}
		endpoint := outboundFirstString(outboundString(settings["server"]), outboundString(settings["endpoint"]))
		if endpoint != "" {
			peer["endpoint"] = endpoint
			if port := outboundPortInt(outboundFirstNonNil(settings["server_port"], settings["port"])); port > 0 {
				peer["endpoint"] = net.JoinHostPort(endpoint, strconv.Itoa(port))
			}
		}
		if allowed := outboundFirstNonNil(settings["allowedIPs"], settings["allowed_ips"]); allowed != nil {
			peer["allowedIPs"] = allowed
		}
		if keepalive := outboundFirstNonNil(settings["persistent_keepalive_interval"], settings["keep_alive"], settings["keepAlive"]); keepalive != nil {
			peer["keepAlive"] = keepalive
		}
		out["peers"] = []any{peer}
	}
	for _, key := range []string{"mtu", "workers", "domainStrategy", "noKernelTun"} {
		if v, ok := settings[key]; ok {
			out[key] = v
		}
	}
	return out
}

// xrayWireguardPeers converts peer entries into Xray form. Fields that Xray
// keeps at the top level (reserved) are hoisted and returned separately.
func xrayWireguardPeers(peers []any) ([]any, map[string]any) {
	hoisted := map[string]any{}
	out := make([]any, 0, len(peers))
	for _, item := range peers {
		peer, ok := item.(map[string]any)
		if !ok {
			continue
		}
		converted := map[string]any{}
		if public := outboundFirstString(
			outboundString(peer["publicKey"]),
			outboundString(peer["public_key"]),
			outboundString(peer["peer_public_key"]),
		); public != "" {
			converted["publicKey"] = public
		}
		endpoint := outboundString(peer["endpoint"])
		if endpoint == "" {
			host := outboundString(peer["address"])
			if portNumber := outboundPortInt(outboundFirstNonNil(peer["port"], peer["server_port"])); host != "" && portNumber > 0 {
				endpoint = net.JoinHostPort(host, strconv.Itoa(portNumber))
			} else if host != "" {
				endpoint = host
			}
		}
		if endpoint != "" {
			converted["endpoint"] = endpoint
		}
		if allowed := outboundFirstNonNil(peer["allowedIPs"], peer["allowed_ips"]); allowed != nil {
			converted["allowedIPs"] = allowed
		} else {
			converted["allowedIPs"] = []any{"0.0.0.0/0", "::/0"}
		}
		if keepalive := outboundFirstNonNil(peer["keepAlive"], peer["keep_alive"], peer["persistent_keepalive_interval"]); keepalive != nil {
			converted["keepAlive"] = keepalive
		}
		if shared := outboundFirstNonNil(peer["preSharedKey"], peer["pre_shared_key"]); shared != nil {
			converted["preSharedKey"] = shared
		}
		if reserved, ok := peer["reserved"]; ok {
			if _, exists := hoisted["reserved"]; !exists {
				hoisted["reserved"] = reserved
			}
		}
		out = append(out, converted)
	}
	return out, hoisted
}

// xrayStreamSettings converts unified tls/transport objects into Xray
// streamSettings, or passes through an explicit streamSettings object.
func xrayStreamSettings(settings map[string]any, tag string) map[string]any {
	if stream, ok := settings["streamSettings"].(map[string]any); ok {
		return stream
	}
	tls, _ := settings["tls"].(map[string]any)
	transport, _ := settings["transport"].(map[string]any)
	if tls == nil && transport == nil {
		return nil
	}
	out := map[string]any{}
	applyXrayTLS(out, tls)
	applyXrayTransport(out, transport, tag)
	if len(out) == 0 {
		return nil
	}
	return out
}

func applyXrayTLS(out, tls map[string]any) {
	if tls == nil {
		return
	}
	if reality, ok := tls["reality"].(map[string]any); ok && outboundTruthy(reality["enabled"]) {
		out["security"] = "reality"
		settings := map[string]any{}
		outboundCopyString(settings, reality, "public_key", "publicKey")
		outboundCopyString(settings, reality, "short_id", "shortId")
		outboundCopyString(settings, tls, "server_name", "serverName")
		outboundCopyString(settings, tls, "fingerprint", "fingerprint")
		out["realitySettings"] = settings
		return
	}
	if enabled, ok := tls["enabled"]; ok && !outboundTruthy(enabled) {
		return
	}
	out["security"] = "tls"
	settings := map[string]any{}
	outboundCopyString(settings, tls, "server_name", "serverName")
	if outboundTruthy(tls["insecure"]) {
		settings["allowInsecure"] = true
	}
	if alpn, ok := tls["alpn"]; ok {
		settings["alpn"] = alpn
	}
	outboundCopyString(settings, tls, "fingerprint", "fingerprint")
	out["tlsSettings"] = settings
}

func applyXrayTransport(out, transport map[string]any, tag string) {
	if transport == nil {
		return
	}
	transportType := strings.ToLower(strings.TrimSpace(outboundString(transport["type"])))
	switch transportType {
	case "ws":
		out["network"] = "ws"
		settings := map[string]any{}
		outboundCopyString(settings, transport, "path", "path")
		if host := outboundTransportHost(transport); host != "" {
			settings["headers"] = map[string]any{"Host": host}
		}
		out["wsSettings"] = settings
	case "grpc":
		out["network"] = "grpc"
		settings := map[string]any{}
		outboundCopyString(settings, transport, "service_name", "serviceName")
		out["grpcSettings"] = settings
	case "httpupgrade":
		out["network"] = "httpupgrade"
		settings := map[string]any{}
		outboundCopyString(settings, transport, "path", "path")
		if host := outboundTransportHost(transport); host != "" {
			settings["host"] = host
		}
		out["httpupgradeSettings"] = settings
	case "xhttp", "splithttp":
		out["network"] = "xhttp"
		settings := map[string]any{}
		outboundCopyString(settings, transport, "path", "path")
		if host := outboundTransportHost(transport); host != "" {
			settings["host"] = host
		}
		out["xhttpSettings"] = settings
	case "http", "h2":
		out["network"] = "http"
		settings := map[string]any{}
		outboundCopyString(settings, transport, "path", "path")
		if host := outboundTransportHost(transport); host != "" {
			settings["host"] = []any{host}
		}
		out["httpSettings"] = settings
	case "":
	default:
		nlog.Core().Warn("custom outbound: transport type is not mapped to xray, outbound falls back to raw TCP",
			"type", transportType, "tag", tag)
	}
}

func outboundTransportHost(transport map[string]any) string {
	if host := outboundFirstHost(transport["host"]); host != "" {
		return host
	}
	headers, ok := transport["headers"].(map[string]any)
	if !ok {
		return ""
	}
	for key, value := range headers {
		if strings.EqualFold(key, "host") {
			return outboundFirstHost(value)
		}
	}
	return ""
}

func outboundFirstHost(value any) string {
	switch v := value.(type) {
	case []any:
		if len(v) > 0 {
			return outboundString(v[0])
		}
		return ""
	case []string:
		if len(v) > 0 {
			return v[0]
		}
		return ""
	}
	return outboundString(value)
}

// streamSettingsToSingbox converts Xray-native streamSettings into sing-box
// tls/transport objects. Transports without a sing-box equivalent (kcp, quic,
// tcp+http obfuscation, ...) cannot be represented and fall back to plain TCP
// with a warning.
func streamSettingsToSingbox(stream map[string]any, tag string) (map[string]any, map[string]any) {
	var tls, transport map[string]any
	switch strings.ToLower(strings.TrimSpace(outboundString(stream["security"]))) {
	case "tls":
		tls = map[string]any{"enabled": true}
		if settings, ok := stream["tlsSettings"].(map[string]any); ok {
			outboundCopyString(tls, settings, "serverName", "server_name")
			if outboundTruthy(settings["allowInsecure"]) {
				tls["insecure"] = true
			}
			if alpn, ok := settings["alpn"]; ok {
				tls["alpn"] = alpn
			}
			if fingerprint := outboundString(settings["fingerprint"]); fingerprint != "" {
				tls["utls"] = map[string]any{"enabled": true, "fingerprint": fingerprint}
			}
		}
	case "reality":
		tls = map[string]any{"enabled": true}
		reality := map[string]any{"enabled": true}
		if settings, ok := stream["realitySettings"].(map[string]any); ok {
			outboundCopyString(reality, settings, "publicKey", "public_key")
			outboundCopyString(reality, settings, "shortId", "short_id")
			outboundCopyString(tls, settings, "serverName", "server_name")
			if fingerprint := outboundString(settings["fingerprint"]); fingerprint != "" {
				tls["utls"] = map[string]any{"enabled": true, "fingerprint": fingerprint}
			}
		}
		tls["reality"] = reality
	}

	switch network := strings.ToLower(strings.TrimSpace(outboundString(stream["network"]))); network {
	case "ws":
		transport = map[string]any{"type": "ws"}
		if settings, ok := stream["wsSettings"].(map[string]any); ok {
			outboundCopyString(transport, settings, "path", "path")
			if host := outboundTransportHost(settings); host != "" {
				transport["headers"] = map[string]any{"Host": host}
			}
		}
	case "grpc":
		transport = map[string]any{"type": "grpc"}
		if settings, ok := stream["grpcSettings"].(map[string]any); ok {
			outboundCopyString(transport, settings, "serviceName", "service_name")
		}
	case "httpupgrade":
		transport = map[string]any{"type": "httpupgrade"}
		if settings, ok := stream["httpupgradeSettings"].(map[string]any); ok {
			outboundCopyString(transport, settings, "path", "path")
			if host := outboundTransportHost(settings); host != "" {
				transport["host"] = host
			}
		}
	case "xhttp", "splithttp":
		transport = map[string]any{"type": "xhttp"}
		if settings, ok := stream["xhttpSettings"].(map[string]any); ok {
			outboundCopyString(transport, settings, "path", "path")
			if host := outboundTransportHost(settings); host != "" {
				transport["host"] = host
			}
		}
	case "http", "h2":
		transport = map[string]any{"type": "http"}
		if settings, ok := stream["httpSettings"].(map[string]any); ok {
			outboundCopyString(transport, settings, "path", "path")
			if host := outboundTransportHost(settings); host != "" {
				transport["host"] = host
			}
		}
	case "":
	case "tcp":
		if tcpStreamHasHTTPHeader(stream) {
			nlog.Core().Warn("custom outbound: tcp+http header obfuscation is not mapped to sing-box, transport settings dropped",
				"tag", tag)
		}
	default:
		nlog.Core().Warn("custom outbound: streamSettings.network is not mapped to sing-box, outbound falls back to plain TCP",
			"network", network, "tag", tag)
	}
	return tls, transport
}

func tcpStreamHasHTTPHeader(stream map[string]any) bool {
	settings, ok := stream["tcpSettings"].(map[string]any)
	if !ok {
		return false
	}
	header, ok := settings["header"].(map[string]any)
	if !ok {
		return false
	}
	return strings.EqualFold(outboundString(header["type"]), "http")
}

func outboundString(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(v)
	default:
		return strings.TrimSpace(fmt.Sprintf("%v", v))
	}
}

func outboundFirstString(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func outboundFirstNonNil(values ...any) any {
	for _, v := range values {
		if v != nil {
			return v
		}
	}
	return nil
}

func outboundSlice(value any) []any {
	switch v := value.(type) {
	case []any:
		return v
	case []map[string]any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = v[i]
		}
		return out
	}
	return nil
}

func outboundPortInt(value any) int {
	switch v := value.(type) {
	case int:
		return v
	case int32:
		return int(v)
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		if parsed, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return parsed
		}
	}
	return 0
}

func outboundTruthy(value any) bool {
	switch v := value.(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true")
	case int:
		return v != 0
	case float64:
		return v != 0
	}
	return false
}

func outboundCopyString(dst, src map[string]any, srcKey, dstKey string) {
	if value := outboundString(src[srcKey]); value != "" {
		dst[dstKey] = value
	}
}

func outboundCopyMap(src map[string]any) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// outboundStringList normalizes a local address value (single string, []string
// or []any) into a []any so kernel schemas expecting lists never see a bare
// string.
func outboundStringList(value any) []any {
	switch v := value.(type) {
	case nil:
		return nil
	case []any:
		return v
	case []string:
		out := make([]any, len(v))
		for i := range v {
			out[i] = v[i]
		}
		return out
	default:
		return []any{value}
	}
}

func outboundBindInterface(settings map[string]any) string {
	return outboundFirstString(
		outboundString(settings["bind_interface"]),
		outboundString(settings["bindInterface"]),
	)
}

// ensureSockoptInterface maps the unified bind_interface onto Xray's
// streamSettings.sockopt.interface. An explicit sockopt.interface wins; the
// returned map never mutates the caller's stream settings.
func ensureSockoptInterface(stream map[string]any, iface string) map[string]any {
	if stream == nil {
		return map[string]any{"sockopt": map[string]any{"interface": iface}}
	}
	sockopt, _ := stream["sockopt"].(map[string]any)
	if sockopt != nil && outboundString(sockopt["interface"]) != "" {
		return stream
	}
	copied := outboundCopyMap(stream)
	nextSockopt := map[string]any{}
	if sockopt != nil {
		nextSockopt = outboundCopyMap(sockopt)
	}
	nextSockopt["interface"] = iface
	copied["sockopt"] = nextSockopt
	return copied
}

// normalizeBindInterface keeps sing-box's native top-level bind_interface
// field and drops the camelCase alias.
func normalizeBindInterface(out map[string]any) {
	iface := outboundBindInterface(out)
	delete(out, "bindInterface")
	if iface != "" {
		out["bind_interface"] = iface
	}
}

func outboundDeleteKeys(target map[string]any, keys ...string) {
	for _, key := range keys {
		delete(target, key)
	}
}
