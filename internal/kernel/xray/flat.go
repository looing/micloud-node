package xray

import "fmt"

// Xray 26.12 accepts flat outbound settings. Preserve legacy panel and
// local inputs, without silently discarding alternate endpoints or users.
func flattenOutbounds(cfg M) error {
	outbounds, _ := cfg["outbounds"].([]M)
	for _, o := range outbounds {
		switch o["protocol"] {
		case "socks", "http", "shadowsocks", "trojan", "vless", "vmess":
		default:
			continue
		}
		orig, _ := o["settings"].(map[string]any)
		key := "servers"
		if o["protocol"] == "vmess" || o["protocol"] == "vless" {
			key = "vnext"
		}
		if orig[key] == nil {
			continue
		}
		flat := map[string]any{}
		for k, v := range orig {
			if k != key {
				flat[k] = v
			}
		}
		endpoint, err := oneEndpoint(orig[key])
		if err != nil {
			return fmt.Errorf("outbound %v: %w", o["tag"], err)
		}
		for k, v := range endpoint {
			if k != "users" {
				flat[k] = v
			}
		}
		if endpoint["users"] != nil {
			user, err := oneEndpoint(endpoint["users"])
			if err != nil {
				return fmt.Errorf("outbound %v users: %w", o["tag"], err)
			}
			for k, v := range user {
				flat[k] = v
			}
		}
		o["settings"] = flat
	}
	return nil
}
func oneEndpoint(v any) (map[string]any, error) {
	switch items := v.(type) {
	case []any:
		if len(items) == 1 {
			if item, ok := items[0].(map[string]any); ok {
				return item, nil
			}
		}
	case []map[string]any:
		if len(items) == 1 {
			return items[0], nil
		}
	case map[string]any:
		return items, nil
	}
	return nil, fmt.Errorf("Xray requires one endpoint and at most one credential per outbound")
}
