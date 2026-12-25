package model

import (
	"fmt"
	"net"
	"strings"
)

// RealityTarget resolves only the server-side handshake endpoint. The client
// SNI remains server_name, even when the target is on the loopback interface.
func (n *NodeSpec) RealityTarget() (string, int, error) {
	settings := n.TLSSettings
	host, ok := settings["dest"].(string)
	if !ok && settings["dest"] != nil {
		return "", 0, fmt.Errorf("invalid REALITY dest")
	}
	if strings.TrimSpace(host) == "" {
		host, _ = settings["server_name"].(string)
	}
	host = strings.TrimSpace(host)
	port := 443
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		name, raw, err := net.SplitHostPort(host)
		if err != nil {
			return "", 0, fmt.Errorf("invalid REALITY target, expected host:port")
		}
		host = name
		if raw == "" || strings.Trim(raw, "0123456789") != "" {
			return "", 0, fmt.Errorf("invalid REALITY target port")
		}
		port, err = asPort(raw)
		if err != nil {
			return "", 0, fmt.Errorf("invalid REALITY target port: %w", err)
		}
	} else if raw := settings["server_port"]; raw != nil {
		// Old gateways send zero when no port was configured.
		if s := strings.TrimSpace(fmt.Sprint(raw)); s != "" && s != "0" {
			p, err := asPort(raw)
			if err != nil {
				return "", 0, fmt.Errorf("invalid REALITY server_port: %w", err)
			}
			port = p
		}
	}
	if host == "" || strings.ContainsAny(host, " \t\r\n/?#@[]\\") ||
		(strings.Contains(host, ":") && net.ParseIP(host) == nil) {
		return "", 0, fmt.Errorf("invalid REALITY target host")
	}
	return host, port, nil
}
