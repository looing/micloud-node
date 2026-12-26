package model

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

type DualEntry struct {
	Domain     string `json:"domain"`
	OriginPort int    `json:"originPort"`
	Token      string `json:"originToken"`
}

var dualPath = regexp.MustCompile("^/[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*$")
var dualToken = regexp.MustCompile("^[a-zA-Z0-9_-]{32,128}$")

// Only an explicit, server-only setting enables the second listener.
// Existing XHTTP nodes may already carry arbitrary downloadSettings.
func (n *NodeSpec) DualEntry() (*DualEntry, error) {
	raw, ok := n.NetworkSettings["dualEntry"]
	if !ok {
		return nil, nil
	}
	var d DualEntry
	b, err := json.Marshal(raw)
	if err != nil || json.Unmarshal(b, &d) != nil || !dualToken.MatchString(d.Token) || d.Domain == "" || strings.ContainsAny(d.Domain, " /:\\") || d.OriginPort < 1 || d.OriginPort > 65535 || d.OriginPort == n.ServerPort {
		return nil, fmt.Errorf("invalid XHTTP Cloudflare origin settings or conflicting port")
	}
	path, _ := n.NetworkSettings["path"].(string)
	mode, _ := n.NetworkSettings["mode"].(string)
	if n.Protocol != "vless" || n.Network != "xhttp" || n.TLS != 2 || n.GetProxyProtocol() || n.NetworkSettings["realIp"] != nil || n.NetworkSettings["extra"] != nil || n.NetworkSettings["host"] != nil || (n.Flow != "" && n.Flow != "none") || !dualPath.MatchString(path) || (mode != "auto" && mode != "stream-up" && mode != "packet-up") {
		return nil, fmt.Errorf("dual entry requires VLESS XHTTP REALITY without flow, custom transport options or proxy protocol")
	}
	return &d, nil
}
