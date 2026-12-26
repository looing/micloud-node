package model

import (
	"encoding/base64"
	"fmt"
	"net"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

// RealitySite is server-only. The effective Target is assigned after a
// successful loopback bind and never written back into the panel snapshot.
type RealitySite struct {
	Domain, Template, Title, Certificate string
	Files                                map[string][]byte
}

func (n *NodeSpec) LocalSite() (*RealitySite, error) {
	raw, present := n.TLSSettings["site"]
	if !present {
		return nil, nil
	}
	site, ok := raw.(map[string]any)
	if !ok || n.TLS != 2 || (n.Protocol != "vless" && n.Protocol != "trojan") {
		return nil, fmt.Errorf("invalid local REALITY site")
	}
	name, _ := n.TLSSettings["server_name"].(string)
	name = strings.ToLower(strings.TrimSpace(name))
	if net.ParseIP(name) != nil || len(name) > 253 || !strings.Contains(name, ".") {
		return nil, fmt.Errorf("local site requires a DNS name")
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return nil, fmt.Errorf("invalid local site SNI")
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return nil, fmt.Errorf("invalid local site SNI")
			}
		}
	}
	t, _ := site["template"].(string)
	switch t {
	case "":
		t = "studio"
	case "studio", "journal", "product", "custom", "upload":
	default:
		return nil, fmt.Errorf("invalid local site template")
	}
	title, _ := site["title"].(string)
	title = strings.TrimSpace(title)
	if utf8.RuneCountInString(title) > 80 || strings.ContainsAny(title, "\r\n\x00") {
		return nil, fmt.Errorf("invalid local site title")
	}
	mode, _ := site["certificate"].(string)
	switch mode {
	case "", "http":
		mode = "http"
		if n.ServerPort == 80 {
			return nil, fmt.Errorf("local site HTTP-01 requires port 80")
		}
	case "panel":
		if n.CertConfig == nil || n.CertConfig.CertMode != "content" || n.CertConfig.SiteCertContent == "" || n.CertConfig.SiteKeyContent == "" {
			return nil, fmt.Errorf("missing panel-managed REALITY website certificate")
		}
	case "node":
	default:
		return nil, fmt.Errorf("invalid local site certificate mode")
	}
	cfg := &RealitySite{Domain: name, Template: t, Title: title, Certificate: mode}
	if t == "upload" {
		files, ok := site["files"].(map[string]any)
		if !ok || len(files) > 128 {
			return nil, fmt.Errorf("invalid website file list")
		}
		cfg.Files = make(map[string][]byte, len(files))
		remaining := 1 << 20
		for name, raw := range files {
			text, ok := raw.(string)
			if !ok || len(text) > 1398104 || len(name) > 240 || !fileName.MatchString(name) || strings.Contains(name, "/.") || strings.Contains(name, "//") || SiteTypes[strings.ToLower(path.Ext(name))] == "" {
				return nil, fmt.Errorf("invalid website resource")
			}
			data, err := base64.StdEncoding.Strict().DecodeString(text)
			remaining -= len(data)
			if err != nil || remaining < 0 {
				return nil, fmt.Errorf("invalid or oversized website data")
			}
			cfg.Files[name] = data
		}
		if home := cfg.Files["index.html"]; len(home) == 0 || !utf8.Valid(home) {
			return nil, fmt.Errorf("missing or invalid website homepage")
		}
	}
	return cfg, nil
}

var fileName = regexp.MustCompile("^[a-zA-Z0-9_-][a-zA-Z0-9_./-]*$")
var SiteTypes = map[string]string{
	".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
	".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".ico": "image/x-icon", ".svg": "image/svg+xml", ".webp": "image/webp", ".avif": "image/avif", ".gif": "image/gif", ".woff": "font/woff", ".woff2": "font/woff2", ".ttf": "font/ttf",
}
