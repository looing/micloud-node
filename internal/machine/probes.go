package machine

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

type probeState struct{ latest atomic.Pointer[string] }

func (p *probeState) summary() string {
	if s := p.latest.Load(); s != nil {
		return *s
	}
	return ""
}

var labelPattern = regexp.MustCompile("^[a-zA-Z0-9_-]{1,24}$")

// Targets are set by the machine operator. Never accept a URL from a remote request.
func (p *probeState) run(ctx context.Context) {
	raw := os.Getenv("MICLOUD_PROBES")
	if raw == "" {
		return
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		results := []string{}
		for i, entry := range strings.Split(raw, ",") {
			if i >= 8 || ctx.Err() != nil {
				break
			}
			label, target, ok := strings.Cut(strings.TrimSpace(entry), "=")
			if !ok || !labelPattern.MatchString(label) {
				results = append(results, "配置无效")
				continue
			}
			results = append(results, label+" "+probe(ctx, target))
		}
		line := strings.Join(results, " · ")
		p.latest.Store(&line)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func probe(parent context.Context, target string) string {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return "配置无效"
	}
	start := time.Now()
	extra := ""
	switch u.Scheme {
	case "tcp", "tls":
		if u.Port() == "" {
			return "缺少端口"
		}
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", u.Host)
		if err != nil {
			return "连接失败"
		}
		defer c.Close()
		if u.Scheme == "tls" {
			secure := tls.Client(c, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
			if secure.HandshakeContext(ctx) != nil {
				return "证书或握手失败"
			}
			extra = fmt.Sprintf(" 证书剩余%d天", int(time.Until(secure.ConnectionState().PeerCertificates[0].NotAfter).Hours()/24))
		}
	case "https":
		client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return "配置无效"
		}
		resp, err := client.Do(req)
		if err != nil {
			return "请求失败"
		}
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 400 {
			return fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
	default:
		return "配置无效"
	}
	return fmt.Sprintf("%dms%s", time.Since(start).Milliseconds(), extra)
}
