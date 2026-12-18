// Package cdn verifies the immediate peer before consuming HTTP upgrade headers.
package cdn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

type Policy struct {
	Mode    string
	Header  string
	Trusted string
	ranges  []netip.Prefix
}

var field = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9-]{0,63}$")

func Parse(v any) (*Policy, error) {
	if v == nil {
		return nil, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var p Policy
	if err = json.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	switch p.Mode {
	case "peer", "cloudflare":
		return &p, nil
	case "custom":
		if !field.MatchString(p.Header) {
			return nil, errors.New("invalid real IP header")
		}
	case "auto":
	default:
		return nil, errors.New("invalid real IP mode")
	}
	for _, s := range strings.FieldsFunc(p.Trusted, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		prefix, e := netip.ParsePrefix(s)
		if e != nil {
			ip, e := netip.ParseAddr(s)
			if e != nil || ip.Zone() != "" {
				return nil, fmt.Errorf("invalid trusted proxy %q", s)
			}
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		}
		if prefix.Bits() == 0 || prefix.Addr().Is4In6() || prefix != prefix.Masked() || len(p.ranges) >= 256 {
			return nil, fmt.Errorf("invalid trusted prefix %q", s)
		}
		p.ranges = append(p.ranges, prefix)
	}
	if len(p.ranges) == 0 {
		return nil, errors.New("trusted proxies required")
	}
	return &p, nil
}

func contains(ranges []netip.Prefix, ip netip.Addr) bool {
	for _, r := range ranges {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}
func address(s string) netip.Addr {
	ip, e := netip.ParseAddr(strings.TrimSpace(s))
	if e != nil || ip.Zone() != "" || !ip.Unmap().IsGlobalUnicast() {
		return netip.Addr{}
	}
	return ip.Unmap()
}
func (p *Policy) Source(peer netip.Addr, h http.Header) netip.Addr {
	peer = peer.Unmap()
	if p.Mode == "peer" {
		return peer
	}
	ranges := p.ranges
	key := p.Header
	if p.Mode == "cloudflare" {
		ranges = cloudflare.current()
		key = "CF-Connecting-IP"
	}
	if !contains(ranges, peer) {
		return peer
	}
	// Auto only accepts an appended XFF chain. Never fall through to a
	// client-supplied alternate header if the configured one is absent.
	if p.Mode == "auto" || strings.EqualFold(key, "X-Forwarded-For") {
		chain := strings.Split(strings.Join(h.Values("X-Forwarded-For"), ","), ",")
		if len(chain) > 64 {
			return peer
		}
		for i := len(chain) - 1; i >= 0; i-- {
			ip := address(chain[i])
			if !ip.IsValid() {
				return peer
			}
			if !contains(ranges, ip) {
				return ip
			}
		}
	} else if values := h.Values(key); len(values) == 1 {
		if ip := address(values[0]); ip.IsValid() {
			return ip
		}
	}
	return peer
}

// Share a single refresh across all nodes. No network I/O on the request path.
var cloudflare rangeCache

type rangeCache struct {
	sync.Mutex
	updated, attempt time.Time
	ranges           []netip.Prefix
}

func (c *rangeCache) current() []netip.Prefix {
	c.Lock()
	defer c.Unlock()
	if time.Since(c.updated) > 24*time.Hour {
		return nil
	}
	return c.ranges
}
func (c *rangeCache) refresh(ctx context.Context, endpoint string) error {
	c.Lock()
	if time.Since(c.updated) < 6*time.Hour || time.Since(c.attempt) < time.Minute {
		c.Unlock()
		return nil
	}
	c.attempt = time.Now()
	c.Unlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var data struct {
		Success bool
		Result  struct {
			V4 []string `json:"ipv4_cidrs"`
			V6 []string `json:"ipv6_cidrs"`
		}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(b) > 65536 || resp.StatusCode != 200 || json.Unmarshal(b, &data) != nil || !data.Success || len(data.Result.V4) == 0 || len(data.Result.V6) == 0 {
		return errors.New("invalid Cloudflare ranges response")
	}
	var next []netip.Prefix
	for family, list := range [][]string{data.Result.V4, data.Result.V6} {
		for _, s := range list {
			p, e := netip.ParsePrefix(s)
			if e != nil || p.Addr().Is4() != (family == 0) || p.Addr().Is4In6() || !p.Addr().IsGlobalUnicast() || p.Addr().IsPrivate() || p.Bits() < 8 || p.Masked() != p {
				return errors.New("invalid Cloudflare prefix")
			}
			next = append(next, p)
		}
	}
	c.Lock()
	c.ranges = next
	c.updated = time.Now()
	c.Unlock()
	return nil
}
