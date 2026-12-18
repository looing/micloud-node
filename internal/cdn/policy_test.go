package cdn

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestTrustedPeer(t *testing.T) {
	peer := netip.MustParseAddr("192.0.2.1")
	for _, s := range []string{"", "0.0.0.0/0", "::/0", "10.1.0.0/8", "1.2.3.4/33", "localhost", "fe80::1%eth0"} {
		if _, err := Parse(map[string]any{"mode": "auto", "trusted": s}); err == nil {
			t.Fatal(s)
		}
	}
	p, e := Parse(map[string]any{"mode": "auto", "trusted": "192.0.2.0/24,2001:db8::/32"})
	if e != nil {
		t.Fatal(e)
	}
	h := http.Header{}
	h.Add("X-Forwarded-For", "8.8.8.8, 203.0.113.1")
	h.Add("X-Forwarded-For", "2001:db8::1")
	if p.Source(peer, h).String() != "203.0.113.1" {
		t.Fatal("chain")
	}
	h.Add("X-Forwarded-For", "bad")
	if p.Source(peer, h) != peer {
		t.Fatal("invalid hop")
	}
	p.Mode = "custom"
	p.Header = "X-Real-IP"
	h.Add(p.Header, "2001:db8::4")
	if p.Source(peer, h).String() != "2001:db8::4" {
		t.Fatal("v6")
	}
	h.Add(p.Header, "8.8.8.8")
	if p.Source(peer, h) != peer {
		t.Fatal("duplicate")
	}
}
func TestCloudflareRefresh(t *testing.T) {
	var cache rangeCache
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			http.Error(w, "unavailable", 503)
			return
		}
		io.WriteString(w, `{"success":true,"result":{"ipv4_cidrs":["192.0.2.0/24"],"ipv6_cidrs":["2001:db8::/32"]}}`)
	}))
	defer s.Close()
	if e := cache.refresh(t.Context(), s.URL); e != nil || len(cache.current()) != 2 {
		t.Fatal(e)
	}
	cache.updated = time.Now().Add(-7 * time.Hour)
	cache.attempt = time.Time{}
	if e := cache.refresh(t.Context(), s.URL+"/bad"); e == nil || len(cache.current()) != 2 {
		t.Fatal("last valid ranges")
	}
	cache.updated = time.Now().Add(-25 * time.Hour)
	if cache.current() != nil {
		t.Fatal("expired")
	}
}

func TestCloudflarePeer(t *testing.T) {
	cloudflare.Lock()
	cloudflare.ranges = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	cloudflare.updated = time.Now()
	cloudflare.Unlock()
	defer func() {
		cloudflare.Lock()
		cloudflare.ranges = nil
		cloudflare.updated = time.Time{}
		cloudflare.Unlock()
	}()
	policy := Policy{Mode: "cloudflare"}
	h := http.Header{}
	h.Set("CF-Connecting-IP", "2001:db8::1")
	h.Set("X-Forwarded-For", "198.51.100.5")
	if policy.Source(netip.MustParseAddr("192.0.2.1"), h).String() != "2001:db8::1" {
		t.Fatal("missing trusted header")
	}
	peer := netip.MustParseAddr("203.0.113.5")
	if policy.Source(peer, h) != peer {
		t.Fatal("untrusted CF header")
	}
	if upgradeAccepted(io.Discard, strings.NewReader("HTTP/1.1 404 Not Found\r\n\r\n"), &http.Request{Method: "GET"}) {
		t.Fatal("non-upgrade response")
	}
}
