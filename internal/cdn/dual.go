package cdn

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/model"
	"github.com/looing/micloud-node/internal/nlog"
	"github.com/looing/micloud-node/internal/realitysite"
)

func prepareDual(n *model.NodeSpec, cert kernel.TLSCert, d *model.DualEntry) (*Gate, *model.NodeSpec, error) {
	pair, err := tls.X509KeyPair(cert.CertPEM, cert.KeyPEM)
	if err != nil {
		return nil, n, fmt.Errorf("XHTTP origin needs a TLS certificate: %w", err)
	}
	if pair.Leaf == nil {
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, n, err
		}
	}
	if now := time.Now(); now.Before(pair.Leaf.NotBefore) || now.After(pair.Leaf.NotAfter) {
		return nil, n, errors.New("XHTTP origin certificate outside validity period")
	}
	if err = pair.Leaf.VerifyHostname(d.Domain); err != nil {
		return nil, n, fmt.Errorf("XHTTP origin certificate: %w", err)
	}
	slot, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, n, err
	}
	port := slot.Addr().(*net.TCPAddr).Port
	slot.Close()
	if port == n.ServerPort || port == d.OriginPort {
		return nil, n, errors.New("XHTTP local port collision")
	}
	inner := *n
	inner.XHTTPBackendPort = port
	inner.NetworkSettings = map[string]any{"path": n.NetworkSettings["path"], "mode": n.NetworkSettings["mode"]}
	return &Gate{dual: d, internal: port, policy: &Policy{Mode: "cloudflare"}, tls: &tls.Config{
		Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12,
	}}, &inner, nil
}

func (g *Gate) dualHandler(path string, site *realitysite.Site) http.Handler {
	download := g.downloadHandler(path)
	if site == nil {
		return download
	}
	web := site.ShareWithOrigin(g.dual.Domain, g.tls)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only exact page requests are public. Never clean, redirect or
		// serve a fallback page for a rejected XHTTP session.
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.URL.RawPath == "" &&
			r.URL.Path != path && !strings.HasPrefix(r.URL.Path, path+"/") &&
			r.ContentLength == 0 && len(r.TransferEncoding) == 0 && r.Header.Get("Upgrade") == "" {
			web.ServeHTTP(w, r)
			return
		}
		download.ServeHTTP(w, r)
	})
}

func (g *Gate) serveDual(ctx context.Context, path string, site *realitysite.Site) {
	g.server = &http.Server{
		TLSConfig: g.tls, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 32768,
		BaseContext: func(net.Listener) context.Context { return ctx },
		Handler:     g.dualHandler(path, site),
	}
	g.wg.Go(func() {
		if err := g.server.ServeTLS(g.listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
			nlog.Core().Warn("XHTTP origin listener stopped", "error", err)
		}
	})
}

type verifiedSource struct{}

// Each GET owns one loopback connection. A connection pool must never reuse
// another visitor's PROXY header. Xray gets the address on its download leg.
func (g *Gate) dialBackend(ctx context.Context, _, _ string) (net.Conn, error) {
	ip, ok := ctx.Value(verifiedSource{}).(netip.Addr)
	if !ok || !ip.IsValid() {
		return nil, errors.New("missing verified visitor")
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(g.internal)))
	if err != nil {
		return nil, err
	}
	family, to := "TCP4", "127.0.0.1"
	if ip.Is6() {
		family, to = "TCP6", "::1"
	}
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = fmt.Fprintf(conn, "PROXY %s %s %s 1 %d\r\n", family, ip, to, g.internal)
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetWriteDeadline(time.Time{})
	return conn, nil
}

func (g *Gate) downloadHandler(path string) http.Handler {
	proxy := httputil.ReverseProxy{
		Transport:     &http.Transport{DialContext: g.dialBackend, DisableKeepAlives: true, DisableCompression: true, ResponseHeaderTimeout: 30 * time.Second},
		FlushInterval: -1,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme = "http"
			p.Out.URL.Host = net.JoinHostPort("127.0.0.1", strconv.Itoa(g.internal))
			p.Out.Host = g.dual.Domain
			for _, key := range []string{"X-Micloud-Origin", "Cf-Connecting-Ip", "X-Real-Ip", "Accept-Encoding"} {
				p.Out.Header.Del(key)
			}
		},
		ModifyResponse: func(r *http.Response) error {
			r.Header.Set("Cache-Control", "private, no-store, no-transform")
			return nil
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		host := r.Host
		if h, _, e := net.SplitHostPort(host); e == nil {
			host = h
		}
		sid, match := strings.CutPrefix(r.URL.Path, path+"/")
		sid = strings.TrimSuffix(sid, "/")
		if err != nil || r.Method != "GET" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Upgrade") != "" ||
			!strings.EqualFold(host, g.dual.Domain) || !match || sid == "" || strings.Contains(sid, "/") ||
			!contains(cloudflare.current(), peer.Addr().Unmap()) || len(r.Header.Values("X-Micloud-Origin")) != 1 ||
			subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Micloud-Origin")), []byte(g.dual.Token)) != 1 {
			http.NotFound(w, r)
			return
		}
		ip := g.policy.Source(peer.Addr(), r.Header)
		if ip == peer.Addr().Unmap() || !ip.IsValid() {
			http.NotFound(w, r)
			return
		}
		proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), verifiedSource{}, ip)))
	})
}
