// Package realitysite serves a local HTTPS target with an independent
// certificate lifecycle. The XHTTP origin can also serve the same page.
package realitysite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/model"
	"github.com/looing/micloud-node/internal/nlog"
)

//go:embed page.html
var source string
var page = template.Must(template.New("site").Parse(source))

type Site struct {
	domain   string
	files    atomic.Pointer[map[string]asset]
	pick     getCert
	server   *http.Server
	listener net.Listener
	cache    *certmagic.Cache
}

type asset struct {
	data              []byte
	etag, contentType string
}

// Replace publishes a complete immutable version to both listeners in one step.
func (s *Site) Replace(cfg *model.RealitySite, dir string) error {
	files := cfg.Files
	if cfg.Template != "upload" {
		html, err := render(cfg, dir)
		if err != nil {
			return err
		}
		files = map[string][]byte{"index.html": html}
	}
	if len(files["index.html"]) == 0 {
		return errors.New("empty website")
	}
	next := make(map[string]asset, len(files))
	for name, data := range files {
		next["/"+name] = asset{data: data, etag: fmt.Sprintf("\"%x\"", sha256.Sum256(data)), contentType: model.SiteTypes[strings.ToLower(path.Ext(name))]}
	}
	s.files.Store(&next)
	return nil
}

func (s *Site) Close() {
	if s == nil {
		return
	}
	if s.server != nil {
		_ = s.server.Close()
	}
	if s.listener != nil {
		_ = s.listener.Close()
	}
	if s.cache != nil {
		s.cache.Stop()
		s.cache = nil
	}
}

func render(cfg *model.RealitySite, dir string) ([]byte, error) {
	if cfg.Template == "custom" {
		root, err := os.OpenRoot(filepath.Join(dir, "reality-site"))
		if err != nil {
			return nil, err
		}
		defer root.Close()
		info, err := root.Lstat("index.html")
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 1<<20 {
			return nil, errors.New("expected a regular reality-site/index.html (1 byte to 1 MiB)")
		}
		f, err := root.Open("index.html")
		if err != nil {
			return nil, err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		if err != nil || len(b) > 1<<20 || len(b) == 0 {
			return nil, errors.New("invalid custom site file")
		}
		return b, nil
	}
	var buf bytes.Buffer
	err := page.Execute(&buf, cfg)
	return buf.Bytes(), err
}

// ShareWithOrigin is called before the origin starts listening. Keep its
// configured certificate for the CDN and select the live website certificate
// only for a direct visit using the website SNI.
func (s *Site) ShareWithOrigin(origin string, cfg *tls.Config) http.Handler {
	if !strings.EqualFold(s.domain, origin) {
		cfg.GetCertificate = func(ch *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if strings.EqualFold(ch.ServerName, s.domain) {
				return s.pick(ch)
			}
			return nil, nil // fall back to the validated origin certificate
		}
	}
	return s.handler(origin)
}

func (s *Site) handler(alias string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Host
		if v, _, e := net.SplitHostPort(h); e == nil {
			h = v
		}
		validHost := strings.EqualFold(h, s.domain) || (alias != "" && strings.EqualFold(h, alias))
		name := r.URL.Path
		if name == "/" {
			name = "/index.html"
		}
		file, ok := (*s.files.Load())[name]
		if !validHost || !ok || r.URL.RawPath != "" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", 405)
			return
		}
		w.Header().Set("Content-Type", file.contentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", file.etag)
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(file.data))
	})
}

type getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)

func (s *Site) certificate(ctx context.Context, cfg *model.RealitySite, dir string, material kernel.TLSCert) (getCert, error) {
	if cfg.Certificate == "node" || cfg.Certificate == "panel" {
		pair, err := tls.X509KeyPair(material.CertPEM, material.KeyPEM)
		if err != nil {
			return nil, fmt.Errorf("local site needs a node certificate: %w", err)
		}
		if pair.Leaf == nil || time.Now().Before(pair.Leaf.NotBefore) || !time.Now().Before(pair.Leaf.NotAfter) {
			return nil, errors.New("invalid local site certificate lifetime")
		}
		if err = pair.Leaf.VerifyHostname(cfg.Domain); err != nil {
			return nil, err
		}
		return func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &pair, nil }, nil
	}
	if dir == "" {
		return nil, errors.New("empty website storage directory")
	}
	var magic *certmagic.Config
	s.cache = certmagic.NewCache(certmagic.CacheOptions{GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) { return magic, nil }})
	magic = certmagic.New(s.cache, certmagic.Config{Storage: &certmagic.FileStorage{Path: filepath.Join(dir, "reality-site-acme")}})
	magic.Issuers = []certmagic.Issuer{certmagic.NewACMEIssuer(magic, certmagic.ACMEIssuer{
		CA: certmagic.LetsEncryptProductionCA, Agreed: true, DisableTLSALPNChallenge: true,
	})}
	// ManageSync loads existing material or completes HTTP-01 before the
	// listener is advertised. The cache's maintenance goroutine renews it;
	// GetCertificate selects the latest version on each new TLS handshake.
	timeout, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if err := magic.ManageSync(timeout, []string{cfg.Domain}); err != nil {
		return nil, fmt.Errorf("managed website certificate for %s: %w", cfg.Domain, err)
	}
	return magic.GetCertificate, nil
}

func Start(ctx context.Context, n *model.NodeSpec, dir string, material kernel.TLSCert) (*Site, *model.NodeSpec, error) {
	cfg, err := n.LocalSite()
	if err != nil || cfg == nil {
		return nil, n, err
	}
	s := &Site{domain: cfg.Domain}
	if err := s.Replace(cfg, dir); err != nil {
		return nil, n, err
	}
	// Keep origin material in the caller for the separate CDN listener.
	if cfg.Certificate == "panel" {
		material = kernel.TLSCert{CertPEM: []byte(n.CertConfig.SiteCertContent), KeyPEM: []byte(n.CertConfig.SiteKeyContent)}
	}
	s.pick, err = s.certificate(ctx, cfg, dir, material)
	if err != nil {
		s.Close()
		return nil, n, err
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		s.Close()
		return nil, n, err
	}
	s.listener = l
	s.server = &http.Server{
		Handler:           s.handler(""),
		ReadHeaderTimeout: 8 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 75 * time.Second, MaxHeaderBytes: 32768,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(ch *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if !strings.EqualFold(ch.ServerName, cfg.Domain) {
				return nil, errors.New("unexpected website SNI")
			}
			return s.pick(ch)
		}},
	}
	go func() {
		if e := s.server.ServeTLS(l, "", ""); e != nil && !errors.Is(e, http.ErrServerClosed) {
			nlog.Core().Error("local website stopped", "error", e)
		}
	}()
	inner := *n
	inner.TLSSettings = maps.Clone(n.TLSSettings)
	delete(inner.TLSSettings, "site")
	inner.TLSSettings["dest"] = l.Addr().String()
	nlog.Core().Info("local HTTPS website ready", "domain", cfg.Domain, "target", l.Addr().String(), "certificate", cfg.Certificate)
	return s, &inner, nil
}
