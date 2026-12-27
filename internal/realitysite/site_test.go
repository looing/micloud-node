package realitysite

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/looing/micloud-node/internal/config"
	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/model"
)

func TestStandalonePanelWebsite(t *testing.T) {
	mock := httptest.NewTLSServer(http.NotFoundHandler())
	defer mock.Close()
	pair := mock.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(mock.Certificate())
	for _, proto := range []string{"vless", "trojan"} {
		t.Run(proto, func(t *testing.T) {
			n := &model.NodeSpec{Protocol: proto, TLS: 2, ServerPort: 443, TLSSettings: map[string]any{"server_name": "example.com", "site": map[string]any{"certificate": "panel", "title": "Site only"}},
				CertConfig: &config.CertConfig{CertMode: "content", SiteCertContent: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})), SiteKeyContent: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))}}
			site, inner, err := Start(t.Context(), n, "", kernel.TLSCert{})
			if err != nil {
				t.Fatal(err)
			}
			defer site.Close()
			endpoint := inner.TLSSettings["dest"].(string)
			if !strings.HasPrefix(endpoint, "127.0.0.1:") {
				t.Fatal(endpoint)
			}
			tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: "example.com", RootCAs: roots}}
			defer tr.CloseIdleConnections()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+endpoint+"/", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "example.com"
			resp, err := (&http.Client{Transport: tr, Timeout: 4 * time.Second}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Site only") {
				t.Fatal("unexpected site response", err, resp.StatusCode)
			}
		})
	}
}

func TestLocalSite(t *testing.T) {
	n := &model.NodeSpec{Protocol: "vless", TLS: 2, ServerPort: 443, TLSSettings: map[string]any{"server_name": "example.com", "dest": "external.example.com:443"}}
	if s, out, e := Start(t.Context(), n, "", kernel.TLSCert{}); e != nil || s != nil || out != n {
		t.Fatal("external mode changed")
	}
	cfg := map[string]any{"template": "journal", "title": "<script>hello</script>", "certificate": "node"}
	n.TLSSettings["site"] = cfg
	mock := httptest.NewTLSServer(http.NotFoundHandler())
	defer mock.Close()
	pair := mock.TLS.Certificates[0]
	key, e := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	material := kernel.TLSCert{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})}
	s, inner, err := Start(t.Context(), n, t.TempDir(), material)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addr := inner.TLSSettings["dest"].(string)
	if n.TLSSettings["dest"] != "external.example.com:443" || !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatal("snapshot/bind")
	}
	roots := x509.NewCertPool()
	roots.AddCert(mock.Certificate())
	tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 4 * time.Second}
	for _, v := range []struct {
		method, path string
		status       int
	}{{"GET", "/", 200}, {"HEAD", "/index.html", 200}, {"GET", "/not-found", 404}, {"POST", "/", 405}} {
		req, _ := http.NewRequest(v.method, "https://example.com"+v.path, nil)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != v.status || resp.ProtoMajor != 2 || resp.TLS.Version != tls.VersionTLS13 {
			t.Fatalf("%v: %v %v", v, resp, err)
		}
		if v.path == "/" && v.method == "GET" && (!strings.Contains(string(body), "&lt;script&gt;") || strings.Contains(string(body), "<script>")) {
			t.Fatal("escaping")
		}
	}
	files := map[string]any{"index.html": "SGVsbG8=", "assets/main.css": "YQ=="}
	n.TLSSettings["site"] = map[string]any{"template": "upload", "certificate": "node", "files": files}
	uploaded, e := n.LocalSite()
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Replace(uploaded, ""); e != nil {
		t.Fatal(e)
	}
	for path, want := range map[string]string{"/": "Hello", "/assets/main.css": "a"} {
		resp, e := c.Get("https://example.com" + path)
		if e != nil {
			t.Fatal(e)
		}
		body, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		if e != nil || resp.StatusCode != 200 || string(body) != want || resp.Header.Get("ETag") == "" {
			t.Fatal("wrong website data")
		}
	}
	for name, content := range map[string]string{"../a.js": "YQ==", "a.exe": "YQ==", "a.js": "?", "big.css": strings.Repeat("A", 1398104)} {
		files[name] = content
		if _, e := n.LocalSite(); e == nil {
			t.Fatal("accepted", name)
		}
		delete(files, name)
	}
	s.Close()
	if conn, e := net.DialTimeout("tcp", addr, time.Second); e == nil {
		conn.Close()
		t.Fatal("still listening")
	}
	n.TLSSettings["server_name"] = "wrong.example.net"
	if _, _, e := Start(t.Context(), n, t.TempDir(), material); e == nil {
		t.Fatal("wrong certificate accepted")
	}
	for _, name := range []string{"127.0.0.1", "../file", "localhost", "a..com", "*.example.com"} {
		n.TLSSettings["server_name"] = name
		if _, e := n.LocalSite(); e == nil {
			t.Fatal(name)
		}
	}
}
func TestStaticFile(t *testing.T) {
	dir := t.TempDir()
	cfg := &model.RealitySite{Template: "custom"}
	if _, e := render(cfg, dir); e == nil {
		t.Fatal("missing file accepted")
	}
	d := filepath.Join(dir, "reality-site")
	if e := os.Mkdir(d, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(d, "index.html"), []byte("local"), 0600); e != nil {
		t.Fatal(e)
	}
	if b, e := render(cfg, dir); e != nil || string(b) != "local" {
		t.Fatal(e, string(b))
	}
	for _, v := range []string{"studio", "product", "journal"} {
		cfg.Template = v
		if b, e := render(cfg, dir); e != nil || !strings.Contains(string(b), "<svg") {
			t.Fatal(v, e)
		}
	}
}
