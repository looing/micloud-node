package cdn

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/looing/micloud-node/internal/config"
	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/kernel/xray"
	"github.com/looing/micloud-node/internal/model"
	"github.com/looing/micloud-node/internal/panel"
	"github.com/looing/micloud-node/internal/realitysite"
	xnet "github.com/xtls/xray-core/common/net"
	core "github.com/xtls/xray-core/core"
	"log"
	"net/netip"
	"strings"
)

// Local-only REALITY peer, simulated Cloudflare edge, actual TLS gate and Xray core.
func TestDualEntryLocal(t *testing.T) {
	type M = map[string]any
	cloudflare.Lock()
	oldRanges, oldUpdated := cloudflare.ranges, cloudflare.updated
	cloudflare.ranges = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	cloudflare.updated = time.Now()
	cloudflare.Unlock()
	defer func() {
		cloudflare.Lock()
		cloudflare.ranges, cloudflare.updated = oldRanges, oldUpdated
		cloudflare.Unlock()
	}()
	token := strings.Repeat("x", 48)
	const visitor = "192.0.2.111"
	for _, mode := range []string{"auto", "stream-up", "packet-up"} {
		t.Run(mode, func(t *testing.T) {
			const addr = "127.0.0.1"
			const uuid = "00000000-0000-4000-8000-000000098765"
			local := func() (net.Listener, int) {
				l, e := net.Listen("tcp4", addr+":0")
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { l.Close() })
				return l, l.Addr().(*net.TCPAddr).Port
			}

			echo, ep := local()
			go func() {
				c, e := echo.Accept()
				if e != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(12 * time.Second))
				io.Copy(c, c)
			}()
			sl, up := local()
			ul, dl := local()
			tlsAddr := ul.Addr().String()
			sl.Close()
			ul.Close()
			ts := httptest.NewUnstartedServer(http.NotFoundHandler())
			ts.Config.ErrorLog = log.New(io.Discard, "", 0)
			ts.EnableHTTP2 = true
			ts.StartTLS()
			defer ts.Close()
			target := ts.Listener.Addr().String()
			serverKey, e := ecdh.X25519().GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			encode := base64.RawURLEncoding.EncodeToString
			const sni = "example.com"
			const sid = "a6cb"
			realityClient := M{"serverName": sni, "shortId": sid, "fingerprint": "chrome", "password": encode(serverKey.PublicKey().Bytes())}
			root := x509.NewCertPool()
			root.AddCert(ts.Certificate())
			originURL, e := url.Parse("https://" + tlsAddr)
			if e != nil {
				t.Fatal(e)
			}
			rp := httputil.NewSingleHostReverseProxy(originURL)
			rp.FlushInterval = -1
			tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{ServerName: sni, RootCAs: root}}
			defer tr.CloseIdleConnections()
			rp.Transport = tr
			var gets, others, h2 atomic.Int64
			rp.ModifyResponse = func(r *http.Response) error {
				if r.ProtoMajor == 2 {
					h2.Add(1)
				}
				return nil
			}
			edge := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					gets.Add(1)
				} else {
					others.Add(1)
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				r.Host = sni
				r.Header.Set("CF-Connecting-IP", visitor)
				r.Header.Set("X-Micloud-Origin", token)
				rp.ServeHTTP(w, r)
			}))
			edge.EnableHTTP2 = true
			edge.StartTLS()
			defer edge.Close()
			down := edge.Listener.Addr().(*net.TCPAddr).Port
			pair := ts.TLS.Certificates[0]

			key, e := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
			if e != nil {
				t.Fatal(e)
			}
			cert := kernel.TLSCert{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})}
			tlsClient := M{"serverName": "example.com", "alpn": []string{"h2"}, "pinnedPeerCertSha256": fmt.Sprintf("%x", sha256.Sum256(pair.Certificate[0]))}
			settings := M{"mode": mode, "path": "/local-check", "extra": M{"downloadSettings": M{"address": addr, "port": down, "network": "xhttp", "security": "tls", "tlsSettings": tlsClient, "xhttpSettings": M{"path": "/local-check"}}}}
			nc := model.NodeSpecFromPanel(&panel.NodeConfig{Protocol: "vless", Network: "xhttp", NetworkSettings: M{"path": "/local-check", "mode": mode, "dualEntry": M{"originPort": dl, "domain": sni, "originToken": token}}, ServerPort: up})
			nc.ListenIP = addr
			nc.TLS = 2
			nc.TLSSettings = M{"server_name": sni, "dest": target, "short_id": sid, "private_key": encode(serverKey.Bytes())}
			nc.CustomRoutes = []M{{"type": "field", "ip": []string{"127.0.0.1/32"}, "port": fmt.Sprint(ep), "outboundTag": "direct"}, {"type": "field", "network": "tcp,udp", "outboundTag": "block"}}
			start := func(m M) *core.Instance {
				raw, e := json.Marshal(m)
				if e != nil {
					t.Fatal(e)
				}
				inst, e := core.StartInstance("json", raw)
				if e != nil {
					t.Fatal(e)
				}

				return inst
			}
			const webHost = "web.example.com"
			if mode != "packet-up" { // retain an external-target case
				nc.TLSSettings["server_name"] = webHost
				realityClient["serverName"] = webHost
				nc.TLSSettings["site"] = M{"certificate": "node", "title": "Shared homepage"}
			}
			var webDER []byte
			if mode == "auto" {
				// Use a distinct website leaf and private key, delivered by the panel.
				priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				tpl := &x509.Certificate{SerialNumber: big.NewInt(8), DNSNames: []string{webHost},
					NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
				webDER, err = x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
				if err != nil {
					t.Fatal(err)
				}
				webKey, err := x509.MarshalPKCS8PrivateKey(priv)
				if err != nil {
					t.Fatal(err)
				}
				cfg := nc.ToPanel()
				cfg.TLSSettings["site"].(M)["certificate"] = "panel"
				cfg.CertConfig = &panel.CertConfig{CertMode: "content", Domain: sni,
					CertContent: string(cert.CertPEM), KeyContent: string(cert.KeyPEM),
					SiteCertContent: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: webDER})),
					SiteKeyContent:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: webKey}))}
				nc = model.NodeSpecFromPanel(cfg)
				if nc.ToPanel().CertConfig.SiteKeyContent != cfg.CertConfig.SiteKeyContent {
					t.Fatal("website material lost")
				}
				stored := nc.CertConfig.SiteKeyContent
				nc.CertConfig.SiteKeyContent = ""
				if _, err = nc.LocalSite(); err == nil {
					t.Fatal("missing website key accepted")
				}
				nc.CertConfig.SiteKeyContent = stored
				wrong := nc.CertConfig.SiteCertContent
				nc.CertConfig.SiteCertContent = string(cert.CertPEM)
				if _, _, err = realitysite.Start(t.Context(), nc, "", cert); err == nil {
					t.Fatal("mismatched website key accepted")
				}
				nc.CertConfig.SiteCertContent = wrong
			}
			site, effective, err := realitysite.Start(t.Context(), nc, t.TempDir(), cert)
			if err != nil {
				t.Fatal(err)
			}
			defer site.Close()
			gate, inner, err := Prepare(effective, cert)
			if err != nil {
				t.Fatal(err)
			}
			out := M{"protocol": "freedom", "tag": "direct", "settings": M{"firewall": []M{{"action": "allow", "ip": []string{"127.0.0.1/32"}, "port": fmt.Sprint(ep), "network": "tcp"}, {"action": "block"}}}}
			k := xray.New(config.KernelConfig{Type: "xray", CustomOutbound: []M{out}})
			if err = k.Start(inner, []model.UserSpec{{ID: 1, UUID: uuid}}, kernel.TLSCert{}); err != nil {
				t.Fatal(err)
			}
			defer func() {
				k.Stop()
				for _, p := range []int{up, dl, inner.XHTTPBackendPort} {
					l, err := net.Listen("tcp4", net.JoinHostPort(addr, fmt.Sprint(p)))
					if err != nil {
						t.Errorf("port %d still in use after stop: %v", p, err)
						continue
					}
					l.Close()
				}
			}()
			if err = gate.Start(effective, site); err != nil {
				t.Fatal(err)
			}
			defer gate.Close()
			webTr := tr.Clone()
			webTr.TLSClientConfig.ServerName = webHost
			if webDER != nil {
				leaf, err := x509.ParseCertificate(webDER)
				if err != nil {
					t.Fatal(err)
				}
				webTr.TLSClientConfig.RootCAs = x509.NewCertPool()
				webTr.TLSClientConfig.RootCAs.AddCert(leaf)
			}
			defer webTr.CloseIdleConnections()
			page := func(transport *http.Transport, method, host, path string, want int) []byte {
				t.Helper()
				req, err := http.NewRequestWithContext(t.Context(), method, originURL.String()+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Host = host
				resp, err := transport.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if webDER != nil {
					wantDER := pair.Certificate[0]
					if transport == webTr {
						wantDER = webDER
					}
					if !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, wantDER) {
						t.Fatal("wrong certificate for SNI")
					}
				}
				body, err := io.ReadAll(resp.Body)
				if err != nil || resp.StatusCode != want || (method == "HEAD" && len(body) > 0) {
					t.Fatalf("%s %s%s: status %d, size %d, err %v", method, host, path, resp.StatusCode, len(body), err)
				}
				return body
			}
			if mode == "packet-up" {
				page(tr, "GET", sni, "/", 404)
			} else {
				originPage := page(tr, "GET", sni+":8443", "/", 200)
				directPage := page(webTr, "GET", webHost, "/index.html", 200)
				if !bytes.Equal(originPage, directPage) || !bytes.Contains(originPage, []byte("Shared homepage")) {
					t.Fatal("website and origin pages differ")
				}
				page(tr, "HEAD", sni, "/index.html", 200)
				if err := site.Replace(&model.RealitySite{Template: "upload", Files: map[string][]byte{
					"index.html": []byte("updated"), "assets/main.js": []byte("ok"), "local-check/session.js": []byte("reserved"),
				}}, ""); err != nil {
					t.Fatal(err)
				}
				if string(page(tr, "GET", sni, "/", 200)) != "updated" || string(page(webTr, "GET", webHost, "/assets/main.js", 200)) != "ok" {
					t.Fatal("static resource update failed")
				}
				page(tr, "GET", sni, "/local-check/session.js", 404)
				page(tr, "GET", "other.example.com", "/", 404)
				page(tr, "POST", sni, "/", 404)
				for _, path := range []string{"/local-check", "/local-check/", "/local-check/../", "/unknown", "/%69ndex.html"} {
					page(tr, "GET", sni, path, 404)
				}
			}
			if _, e := k.AddUsers([]model.UserSpec{{ID: 3, UUID: "00000000-0000-4000-8000-000000098733"}}); e != nil {
				t.Fatal(e)
			}
			if _, e := k.RemoveUsers([]model.UserSpec{{ID: 3, UUID: "00000000-0000-4000-8000-000000098733"}}); e != nil {
				t.Fatal(e)
			}
			req, _ := http.NewRequest("GET", originURL.String()+"/local-check/denied", nil)
			req.Host = sni
			req.Header.Set("CF-Connecting-IP", visitor)
			rejected, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			rejected.Body.Close()
			if rejected.StatusCode != 404 {
				t.Fatal("missing token was accepted")
			}
			ob := M{"protocol": "vless", "settings": M{"address": addr, "port": up, "id": uuid, "encryption": "none"}, "streamSettings": M{"network": "xhttp", "security": "reality", "realitySettings": realityClient, "xhttpSettings": settings}}
			client := start(M{"log": M{"loglevel": "warning"}, "outbounds": []M{ob}})
			defer client.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
			defer cancel()
			c, e := core.Dial(ctx, client, xnet.TCPDestination(xnet.ParseAddress(addr), xnet.Port(ep)))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			const size = 65536
			payload := bytes.Repeat([]byte("local-01"), size/8)
			result := make(chan error, 1)
			go func() {
				if _, e := c.Write(payload); e != nil {
					result <- e
					return
				}
				buf := make([]byte, len(payload))
				if _, e := io.ReadFull(c, buf); e != nil {
					result <- e
					return
				}
				if !bytes.Equal(buf, payload) {
					result <- io.ErrUnexpectedEOF
					return
				}
				result <- nil
			}()
			select {
			case e := <-result:
				if e != nil {
					t.Error(e)
				}
			case <-ctx.Done():
				t.Error(ctx.Err())
			}
			t.Logf("simulated edge GET=%d other=%d h2 origin responses=%d", gets.Load(), others.Load(), h2.Load())
			if gets.Load() == 0 || others.Load() != 0 {
				t.Error("unexpected simulated edge traffic")
			}
			traffic, ips, _, err := k.GetUserTraffic(ctx)
			if err != nil || !ips[1][visitor] || traffic[1][0] != size || traffic[1][1] != size || h2.Load() == 0 {
				t.Errorf("accounting or visitor IP mismatch: %v %v %v", traffic, ips, err)
			}
		})
	}
}
