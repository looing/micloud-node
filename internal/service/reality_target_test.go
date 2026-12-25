//go:build integration && with_utls

package service

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/looing/micloud-node/internal/config"
	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/kernel/singbox"
	"github.com/looing/micloud-node/internal/kernel/xray"
	"github.com/looing/micloud-node/internal/model"
	boxtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
)

// The HTTPS origin is a separate, test-only listener. Only a browser-like
// request should return the origin response. A REALITY client must also authenticate.
func TestLocalRealityTarget(t *testing.T) {
	cert, clientTLS := localTLS(t)
	pair, err := tls.X509KeyPair(cert.CertPEM, cert.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.TLS.ServerName)
	}))
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
	origin.EnableHTTP2 = true
	origin.StartTLS()
	defer origin.Close()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, proto := range []string{"vless", "trojan"} {
		for _, k := range []kernel.Kernel{xray.New(config.KernelConfig{Type: "xray"}), singbox.New(config.KernelConfig{Type: "singbox"})} {
			t.Run(k.Name()+"/"+proto, func(t *testing.T) {
				slot := localListener(t)
				addr := slot.Addr().String()
				spec := &model.NodeSpec{ListenIP: "127.0.0.1", ServerPort: slot.Addr().(*net.TCPAddr).Port,
					Protocol: proto, Network: "tcp", TLS: 2, TLSSettings: map[string]any{
						"dest": origin.Listener.Addr().String(), "server_name": "localhost", "server_port": 443,
						"private_key": base64.RawURLEncoding.EncodeToString(key.Bytes()), "short_id": "abcd",
					}}
				slot.Close()
				if proto == "vless" {
					spec.Flow = "xtls-rprx-vision"
				}
				if err := k.Start(spec, []model.UserSpec{{ID: 1, UUID: sUserOne}}, kernel.TLSCert{}); err != nil {
					t.Fatal(err)
				}
				defer k.Stop()
				tr := &http.Transport{TLSClientConfig: clientTLS.Clone(), ForceAttemptHTTP2: true, DisableKeepAlives: true}
				defer tr.CloseIdleConnections()
				client := http.Client{Transport: tr, Timeout: 5 * time.Second}
				resp, err := client.Get("https://" + addr + "/")
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				if err != nil || resp.StatusCode != http.StatusOK || string(body) != "localhost" {
					t.Fatalf("HTTPS fallback: %d %q err=%v", resp.StatusCode, body, err)
				}

				clientConfig, err := boxtls.NewRealityClient(t.Context(), logger.NOP(), "127.0.0.1", option.OutboundTLSOptions{
					Enabled: true, ServerName: "localhost",
					UTLS: &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
					Reality: &option.OutboundRealityOptions{Enabled: true, ShortID: "abcd",
						PublicKey: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())},
				})
				if err != nil {
					t.Fatal(err)
				}
				raw, err := net.DialTimeout("tcp4", addr, 3*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer raw.Close()
				raw.SetDeadline(time.Now().Add(5 * time.Second))
				conn, err := boxtls.ClientHandshake(t.Context(), raw, clientConfig)
				if err != nil {
					t.Fatalf("REALITY client handshake: %v", err)
				}
				conn.Close()
			})
		}
	}
}
