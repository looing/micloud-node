//go:build integration

package service

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/model"
	"github.com/sagernet/sing-box/transport/trojan"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/websocket"
)

func localTLS(t *testing.T) (kernel.TLSCert, *tls.Config) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	cert := kernel.TLSCert{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert.CertPEM) {
		t.Fatal("missing test root")
	}
	return cert, &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}
}

func dialProtocol(t *testing.T, protocol, addr string, port int, uuid string, tc *tls.Config) net.Conn {
	t.Helper()
	c, e := net.DialTimeout("tcp4", addr, 3*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if tc != nil {
		secure := tls.Client(c, tc)
		if e := secure.Handshake(); e != nil {
			t.Fatal(e)
		}
		c = secure
	}
	if protocol == "vless-ws" || protocol == "vmess-wss" {
		host := addr
		if protocol == "vmess-wss" {
			host = wsTestHost
		}
		cfg, err := websocket.NewConfig("wss://"+host+"/echo", "https://localhost")
		if err != nil {
			t.Fatal(err)
		}
		ws, err := websocket.NewClient(cfg, c)
		if err != nil {
			t.Fatal(err)
		}
		ws.PayloadType = websocket.BinaryFrame
		c = ws
		protocol, _, _ = strings.Cut(protocol, "-")
	}
	return protocolStream(t, c, protocol, port, uuid)
}

func protocolStream(t *testing.T, c net.Conn, protocol string, port int, uuid string) net.Conn {
	t.Helper()
	var e error
	dst := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	var out net.Conn
	switch protocol {
	case "vless":
		client, err := vless.NewClient(uuid, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		out, e = client.DialConn(c, dst)
	case "trojan":
		out = trojan.NewClientConn(c, trojan.Key(uuid), dst)
	case "vmess":
		client, err := vmess.NewClient(uuid, "aes-128-gcm", 0)
		if err != nil {
			t.Fatal(err)
		}
		out, e = client.DialConn(c, dst)
	case "shadowsocks":
		client, err := shadowaead.New("aes-128-gcm", nil, uuid)
		if err != nil {
			t.Fatal(err)
		}
		out, e = client.DialConn(c, dst)
	default:
		t.Fatal(protocol)
	}
	if e != nil {
		t.Fatal(e)
	}
	return out
}

func TestLocalProtocols(t *testing.T) {
	respond := func(c net.Conn) {
		var frame [4096]byte
		for {
			if _, e := io.ReadFull(c, frame[:]); e != nil {
				return
			}
			if _, e := c.Write(frame[:777]); e != nil {
				return
			}
		}
	}
	for _, proto := range []string{"vless", "vless-ws", "trojan", "vmess", "vmess-wss", "shadowsocks"} {
		t.Run(proto, func(t *testing.T) {
			var cert kernel.TLSCert
			var tc *tls.Config
			if proto == "trojan" || proto == "vless" || proto == "vless-ws" || proto == "vmess-wss" {
				cert, tc = localTLS(t)
			}
			withLocalNode(t, proto, cert, respond, func(t *testing.T, s *Service, addr string, port int) {
				a := dialProtocol(t, proto, addr, port, sUserOne, tc)
				defer a.Close()
				send := func(c net.Conn, id byte) {
					t.Helper()
					c.SetDeadline(time.Now().Add(3 * time.Second))
					data := bytes.Repeat([]byte{id}, 4096)
					if _, e := c.Write(data); e != nil {
						t.Fatal(e)
					}
					var got [777]byte
					if _, e := io.ReadFull(c, got[:]); e != nil {
						t.Fatal(e)
					}
					if !bytes.Equal(got[:], data[:777]) {
						t.Fatal("unexpected payload")
					}
				}
				send(a, 1)
				b := model.UserSpec{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"}
				s.applyUserDelta(t.Context(), "add", []model.UserSpec{b})
				second := dialProtocol(t, proto, addr, port, b.UUID, tc)
				defer second.Close()
				send(second, 2)
				send(a, 3)
				second.Close()
				s.applyUserDelta(t.Context(), "remove", []model.UserSpec{b})
				send(a, 4)
				deadline := time.Now().Add(time.Second)
				for {
					traffic, _, _, e := s.kernel.GetUserTraffic(t.Context())
					if e != nil {
						t.Fatal(e)
					}
					if traffic[1] == [2]int64{12288, 2331} && traffic[2] == [2]int64{4096, 777} {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("user bytes: %v", traffic)
					}
					time.Sleep(10 * time.Millisecond)
				}
			})
		})
	}
}
