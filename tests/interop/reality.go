//go:build interop && with_utls

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"time"

	tls "github.com/metacubex/utls"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

// A local test peer verifies the REALITY session proof in place of a public CA.
func realityTest() {
	raw, err := net.DialTimeout("tcp", os.Args[4], time.Second*5)
	check(err)
	defer raw.Close()
	check(raw.SetDeadline(time.Now().Add(time.Second * 5)))
	var auth []byte
	config := &tls.Config{ServerName: "localhost", InsecureSkipVerify: true, VerifyPeerCertificate: func(chain [][]byte, _ [][]*x509.Certificate) error {
		if len(chain) == 0 {
			return errors.New("missing server certificate")
		}
		cert, err := x509.ParseCertificate(chain[0])
		if err != nil {
			return err
		}
		public, ok := cert.PublicKey.(ed25519.PublicKey)
		if !ok {
			return errors.New("unexpected server key")
		}
		mac := hmac.New(sha512.New, auth)
		mac.Write(public)
		if !hmac.Equal(mac.Sum(nil), cert.Signature) {
			return errors.New("invalid server proof")
		}
		return nil
	}}
	client := tls.UClient(raw, config, tls.HelloChrome_120)
	check(client.BuildHandshakeState())
	h := client.HandshakeState.Hello
	public, err := base64.RawURLEncoding.DecodeString(os.Args[5])
	check(err)
	key, err := ecdh.X25519().NewPublicKey(public)
	check(err)
	shared, err := client.HandshakeState.State13.KeyShareKeys.Ecdhe.ECDH(key)
	check(err)
	auth, err = hkdf.Key(sha256.New, shared, h.Random[:20], "REALITY", 32)
	check(err)
	block, err := aes.NewCipher(auth)
	check(err)
	aead, err := cipher.NewGCM(block)
	check(err)
	session := make([]byte, 16)
	copy(session, []byte{1, 8, 1, 0})
	binary.BigEndian.PutUint32(session[4:8], uint32(time.Now().Unix()))
	copy(session[8:], []byte{1, 2, 3, 4})
	clear(h.Raw[39:71])
	h.SessionId = aead.Seal(nil, h.Random[20:], session, h.Raw)
	copy(h.Raw[39:71], h.SessionId)
	check(client.Handshake())
	v, err := vless.NewClient(os.Args[1], "xtls-rprx-vision", logger.NOP())
	check(err)
	conn, err := v.DialConn(client, M.ParseSocksaddr(os.Args[3]))
	check(err)
	for _, s := range []string{strings.Repeat("A", 60*1024), "hello", "next"} {
		_, err = conn.Write([]byte(s))
		check(err)
		data := make([]byte, len(s))
		_, err = io.ReadFull(conn, data)
		check(err)
		if string(data) != s {
			panic("wrong VLESS response")
		}
	}
}
