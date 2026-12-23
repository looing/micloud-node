// Local interop only. Bind & dial loopback. No production credentials.
//go:build interop && with_utls

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	anytls "github.com/anytls/sing-anytls"
	"github.com/anytls/sing-anytls/padding"
	stls "github.com/sagernet/sing-box/common/tls"
	slog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	ws "github.com/sagernet/sing-box/transport/v2raywebsocket"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
)

const id = "f6969248-0599-4b00-b997-30a82141511b"
const name = "localhost"
const sid = "02030405"

func ck(e error) {
	if e != nil {
		panic(e)
	}
}
func port(s string) int {
	p, e := strconv.Atoi(s)
	ck(e)
	if p < 1024 || p > 65535 {
		panic("port")
	}
	return p
}
func addr(s string) string { return fmt.Sprintf("127.0.0.1:%d", port(s)) }

type loop struct{}

func (loop) NewPacketConnectionEx(ctx context.Context, c N.PacketConn, src, dst M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer c.Close()
	b := buf.NewPacket()
	defer b.Release()
	for {
		b.Reset()
		d, e := c.ReadPacket(b)
		if e != nil || d.String() != addr(os.Args[4]) {
			return
		}
		peer, e := net.DialTimeout("udp4", addr(os.Args[4]), time.Second)
		if e != nil {
			return
		}
		peer.SetDeadline(time.Now().Add(2 * time.Second))
		if _, e = peer.Write(b.Bytes()); e != nil {
			peer.Close()
			return
		}
		rb := buf.NewPacket()
		rb.Resize(256, 0)
		if _, e = rb.ReadOnceFrom(peer); e != nil {
			peer.Close()
			rb.Release()
			return
		}
		peer.Close()
		if c.WritePacket(rb, d) != nil {
			return
		}
	}
}
func (loop) NewConnectionEx(ctx context.Context, c net.Conn, src, dst M.Socksaddr, onClose N.CloseHandlerFunc) {
	if dst.String() != addr(os.Args[4]) && dst.String() != addr(os.Args[5]) {
		return
	}
	peer, e := net.DialTimeout("tcp4", dst.String(), time.Second)
	if e != nil {
		return
	}
	defer peer.Close()
	peer.SetDeadline(time.Now().Add(7 * time.Second))
	go io.Copy(peer, c)
	io.Copy(c, peer)
}
func baseline() {
	ctx := context.Background()
	h := option.InboundRealityHandshakeOptions{}
	h.Server = "127.0.0.1"
	h.ServerPort = uint16(port(os.Args[3]))
	cfg, err := stls.NewRealityServer(ctx, slog.NewNOPFactory().Logger(), option.InboundTLSOptions{Enabled: true, ServerName: name, Reality: &option.InboundRealityOptions{Enabled: true, Handshake: h, PrivateKey: os.Getenv("TEST_SK"), ShortID: []string{sid}}})
	ck(err)
	ck(cfg.Start())
	v := vless.NewService[int](logger.NOP(), loop{})
	v.UpdateUsers([]int{1}, []string{id}, []string{vless.FlowVision})
	l, err := net.Listen("tcp4", addr(os.Args[2]))
	ck(err)
	defer l.Close()
	fmt.Println("ready")
	for {
		c, e := l.Accept()
		ck(e)
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(8 * time.Second))
			s, e := cfg.Server(c)
			if e != nil {
				return
			}
			defer s.Close()
			_ = v.NewConnection(ctx, s, M.Socksaddr{}, nil)
		}()
	}
}
func client(t string, early bool) (stage string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	r, err := net.DialTimeout("tcp4", addr(os.Args[2]), time.Second)
	if err != nil {
		return "tcp", err
	}
	defer r.Close()
	r.SetDeadline(time.Now().Add(6 * time.Second))
	cfg, e := stls.NewRealityClient(ctx, logger.NOP(), name, option.OutboundTLSOptions{ServerName: name, Enabled: true, UTLS: &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"}, Reality: &option.OutboundRealityOptions{Enabled: true, PublicKey: os.Getenv("TEST_PK"), ShortID: sid}})
	if e != nil {
		return "cfg", e
	}
	outer, e := cfg.Client(r)
	if e != nil {
		return "reality", e
	}
	v, e := vless.NewClient(id, vless.FlowVision, logger.NOP())
	if e != nil {
		return "vless", e
	}
	target := os.Args[3]
	if t == "tls" {
		target = os.Args[4]
	}
	dst := M.ParseSocksaddr(addr(target))
	if t == "xudp" {
		r.SetDeadline(time.Now().Add(2 * time.Second))
		packet, e := v.DialEarlyXUDPPacketConn(outer, dst)
		if e != nil {
			return "xudp-open", e
		}
		for _, size := range []int{21, 1176, 56} {
			a := make([]byte, size)
			rand.Read(a)
			if _, e = packet.Write(a); e != nil {
				return "xudp-write", e
			}
			b := make([]byte, 4096)
			n, e := packet.Read(b)
			if e != nil {
				return "xudp-read", e
			}
			if !bytes.Equal(a, b[:n]) {
				return "xudp-data", fmt.Errorf("mismatch")
			}
		}
		return "ok", nil
	}
	var c net.Conn
	if early {
		c, e = v.DialEarlyConn(outer, dst)
	} else {
		c, e = v.DialConn(outer, dst)
	}
	if e != nil {
		return "vision", e
	}
	if t == "tls" {
		roots := x509.NewCertPool()
		cert, e := os.ReadFile("echo.pem")
		if e != nil {
			return "ca", e
		}
		if !roots.AppendCertsFromPEM(cert) {
			panic("local cert")
		}
		inside := tls.Client(c, &tls.Config{RootCAs: roots, ServerName: name, MinVersion: tls.VersionTLS13})
		if err := inside.HandshakeContext(ctx); err != nil {
			return "innerTLS", err
		}
		c = inside
	}
	for _, size := range []int{10, 4096, 65536, 4000, 15} {
		a := make([]byte, size)
		rand.Read(a)
		b := make([]byte, size)
		if _, e := c.Write(a); e != nil {
			return "write", e
		}
		if _, e := io.ReadFull(c, b); e != nil {
			return "read", e
		}
		if !bytes.Equal(a, b) {
			return "data", fmt.Errorf("mismatch")
		}
	}
	return "ok", nil
}

func mode() string { return os.Args[len(os.Args)-1] }
func options() option.V2RayWebsocketOptions {
	o := option.V2RayWebsocketOptions{Path: "/check"}
	if mode() == "header" || mode() == "path" {
		o.MaxEarlyData = 128
	}
	if mode() == "header" {
		o.EarlyDataHeaderName = "Sec-WebSocket-Protocol"
	}
	return o
}
func tlsServer(l net.Listener) net.Listener {
	cert, e := tls.LoadX509KeyPair("echo.pem", "echo.key")
	ck(e)
	return tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
}
func tlsClient() (cfg *tls.Config) {
	roots := x509.NewCertPool()
	cert, e := os.ReadFile("echo.pem")
	ck(e)
	if !roots.AppendCertsFromPEM(cert) {
		panic("bad cert")
	}
	return &tls.Config{RootCAs: roots, ServerName: name, MinVersion: tls.VersionTLS12}
}

type vhandler struct{ server *vmess.Service[int] }

func (h vhandler) NewConnectionEx(ctx context.Context, c net.Conn, src, dst M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer c.Close()
	_ = h.server.NewConnection(ctx, c, src, onClose)
}

type anyHandler struct{}

func (anyHandler) NewConnectionEx(ctx context.Context, c net.Conn, src, dst M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer c.Close()
	if dst.Fqdn == uot.MagicAddress || dst.Fqdn == uot.LegacyMagicAddress {
		req := &uot.Request{}
		if dst.Fqdn == uot.MagicAddress {
			var e error
			req, e = uot.ReadRequest(c)
			if e != nil {
				return
			}
		}
		packet := uot.NewConn(c, *req)
		data := make([]byte, 4096)
		for {
			n, peer, e := packet.ReadFrom(data)
			if e != nil || peer.String() != addr(os.Args[4]) {
				return
			}
			remote, e := net.DialTimeout("udp4", peer.String(), time.Second)
			if e != nil {
				return
			}
			remote.SetDeadline(time.Now().Add(2 * time.Second))
			_, e = remote.Write(data[:n])
			if e == nil {
				n, e = remote.Read(data)
			}
			remote.Close()
			if e != nil {
				return
			}
			if _, e = packet.WriteTo(data[:n], peer); e != nil {
				return
			}
		}
	}
	loop{}.NewConnectionEx(ctx, c, src, dst, onClose)
}
func otherServer() {
	ctx := context.Background()
	l, err := net.Listen("tcp4", addr(os.Args[2]))
	ck(err)
	defer l.Close()
	if mode() == "anytls" || mode() == "any-default" {
		l = tlsServer(l)
		scheme := padding.DefaultPaddingScheme
		if mode() == "anytls" {
			scheme = []byte("stop=2\n0=30-30\n1=10-20")
		}
		s, e := anytls.NewService(anytls.ServiceConfig{Users: []anytls.User{{Name: "local", Password: id}}, PaddingScheme: scheme, Handler: anyHandler{}, Logger: logger.NOP()})
		ck(e)
		fmt.Println("ready")
		for {
			c, e := l.Accept()
			ck(e)
			go func() { defer c.Close(); _ = s.NewConnection(ctx, c, M.Socksaddr{}, nil) }()
		}
	}
	if mode() == "wss" {
		l = tlsServer(l)
	}
	s := vmess.NewService[int](loop{})
	ck(s.UpdateUsers([]int{1}, []string{id}, []int{0}))
	ck(s.Start())
	defer s.Close()
	w, e := ws.NewServer(ctx, logger.NOP(), options(), nil, vhandler{s})
	ck(e)
	fmt.Println("ready")
	ck(w.Serve(l))
}

type dialer struct{ secure bool }

func (d dialer) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	c, e := net.DialTimeout("tcp4", addr(os.Args[2]), 2*time.Second)
	if e != nil {
		return nil, e
	}
	c.SetDeadline(time.Now().Add(time.Second * 7))
	if d.secure {
		return tls.Client(c, tlsClient()), nil
	}
	return c, nil
}
func (d dialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}
func echo(c net.Conn, packet bool) error {
	sizes := []int{7, 4096, 65536, 73}
	if packet {
		sizes = []int{125, 1100, 23}
	}
	for _, n := range sizes {
		req := make([]byte, n)
		rand.Read(req)
		res := make([]byte, n)
		if packet {
			if _, e := c.Write(req); e != nil {
				return e
			}
			// sing-vmess decrypts AEAD in place, with extra frame headroom.
			b := make([]byte, 65536)
			m, e := c.Read(b)
			if e != nil {
				return e
			}
			res = b[:m]
		} else {
			for offset := 0; offset < n; {
				end := min(offset+8192, n)
				m, e := c.Write(req[offset:end])
				if e != nil {
					return fmt.Errorf("write %d: %w", n, e)
				}
				if m == 0 {
					return io.ErrShortWrite
				}
				offset += m
			}
			if _, e := io.ReadFull(c, res); e != nil {
				return fmt.Errorf("read %d: %w", n, e)
			}
		}
		if !bytes.Equal(res, req) {
			return fmt.Errorf("payload mismatch")
		}
	}
	return nil
}
func checkAny() {
	ctx := context.Background()
	c, e := anytls.NewClient(ctx, anytls.ClientConfig{Password: id, Logger: logger.NOP(), DialOut: func(ctx context.Context) (net.Conn, error) {
		return dialer{true}.DialContext(ctx, "tcp", M.Socksaddr{})
	}})
	ck(e)
	defer c.Close()
	dst := M.ParseSocksaddr(addr(os.Args[3]))
	for i := 0; i < 3; i++ {
		conn, e := c.CreateProxy(ctx, dst)
		ck(e)
		ck(echo(conn, false))
		conn.Close()
	}
	fmt.Println("anytls TCP ok")
	// The invalid synthetic account must not reach the echo service.
	invalid, err := anytls.NewClient(ctx, anytls.ClientConfig{Password: "unregistered-local-test-user", Logger: logger.NOP(), DialOut: func(ctx context.Context) (net.Conn, error) {
		return dialer{true}.DialContext(ctx, "tcp", M.Socksaddr{})
	}})
	ck(err)
	defer invalid.Close()
	unauth, err := invalid.CreateProxy(ctx, dst)
	if err == nil {
		if e := echo(unauth, false); e == nil {
			panic("unregistered user admitted")
		}
		unauth.Close()
	}
	fmt.Println("anytls invalid user rejected")
	for _, v := range []int{2, 1} {
		for _, connected := range []bool{true, false} {
			if v == 1 && connected {
				continue
			}
			raw, e := c.CreateProxy(ctx, uot.RequestDestination(uint8(v)))
			ck(e)
			p, e := (&uot.Client{Version: uint8(v)}).DialConn(raw, connected, dst)
			ck(e)
			for _, n := range []int{9, 1200, 48} {
				b := make([]byte, n)
				rand.Read(b)
				res := make([]byte, n)
				_, e = p.WriteTo(b, dst.UDPAddr())
				ck(e)
				m, peer, e := p.ReadFrom(res)
				ck(e)
				if m != n || !bytes.Equal(res, b) || peer.String() != dst.String() {
					panic("UOT reply")
				}
			}
			p.Close()
			fmt.Println("UOT", v, connected, "ok")
		}
	}
}
func checkWS() {
	ctx := context.Background()
	for _, cipher := range []string{"aes-128-gcm", "chacha20-poly1305"} {
		for _, variant := range []string{"standard", "global", "authenticated"} {
			var variants []vmess.ClientOption
			if variant != "standard" {
				variants = append(variants, vmess.ClientWithGlobalPadding())
			}
			if variant == "authenticated" {
				variants = append(variants, vmess.ClientWithAuthenticatedLength())
			}
			v, e := vmess.NewClient(id, cipher, 0, variants...)
			ck(e)
			for _, kind := range []string{"tcp", "early", "udp", "xudp"} {
				w, e := ws.NewClient(ctx, dialer{mode() == "wss"}, M.ParseSocksaddr(addr(os.Args[2])), options(), nil)
				ck(e)
				raw, e := w.DialContext(ctx)
				ck(e)
				dst := M.ParseSocksaddr(addr(os.Args[3]))
				var c net.Conn
				switch kind {
				case "tcp":
					c, e = v.DialConn(raw, dst)
				case "early":
					c = v.DialEarlyConn(raw, dst)
				case "udp":
					c, e = v.DialPacketConn(raw, dst)
				case "xudp":
					c, e = v.DialXUDPPacketConn(raw, dst)
				}
				ck(e)
				ck(echo(c, kind == "udp" || kind == "xudp"))
				c.Close()
				w.Close()
				fmt.Println(mode(), cipher, variant, kind, "ok")
			}
		}
	}
}

func main() {
	go func() { time.Sleep(45 * time.Second); panic("loopback timeout") }()
	switch os.Args[1] {
	case "fixture":
		k, e := ecdh.X25519().GenerateKey(rand.Reader)
		ck(e)
		fmt.Println(base64.RawURLEncoding.EncodeToString(k.Bytes()), base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()))
	case "reference":
		if mode() == "reality" {
			baseline()
		} else {
			otherServer()
		}
	case "test":
		if mode() == "anytls" || mode() == "any-default" {
			checkAny()
			return
		}
		if mode() != "reality" {
			checkWS()
			return
		}
		for _, t := range []string{"plain", "tls", "xudp"} {
			for _, early := range []bool{false, true} {
				if t == "xudp" && !early {
					continue
				}
				ok := 0
				var failure string
				for i := 0; i < 3; i++ {
					stage, e := client(t, early)
					if e == nil {
						ok++
					} else {
						failure = fmt.Sprintf("%s %v", stage, e)
						if i == 0 {
							if n, ok := e.(net.Error); ok && n.Timeout() {
								break
							}
						}
					}
				}
				fmt.Printf("target=%s early=%t pass=%d %s\n", t, early, ok, failure)
				if ok != 3 {
					os.Exit(1)
				}
			}
		}
	}
}
