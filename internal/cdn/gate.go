package cdn

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/model"
	"github.com/looing/micloud-node/internal/nlog"
	"github.com/looing/micloud-node/internal/realitysite"
	"github.com/looing/micloud-node/internal/relay"
	"golang.org/x/net/http/httpguts"
)

// Gate owns the public upgrade listener. Only verified, single-request upgrades
// reach the loopback kernel. TLS terminates here with the node's existing PEM.
type Gate struct {
	dual     *model.DualEntry
	server   *http.Server
	policy   *Policy
	tls      *tls.Config
	listener net.Listener
	internal int
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

func Prepare(n *model.NodeSpec, cert kernel.TLSCert) (*Gate, *model.NodeSpec, error) {
	if d, err := n.DualEntry(); err != nil {
		return nil, n, err
	} else if d != nil {
		return prepareDual(n, cert, d)
	}
	p, err := Parse(n.NetworkSettings["realIp"])
	if err != nil || p == nil {
		return nil, n, err
	}
	if (n.Network != "ws" && n.Network != "httpupgrade") || (n.Protocol != "vless" && n.Protocol != "vmess" && n.Protocol != "trojan") || n.GetProxyProtocol() || n.TLS < 0 || n.TLS > 1 {
		return nil, n, errors.New("CDN source requires WebSocket or HTTPUpgrade without REALITY/PROXY protocol")
	}
	g := &Gate{policy: p}
	if n.TLS == 1 || n.Protocol == "trojan" {
		if ech, _ := n.TLSSettings["ech"].(map[string]any); ech["enabled"] == true {
			return nil, n, errors.New("CDN source incompatible with ECH")
		}
		pair, e := tls.X509KeyPair(cert.CertPEM, cert.KeyPEM)
		if e != nil {
			return nil, n, e
		}
		g.tls = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	}
	slot, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return nil, n, e
	}
	defer slot.Close()
	g.internal = slot.Addr().(*net.TCPAddr).Port
	if g.internal == n.ServerPort {
		return nil, n, errors.New("CDN local port collision")
	}
	inner := *n
	inner.ListenIP = "127.0.0.1"
	inner.ServerPort = g.internal
	inner.TLS = 0
	inner.OriginTLS = g.tls != nil
	inner.AutoTLS = false
	return g, &inner, nil
}

func (g *Gate) Start(n *model.NodeSpec, site *realitysite.Site) error {
	port := n.ServerPort
	if g.dual != nil {
		port = g.dual.OriginPort
	}
	l, err := net.Listen("tcp", net.JoinHostPort(n.ListenIP, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	g.listener = l
	ctx, cancel := context.WithCancel(context.Background())
	g.cancel = cancel
	if g.policy.Mode == "cloudflare" {
		g.wg.Go(func() {
			ticker := time.NewTicker(time.Minute)
			defer ticker.Stop()
			for {
				if e := cloudflare.refresh(ctx, "https://api.cloudflare.com/client/v4/ips"); e != nil && ctx.Err() == nil {
					nlog.Core().Warn("Cloudflare IP refresh failed", "error", e)
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		})
	}
	if g.dual != nil {
		g.serveDual(ctx, n.NetworkSettings["path"].(string), site)
		return nil
	}
	g.wg.Go(func() {
		for {
			c, e := l.Accept()
			if e != nil {
				if ctx.Err() != nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
			g.wg.Go(func() { g.forward(ctx, c) })
		}
	})
	return nil
}
func (g *Gate) Close() {
	if g == nil || g.cancel == nil {
		return
	}
	g.cancel()
	if g.server != nil {
		g.server.Close()
	}
	g.listener.Close()
	g.wg.Wait()
}

func (g *Gate) forward(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	deadline := time.Now().Add(10 * time.Second)
	raw.SetDeadline(deadline)
	c := raw
	if g.tls != nil {
		c = tls.Server(raw, g.tls)
	}
	// Preserve the bytes read ahead after the upgrade (including early data).
	limit := &io.LimitedReader{R: c, N: 65536}
	buf := bufio.NewReader(limit)
	r, e := http.ReadRequest(buf)
	if e != nil || r.Method != "GET" || r.Proto != "HTTP/1.1" || r.URL.IsAbs() || r.Host == "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
		!strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || !httpguts.HeaderValuesContainsToken(r.Header.Values("Connection"), "upgrade") {
		return
	}
	// Accept may run before the relay's Dial returns. The relay registers
	// its mapping before writing any bytes, so resolve only after ReadRequest.
	remote := raw.RemoteAddr().(*net.TCPAddr).AddrPort()
	port := raw.LocalAddr().(*net.TCPAddr).Port
	origin := relay.Lookup(port, remote.Addr().Unmap().String(), remote.Port())
	peer, err := netip.ParseAddr(origin.Source(remote.Addr().String()))
	if err != nil {
		return
	}
	ip := g.policy.Source(peer, r.Header)
	// Both transports may independently trust XFF. Never let them see it.
	for _, k := range []string{"X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "Forwarded", "Proxy-Connection"} {
		r.Header.Del(k)
	}
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	d := net.Dialer{Deadline: deadline}
	back, e := d.DialContext(ctx, "tcp4", fmt.Sprintf("127.0.0.1:%d", g.internal))
	if e != nil {
		return
	}
	defer back.Close()
	stopBack := context.AfterFunc(ctx, func() { back.Close() })
	defer stopBack()
	release, ok := relay.BindUpgrade(g.internal, uint16(back.LocalAddr().(*net.TCPAddr).Port), origin, ip.String())
	if !ok {
		return
	}
	defer release()
	back.SetDeadline(deadline)
	if e = r.Write(back); e != nil || !upgradeAccepted(c, back, r) {
		return
	}
	raw.SetDeadline(time.Time{})
	back.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() { defer close(done); io.Copy(c, back); raw.Close() }()
	if buf.Buffered() > 0 {
		_, e = io.CopyN(back, buf, int64(buf.Buffered()))
	}
	if e == nil {
		io.Copy(back, c)
	}
	back.Close()
	raw.Close()
	<-done
}

// Never pass pipelined bytes to an HTTP listener before the kernel accepts
// the upgrade: a rejected path must not allow an unchecked second request.
func upgradeAccepted(client io.Writer, backend io.Reader, r *http.Request) bool {
	var raw bytes.Buffer
	reader := bufio.NewReader(io.TeeReader(io.LimitReader(backend, 65536), &raw))
	resp, e := http.ReadResponse(reader, r)
	if e != nil || resp.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		return false
	}
	_, e = raw.WriteTo(client)
	return e == nil
}
