// Package shadowquic bridges Mihomo's authenticated ShadowQUIC streams to
// the node's existing sing-box routing, traffic and device accounting.
package shadowquic

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/metacubex/jls-quic-go"
	tls "github.com/metacubex/jls-tls"
	mi "github.com/metacubex/mihomo/adapter/inbound"
	C "github.com/metacubex/mihomo/constant"
	sq "github.com/metacubex/mihomo/transport/shadowquic"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	boxtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/udpnat"
)

const protocol = "shadowquic"

type Options struct {
	option.ListenOptions
	ServerName string   `json:"server_name"`
	Upstream   string   `json:"upstream"`
	Users      []string `json:"users"`
}

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[Options](registry, protocol, NewInbound)
}

type credentials struct {
	config *tls.Config
	ids    map[string]string
}
type Inbound struct {
	inbound.Adapter
	ctx       context.Context
	router    adapter.ConnectionRouterEx
	listener  *listener.Listener
	opts      Options
	logger    log.ContextLogger
	base      *tls.Config
	users     atomic.Pointer[credentials]
	server    *sq.Server
	socket    net.PacketConn
	nat       *udpnat.Service[net.Addr]
	closeOnce sync.Once
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, o Options) (adapter.Inbound, error) {
	host, port, err := net.SplitHostPort(o.Upstream)
	p, e := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || e != nil || p == 0 || o.ServerName == "" || strings.ContainsAny(o.ServerName, ": /") {
		return nil, errors.New("invalid ShadowQUIC upstream or SNI")
	}
	key, cert, err := boxtls.GenerateCertificate(nil, nil, time.Now, o.ServerName, time.Now().AddDate(1, 0, 0))
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	h := &Inbound{Adapter: inbound.NewAdapter(protocol, tag), ctx: ctx, router: router, logger: logger, opts: o,
		base: &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}, Certificates: []tls.Certificate{pair}, SessionTicketsDisabled: true}}
	if err = h.UpdateUsers(o.Users); err != nil {
		return nil, err
	}
	h.opts.Users = nil
	h.listener = listener.New(listener.Options{Context: ctx, Logger: logger, Network: []string{N.NetworkUDP}, Listen: o.ListenOptions})
	h.nat = udpnat.NewEx[net.Addr](120, h)
	return h, nil
}

// Publish an immutable JLS config for new handshakes. Authorize each new
// stream/packet against the current snapshot, including on older QUIC sessions.
func (h *Inbound) UpdateUsers(ids []string) error {
	users := make([]tls.JLSUser, 0, len(ids))
	next := &credentials{config: h.base.Clone(), ids: make(map[string]string, len(ids))}
	for _, id := range ids {
		if id == "" {
			return errors.New("empty ShadowQUIC credential")
		}
		digest := sha256.Sum256([]byte(id))
		name := fmt.Sprintf("sq-%x", digest[:12])
		next.ids[name] = id
		users = append(users, tls.JLSUser{Username: name, Password: id})
	}
	next.config.JLSConfig = &tls.JLSConfig{Enable: true, ServerName: h.opts.ServerName, Users: users}
	h.users.Store(next)
	return nil
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	pc, err := h.listener.ListenUDP()
	if err != nil {
		return err
	}
	tlsCfg := h.users.Load().config.Clone()
	tlsCfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return h.users.Load().config, nil }
	qc := &quic.Config{
		Versions: sq.DefaultQUICVersions(), EnableDatagrams: true, MaxDatagramFrameSize: 1400, MaxIdleTimeout: 30 * time.Second,
		MaxIncomingStreams: 1024, MaxIncomingUniStreams: 1024, Allow0RTT: false,
		JLSConfig: &quic.JLSConfig{UpstreamAddr: h.opts.Upstream, PacketDialer: dialUpstream},
	}
	server, err := sq.NewServer(&sq.ServerOption{TLSConfig: tlsCfg, QUICConfig: qc, HandleTcpFn: h.tcp, HandleUdpFn: h.udp, CongestionController: "cubic", CWND: 32}, pc)
	if err != nil {
		pc.Close()
		return err
	}
	h.server = server
	h.socket = pc
	scope.Add(h.Close)
	go func() {
		if err := server.Serve(); err != nil && h.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			h.logger.Debug("ShadowQUIC stopped: ", err)
		}
	}()
	return nil
}

func dialUpstream(ctx context.Context, _, address string) (net.PacketConn, net.Addr, error) {
	host, port, e := net.SplitHostPort(address)
	if e != nil {
		return nil, nil, e
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return nil, nil, errors.New("invalid upstream port")
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, nil, err
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() {
			continue
		}
		network := "udp4"
		if ip.Is6() {
			network = "udp6"
		}
		var lc net.ListenConfig
		pc, err := lc.ListenPacket(ctx, network, ":0")
		if err == nil {
			return pc, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(p))), nil
		}
	}
	return nil, nil, errors.New("no usable public ShadowQUIC upstream")
}

func (h *Inbound) Close() error {
	h.closeOnce.Do(func() {
		if h.server != nil {
			h.server.Close()
		}
		if h.socket != nil {
			h.socket.Close()
		}
	})
	return nil
}

func (h *Inbound) identity(a []mi.Addition) string {
	var m C.Metadata
	mi.ApplyAdditions(&m, a...)
	return h.users.Load().ids[m.InUser]
}

func (h *Inbound) metadata(user string, src, dst M.Socksaddr) adapter.InboundContext {
	return adapter.InboundContext{Inbound: h.Tag(), InboundType: protocol, User: user, Source: src, Destination: dst}
}

func (h *Inbound) tcp(c net.Conn, addr socks5.Addr, a ...mi.Addition) error {
	id := h.identity(a)
	if id == "" {
		return errors.New("unauthorized ShadowQUIC stream")
	}
	m := h.metadata(id, M.SocksaddrFromNet(c.RemoteAddr()), M.ParseSocksaddr(addr.String()))
	h.router.RouteConnectionEx(log.ContextWithNewID(h.ctx), c, m, nil)
	return nil
}

func (h *Inbound) udp(addr socks5.Addr, p C.UDPPacket, a ...mi.Addition) error {
	defer p.Drop()
	id := h.identity(a)
	if id == "" {
		return errors.New("unauthorized ShadowQUIC packet")
	}
	// The synthetic address is unique per UDP association. Use its underlying
	// address only for device tracking, not as a shared NAT key.
	src := p.LocalAddr()
	if r, ok := src.(interface{ RawAddr() net.Addr }); ok {
		src = r.RawAddr()
	}
	data := buf.As(append([]byte(nil), p.Data()...))
	h.nat.NewPacketEx(auth.ContextWithUser(h.ctx, id), p.LocalAddr(), data, M.SocksaddrFromNet(src), M.ParseSocksaddr(addr.String()), func(N.PacketConn) N.PacketWriter { return packetWriter{p} })
	return nil
}

func (h *Inbound) NewPacketConnectionEx(ctx context.Context, c N.PacketConn, src, dst M.Socksaddr, onClose N.CloseHandlerFunc) {
	id, _ := auth.UserFromContext[string](ctx)
	h.router.RoutePacketConnectionEx(log.ContextWithNewID(ctx), c, h.metadata(id, src, dst), onClose)
}

type packetWriter struct{ packet C.UDPPacket }

func (w packetWriter) WritePacket(b *buf.Buffer, dst M.Socksaddr) error {
	defer b.Release()
	_, err := w.packet.WriteBack(b.Bytes(), dst)
	return err
}
