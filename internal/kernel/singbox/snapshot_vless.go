package singbox

import (
	"context"
	"net"
	"slices"
	"sync/atomic"

	"github.com/looing/micloud-node/internal/kernel/singbox/mieru"
	"github.com/looing/micloud-node/internal/kernel/singbox/shadowquic"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/transport/v2ray"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func nodeContext(ctx context.Context) context.Context {
	registry := include.InboundRegistry()
	inbound.Register(registry, C.TypeVLESS, newSnapshotVLESS)
	mieru.RegisterInbound(registry)
	shadowquic.RegisterInbound(registry)
	out := include.OutboundRegistry()
	mieru.RegisterOutbound(out)
	return box.Context(ctx, managedRegistry{registry}, out, include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())
}

// The pinned VLESS updater changes both the authentication maps and an indexed
// user slice while handshakes read them. Publish a complete native handler
// instead. Only the outer inbound owns the listener, TLS and transport.
type snapshotVLESS struct {
	inbound.Adapter
	listener  *listener.Listener
	tls       tls.ServerConfig
	transport adapter.V2RayServerTransport
	logger    log.ContextLogger
	build     func([]option.VLESSUser) (adapter.Inbound, error)
	active    atomic.Pointer[vless.Inbound]
}

func newSnapshotVLESS(ctx context.Context, r adapter.Router, l log.ContextLogger, tag string, o option.VLESSInboundOptions) (adapter.Inbound, error) {
	h := &snapshotVLESS{Adapter: inbound.NewAdapter(C.TypeVLESS, tag), logger: l}
	base := o
	base.TLS, base.Transport, base.Users = nil, nil, nil
	h.build = func(users []option.VLESSUser) (adapter.Inbound, error) {
		opts := base
		opts.Users = slices.Clone(users)
		return vless.NewInbound(ctx, r, l, tag, opts)
	}
	if err := h.UpdateUsers(o.Users); err != nil {
		return nil, err
	}
	h.listener = listener.New(listener.Options{Context: ctx, Logger: l, Network: []string{N.NetworkTCP}, Listen: o.ListenOptions, ConnectionHandler: h})
	if o.TLS != nil {
		compatible := common.PtrValueOrDefault(o.Transport).Type == "" && !common.PtrValueOrDefault(o.Multiplex).Enabled
		for _, u := range o.Users {
			compatible = compatible && u.Flow == ""
		}
		cfg, err := tls.NewServerWithOptions(tls.ServerOptions{Context: ctx, Logger: l, Options: *o.TLS, KTLSCompatible: compatible})
		if err != nil {
			return nil, err
		}
		h.tls = cfg
	}
	if o.Transport != nil {
		tr, err := v2ray.NewServerTransport(ctx, l, *o.Transport, h.tls, transportHandler{h})
		if err != nil {
			h.Close()
			return nil, err
		}
		h.transport = tr
	}
	return h, nil
}

func (h *snapshotVLESS) UpdateUsers(users []option.VLESSUser) error {
	next, err := h.build(users)
	if err != nil {
		return err
	}
	// These handlers are never started and own no sockets or TLS resources.
	handler, ok := next.(*vless.Inbound)
	if !ok {
		return E.New("unexpected VLESS handler type")
	}
	h.active.Store(handler)
	return nil
}

func (h *snapshotVLESS) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	scope.Add(h.Close)
	if h.tls != nil {
		if err := h.tls.Start(); err != nil {
			return err
		}
	}
	if h.transport == nil {
		return h.listener.Start()
	}
	for _, network := range h.transport.Network() {
		switch network {
		case N.NetworkTCP:
			sock, err := h.listener.ListenTCP()
			if err != nil {
				return err
			}
			go func() { h.serveError(h.transport.Serve(sock)) }()
		case N.NetworkUDP:
			sock, err := h.listener.ListenUDP()
			if err != nil {
				h.Close()
				return err
			}
			go func() { h.serveError(h.transport.ServePacket(sock)) }()
		}
	}
	return nil
}

func (h *snapshotVLESS) serveError(err error) {
	if err != nil && !E.IsClosed(err) {
		h.logger.Error("VLESS transport: ", err)
	}
}

func (h *snapshotVLESS) Close() error { return common.Close(h.listener, h.transport, h.tls) }

func (h *snapshotVLESS) NewConnection(ctx context.Context, c net.Conn, m adapter.InboundContext, closeFn N.CloseHandlerFunc) {
	if h.transport == nil && h.tls != nil {
		secure, err := tls.ServerHandshake(ctx, c, h.tls)
		if err != nil {
			N.CloseOnHandshakeFailure(c, closeFn, err)
			return
		}
		c = secure
	}
	h.active.Load().NewConnection(ctx, c, m, closeFn)
}

type transportHandler struct{ in *snapshotVLESS }

func (h transportHandler) NewConnectionEx(ctx context.Context, c net.Conn, src, dst metadata.Socksaddr, done N.CloseHandlerFunc) {
	m := adapter.InboundContext{Source: src, Destination: dst, InboundDetour: h.in.listener.ListenOptions().Detour}
	h.in.NewConnection(ctx, c, m, done)
}
