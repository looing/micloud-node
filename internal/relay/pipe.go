package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/looing/micloud-node/internal/nlog"
)

const (
	probe byte = iota
	stream
	handshakeTimeout = 10 * time.Second
	udpTimeout       = 90 * time.Second
	maxPacket        = 65535
)

// Each tunnel is bound to a single fixed route. The peer cannot provide a
// destination. The authenticated header contains only a kind and source IP.
func (rt *route) dial(kind byte, source netip.Addr) (net.Conn, error) {
	select {
	case rt.handshakes <- struct{}{}:
		defer func() { <-rt.handshakes }()
	default:
		return nil, errors.New("relay busy")
	}
	ctx, cancel := context.WithTimeout(rt.ctx, handshakeTimeout)
	defer cancel()
	var c net.Conn
	var err error
	if rt.rule.Plain {
		raw, e := (&net.Dialer{}).DialContext(ctx, "tcp", rt.rule.Destination)
		if e != nil {
			return nil, e
		}
		raw.SetDeadline(time.Now().Add(handshakeTimeout))
		stop := context.AfterFunc(ctx, func() { raw.Close() })
		c, err = authenticate(raw, rt.authKey, false)
		stop()
		if err != nil {
			raw.Close()
		}
	} else {
		d := tls.Dialer{Config: rt.tls}
		c, err = d.DialContext(ctx, "tcp", rt.rule.Destination)
	}
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	var h [17]byte
	h[0] = kind
	ip := source.As16()
	copy(h[1:], ip[:])
	if _, err = c.Write(h[:]); err != nil {
		c.Close()
		return nil, err
	}
	if kind != probe {
		c.SetDeadline(time.Time{})
	}
	return c, nil
}

func (rt *route) probe() {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		c, err := rt.dial(probe, netip.IPv6Unspecified())
		if err == nil {
			var ack [1]byte
			_, err = io.ReadFull(c, ack[:])
			c.Close()
		}
		if err != nil && rt.ctx.Err() == nil {
			nlog.Core().Warn("relay probe failed", "id", rt.rule.ID, "error", err)
		}
		select {
		case <-rt.ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (rt *route) accept() {
	for {
		raw, err := rt.tcp.Accept()
		if err != nil {
			if rt.ctx.Err() != nil {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			rt.cancel()
			return
		}
		select {
		case rt.active <- struct{}{}:
		default:
			rt.stats.failed.Add(1)
			raw.Close()
			continue
		}
		rt.wg.Go(func() {
			defer func() { <-rt.active }()
			defer raw.Close()
			unhook := context.AfterFunc(rt.ctx, func() { raw.Close() })
			defer unhook()
			if rt.rule.Role == "landing" {
				rt.land(raw)
				return
			}
			source := raw.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
			tunnel, err := rt.streamConn(source)
			if err != nil {
				return
			}
			defer tunnel.Close()
			bridge(raw, tunnel, nil)
		})
	}
}

func (rt *route) land(raw net.Conn) {
	started := time.Now()
	raw.SetDeadline(time.Now().Add(handshakeTimeout))
	select {
	case rt.handshakes <- struct{}{}:
	default:
		rt.stats.failed.Add(1)
		return
	}
	var h [17]byte
	var tunnel net.Conn
	var err error
	if rt.rule.Plain {
		tunnel, err = authenticate(raw, rt.authKey, true)
	} else {
		tunnel = tls.Server(raw, rt.tls)
	}
	if err == nil {
		_, err = io.ReadFull(tunnel, h[:])
	}
	<-rt.handshakes
	rt.stats.handshake(started, err == nil)
	if err != nil {
		return
	}
	rt.lastPeer.Store(time.Now().Unix())
	if h[0] == probe {
		tunnel.Write([]byte{1})
		return
	}
	if h[0] == udpControl && rt.rule.Plain {
		rt.acceptPlainLink(tunnel.(*authConn))
		return
	}
	if h[0] == reserve && rt.rule.Pool > 0 {
		if !rt.activate(tunnel, h[1:]) {
			return
		}
		h[0] = stream
	}
	if h[0] != stream {
		return
	}
	ip := netip.AddrFrom16([16]byte(h[1:])).Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
		return
	}
	tunnel.SetDeadline(time.Time{})
	local, flow, err := rt.meter.connect(rt.ctx, "tcp4", rt.rule.Destination, ip)
	if err != nil {
		rt.stats.failed.Add(1)
		return
	}
	defer local.Close()
	unhook := context.AfterFunc(rt.ctx, func() { local.Close() })
	defer unhook()
	defer flow.finish()
	rt.stats.tcp.Add(1)
	defer rt.stats.tcp.Add(-1)
	bridge(tunnel, local, flow)
}

// Preserve TCP half-close (notably request-then-EOF clients). The caller
// owns the sockets and cancellation closes the accepted side.
func bridge(a, b net.Conn, f *flow) {
	var up, down *atomic.Int64
	if f != nil {
		up = &f.up
		down = &f.down
	}
	done := make(chan struct{}, 2)
	copySide := func(dst, src net.Conn, total *atomic.Int64) {
		storage := streamBuffers.Get().(*[blockSize]byte)
		defer streamBuffers.Put(storage)
		buf := storage[:]
		for {
			n, err := src.Read(buf)
			if n > 0 {
				k, e := dst.Write(buf[:n])
				if total != nil {
					total.Add(int64(k))
				}
				if e != nil || n != k {
					break
				}
			}
			if err != nil {
				if err == io.EOF {
					if w, ok := dst.(interface{ CloseWrite() error }); ok {
						w.CloseWrite()
					}
					done <- struct{}{}
					return
				}
				break
			}
		}
		a.Close()
		b.Close()
		done <- struct{}{}
	}
	go copySide(b, a, up)
	go copySide(a, b, down)
	<-done
	// Bound the time left waiting for a peer that never half-closes.
	a.SetDeadline(time.Now().Add(30 * time.Second))
	b.SetDeadline(time.Now().Add(30 * time.Second))
	<-done
}
