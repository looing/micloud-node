package relay

import (
	"context"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
)

// The authenticated control socket supplies fresh directional keys and a
// bounded lifetime. No UDP payload ever travels over the control stream.
const udpControl byte = 2
const packetOverhead = 16 + 8 + tagSize

var errPacketSize = errors.New("relay datagram exceeds path budget")

type packetLink interface {
	Context() context.Context
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
	CloseWithError(quic.ApplicationErrorCode, string) error
}

type replayWindow struct {
	top  uint64
	bits [16]uint64
}

func (w *replayWindow) accept(n uint64) bool {
	if n == 0 || n <= w.top && w.top-n >= 960 {
		return false
	}
	if n > w.top {
		if n-w.top >= 1024 {
			clear(w.bits[:])
		} else {
			for i := w.top/64 + 1; i <= n/64; i++ {
				w.bits[i%16] = 0
			}
		}
		w.top = n
	}
	slot, bit := (n/64)%16, uint64(1)<<(n%64)
	if w.bits[slot]&bit != 0 {
		return false
	}
	w.bits[slot] |= bit
	return true
}

type plainLink struct {
	rt       *route
	ctrl     *authConn
	sock     *net.UDPConn
	ctx      context.Context
	cancel   context.CancelFunc
	id       [16]byte
	tx, rx   signer
	replay   replayWindow
	peer     netip.AddrPort
	mu       sync.Mutex
	incoming chan []byte
}

func (rt *route) link(ctrl *authConn, sock *net.UDPConn, server bool) *plainLink {
	ctx, cancel := context.WithCancel(rt.ctx)
	tx, rx := derive(ctrl.session, "udp-up", nil), derive(ctrl.session, "udp-down", nil)
	if server {
		tx, rx = rx, tx
	}
	l := &plainLink{rt: rt, ctrl: ctrl, sock: sock, ctx: ctx, cancel: cancel, tx: newSigner(tx), rx: newSigner(rx)}
	copy(l.id[:], derive(ctrl.session, "udp-id", nil))
	if server {
		l.incoming = make(chan []byte, 256)
	}
	context.AfterFunc(ctx, func() {
		ctrl.Close()
		if !server {
			sock.Close()
		}
	})
	return l
}
func (l *plainLink) Context() context.Context                               { return l.ctx }
func (l *plainLink) CloseWithError(quic.ApplicationErrorCode, string) error { l.cancel(); return nil }

func (l *plainLink) heartbeat() {
	defer l.cancel()
	var b [1]byte
	for l.ctx.Err() == nil {
		l.ctrl.SetDeadline(time.Now().Add(40 * time.Second))
		if _, err := l.ctrl.Write(b[:]); err != nil {
			return
		}
		if _, err := l.ctrl.Read(b[:]); err != nil {
			return
		}
		select {
		case <-l.ctx.Done():
			return
		case <-time.After(12 * time.Second):
		}
	}
}
func (rt *route) acceptPlainLink(ctrl *authConn) {
	l := rt.link(ctrl, rt.udp, true)
	defer l.cancel()
	rt.links.Store(l.id, l)
	defer rt.links.Delete(l.id)
	if _, err := ctrl.Write([]byte{udpControl}); err != nil {
		return
	}
	rt.wg.Go(l.heartbeat)
	rt.landingUDP(l)
}

func (rt *route) dialPlainLink() (packetLink, error) {
	c, err := rt.dial(udpControl, netip.IPv6Unspecified())
	if err != nil {
		return nil, err
	}
	var ack [1]byte
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	if _, e := c.Read(ack[:]); e != nil || ack[0] != udpControl {
		c.Close()
		return nil, errAuth
	}
	c.SetDeadline(time.Time{})
	peer := c.RemoteAddr().(*net.TCPAddr)
	sock, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: peer.IP, Port: peer.Port, Zone: peer.Zone})
	if err != nil {
		c.Close()
		return nil, err
	}
	l := rt.link(c.(*authConn), sock, false)
	rt.wg.Go(l.heartbeat)
	return l, nil
}

var wireBuffers = sync.Pool{New: func() any { return new([1600]byte) }}

func (l *plainLink) SendDatagram(data []byte) error {
	if len(data) > udpHeader+udpPiece {
		return errPacketSize
	}
	b := wireBuffers.Get().(*[1600]byte)
	defer wireBuffers.Put(b)
	l.mu.Lock()
	defer l.mu.Unlock()
	copy(b[:16], l.id[:])
	binary.BigEndian.PutUint64(b[16:24], l.tx.seq+1)
	end := 24 + copy(b[24:], data)
	copy(b[end:], l.tx.tag(b[:end]))
	var err error
	if l.incoming == nil {
		_, err = l.sock.Write(b[:end+tagSize])
	} else {
		_, err = l.sock.WriteToUDPAddrPort(b[:end+tagSize], l.peer)
	}
	return err
}

// One receiver per direction. Verify before changing the replay window,
// NAT return address or the client-session table.
func (l *plainLink) verify(b []byte) bool {
	if len(b) < packetOverhead+udpHeader || len(b) > packetOverhead+udpHeader+udpPiece || [16]byte(b[:16]) != l.id {
		return false
	}
	seq := binary.BigEndian.Uint64(b[16:24])
	l.rx.seq = seq - 1
	end := len(b) - tagSize
	return hmac.Equal(l.rx.tag(b[:end]), b[end:]) && l.replay.accept(seq)
}

func (rt *route) readPlain() {
	var b [1600]byte
	for {
		n, peer, err := rt.udp.ReadFromUDPAddrPort(b[:])
		if err != nil {
			if rt.ctx.Err() == nil {
				rt.cancel()
			}
			return
		}
		if n < packetOverhead+udpHeader {
			continue
		}
		v, ok := rt.links.Load([16]byte(b[:16]))
		if !ok {
			continue
		}
		l := v.(*plainLink)
		if !l.verify(b[:n]) {
			rt.stats.dropped.Add(1)
			continue
		}
		l.mu.Lock()
		l.peer = peer
		l.mu.Unlock()
		select {
		case l.incoming <- append([]byte(nil), b[24:n-tagSize]...):
		default:
			rt.stats.dropped.Add(1)
		}
	}
}

func (l *plainLink) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	if l.incoming != nil {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-l.ctx.Done():
			return nil, l.ctx.Err()
		case p := <-l.incoming:
			return p, nil
		}
	}
	var b [1600]byte
	for {
		n, err := l.sock.Read(b[:])
		if err != nil {
			return nil, err
		}
		if l.verify(b[:n]) {
			return append([]byte(nil), b[24:n-tagSize]...), nil
		}
		l.rt.stats.dropped.Add(1)
	}
}
