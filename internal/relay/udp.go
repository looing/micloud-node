package relay

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/looing/micloud-node/internal/nlog"
	"github.com/sagernet/quic-go"
)

// Both transports carry UDP as unreliable datagrams without stream fallback.
// The source tuple identifies a client, never a user-selected destination.
const (
	udpHeader = 24 // IP (16), port (2), packet id (4), part index and count
	udpPiece  = 1100
	maxParts  = (maxPacket + udpPiece - 1) / udpPiece
)

func udpConfig() *quic.Config {
	return &quic.Config{EnableDatagrams: true, MaxIncomingStreams: -1, MaxIncomingUniStreams: -1,
		MaxIdleTimeout: 40 * time.Second, KeepAlivePeriod: 12 * time.Second, HandshakeIdleTimeout: handshakeTimeout}
}

func (rt *route) startUDP(cfg *tls.Config, addr string) error {
	var err error
	if rt.rule.Role == "landing" && rt.rule.Plain {
		rt.udp, err = net.ListenUDP("udp", &net.UDPAddr{Port: rt.rule.Listen})
		if err != nil {
			return err
		}
		rt.wg.Go(rt.readPlain)
	} else if rt.rule.Role == "landing" {
		rt.listener, err = quic.ListenAddr(addr, cfg, udpConfig())
		if err != nil {
			return err
		}
		rt.wg.Go(rt.acceptUDP)
	} else {
		rt.udp, err = net.ListenUDP("udp", &net.UDPAddr{Port: rt.rule.Listen})
		if err != nil {
			return err
		}
		rt.wg.Go(rt.entryUDP)
	}
	return nil
}

var udpBuffers = sync.Pool{New: func() any { return new([maxPacket]byte) }}

var fragmentBuffers = sync.Pool{New: func() any { return new(fragments) }}

func (f *fragments) release() {
	*f = fragments{}
	fragmentBuffers.Put(f)
}

type fragments struct {
	started  time.Time
	source   netip.AddrPort
	parts    [maxParts][]byte
	count    int
	received int
	size     int
}
type reassembly map[uint32]*fragments

func (r reassembly) decode(b []byte, now time.Time) (netip.AddrPort, []byte, bool) {
	var none netip.AddrPort
	if len(b) < udpHeader {
		return none, nil, false
	}
	ip := netip.AddrFrom16([16]byte(b[:16])).Unmap()
	source := netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[16:]))
	if source.Port() == 0 || ip.IsUnspecified() || ip.IsMulticast() {
		return none, nil, false
	}
	key := binary.BigEndian.Uint32(b[18:])
	index, count := int(b[22]), int(b[23])
	part := b[udpHeader:]
	if index >= count || count > maxParts {
		return none, nil, false
	}
	if count == 1 {
		return source, part, true
	}
	if len(part) == 0 || len(part) > udpPiece || index < count-1 && len(part) != udpPiece {
		return none, nil, false
	}
	f := r[key]
	if f == nil {
		if len(r) >= 128 {
			for k, old := range r {
				if now.Sub(old.started) > 2*time.Second {
					delete(r, k)
					old.release()
				}
			}
			if len(r) >= 128 {
				return none, nil, false
			}
		}
		f = fragmentBuffers.Get().(*fragments)
		f.started = now
		f.source = source
		f.count = count
		r[key] = f
	}
	if f.source != source || f.count != count || f.parts[index] != nil {
		return none, nil, false
	}
	if now.Sub(f.started) > 2*time.Second || f.size+len(part) > maxPacket {
		delete(r, key)
		f.release()
		return none, nil, false
	}
	f.parts[index] = part
	f.size += len(part)
	f.received++
	if f.received != count {
		return none, nil, false
	}
	delete(r, key)
	storage := udpBuffers.Get().(*[maxPacket]byte)
	out := storage[:0]
	for _, chunk := range f.parts[:count] {
		out = append(out, chunk...)
	}
	f.release()
	return source, out, true
}

type datagrams struct {
	conn    packetLink
	seq     atomic.Uint32
	budget  atomic.Int64
	retryAt atomic.Int64
}

func (d *datagrams) send(source netip.AddrPort, data []byte) error {
	if len(data) > maxPacket {
		return errors.New("invalid datagram length")
	}
	storage := wireBuffers.Get().(*[1600]byte)
	defer wireBuffers.Put(storage)
	buf := storage[:udpHeader+min(1500, len(data))]
	buf[22] = 0
	ip := source.Addr().As16()
	copy(buf, ip[:])
	binary.BigEndian.PutUint16(buf[16:], source.Port())
	binary.BigEndian.PutUint32(buf[18:], d.seq.Add(1))
	// Remember a QUIC path's actual limit briefly. Never shrink the
	// on-wire fragment size, which older peers also use for reassembly.
	limit := 1500
	if _, plain := d.conn.(*plainLink); plain {
		limit = udpPiece
	} else if budget := d.budget.Load(); budget > 0 && len(data) > int(budget) && time.Now().Unix() < d.retryAt.Load() {
		limit = int(budget)
	}
	if len(data) <= limit {
		buf[23] = 1
		copy(buf[udpHeader:], data)
		err := d.conn.SendDatagram(buf)
		var large *quic.DatagramTooLargeError
		if err == nil || (!errors.Is(err, errPacketSize) && !errors.As(err, &large)) || len(data) <= udpPiece {
			return err
		}
		if large != nil {
			d.budget.Store(max(int64(udpPiece), int64(large.MaxDatagramPayloadSize)-udpHeader))
			d.retryAt.Store(time.Now().Unix() + 10)
		}
	}
	buf[23] = byte((len(data) + udpPiece - 1) / udpPiece)
	for i := 0; len(data) > 0; i++ {
		n := min(len(data), udpPiece)
		buf[22] = byte(i)
		copy(buf[udpHeader:], data[:n])
		if err := d.conn.SendDatagram(buf[:udpHeader+n]); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}
func (d *datagrams) receive(ctx context.Context, handle func(netip.AddrPort, []byte)) {
	partial := make(reassembly)
	defer func() {
		for _, f := range partial {
			f.release()
		}
	}()
	for {
		b, err := d.conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if addr, data, ok := partial.decode(b, time.Now()); ok {
			handle(addr, data)
			if b[23] > 1 {
				udpBuffers.Put((*[maxPacket]byte)(data[:maxPacket]))
			}
		}
	}
}

func (rt *route) runLane(lane <-chan udpJob) {
	for rt.ctx.Err() == nil {
		var conn packetLink
		var err error
		if rt.rule.Plain {
			conn, err = rt.dialPlainLink()
		} else {
			ctx, cancel := context.WithTimeout(rt.ctx, handshakeTimeout)
			q, e := quic.DialAddr(ctx, rt.rule.Destination, rt.tls, udpConfig())
			cancel()
			err = e
			if e == nil {
				if q.ConnectionState().SupportsDatagrams.Remote {
					conn = q
				} else {
					q.CloseWithError(0, "")
					err = errors.New("peer does not support QUIC datagrams")
				}
			}
		}
		if err == nil {
			rt.forwardUDP(conn, lane)
			conn.CloseWithError(0, "")
		}
		if rt.ctx.Err() != nil {
			return
		}
		nlog.Core().Warn("UDP relay reconnecting", "id", rt.rule.ID, "error", err)
		select {
		case <-rt.ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (rt *route) forwardUDP(c packetLink, lane <-chan udpJob) {
	detach := context.AfterFunc(rt.ctx, func() { c.CloseWithError(0, "") })
	defer detach()
	d := &datagrams{conn: c}
	// Only ever send replies to a client that sent a packet on this route.
	var mu sync.Mutex
	allowed := make(map[netip.AddrPort]time.Time)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c.CloseWithError(0, "")
		d.receive(rt.ctx, func(a netip.AddrPort, b []byte) {
			mu.Lock()
			last, ok := allowed[a]
			if ok && time.Since(last) < udpTimeout {
				allowed[a] = time.Now()
			} else {
				ok = false
			}
			mu.Unlock()
			if ok {
				_, _ = rt.udp.WriteToUDPAddrPort(b, a)
			}
		})
	}()
	defer func() { c.CloseWithError(0, ""); <-done }()
	expires := time.Now().Add(15 * time.Second)
	rt.sendLane(c, lane, func(src netip.AddrPort, data []byte) error {
		now := time.Now()
		mu.Lock()
		if now.After(expires) {
			for a, t := range allowed {
				if now.Sub(t) >= udpTimeout {
					delete(allowed, a)
				}
			}
			expires = now.Add(15 * time.Second)
		}
		if _, known := allowed[src]; !known && len(allowed) >= cap(rt.active) {
			mu.Unlock()
			rt.stats.dropped.Add(1)
			return nil
		}
		allowed[src] = now
		mu.Unlock()
		err := d.send(src, data)
		if err != nil {
			rt.stats.dropped.Add(1)
		}
		return err
	})
}

func (rt *route) acceptUDP() {
	for {
		c, err := rt.listener.Accept(rt.ctx)
		if err != nil {
			rt.cancel()
			return
		}
		if !c.ConnectionState().SupportsDatagrams.Remote {
			c.CloseWithError(1, "datagrams required")
			continue
		}
		rt.wg.Go(func() { rt.landingUDP(c) })
	}
}
func (rt *route) landingUDP(c packetLink) {
	ctx, cancel := context.WithCancel(c.Context())
	detach := context.AfterFunc(rt.ctx, cancel)
	var writers sync.WaitGroup
	defer func() { detach(); cancel(); c.CloseWithError(0, ""); writers.Wait() }()
	d := &datagrams{conn: c}
	var mu sync.Mutex
	type association struct {
		conn net.Conn
		flow *flow
	}
	sessions := make(map[netip.AddrPort]*association)
	d.receive(ctx, func(a netip.AddrPort, b []byte) {
		rt.lastPeer.Store(time.Now().Unix())
		mu.Lock()
		local := sessions[a]
		if local == nil {
			select {
			case rt.active <- struct{}{}:
			default:
				rt.stats.dropped.Add(1)
				mu.Unlock()
				return
			}
			conn, f, err := rt.meter.connect(ctx, "udp4", rt.rule.Destination, a.Addr())
			if err != nil {
				<-rt.active
				mu.Unlock()
				return
			}
			rt.stats.udp.Add(1)
			local = &association{conn, f}
			sessions[a] = local
			conn.SetDeadline(time.Now().Add(udpTimeout))
			writers.Go(func() {
				unhook := context.AfterFunc(ctx, func() { conn.Close() })
				defer func() {
					unhook()
					mu.Lock()
					delete(sessions, a)
					rt.stats.udp.Add(-1)
					mu.Unlock()
					f.finish()
					conn.Close()
					<-rt.active
				}()
				storage := udpBuffers.Get().(*[maxPacket]byte)
				defer udpBuffers.Put(storage)
				buf := storage[:]
				for {
					n, e := conn.Read(buf)
					if e != nil {
						return
					}
					conn.SetDeadline(time.Now().Add(udpTimeout))
					if d.send(a, buf[:n]) != nil {
						rt.stats.dropped.Add(1)
						return
					}
					f.down.Add(int64(n))
				}
			})
		}
		local.conn.SetDeadline(time.Now().Add(udpTimeout))
		if n, err := local.conn.Write(b); err == nil {
			local.flow.up.Add(int64(n))
		} else {
			rt.stats.dropped.Add(1)
		}
		mu.Unlock()
	})
}
