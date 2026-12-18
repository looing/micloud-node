package relay

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/looing/micloud-node/internal/nlog"
)

// The loopback hop's source socket is reserved until forwarding ends. Do not
// trust proxy headers received on the public proxy port. Matching also requires
// the specific destination listener. The inner network may differ from the
// transport (e.g. QUIC carrying a TCP stream), so reserve across both networks.
type socket struct {
	listener int
	port     uint16
}

var localFlows sync.Map

// An HTTP upgrade goes through a local listener. Keep its original relay
// flow for accounting, even when the CDN address is replaced for admission.
type upgradeSource struct {
	origin *flow
	ip     string
}

var upgrades sync.Map

func BindUpgrade(listener int, port uint16, origin *flow, ip string) (func(), bool) {
	key := socket{listener, port}
	value := &upgradeSource{origin, ip}
	if _, loaded := upgrades.LoadOrStore(key, value); loaded {
		return nil, false
	}
	return func() { upgrades.CompareAndDelete(key, value) }, true
}
func Resolve(listener int, ip string, port uint16) (*flow, string) {
	if ip == "127.0.0.1" || ip == "::ffff:127.0.0.1" {
		if value, ok := upgrades.Load(socket{listener, port}); ok {
			v := value.(*upgradeSource)
			return v.origin, v.ip
		}
	}
	f := Lookup(listener, ip, port)
	return f, f.Source(ip)
}

type flow struct {
	owner    *meter
	socket   socket
	ip       string
	user     atomic.Int64
	up, down atomic.Int64
}

func Lookup(listener int, ip string, port uint16) *flow {
	if ip != "127.0.0.1" && ip != "::ffff:127.0.0.1" {
		return nil
	}
	f, _ := localFlows.Load(socket{listener, port})
	if f == nil {
		return nil
	}
	return f.(*flow)
}
func (f *flow) Source(fallback string) string {
	if f == nil {
		return fallback
	}
	return f.ip
}

// Called after proxy authentication and device admission. Ambiguous sessions
// are reported as unattributed, never assigned by guessing from the public IP.
func (f *flow) Authenticate(uid int) {
	if f == nil || uid <= 0 {
		return
	}
	id := int64(uid)
	if f.user.Load() == id {
		return
	}
	if !f.user.CompareAndSwap(0, id) && f.user.Load() != id {
		f.user.Store(-1)
	}
}

func (f *flow) EntryID() int {
	if f == nil {
		return 0
	}
	return f.owner.entryID
}

type meter struct {
	entryID int
	mu      sync.Mutex
	flows   map[*flow]bool
	closed  map[int][2]int64
}

func (m *meter) connect(ctx context.Context, network, dest string, ip netip.Addr) (net.Conn, *flow, error) {
	addr, e := netip.ParseAddrPort(dest)
	if e != nil || addr.Addr().String() != "127.0.0.1" {
		return nil, nil, errors.New("relay target must be local")
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	for range 8 {
		c, err := d.DialContext(ctx, network, dest)
		if err != nil {
			return nil, nil, err
		}
		a, err := netip.ParseAddrPort(c.LocalAddr().String())
		if err != nil {
			c.Close()
			return nil, nil, err
		}
		f := &flow{owner: m, socket: socket{int(addr.Port()), a.Port()}, ip: ip.String()}
		if _, exists := localFlows.LoadOrStore(f.socket, f); exists {
			defer c.Close()
			continue
		}
		m.mu.Lock()
		if m.flows == nil {
			m.flows = make(map[*flow]bool)
		}
		m.flows[f] = true
		m.mu.Unlock()
		return c, f, nil
	}
	return nil, nil, errors.New("relay source port collision")
}
func (f *flow) drain(out map[int][2]int64) int {
	uid := max(0, int(f.user.Load()))
	if f.up.Load() == 0 && f.down.Load() == 0 {
		return uid
	}
	u, d := f.up.Swap(0), f.down.Swap(0)
	if u != 0 || d != 0 {
		p := out[uid]
		out[uid] = [2]int64{p[0] + u, p[1] + d}
	}
	return uid
}
func (f *flow) finish() {
	localFlows.CompareAndDelete(f.socket, f)
	m := f.owner
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed == nil {
		m.closed = make(map[int][2]int64)
	}
	f.drain(m.closed)
	delete(m.flows, f)
}

type Stats struct {
	TCP         int64 `json:"tcp"`
	UDP         int64 `json:"udp"`
	Failed      int64 `json:"failed"`
	Dropped     int64 `json:"dropped"`
	HandshakeMS int64 `json:"handshake_ms"`
	Handshakes  int64 `json:"handshakes"`
}

type counters struct {
	tcp, udp, failed, dropped, handshakes, nanos atomic.Int64
}

func (s *counters) handshake(start time.Time, ok bool) {
	if !ok {
		s.failed.Add(1)
		return
	}
	s.nanos.Add(time.Since(start).Nanoseconds())
	s.handshakes.Add(1)
}
func (s *counters) snapshot() Stats {
	n := s.handshakes.Load()
	return Stats{TCP: s.tcp.Load(), UDP: s.udp.Load(), Failed: s.failed.Load(), Dropped: s.dropped.Load(), Handshakes: n, HandshakeMS: s.nanos.Load() / max(1, n) / int64(time.Millisecond)}
}

type Report struct {
	Stats    Stats            `json:"stats"`
	ID       int              `json:"id"`
	TargetID int              `json:"target_id"`
	Version  string           `json:"version"`
	Batch    string           `json:"batch"`
	Online   int              `json:"online"`
	Healthy  bool             `json:"healthy"`
	Traffic  map[int][2]int64 `json:"traffic"`
}

func (m *meter) snapshot() (map[int][2]int64, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.closed
	m.closed = make(map[int][2]int64)
	if out == nil {
		out = make(map[int][2]int64)
	}
	online := make(map[int]bool)
	for f := range m.flows {
		if uid := f.drain(out); uid > 0 {
			online[uid] = true
		}
	}
	return out, len(online)
}
func (rt *route) sample() Report {
	var b [16]byte
	rand.Read(b[:])
	data, online := rt.meter.snapshot()
	return Report{rt.stats.snapshot(), rt.rule.ID, rt.rule.TargetID, rt.rule.Version, hex.EncodeToString(b[:]), online, time.Now().Unix()-rt.lastPeer.Load() < 90, data}
}
func (rt *route) publish(send func(Report) error) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	var pending *Report
	flush := func() bool {
		if pending != nil {
			if err := send(*pending); err != nil {
				nlog.Core().Warn("relay report failed", "id", rt.rule.ID, "error", err)
				return false
			}
			pending = nil
		}
		return true
	}
	for {
		select {
		case <-rt.ctx.Done():
			// Let active sockets drain into the last report before stopping.
			rt.wg.Wait()
			if flush() {
				last := rt.sample()
				last.Healthy = false
				pending = &last
				flush()
			}
			return
		case <-ticker.C:
			if !flush() {
				continue
			}
			s := rt.sample()
			pending = &s
			flush()
		}
	}
}
