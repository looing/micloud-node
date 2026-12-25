package singbox

import (
	"context"
	"github.com/sagernet/sing-tun"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/time/rate"

	"github.com/looing/micloud-node/internal/nlog"
	"github.com/looing/micloud-node/internal/relay"
)

// ipPool caches ipSnapshot maps to reduce allocations.
var ipPool = sync.Pool{
	New: func() interface{} {
		return make(map[string]struct{}, 16)
	},
}

// ─── Per-user statistics ────────────────────────────────────────────────────

func (u *userStats) entry(id int) *byteTotals {
	if u == nil || id <= 0 {
		return nil
	}
	v, _ := u.entries.LoadOrStore(id, new(byteTotals))
	return v.(*byteTotals)
}
func (u *userStats) totals(v *byteTotals) *byteTotals {
	if v != nil {
		return v
	}
	return u.byteTotals
}

// byteTotals is shared by connections for one user ID across instance swaps.
type byteTotals struct {
	entries  sync.Map // relay ID -> independent authenticated counters
	upload   atomic.Int64
	download atomic.Int64
}

// Only byte totals span kernel instances. Connection counts and IPs stay
// local so an old box can drain without waiting for the new clients.
type userStats struct {
	*byteTotals

	mu        sync.RWMutex   // RWMutex for concurrent reads
	ips       map[string]int // sourceIP → refcount (number of active conns from that IP)
	connCount int            // total active connections
}

// addConn registers a new connection from sourceIP.
func (u *userStats) addConn(sourceIP string) {
	u.mu.Lock()
	u.connCount++
	u.ips[sourceIP]++
	u.mu.Unlock()
}

// removeConn unregisters a connection from sourceIP.
func (u *userStats) removeConn(sourceIP string) {
	u.mu.Lock()
	u.connCount--
	u.ips[sourceIP]--
	if u.ips[sourceIP] <= 0 {
		delete(u.ips, sourceIP)
	}
	u.mu.Unlock()
}

// distinctIPs returns the number of distinct IPs currently connected.
func (u *userStats) distinctIPs() int {
	u.mu.Lock()
	n := len(u.ips)
	u.mu.Unlock()
	return n
}

// ipSnapshot returns a pooled copy of the current IP set.
func (u *userStats) ipSnapshot() map[string]struct{} {
	cp := ipPool.Get().(map[string]struct{})
	for k := range cp {
		delete(cp, k)
	}
	u.mu.Lock()
	for ip := range u.ips {
		cp[ip] = struct{}{}
	}
	u.mu.Unlock()
	return cp
}

// releaseIPSnapshot returns the snapshot to pool.
// Large maps are discarded to prevent memory bloat.
func releaseIPSnapshot(m map[string]struct{}) {
	// Discard large maps to prevent pool memory bloat
	if len(m) > 64 {
		return
	}
	ipPool.Put(m)
}

// aliveIPList returns the set of alive IPs as a boolean map (for reporting).
func (u *userStats) aliveIPList() map[string]bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.ips) == 0 {
		return nil
	}
	result := make(map[string]bool, len(u.ips))
	for ip := range u.ips {
		result[ip] = true
	}
	return result
}

// ─── ConnTracker ────────────────────────────────────────────────────────────

// ConnTracker provides per-user traffic counting, alive IP tracking, device
// limit gate-keeping, and per-user speed limiting for the sing-box kernel.
//
// Architecture: instead of maintaining a per-connection map (O(connections)),
// it maintains per-user atomic counters and IP refcount sets (O(users)).
// This means:
//   - GetUserTraffic is O(users), not O(connections)
//   - No Snapshot/pending buffer needed
//   - No per-connection map lock contention
//   - Bytes are counted directly into per-user atomics via CountFunc callbacks
//
// The per-connection wrapper (trackedConn) is still needed for:
//   - Hooking into sing's ReadCounter/WriteCounter for zero-copy byte counting
//   - Close callback to decrement IP refcounts
//   - Per-connection rate limit token accumulation (amortized WaitN)
type ConnTracker struct {
	relayPort int
	usersMu   sync.RWMutex
	users     map[int]*userStats // userID → stats
	uuidMap   map[string]int     // UUID → userID (for lookup in RoutedConnection)

	// speedLimitFunc resolves a user UUID to a *rate.Limiter.
	speedLimitFunc atomic.Pointer[func(uuid string) *rate.Limiter]

	// deviceLimitFunc resolves a user UUID to their device limit.
	deviceLimitFunc atomic.Pointer[func(uuid string) (int, bool)]

	// Multi-node device state from panel
	globalDevices    map[int]map[string]bool // userID → IP → exists
	globalMu         sync.RWMutex
	globalLastUpdate time.Time
}

// NewConnTracker creates a tracker.
func NewConnTracker(_ int) *ConnTracker {
	return &ConnTracker{
		users:         make(map[int]*userStats),
		uuidMap:       make(map[string]int),
		globalDevices: make(map[int]map[string]bool),
	}
}

// newReplacementTracker shares the live atomics, including bytes written by
// old connections after the swap. Never copy a used atomic value.
func newReplacementTracker(previous *ConnTracker) *ConnTracker {
	next := NewConnTracker(0)
	if previous != nil {
		previous.usersMu.RLock()
		for id, us := range previous.users {
			next.users[id] = &userStats{byteTotals: us.byteTotals, ips: make(map[string]int)}
		}
		previous.usersMu.RUnlock()
	}
	return next
}

// SetSpeedLimitFunc configures the per-user speed limit lookup.
func (t *ConnTracker) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) {
	t.speedLimitFunc.Store(&fn)
}

// SetDeviceLimitFunc configures the per-user device limit lookup for gate-keeping.
func (t *ConnTracker) SetDeviceLimitFunc(fn func(uuid string) (int, bool)) {
	t.deviceLimitFunc.Store(&fn)
}

// SetUserMap replaces the UUID→userID mapping and ensures per-user stats
// structs exist for all users. Old users that are no longer present keep
// their stats until their connections drain.
func (t *ConnTracker) SetUserMap(m map[string]int) {
	t.usersMu.Lock()
	t.uuidMap = m
	for _, uid := range m {
		if _, ok := t.users[uid]; !ok {
			t.users[uid] = &userStats{byteTotals: new(byteTotals), ips: make(map[string]int)}
		}
	}
	t.usersMu.Unlock()
}

// UpdateGlobalDevices syncs global device state from panel.
func (t *ConnTracker) UpdateGlobalDevices(users map[int][]string) {
	t.globalMu.Lock()
	t.globalDevices = make(map[int]map[string]bool, len(users))
	for uid, ips := range users {
		m := make(map[string]bool, len(ips))
		for _, ip := range ips {
			m[ip] = true
		}
		t.globalDevices[uid] = m
	}
	t.globalLastUpdate = time.Now()
	t.globalMu.Unlock()
	nlog.Core().Debug("global device state updated", "users", len(users))
}

// ClearGlobalDevices resets global device state (on WS disconnect).
func (t *ConnTracker) ClearGlobalDevices() {
	t.globalMu.Lock()
	t.globalDevices = make(map[int]map[string]bool)
	t.globalLastUpdate = time.Time{}
	t.globalMu.Unlock()
	nlog.Core().Debug("global device state cleared")
}

// ─── adapter.ConnectionTracker ──────────────────────────────────────────────

// RoutedConnection wraps a TCP conn to count bytes per-user, track IPs,
// and optionally rate-limit. Gate-keeps device limits at connection time.
func (t *ConnTracker) RoutedConnection(
	ctx context.Context, conn net.Conn,
	metadata adapter.InboundContext,
	_ adapter.Rule, _ adapter.Outbound,
) net.Conn {
	uuid := metadata.User
	sourceIP := metadata.Source.Addr.String()
	flow, sourceIP := relay.Resolve(t.relayPort, sourceIP, metadata.Source.Port)

	t.usersMu.RLock()
	uid := t.uuidMap[uuid]
	us := t.users[uid]
	t.usersMu.RUnlock()

	// Device limit gate-keeping
	if dlf := t.deviceLimitFunc.Load(); dlf != nil {
		if limit, hasLimit := (*dlf)(uuid); hasLimit {
			if t.checkDeviceGate(us, uid, sourceIP, limit) {
				nlog.Core().Info("singbox: device limit gate-keep, rejecting connection",
					"user", uuid, "ip", sourceIP, "limit", limit)
				conn.Close()
				return conn
			}
		}
	}

	// Register connection
	if us != nil {
		flow.Authenticate(uid)
		us.addConn(sourceIP)
	}

	var lim *rate.Limiter
	if slf := t.speedLimitFunc.Load(); slf != nil {
		lim = (*slf)(uuid)
	}

	return &trackedConn{
		Conn:     conn,
		us:       us,
		via:      us.entry(flow.EntryID()),
		sourceIP: sourceIP,
		limiter:  lim,
		ctx:      ctx,
	}
}

// RoutedPacketConnection wraps UDP with per-user counting and rate limiting.
// UDP connections keep no force-close bookkeeping: Close only releases the
// per-user connection and IP refcounts.
func (t *ConnTracker) RoutedPacketConnection(
	ctx context.Context, conn N.PacketConn,
	metadata adapter.InboundContext,
	_ adapter.Rule, _ adapter.Outbound,
) N.PacketConn {
	uuid := metadata.User
	sourceIP := metadata.Source.Addr.String()
	flow, sourceIP := relay.Resolve(t.relayPort, sourceIP, metadata.Source.Port)

	t.usersMu.RLock()
	uid := t.uuidMap[uuid]
	us := t.users[uid]
	t.usersMu.RUnlock()

	// Device limit gate-keeping
	if dlf := t.deviceLimitFunc.Load(); dlf != nil {
		if limit, hasLimit := (*dlf)(uuid); hasLimit {
			if t.checkDeviceGate(us, uid, sourceIP, limit) {
				nlog.Core().Info("singbox: device limit gate-keep, rejecting UDP connection",
					"user", uuid, "ip", sourceIP, "limit", limit)
				conn.Close()
				return conn
			}
		}
	}

	if us != nil {
		flow.Authenticate(uid)
		us.addConn(sourceIP)
	}

	var lim *rate.Limiter
	if slf := t.speedLimitFunc.Load(); slf != nil {
		lim = (*slf)(uuid)
	}

	return &trackedPacketConn{
		PacketConn: conn,
		us:         us,
		via:        us.entry(flow.EntryID()),
		sourceIP:   sourceIP,
		limiter:    lim,
		ctx:        ctx,
	}
}

// checkDeviceGate rejects connections exceeding device limit.
// Strategy: merge local + global state when fresh; local-only when stale.
//
// The common paths avoid allocating or sorting IP sets: an IP that is
// already connected locally is allowed immediately, and an over-limit
// candidate is admitted only when it ranks among the lexicographically
// smallest `limit` IPs of the merged set (same deterministic rule as before).
func (t *ConnTracker) checkDeviceGate(us *userStats, userID int, sourceIP string, limit int) bool {
	if us == nil || limit <= 0 {
		return false
	}

	us.mu.RLock()
	// Already known locally — this connection does not add a new device.
	if us.ips[sourceIP] > 0 {
		us.mu.RUnlock()
		return false
	}

	// Snapshot global state freshness. globalDevices maps are replaced, never
	// mutated in place, so the pointer stays a consistent read-only snapshot.
	t.globalMu.RLock()
	globalStale := time.Since(t.globalLastUpdate) > 60*time.Second
	globalIPs := t.globalDevices[userID]
	t.globalMu.RUnlock()

	globalFresh := !globalStale && globalIPs != nil
	if globalFresh && globalIPs[sourceIP] {
		// Known globally (from other node).
		us.mu.RUnlock()
		return false
	}

	// Count merged IPs that sort before sourceIP: sourceIP is admitted iff
	// it ranks among the first `limit` entries (rank < limit). This is
	// equivalent to sorting local(+global)+source and checking the first
	// `limit` entries, without building maps/slices or calling sort.Strings.
	localCount := len(us.ips)
	rank := 0
	localOnly := 0
	for ip := range us.ips {
		if ip < sourceIP {
			rank++
		}
		if globalFresh && !globalIPs[ip] {
			localOnly++
		}
	}
	if globalFresh {
		for ip := range globalIPs {
			if ip < sourceIP && us.ips[ip] == 0 {
				rank++
			}
		}
	}
	us.mu.RUnlock()

	if rank < limit {
		return false
	}
	if !globalFresh {
		nlog.Core().Debug("device limit: local over limit, rejecting",
			"userID", userID, "ip", sourceIP, "localIPs", localCount, "limit", limit)
	} else {
		nlog.Core().Debug("device limit: total over limit, rejecting",
			"userID", userID, "ip", sourceIP, "totalIPs", len(globalIPs)+localOnly, "limit", limit)
	}
	return true
}

// ─── Public API ─────────────────────────────────────────────────────────────

// GetUserTraffic returns per-user cumulative traffic and alive IPs.
// This is O(users), not O(connections).
func (t *ConnTracker) GetUserTraffic() (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int) {
	return t.getTraffic(nil)
}

func (t *ConnTracker) getTraffic(via map[int]map[int][2]int64) (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int) {
	t.usersMu.RLock()
	traffic = make(map[int][2]int64, len(t.users))
	aliveIPs = make(map[int]map[string]bool, len(t.users))
	for uid, us := range t.users {
		up := us.upload.Load()
		down := us.download.Load()
		us.entries.Range(func(k, v any) bool {
			entry, c := k.(int), v.(*byteTotals)
			pair := [2]int64{c.upload.Load(), c.download.Load()}
			up += pair[0]
			down += pair[1]
			if via != nil {
				if via[entry] == nil {
					via[entry] = make(map[int][2]int64)
				}
				via[entry][uid] = pair
			}
			return true
		})
		if up > 0 || down > 0 {
			traffic[uid] = [2]int64{up, down}
		}

		ips := us.aliveIPList()
		if ips != nil {
			aliveIPs[uid] = ips
		}

		us.mu.Lock()
		connCount += us.connCount
		us.mu.Unlock()
	}
	t.usersMu.RUnlock()
	return
}

// CloseByUUID force-closes ALL connections for a given user UUID.
func (t *ConnTracker) CloseByUUID(uuid string) int {
	// This is a no-op for now — sing-box doesn't expose per-user connection
	// kill easily. The kernel's RemoveUsers removes the inbound user which
	// prevents new connections, and existing connections will fail on next I/O.
	return 0
}

// ActiveCount returns the total number of active connections.
func (t *ConnTracker) ActiveCount() int {
	t.usersMu.RLock()
	total := 0
	for _, us := range t.users {
		us.mu.Lock()
		total += us.connCount
		us.mu.Unlock()
	}
	t.usersMu.RUnlock()
	return total
}

// ─── trackedConn (TCP) ──────────────────────────────────────────────────────

// rateWait performs token-bucket waiting with a reusable timer so that a
// throttled connection does not allocate a new time.Timer on every chunk.
// A rateWait must not be used concurrently from multiple goroutines.
type rateWait struct {
	timer *time.Timer
}

// wait reserves n tokens from lim and blocks until they are available.
// It returns nil once the tokens can be consumed, or ctx.Err() if the context
// is cancelled first (the reservation is cancelled so tokens are restored).
// delay == 0 (tokens already available) is the fast path and never touches
// the timer.
func (w *rateWait) wait(ctx context.Context, lim *rate.Limiter, n int) error {
	if lim == nil || n <= 0 {
		return nil
	}

	// A single ReserveN covers both the non-blocking check and the wait
	// reservation, avoiding a second time.Now() and a second limiter lock.
	resv := lim.ReserveN(time.Now(), n)
	if !resv.OK() {
		// A zero-copy callback may report a batch larger than Burst. A
		// rejected reservation has an infinite delay. Charge bounded parts.
		for n > 0 {
			size := min(n, lim.Burst())
			if size <= 0 {
				return context.Canceled
			}
			next := lim.ReserveN(time.Now(), size)
			if !next.OK() {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				continue
			}
			if err := w.await(ctx, next); err != nil {
				return err
			}
			n -= size
		}
		return nil
	}
	return w.await(ctx, resv)
}
func (w *rateWait) await(ctx context.Context, resv *rate.Reservation) error {
	delay := resv.Delay()
	if delay <= 0 {
		return nil
	}

	if w.timer == nil {
		w.timer = time.NewTimer(delay)
	} else {
		w.timer.Stop()
		w.timer.Reset(delay)
	}
	select {
	case <-w.timer.C:
		return nil
	case <-ctx.Done():
		resv.Cancel()
		w.timer.Stop()
		return ctx.Err()
	}
}

// RateLimitedWriter wraps a Writer with context-aware rate limiting.
type RateLimitedWriter struct {
	writer  io.Writer
	limiter *rate.Limiter
	ctx     context.Context
	wait    rateWait
}

// Write implements io.Writer with rate limiting.
func (w *RateLimitedWriter) Write(b []byte) (int, error) {
	if err := w.wait.wait(w.ctx, w.limiter, len(b)); err != nil {
		return 0, err
	}
	return w.writer.Write(b)
}

// RateLimitedReadCloser wraps a Reader with context-aware rate limiting.
type RateLimitedReadCloser struct {
	reader  io.Reader
	limiter *rate.Limiter
	ctx     context.Context
	wait    rateWait
}

// Read implements io.Reader with rate limiting.
func (r *RateLimitedReadCloser) Read(b []byte) (int, error) {
	// Truncate to burst size
	if r.limiter != nil {
		if burst := r.limiter.Burst(); len(b) > burst {
			b = b[:burst]
		}
	}

	n, err := r.reader.Read(b)
	if n > 0 && r.limiter != nil {
		if werr := r.wait.wait(r.ctx, r.limiter, n); werr != nil {
			return n, werr
		}
	}
	return n, err
}

type trackedConn struct {
	net.Conn
	via      *byteTotals
	us       *userStats // per-user stats (upload/download atomics + IP tracking)
	sourceIP string
	limiter  *rate.Limiter
	ctx      context.Context
	closed   atomic.Bool

	// Reusable timers for throttled reads/writes (one per direction, since
	// Read and Write may run concurrently on different goroutines).
	readWait  rateWait
	writeWait rateWait
}

func (c *trackedConn) Read(b []byte) (int, error) {
	if c.limiter != nil {
		if burst := c.limiter.Burst(); len(b) > burst {
			b = b[:burst]
		}
	}
	n, err := c.Conn.Read(b)
	if n > 0 {
		if c.us != nil {
			c.us.totals(c.via).upload.Add(int64(n)) // 从入站读取 = 用户上传
		}
		if c.limiter != nil {
			if werr := c.readWait.wait(c.ctx, c.limiter, n); werr != nil {
				return n, werr
			}
		}
	}
	return n, err
}

func (c *trackedConn) Write(b []byte) (int, error) {
	// Apply rate limiting before write
	if c.limiter != nil {
		if err := c.writeWait.wait(c.ctx, c.limiter, len(b)); err != nil {
			return 0, err
		}
	}

	n, err := c.Conn.Write(b)
	if n > 0 && c.us != nil {
		c.us.totals(c.via).download.Add(int64(n)) // 向入站写入 = 用户下载
	}
	return n, err
}

func (c *trackedConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		if c.us != nil {
			c.us.removeConn(c.sourceIP)
		}
	}
	return c.Conn.Close()
}

// makeCountFunc builds a CountFunc for zero-copy byte counting via sing's
// ReadCounter/WriteCounter unwrap interfaces.
func (c *trackedConn) makeCountFunc(counter *atomic.Int64) N.CountFunc {
	if c.limiter == nil {
		return func(n int64) { counter.Add(n) }
	}
	lim := c.limiter
	ctx := c.ctx
	var waiter rateWait
	return func(n int64) {
		counter.Add(n)
		_ = waiter.wait(ctx, lim, int(n))
	}
}

func (c *trackedConn) UnwrapReader() (io.Reader, []N.CountFunc) {
	if c.us == nil {
		return c.Conn, nil
	}
	return c.Conn, []N.CountFunc{c.makeCountFunc(&c.us.totals(c.via).upload)} // 从入站读取 = 用户上传
}

func (c *trackedConn) UnwrapWriter() (io.Writer, []N.CountFunc) {
	if c.us == nil {
		return c.Conn, nil
	}
	return c.Conn, []N.CountFunc{c.makeCountFunc(&c.us.totals(c.via).download)} // 向入站写入 = 用户下载
}

func (c *trackedConn) Upstream() any           { return c.Conn }
func (c *trackedConn) ReaderReplaceable() bool { return true }
func (c *trackedConn) WriterReplaceable() bool { return true }

// ─── trackedPacketConn (UDP / QUIC) ─────────────────────────────────────────

type trackedPacketConn struct {
	N.PacketConn
	via      *byteTotals
	us       *userStats
	sourceIP string
	limiter  *rate.Limiter
	ctx      context.Context
	closed   atomic.Bool

	// Reusable timers for throttled reads/writes (one per direction, since
	// ReadPacket and WritePacket may run concurrently on different goroutines).
	readWait  rateWait
	writeWait rateWait
}

func (c *trackedPacketConn) ReadPacket(buffer *buf.Buffer) (singM.Socksaddr, error) {
	dest, err := c.PacketConn.ReadPacket(buffer)
	if err == nil {
		n := int64(buffer.Len())
		if c.us != nil {
			c.us.totals(c.via).upload.Add(n) // 从入站读取 = 用户上传
		}
		if c.limiter != nil {
			if werr := c.readWait.wait(c.ctx, c.limiter, int(n)); werr != nil {
				return dest, werr
			}
		}
	}
	return dest, err
}

func (c *trackedPacketConn) WritePacket(buffer *buf.Buffer, dest singM.Socksaddr) error {
	n := int64(buffer.Len())

	if c.limiter != nil {
		if err := c.writeWait.wait(c.ctx, c.limiter, int(n)); err != nil {
			return err
		}
	}

	err := c.PacketConn.WritePacket(buffer, dest)
	if err == nil && c.us != nil {
		c.us.totals(c.via).download.Add(n) // 向入站写入 = 用户下载
	}
	return err
}

func (c *trackedPacketConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		if c.us != nil {
			c.us.removeConn(c.sourceIP)
		}
	}
	return c.PacketConn.Close()
}

func (c *trackedPacketConn) makeCountFunc(counter *atomic.Int64) N.CountFunc {
	if c.limiter == nil {
		return func(n int64) { counter.Add(n) }
	}
	lim := c.limiter
	ctx := c.ctx
	var waiter rateWait
	return func(n int64) {
		counter.Add(n)
		_ = waiter.wait(ctx, lim, int(n))
	}
}

func (c *trackedPacketConn) UnwrapPacketReader() (N.PacketReader, []N.CountFunc) {
	if c.us == nil {
		return c.PacketConn, nil
	}
	return c.PacketConn, []N.CountFunc{c.makeCountFunc(&c.us.totals(c.via).upload)}
}

func (c *trackedPacketConn) UnwrapPacketWriter() (N.PacketWriter, []N.CountFunc) {
	if c.us == nil {
		return c.PacketConn, nil
	}
	return c.PacketConn, []N.CountFunc{c.makeCountFunc(&c.us.totals(c.via).download)}
}

// Generic packet unwrapping must not bypass the counters. The count-aware
// copy path still unwraps via the explicit methods above.
func (c *trackedPacketConn) Upstream() any           { return c.PacketConn }
func (c *trackedPacketConn) ReaderReplaceable() bool { return false }
func (c *trackedPacketConn) WriterReplaceable() bool { return false }

// Node only accepts proxy inbounds. Forwarded TUN IP flows have no
// authenticated panel user. TCP and UDP use the connection hooks above.
func (*ConnTracker) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}
