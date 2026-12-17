package tracker

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/looing/micloud-node/internal/nlog"
)

// snapshot is an immutable point-in-time view of tracker state.
// It is swapped atomically so readers never block writers.
type snapshot struct {
	aliveIPs  map[int]map[string]bool // userID → set of source IPs
	online    map[int]int             // userID → distinct IP count
	connCount int
	inSpeed   int64
	outSpeed  int64
}

// Tracker computes per-user traffic deltas from cumulative counters
// provided by the kernel, and accumulates totals for panel reporting.
//
// Architecture: the kernel maintains per-user atomic counters and IP sets.
// Each tick, the service calls Process() with cumulative per-user traffic.
// Tracker computes deltas against the previous cycle's values — O(users),
// not O(connections).
//
// Thread safety: Process() acquires mu to update internal state, then
// atomically publishes a snapshot. Pending traffic is protected by mu.
type Tracker struct {
	mu sync.Mutex

	// lastSeen stores the cumulative traffic from the previous Process() call.
	// Protected by mu — only written by Process.
	lastSeen map[int][2]int64 // userID → [upload, download] cumulative

	// pending accumulates deltas between flushes.
	// Protected by mu — written by Process, drained by FlushTraffic.
	pendingTraffic              map[int][2]int64
	lastEntries, pendingEntries Entries

	// live holds the current snapshot, swapped atomically.
	// Readers load this pointer without any lock.
	live atomic.Pointer[snapshot]

	// HTTP reports and WebSocket pushes have independent delivery schedules.
	lastDeviceIPsHash string
	lastAliveIPsHash  string
}

func New() *Tracker {
	t := &Tracker{
		lastEntries: make(Entries), pendingEntries: make(Entries), lastSeen: make(map[int][2]int64),
		pendingTraffic: make(map[int][2]int64),
	}
	// Publish initial empty snapshot.
	t.live.Store(&snapshot{
		aliveIPs: make(map[int]map[string]bool),
	})
	return t
}

// Process computes per-user traffic deltas from cumulative kernel counters.
// Also stores alive IPs and connection count. O(users).
//
// This is the only writer to lastSeen and pendingTraffic.
// After computing deltas, it publishes a new snapshot for lock-free reads.
func (t *Tracker) Process(
	cumTraffic map[int][2]int64,
	kernelAliveIPs map[int]map[string]bool,
	connCount int,
) {
	t.ProcessRouted(cumTraffic, nil, kernelAliveIPs, connCount)
}

type Entries = map[int]map[int][2]int64

func accumulate(last, pending map[int][2]int64, current map[int][2]int64) (cycleIn, cycleOut int64) {
	for uid, cum := range current {
		prev := last[uid]
		deltaUp := cum[0] - prev[0]
		deltaDown := cum[1] - prev[1]

		// Guard against counter reset (kernel restart).
		if deltaUp < 0 {
			deltaUp = cum[0]
		}
		if deltaDown < 0 {
			deltaDown = cum[1]
		}

		last[uid] = cum

		if deltaUp > 0 || deltaDown > 0 {
			cur := pending[uid]
			cur[0] += deltaUp
			cur[1] += deltaDown
			pending[uid] = cur

			cycleOut += deltaUp
			cycleIn += deltaDown
		}
	}

	return
}

func (t *Tracker) ProcessRouted(cumTraffic map[int][2]int64, via Entries, kernelAliveIPs map[int]map[string]bool, connCount int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cycleIn, cycleOut := accumulate(t.lastSeen, t.pendingTraffic, cumTraffic)
	for entry, users := range via {
		if t.lastEntries[entry] == nil {
			t.lastEntries[entry] = make(map[int][2]int64)
		}
		pending := t.pendingEntries[entry]
		if pending == nil {
			pending = make(map[int][2]int64)
		}
		accumulate(t.lastEntries[entry], pending, users)
		if len(pending) > 0 {
			t.pendingEntries[entry] = pending
		}
	}
	// Compute online from alive IPs.
	online := make(map[int]int, len(kernelAliveIPs))
	for uid, ips := range kernelAliveIPs {
		online[uid] = len(ips)
	}

	// Publish new snapshot (readers will see this atomically).
	t.live.Store(&snapshot{
		aliveIPs:  kernelAliveIPs, // kernel provides fresh copy each tick
		online:    online,
		connCount: connCount,
		inSpeed:   cycleIn,
		outSpeed:  cycleOut,
	})
}

// FlushTraffic returns accumulated per-user traffic and resets the pending buffer.
// Swap buffers under mu so the caller owns the returned map.
func (t *Tracker) FlushTraffic() map[int][2]int64 {
	total, _ := t.FlushBilling()
	return total
}

// Total and its subsets must always move together, including on retries.
func (t *Tracker) FlushBilling() (map[int][2]int64, Entries) {
	t.mu.Lock()
	data := t.pendingTraffic
	t.pendingTraffic = make(map[int][2]int64, len(data))
	via := t.pendingEntries
	t.pendingEntries = make(Entries)
	t.mu.Unlock()
	return data, via
}

// RestoreTraffic adds traffic back (used when push to panel fails).
func (t *Tracker) RestoreTraffic(data map[int][2]int64) { t.RestoreBilling(data, nil) }
func (t *Tracker) RestoreBilling(data map[int][2]int64, via Entries) {
	t.mu.Lock()
	for uid, d := range data {
		cur := t.pendingTraffic[uid]
		cur[0] += d[0]
		cur[1] += d[1]
		t.pendingTraffic[uid] = cur
	}
	for id, users := range via {
		if t.pendingEntries[id] == nil {
			t.pendingEntries[id] = make(map[int][2]int64)
		}
		for uid, pair := range users {
			old := t.pendingEntries[id][uid]
			t.pendingEntries[id][uid] = [2]int64{old[0] + pair[0], old[1] + pair[1]}
		}
	}
	t.mu.Unlock()
}

// HasTraffic returns true if there is accumulated traffic to report.
func (t *Tracker) HasTraffic() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.pendingTraffic) > 0
}

// FlushAliveIPs gives the asynchronous HTTP writer its own snapshot.
func (t *Tracker) FlushAliveIPs() map[int][]string { return t.flushIPs(&t.lastAliveIPsHash) }

// FlushDeviceIPs tracks WebSocket changes independently of HTTP retries.
func (t *Tracker) FlushDeviceIPs() map[int][]string { return t.flushIPs(&t.lastDeviceIPsHash) }

func (t *Tracker) flushIPs(last *string) map[int][]string {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.live.Load()
	hash := calcAliveIPsHash(s.aliveIPs)
	if hash == *last {
		return nil
	}
	*last = hash
	out := make(map[int][]string, len(s.aliveIPs))
	for uid, ips := range s.aliveIPs {
		list := make([]string, 0, len(ips))
		for ip := range ips {
			list = append(list, ip)
		}
		out[uid] = list
	}
	return out
}

// calcAliveIPsHash computes a deterministic hash for change detection.
func calcAliveIPsHash(aliveIPs map[int]map[string]bool) string {
	if len(aliveIPs) == 0 {
		return ""
	}

	h := sha256.New()

	// Sort user IDs for consistent hashing
	userIDs := make([]int, 0, len(aliveIPs))
	for uid := range aliveIPs {
		userIDs = append(userIDs, uid)
	}
	sort.Ints(userIDs)

	for _, uid := range userIDs {
		ips := aliveIPs[uid]
		// Sort IPs for consistent hashing
		ipList := make([]string, 0, len(ips))
		for ip := range ips {
			ipList = append(ipList, ip)
		}
		sort.Strings(ipList)

		// Write user ID and IPs to hash
		h.Write([]byte{byte(uid >> 24), byte(uid >> 16), byte(uid >> 8), byte(uid)})
		for _, ip := range ipList {
			h.Write([]byte(ip))
		}
	}

	return hex.EncodeToString(h.Sum(nil))
}

// CurrentOnline returns a snapshot copy of user_id → device count (distinct IPs).
// Lock-free: reads from live snapshot.
func (t *Tracker) CurrentOnline() map[int]int {
	s := t.live.Load()
	if s.online == nil {
		return nil
	}
	cp := make(map[int]int, len(s.online))
	for k, v := range s.online {
		cp[k] = v
	}
	return cp
}

// RestoreAliveIPs retries the latest snapshot, never resurrecting stale devices.
func (t *Tracker) RestoreAliveIPs(data map[int][]string) {
	if len(data) == 0 {
		return
	}
	t.mu.Lock()
	t.lastAliveIPsHash = ""
	t.mu.Unlock()
}

// LogStats reads the current connection snapshot without locking.
func (t *Tracker) LogStats() {
	s := t.live.Load()
	nlog.TrackerStats(s.connCount, len(s.online))
}

// ActiveConnections returns the last observed active connection count.
// Lock-free: reads from live snapshot.
func (t *Tracker) ActiveConnections() int {
	return t.live.Load().connCount
}

// TotalConnections is deprecated — no longer tracked per-connection.
// Returns 0 for backward compatibility.
func (t *Tracker) TotalConnections() int64 {
	return 0
}

// InboundSpeed returns the last observed inbound (download) speed in bytes/second.
// Lock-free: reads from live snapshot.
func (t *Tracker) InboundSpeed() int64 {
	return t.live.Load().inSpeed / 10
}

// OutboundSpeed returns the last observed outbound (upload) speed in bytes/second.
// Lock-free: reads from live snapshot.
func (t *Tracker) OutboundSpeed() int64 {
	return t.live.Load().outSpeed / 10
}
