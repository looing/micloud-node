package singbox

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	singM "github.com/sagernet/sing/common/metadata"
	"golang.org/x/time/rate"
)

func TestSingBoxCapabilities(t *testing.T) {
	s := New(config.KernelConfig{Type: "sing-box"})
	caps := s.Capabilities()
	if !caps.PerUserSpeedLimit || !caps.DeviceLimit || !caps.AliveIPTracking || !caps.ForceCloseUser {
		t.Fatalf("unexpected sing-box capabilities: %+v", caps)
	}
	if caps.BuiltInTrafficStats || caps.ForceCloseConnection {
		t.Fatalf("unexpected sing-box capabilities: %+v", caps)
	}
	protocols := s.Protocols()
	found := false
	for _, protocol := range protocols {
		if protocol == "hysteria" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("Protocols() missing hysteria: %v", protocols)
	}
}

type testConn struct {
	closed bool
	reads  [][]byte
	writes [][]byte
}

func (c *testConn) Read(b []byte) (int, error) {
	if len(c.reads) == 0 {
		return 0, errors.New("eof")
	}
	chunk := c.reads[0]
	c.reads = c.reads[1:]
	n := copy(b, chunk)
	return n, nil
}

func (c *testConn) Write(b []byte) (int, error) {
	cp := append([]byte(nil), b...)
	c.writes = append(c.writes, cp)
	return len(b), nil
}

func (c *testConn) Close() error                     { c.closed = true; return nil }
func (c *testConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *testConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *testConn) SetDeadline(time.Time) error      { return nil }
func (c *testConn) SetReadDeadline(time.Time) error  { return nil }
func (c *testConn) SetWriteDeadline(time.Time) error { return nil }

func testInboundContext(uuid, ip string) adapter.InboundContext {
	return adapter.InboundContext{
		User:   uuid,
		Source: singM.Socksaddr{Addr: netip.MustParseAddr(ip)},
	}
}

func TestConnTrackerRoutedConnectionTracksTrafficAndAliveIPs(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	base := &testConn{reads: [][]byte{[]byte("hello")}}

	wrapped := tracker.RoutedConnection(context.Background(), base, testInboundContext("uuid-1", "1.1.1.1"), nil, nil)

	buf := make([]byte, 16)
	n, err := wrapped.Read(buf)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if n != 5 {
		t.Fatalf("Read() bytes = %d, want 5", n)
	}
	if _, err := wrapped.Write([]byte("bye")); err != nil {
		t.Fatalf("Write() error = %v", err)
	}

	traffic, aliveIPs, connCount := tracker.GetUserTraffic()
	if got := traffic[1]; got != [2]int64{5, 3} {
		t.Fatalf("traffic[1] = %v, want [5 3]", got)
	}
	if !aliveIPs[1]["1.1.1.1"] {
		t.Fatal("expected alive IP to include source address")
	}
	if connCount != 1 {
		t.Fatalf("connCount = %d, want 1", connCount)
	}

	if err := wrapped.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	_, aliveIPs, connCount = tracker.GetUserTraffic()
	if aliveIPs[1] != nil {
		t.Fatalf("aliveIPs after close = %v, want nil", aliveIPs[1])
	}
	if connCount != 0 {
		t.Fatalf("connCount after close = %d, want 0", connCount)
	}
}

func TestConnTrackerRoutedConnectionRejectsWhenDeviceLimitExceeded(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetDeviceLimitFunc(func(uuid string) (int, bool) {
		if uuid != "uuid-1" {
			return 0, false
		}
		return 1, true
	})

	first := &testConn{}
	wrapped1 := tracker.RoutedConnection(context.Background(), first, testInboundContext("uuid-1", "1.1.1.1"), nil, nil)
	if wrapped1 == first {
		t.Fatal("expected first connection to be wrapped")
	}

	second := &testConn{}
	wrapped2 := tracker.RoutedConnection(context.Background(), second, testInboundContext("uuid-1", "2.2.2.2"), nil, nil)
	if wrapped2 != second {
		t.Fatal("expected rejected connection to be returned unwrapped")
	}
	if !second.closed {
		t.Fatal("expected rejected connection to be closed")
	}
}

func TestConnTrackerCheckDeviceGateMergesFreshGlobalDevices(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	us := tracker.users[1]
	us.addConn("1.1.1.1")
	tracker.UpdateGlobalDevices(map[int][]string{1: {"9.9.9.9"}})

	if tracker.checkDeviceGate(us, 1, "2.2.2.2", 2) {
		t.Fatal("expected lexicographically earlier candidate to remain allowed")
	}
	if !tracker.checkDeviceGate(us, 1, "99.99.99.99", 2) {
		t.Fatal("expected merged local+global device state to reject lexicographically later third device")
	}
	if tracker.checkDeviceGate(us, 1, "1.1.1.1", 2) {
		t.Fatal("existing local IP should still be allowed")
	}
	if tracker.checkDeviceGate(us, 1, "9.9.9.9", 2) {
		t.Fatal("existing global IP should still be allowed")
	}
}

func TestConnTrackerCheckDeviceGateLocalOnlyRanking(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	us := tracker.users[1]
	us.addConn("1.1.1.1")

	// No fresh global state (stale) → local-only decision. Existing IP is
	// always allowed; a new IP is admitted only if it sorts among the
	// smallest `limit` entries.
	if tracker.checkDeviceGate(us, 1, "1.1.1.1", 1) {
		t.Fatal("existing local IP should be allowed")
	}
	if tracker.checkDeviceGate(us, 1, "0.0.0.0", 1) {
		t.Fatal("lexicographically smaller new IP should win the only slot")
	}
	if !tracker.checkDeviceGate(us, 1, "2.2.2.2", 1) {
		t.Fatal("lexicographically larger new IP should be rejected")
	}
	if tracker.checkDeviceGate(us, 1, "2.2.2.2", 2) {
		t.Fatal("second slot should admit the new IP")
	}
}

func TestConnTrackerCheckDeviceGateDedupsLocalAndGlobal(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	us := tracker.users[1]
	us.addConn("2.2.2.2")
	us.addConn("4.4.4.4")
	tracker.UpdateGlobalDevices(map[int][]string{1: {"1.1.1.1", "4.4.4.4"}})

	// Union is {1.1.1.1, 2.2.2.2, 4.4.4.4}; 4.4.4.4 appears in both sets and
	// must be counted once. Candidate 4.4.4.5 ranks after all three union
	// members, so limit=3 rejects and limit=4 admits.
	if !tracker.checkDeviceGate(us, 1, "4.4.4.5", 3) {
		t.Fatal("candidate ranked fourth should be rejected with limit=3")
	}
	if tracker.checkDeviceGate(us, 1, "4.4.4.5", 4) {
		t.Fatal("candidate ranked fourth should be admitted with limit=4")
	}

	// Candidate 1.5.1.1 ranks between union members 1.1.1.1 and 2.2.2.2.
	if tracker.checkDeviceGate(us, 1, "1.5.1.1", 2) {
		t.Fatal("candidate ranked second should be admitted with limit=2")
	}
	if !tracker.checkDeviceGate(us, 1, "1.5.1.1", 1) {
		t.Fatal("candidate ranked second should be rejected with limit=1")
	}
}

func TestConnTrackerCheckDeviceGateConcurrentGlobalUpdates(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	us := tracker.users[1]
	us.addConn("1.1.1.1")

	done := make(chan struct{})
	go func() {
		for i := 0; i < 200; i++ {
			tracker.UpdateGlobalDevices(map[int][]string{1: {"2.2.2.2"}})
		}
		close(done)
	}()
	for i := 0; i < 200; i++ {
		tracker.checkDeviceGate(us, 1, "1.1.1.1", 2)
		tracker.checkDeviceGate(us, 1, "3.3.3.3", 2)
	}
	<-done
}

func TestSingBoxCloseConnectionIsNoOp(t *testing.T) {
	s := New(config.KernelConfig{Type: "sing-box"})
	if err := s.CloseConnection(context.Background(), "any-id"); err != nil {
		t.Fatalf("CloseConnection() error = %v, want nil", err)
	}
}

func TestConnTrackerConcurrentConnectCloseAccounting(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1, "uuid-2": 2})

	const (
		workers    = 16
		iterations = 25
	)
	entries := []struct {
		uuid string
		ip   string
	}{
		{"uuid-1", "1.1.1.1"},
		{"uuid-1", "1.1.1.2"},
		{"uuid-2", "2.2.2.2"},
		{"uuid-2", "2.2.2.3"},
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				e := entries[(w+i)%len(entries)]
				base := &testConn{reads: [][]byte{[]byte("hello")}}
				conn := tracker.RoutedConnection(context.Background(), base, testInboundContext(e.uuid, e.ip), nil, nil)
				b := make([]byte, 8)
				if n, err := conn.Read(b); err != nil || n != 5 {
					t.Errorf("Read() = (%d, %v), want (5, nil)", n, err)
				}
				if _, err := conn.Write([]byte("hi")); err != nil {
					t.Errorf("Write() error = %v", err)
				}
				if err := conn.Close(); err != nil {
					t.Errorf("Close() error = %v", err)
				}
				// Closing twice must be idempotent and not double-decrement stats.
				if err := conn.Close(); err != nil {
					t.Errorf("second Close() error = %v", err)
				}
			}
		}(w)
	}
	wg.Wait()

	traffic, aliveIPs, connCount := tracker.GetUserTraffic()
	if connCount != 0 {
		t.Fatalf("connCount = %d, want 0", connCount)
	}
	if len(aliveIPs) != 0 {
		t.Fatalf("aliveIPs = %v, want empty", aliveIPs)
	}
	// Every (uuid, ip) entry is used workers*iterations/4 times; each user
	// owns two entries, so each user sees half of all connections.
	const perUserConns = workers * iterations / 2
	wantTraffic := [2]int64{perUserConns * 5, perUserConns * 2}
	for _, uid := range []int{1, 2} {
		if got := traffic[uid]; got != wantTraffic {
			t.Fatalf("traffic[%d] = %v, want %v", uid, got, wantTraffic)
		}
	}
}

func TestConnTrackerRateLimitReusesTimerAndThrottles(t *testing.T) {
	const (
		rateBytesPerSec = 400 // 40-byte chunk after the burst waits ~100ms
		burstBytes      = 40
		chunkBytes      = 40
	)

	newLimited := func(t *testing.T) (*trackedConn, *testConn) {
		t.Helper()
		tracker := NewConnTracker(0)
		tracker.SetUserMap(map[string]int{"uuid-1": 1})
		lim := rate.NewLimiter(rate.Limit(rateBytesPerSec), burstBytes)
		tracker.SetSpeedLimitFunc(func(uuid string) *rate.Limiter {
			if uuid == "uuid-1" {
				return lim
			}
			return nil
		})
		base := &testConn{reads: [][]byte{make([]byte, chunkBytes), make([]byte, chunkBytes), make([]byte, chunkBytes)}}
		wrapped := tracker.RoutedConnection(context.Background(), base, testInboundContext("uuid-1", "1.1.1.1"), nil, nil).(*trackedConn)
		return wrapped, base
	}

	// Write path: first chunk consumes the full burst immediately; the next
	// two chunks each wait ~100ms and reuse the same timer.
	writeConn, writeBase := newLimited(t)
	start := time.Now()
	if n, err := writeConn.Write(make([]byte, chunkBytes)); err != nil || n != chunkBytes {
		t.Fatalf("first Write() = (%d, %v), want (%d, nil)", n, err, chunkBytes)
	}
	if elapsed := time.Since(start); elapsed > 60*time.Millisecond {
		t.Fatalf("first Write() took %v, want immediate", elapsed)
	}
	start = time.Now()
	if n, err := writeConn.Write(make([]byte, chunkBytes)); err != nil || n != chunkBytes {
		t.Fatalf("second Write() = (%d, %v), want (%d, nil)", n, err, chunkBytes)
	}
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond {
		t.Fatalf("second Write() took %v, want >= ~100ms throttle", elapsed)
	}
	writeTimer := writeConn.writeWait.timer
	if writeTimer == nil {
		t.Fatal("expected throttled Write to create a reusable timer")
	}
	start = time.Now()
	if n, err := writeConn.Write(make([]byte, chunkBytes)); err != nil || n != chunkBytes {
		t.Fatalf("third Write() = (%d, %v), want (%d, nil)", n, err, chunkBytes)
	}
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond {
		t.Fatalf("third Write() took %v, want >= ~100ms throttle", elapsed)
	}
	if writeConn.writeWait.timer != writeTimer {
		t.Fatal("expected Write timer to be reused across throttled chunks")
	}
	if len(writeBase.writes) != 3 {
		t.Fatalf("underlying Write calls = %d, want 3", len(writeBase.writes))
	}

	// Read path uses its own timer (Read and Write may run concurrently).
	readConn, _ := newLimited(t)
	rbuf := make([]byte, chunkBytes)
	start = time.Now()
	if n, err := readConn.Read(rbuf); err != nil || n != chunkBytes {
		t.Fatalf("first Read() = (%d, %v), want (%d, nil)", n, err, chunkBytes)
	}
	if elapsed := time.Since(start); elapsed > 60*time.Millisecond {
		t.Fatalf("first Read() took %v, want immediate", elapsed)
	}
	start = time.Now()
	if n, err := readConn.Read(rbuf); err != nil || n != chunkBytes {
		t.Fatalf("second Read() = (%d, %v), want (%d, nil)", n, err, chunkBytes)
	}
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond {
		t.Fatalf("second Read() took %v, want >= ~100ms throttle", elapsed)
	}
	readTimer := readConn.readWait.timer
	if readTimer == nil {
		t.Fatal("expected throttled Read to create a reusable timer")
	}
	start = time.Now()
	if n, err := readConn.Read(rbuf); err != nil || n != chunkBytes {
		t.Fatalf("third Read() = (%d, %v), want (%d, nil)", n, err, chunkBytes)
	}
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond {
		t.Fatalf("third Read() took %v, want >= ~100ms throttle", elapsed)
	}
	if readConn.readWait.timer != readTimer {
		t.Fatal("expected Read timer to be reused across throttled chunks")
	}
	if readConn.writeWait.timer != nil {
		t.Fatal("expected Read path not to allocate a Write timer")
	}
}

func TestConnTrackerCountFuncRateLimitThrottlesAndHonorsCancel(t *testing.T) {
	const (
		rateBytesPerSec = 400
		burstBytes      = 40
	)
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	lim := rate.NewLimiter(rate.Limit(rateBytesPerSec), burstBytes)
	tracker.SetSpeedLimitFunc(func(uuid string) *rate.Limiter { return lim })

	ctx, cancel := context.WithCancel(context.Background())
	base := &testConn{}
	wrapped := tracker.RoutedConnection(ctx, base, testInboundContext("uuid-1", "1.1.1.1"), nil, nil).(*trackedConn)
	_, counts := wrapped.UnwrapReader()
	if len(counts) != 1 {
		t.Fatalf("UnwrapReader() returned %d count funcs, want 1", len(counts))
	}
	count := counts[0]

	start := time.Now()
	count(40) // fast path: consumes the full burst
	if elapsed := time.Since(start); elapsed > 60*time.Millisecond {
		t.Fatalf("first count() took %v, want immediate", elapsed)
	}
	start = time.Now()
	count(40)
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond {
		t.Fatalf("second count() took %v, want >= ~100ms throttle", elapsed)
	}

	// A cancelled context must abort a pending wait immediately instead of
	// blocking for the full refill interval.
	cancel()
	start = time.Now()
	count(40)
	if elapsed := time.Since(start); elapsed > 60*time.Millisecond {
		t.Fatalf("count() with cancelled context took %v, want immediate abort", elapsed)
	}

	traffic, _, _ := tracker.GetUserTraffic()
	if got := traffic[1][0]; got != 120 {
		t.Fatalf("upload traffic = %d, want 120", got)
	}
}

// testPacketConn is a minimal network.PacketConn for UDP wrapper tests.
type testPacketConn struct {
	payloads [][]byte
	written  int
	closed   bool
}

func (c *testPacketConn) ReadPacket(buffer *buf.Buffer) (singM.Socksaddr, error) {
	if len(c.payloads) == 0 {
		return singM.Socksaddr{}, errors.New("eof")
	}
	payload := c.payloads[0]
	c.payloads = c.payloads[1:]
	if _, err := buffer.Write(payload); err != nil {
		return singM.Socksaddr{}, err
	}
	return singM.ParseSocksaddrHostPort("1.1.1.1", 443), nil
}

func (c *testPacketConn) WritePacket(buffer *buf.Buffer, _ singM.Socksaddr) error {
	c.written += buffer.Len()
	return nil
}

func (c *testPacketConn) Close() error                     { c.closed = true; return nil }
func (c *testPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *testPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *testPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *testPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestConnTrackerPacketConnRateLimitReusesTimer(t *testing.T) {
	const (
		rateBytesPerSec = 400
		burstBytes      = 40
		chunkBytes      = 40
	)
	newPacketTracker := func(t *testing.T, payloads [][]byte) (*trackedPacketConn, *testPacketConn) {
		t.Helper()
		tracker := NewConnTracker(0)
		tracker.SetUserMap(map[string]int{"uuid-1": 1})
		lim := rate.NewLimiter(rate.Limit(rateBytesPerSec), burstBytes)
		tracker.SetSpeedLimitFunc(func(uuid string) *rate.Limiter { return lim })
		base := &testPacketConn{payloads: payloads}
		wrapped := tracker.RoutedPacketConnection(context.Background(), base, testInboundContext("uuid-1", "1.1.1.1"), nil, nil).(*trackedPacketConn)
		return wrapped, base
	}

	payloads := [][]byte{make([]byte, chunkBytes), make([]byte, chunkBytes), make([]byte, chunkBytes)}
	readConn, _ := newPacketTracker(t, payloads)
	readOnce := func() time.Duration {
		start := time.Now()
		b := buf.New()
		if _, err := readConn.ReadPacket(b); err != nil {
			t.Fatalf("ReadPacket() error = %v", err)
		}
		b.Release()
		return time.Since(start)
	}
	if elapsed := readOnce(); elapsed > 60*time.Millisecond {
		t.Fatalf("first ReadPacket() took %v, want immediate", elapsed)
	}
	if elapsed := readOnce(); elapsed < 60*time.Millisecond {
		t.Fatalf("second ReadPacket() took %v, want >= ~100ms throttle", elapsed)
	}
	readTimer := readConn.readWait.timer
	if readTimer == nil {
		t.Fatal("expected throttled ReadPacket to create a reusable timer")
	}
	if elapsed := readOnce(); elapsed < 60*time.Millisecond {
		t.Fatalf("third ReadPacket() took %v, want >= ~100ms throttle", elapsed)
	}
	if readConn.readWait.timer != readTimer {
		t.Fatal("expected ReadPacket timer to be reused across throttled packets")
	}

	dest := singM.ParseSocksaddrHostPort("1.1.1.1", 443)
	writeConn, writeBase := newPacketTracker(t, nil)
	writeOnce := func() time.Duration {
		start := time.Now()
		if err := writeConn.WritePacket(buf.As(make([]byte, chunkBytes)), dest); err != nil {
			t.Fatalf("WritePacket() error = %v", err)
		}
		return time.Since(start)
	}
	if elapsed := writeOnce(); elapsed > 60*time.Millisecond {
		t.Fatalf("first WritePacket() took %v, want immediate", elapsed)
	}
	if elapsed := writeOnce(); elapsed < 60*time.Millisecond {
		t.Fatalf("second WritePacket() took %v, want >= ~100ms throttle", elapsed)
	}
	writeTimer := writeConn.writeWait.timer
	if writeTimer == nil {
		t.Fatal("expected throttled WritePacket to create a reusable timer")
	}
	if elapsed := writeOnce(); elapsed < 60*time.Millisecond {
		t.Fatalf("third WritePacket() took %v, want >= ~100ms throttle", elapsed)
	}
	if writeConn.writeWait.timer != writeTimer {
		t.Fatal("expected WritePacket timer to be reused across throttled packets")
	}
	if writeBase.written != 3*chunkBytes {
		t.Fatalf("underlying written bytes = %d, want %d", writeBase.written, 3*chunkBytes)
	}
}

func TestRateLimitedWrappersReuseTimerAndHonorCancel(t *testing.T) {
	const (
		rateBytesPerSec = 400
		burstBytes      = 40
		chunkBytes      = 40
	)

	w := &RateLimitedWriter{
		writer:  &testConn{},
		limiter: rate.NewLimiter(rate.Limit(rateBytesPerSec), burstBytes),
		ctx:     context.Background(),
	}
	start := time.Now()
	if n, err := w.Write(make([]byte, chunkBytes)); err != nil || n != chunkBytes {
		t.Fatalf("first Write() = (%d, %v), want (%d, nil)", n, err, chunkBytes)
	}
	if elapsed := time.Since(start); elapsed > 60*time.Millisecond {
		t.Fatalf("first Write() took %v, want immediate", elapsed)
	}
	start = time.Now()
	if _, err := w.Write(make([]byte, chunkBytes)); err != nil {
		t.Fatalf("second Write() error = %v", err)
	}
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond {
		t.Fatalf("second Write() took %v, want >= ~100ms throttle", elapsed)
	}
	writeTimer := w.wait.timer
	if writeTimer == nil {
		t.Fatal("expected RateLimitedWriter to keep a reusable timer")
	}
	start = time.Now()
	if _, err := w.Write(make([]byte, chunkBytes)); err != nil {
		t.Fatalf("third Write() error = %v", err)
	}
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond {
		t.Fatalf("third Write() took %v, want >= ~100ms throttle", elapsed)
	}
	if w.wait.timer != writeTimer {
		t.Fatal("expected RateLimitedWriter timer to be reused")
	}

	reader := &testConn{reads: [][]byte{make([]byte, chunkBytes), make([]byte, chunkBytes), make([]byte, chunkBytes)}}
	r := &RateLimitedReadCloser{
		reader:  reader,
		limiter: rate.NewLimiter(rate.Limit(rateBytesPerSec), burstBytes),
		ctx:     context.Background(),
	}
	rbuf := make([]byte, chunkBytes)
	start = time.Now()
	if n, err := r.Read(rbuf); err != nil || n != chunkBytes {
		t.Fatalf("first Read() = (%d, %v), want (%d, nil)", n, err, chunkBytes)
	}
	if elapsed := time.Since(start); elapsed > 60*time.Millisecond {
		t.Fatalf("first Read() took %v, want immediate", elapsed)
	}
	start = time.Now()
	if _, err := r.Read(rbuf); err != nil {
		t.Fatalf("second Read() error = %v", err)
	}
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond {
		t.Fatalf("second Read() took %v, want >= ~100ms throttle", elapsed)
	}
	readTimer := r.wait.timer
	if readTimer == nil {
		t.Fatal("expected RateLimitedReadCloser to keep a reusable timer")
	}
	start = time.Now()
	if _, err := r.Read(rbuf); err != nil {
		t.Fatalf("third Read() error = %v", err)
	}
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond {
		t.Fatalf("third Read() took %v, want >= ~100ms throttle", elapsed)
	}
	if r.wait.timer != readTimer {
		t.Fatal("expected RateLimitedReadCloser timer to be reused")
	}

	// Cancellation semantics preserved for both wrappers.
	ctx, cancel := context.WithCancel(context.Background())
	wc := &RateLimitedWriter{writer: &testConn{}, limiter: rate.NewLimiter(rate.Limit(1), 1), ctx: ctx}
	if _, err := wc.Write([]byte("a")); err != nil {
		t.Fatalf("first cancelled Write() error = %v", err)
	}
	cancel()
	if _, err := wc.Write([]byte("a")); !errors.Is(err, context.Canceled) {
		t.Fatalf("second cancelled Write() error = %v, want context.Canceled", err)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	rc := &RateLimitedReadCloser{
		reader:  &testConn{reads: [][]byte{[]byte("a"), []byte("a")}},
		limiter: rate.NewLimiter(rate.Limit(1), 1),
		ctx:     ctx2,
	}
	cbuf := make([]byte, 8)
	if n, err := rc.Read(cbuf); err != nil || n != 1 {
		t.Fatalf("first cancelled Read() = (%d, %v), want (1, nil)", n, err)
	}
	cancel2()
	if n, err := rc.Read(cbuf); !errors.Is(err, context.Canceled) || n != 1 {
		t.Fatalf("second cancelled Read() = (%d, %v), want (1, context.Canceled)", n, err)
	}
}

func TestConnTrackerRateLimitHonorsContextCancellation(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"uuid-1": 1})
	tracker.SetSpeedLimitFunc(func(uuid string) *rate.Limiter {
		if uuid != "uuid-1" {
			return nil
		}
		return rate.NewLimiter(rate.Limit(1), 1)
	})

	readCtx, cancelRead := context.WithCancel(context.Background())
	readBase := &testConn{reads: [][]byte{[]byte("a"), []byte("a")}}
	readTracked := tracker.RoutedConnection(readCtx, readBase, testInboundContext("uuid-1", "1.1.1.1"), nil, nil).(*trackedConn)
	buf := make([]byte, 8)
	if n, err := readTracked.Read(buf); err != nil || n != 1 {
		t.Fatalf("first Read() = (%d, %v), want (1, nil)", n, err)
	}
	cancelRead()
	if n, err := readTracked.Read(buf); !errors.Is(err, context.Canceled) || n != 1 {
		t.Fatalf("second Read() = (%d, %v), want (1, context canceled)", n, err)
	}

	writeCtx, cancelWrite := context.WithCancel(context.Background())
	writeBase := &testConn{}
	writeTracked := tracker.RoutedConnection(writeCtx, writeBase, testInboundContext("uuid-1", "1.1.1.2"), nil, nil).(*trackedConn)
	if n, err := writeTracked.Write([]byte("a")); err != nil || n != 1 {
		t.Fatalf("first Write() = (%d, %v), want (1, nil)", n, err)
	}
	cancelWrite()
	if n, err := writeTracked.Write([]byte("a")); !errors.Is(err, context.Canceled) || n != 0 {
		t.Fatalf("second Write() = (%d, %v), want (0, context canceled)", n, err)
	}
}
