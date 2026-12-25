package relay

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func testPlain(t testing.TB, target string) []Rule {
	t.Helper()
	var k [32]byte
	rand.Read(k[:])
	r := Rule{ID: 1, TargetID: 2, Version: strings.Repeat("a", 64), Plain: true, AuthKey: base64.StdEncoding.EncodeToString(k[:])}
	reserve := func() net.Listener {
		for range 100 {
			l, e := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", 10000+mathrand.IntN(38000)))
			if e != nil {
				continue
			}
			u, e := net.ListenUDP("udp", &net.UDPAddr{Port: l.Addr().(*net.TCPAddr).Port})
			if e == nil {
				u.Close()
				return l
			}
			l.Close()
		}
		t.Fatal("no port")
		return nil
	}
	l, a := reserve(), reserve()
	defer l.Close()
	defer a.Close()
	landing, entry := r, r
	landing.Listen = l.Addr().(*net.TCPAddr).Port
	landing.Role = "landing"
	landing.Destination = target
	entry.Listen = a.Addr().(*net.TCPAddr).Port
	entry.Role = "entry"
	entry.Destination = l.Addr().String()
	return []Rule{landing, entry}
}

func TestPlainForward(t *testing.T) {
	// Windows may reserve a UDP port that is free for TCP. Keep both
	// sockets bound while selecting a port for this dual-protocol fixture.
	var tcp net.Listener
	var udp *net.UDPConn
	var e error
	for range 100 {
		tcp, e = net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", 10000+mathrand.IntN(38000)))
		if e != nil {
			continue
		}
		udp, e = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tcp.Addr().(*net.TCPAddr).Port})
		if e == nil {
			break
		}
		tcp.Close()
	}
	if e != nil {
		t.Fatal(e)
	}
	defer tcp.Close()
	defer udp.Close()
	port := tcp.Addr().(*net.TCPAddr).Port
	r := testPlain(t, tcp.Addr().String())
	if t.Name() == "TestManyLanes" {
		r[0].Lanes = 3
		r[1].Lanes = 3
	}
	m := New(nil)
	defer m.Close()
	m.Sync(t.Context(), r)
	if len(m.routes) != 2 {
		t.Fatal("missing routes")
	}
	dest := fmt.Sprintf("127.0.0.1:%d", r[1].Listen)
	deadline := time.Now().Add(6 * time.Second)
	tcp.(*net.TCPListener).SetDeadline(deadline)
	udp.SetDeadline(deadline)
	c, e := net.DialTimeout("tcp4", dest, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(deadline)
	data := bytes.Repeat([]byte("relay"), 17000)
	go func() { c.Write(data); c.(*net.TCPConn).CloseWrite() }()
	peer, e := tcp.Accept()
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	peer.SetDeadline(deadline)
	got, e := io.ReadAll(peer)
	if e != nil || !bytes.Equal(got, data) {
		t.Fatal(len(got), e)
	}
	peer.Write([]byte("ok"))
	peer.Close()
	if got, e := io.ReadAll(c); e != nil || string(got) != "ok" {
		t.Fatal(e, string(got))
	}
	u, e := net.Dial("udp4", dest)
	if e != nil {
		t.Fatal(e)
	}
	defer u.Close()
	u.SetDeadline(deadline)
	for _, size := range []int{1, 1100, 1400, 32000} {
		buf := make([]byte, 65535)
		u.Write(data[:size])
		n, a, e := udp.ReadFromUDP(buf)
		if e != nil || !bytes.Equal(buf[:n], data[:size]) {
			t.Fatal("uplink", n, size, e)
		}
		f := Lookup(port, a.IP.String(), uint16(a.Port))
		if f.Source("") != "127.0.0.1" || f.EntryID() != 1 {
			t.Fatal("source")
		}
		f.Authenticate(7)
		udp.WriteToUDP(buf[:n], a)
		n, e = u.Read(buf)
		if e != nil || !bytes.Equal(buf[:n], data[:size]) {
			t.Fatal("downlink", n, size, e)
		}
	}
	rt := m.routes[key{1, "landing"}]
	for time.Now().Before(deadline) {
		if rt.stats.udp.Load() == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if rt.stats.udp.Load() != 1 {
		t.Fatal("udp not active")
	}
	m.Sync(t.Context(), nil)
	if rt.meter.closed[7] != [2]int64{34501, 34501} {
		t.Fatal(rt.meter.closed)
	}
}

func TestDatagramIntegrity(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	l := plainLink{rx: newSigner(key)}
	tx := newSigner(key)
	packet := make([]byte, 24+udpHeader+tagSize)
	binary.BigEndian.PutUint64(packet[16:], 1)
	copy(packet[len(packet)-tagSize:], tx.tag(packet[:len(packet)-tagSize]))
	packet[24] ^= 1
	if l.verify(packet) {
		t.Fatal("accepted forged source")
	}
	packet[24] ^= 1
	if !l.verify(packet) || l.verify(packet) {
		t.Fatal("lost valid datagram or accepted replay")
	}
	var w replayWindow
	if !w.accept(1025) || !w.accept(100) || w.accept(100) || w.accept(1) || w.accept(0) {
		t.Fatal("reordering")
	}
}
func TestWrongAuth(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() { defer b.Close(); authenticate(b, bytes.Repeat([]byte{1}, 32), true) }()
	if _, e := authenticate(a, bytes.Repeat([]byte{2}, 32), false); e == nil {
		t.Fatal("wrong key")
	}
}
func TestRecordIntegrity(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := authConn{Conn: a, rx: newSigner(make([]byte, 32))}
	go func() { b.Write(append([]byte{0, 1, 5}, make([]byte, tagSize)...)) }()
	if _, e := c.Read(make([]byte, 1)); e != errAuth {
		t.Fatal("accepted tampered frame", e)
	}
}
func BenchmarkPlainTransfer(b *testing.B) {
	a, z := net.Pipe()
	defer a.Close()
	defer z.Close()
	k := make([]byte, 32)
	c, d := authConn{Conn: a, tx: newSigner(k)}, authConn{Conn: z, rx: newSigner(k)}
	data := make([]byte, blockSize)
	go io.Copy(io.Discard, &d)
	b.SetBytes(blockSize)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, e := c.Write(data); e != nil {
			b.Fatal(e)
		}
	}
}
func BenchmarkDatagramMAC(b *testing.B) {
	s := newSigner(make([]byte, 32))
	buf := make([]byte, 1100)
	b.ReportAllocs()
	b.SetBytes(1100)
	for b.Loop() {
		s.tag(buf)
	}
}
func TestWarmAndCold(t *testing.T) {
	target, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer target.Close()
	rs := testPlain(t, target.Addr().String())
	rs[0].Pool = 2
	rs[1].Pool = 2
	m := New(nil)
	defer m.Close()
	m.Sync(t.Context(), rs)
	entry := m.routes[key{1, "entry"}]
	landing := m.routes[key{1, "landing"}]
	deadline := time.Now().Add(5 * time.Second)
	for len(entry.idle) != 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(entry.idle) != 2 || len(landing.reserved) != 2 {
		t.Fatal("idle tunnels not prepared")
	}
	target.(*net.TCPListener).SetDeadline(time.Now().Add(60 * time.Millisecond))
	if c, err := target.Accept(); err == nil {
		c.Close()
		t.Fatal("idle tunnel reached kernel")
	}
	for i := 0; i < 2; i++ {
		if i == 1 {
			select {
			case old := <-entry.idle:
				old.Close()
			default:
			}
		}
		c, e := entry.streamConn(netip.MustParseAddr("192.0.2.7"))
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(deadline)
		target.(*net.TCPListener).SetDeadline(deadline)
		p, e := target.Accept()
		if e != nil {
			c.Close()
			t.Fatal(e)
		}
		p.SetDeadline(deadline)
		c.Write([]byte("ok"))
		var b [2]byte
		if _, e = io.ReadFull(p, b[:]); e != nil || string(b[:]) != "ok" {
			t.Fatal("data", e)
		}
		f := Lookup(target.Addr().(*net.TCPAddr).Port, "127.0.0.1", uint16(p.RemoteAddr().(*net.TCPAddr).Port))
		if f.Source("") != "192.0.2.7" {
			t.Fatal("wrong IP")
		}
		p.Close()
		c.Close()
	}
	m.Sync(t.Context(), nil)
	if len(entry.idle) != 0 || len(landing.reserved) != 0 {
		t.Fatal("idle sockets leaked")
	}
}

func TestManyLanes(t *testing.T) { TestPlainForward(t) }
func BenchmarkFragments(b *testing.B) {
	packets := [][]byte{make([]byte, udpHeader+udpPiece), make([]byte, udpHeader+300)}
	for i, p := range packets {
		p[15] = 1
		p[17] = 1
		p[22] = byte(i)
		p[23] = 2
	}
	r := make(reassembly)
	now := time.Now()
	b.ReportAllocs()
	b.SetBytes(1400)
	for b.Loop() {
		r.decode(packets[0], now)
		_, data, ok := r.decode(packets[1], now)
		if !ok {
			b.Fatal("incomplete")
		}
		udpBuffers.Put((*[maxPacket]byte)(data[:maxPacket]))
	}
}
