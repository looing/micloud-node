//go:build integration

package service

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	mathrand "math/rand/v2"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/relay"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
)

// Reserve numbers usable on both transports. Windows can exclude a
// range for UDP independently from TCP.
func dualListener(t *testing.T) net.Listener {
	t.Helper()
	for i := 0; i < 256; i++ {
		// Windows may reserve hundreds of consecutive dynamic UDP ports.
		port := 10000 + mathrand.IntN(38000)
		l, e := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if e != nil {
			continue
		}
		u, err := net.ListenUDP("udp", &net.UDPAddr{Port: port})
		if err == nil {
			u.Close()
			return l
		}
		l.Close()
	}
	t.Fatal("no dual transport port")
	return nil
}

func testRoute(t *testing.T, id int, addr string) []relay.Rule {
	t.Helper()
	identity := func(role string) (string, string) {
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		name := role + ".micloud.invalid"
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
		der, e := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
		if e != nil {
			t.Fatal(e)
		}
		return base64.StdEncoding.EncodeToString(priv.Seed()), base64.StdEncoding.EncodeToString(der)
	}
	a, b := dualListener(t), dualListener(t)
	defer a.Close()
	defer b.Close()
	ls, lc := identity("landing")
	es, ec := identity("entry")
	v := strings.Repeat("c", 64)
	return []relay.Rule{
		{ID: id, TargetID: 8, Version: v, Role: "landing", Listen: a.Addr().(*net.TCPAddr).Port, Destination: addr, Seed: ls, Certificate: lc, Peer: ec},
		{ID: id, TargetID: 8, Version: v, Role: "entry", Listen: b.Addr().(*net.TCPAddr).Port, Destination: a.Addr().String(), Seed: es, Certificate: ec, Peer: lc},
	}
}

func testManagedRelayKernels(t *testing.T) {
	withKernels(t, func(t *testing.T, s *Service, addr string, port int) {
		samples := make(chan relay.Report, 12)
		m := relay.New(func(r relay.Report) error { samples <- r; return nil })
		defer m.Close()
		rules := append(testRoute(t, 11, addr), testRoute(t, 12, addr)...)
		rules[0].Pool = 2
		rules[1].Pool = 2
		// Exercise both transports against the same kernel and billing account.
		key := rules[2].Seed
		for i := 2; i < len(rules); i++ {
			r := &rules[i]
			r.Plain, r.AuthKey = true, key
			r.Seed, r.Peer, r.Certificate = "", "", ""
		}
		m.Sync(t.Context(), rules)
		_, rawPort, _ := net.SplitHostPort(addr)
		direct, _ := strconv.Atoi(rawPort)
		for _, r := range []relay.Rule{rules[1], rules[3], rules[1], {Listen: direct}} {
			// 127.0.0.2 is the client address. The local hop to the kernel uses .1.
			d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}
			c, e := d.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(r.Listen))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(4 * time.Second))
			req := append([]byte{0}, bytes.Repeat([]byte{0x11}, 16)...)
			req = append(req, 0, 1, byte(port>>8), byte(port), 1, 127, 0, 0, 1, 42)
			if _, e = c.Write(req); e != nil {
				t.Fatal(e)
			}
			var b [3]byte
			if _, e = io.ReadFull(c, b[:]); e != nil || b != [3]byte{0, 0, 42} {
				t.Fatalf("echo %v: %v", b, e)
			}
			m.Sync(t.Context(), rules)
			if e := exchange(c, []byte("hello"), time.Second); e != nil {
				t.Fatal(e)
			}
		}
		via := make(map[int]map[int][2]int64)
		traffic, ips, _, e := s.kernel.(routedKernel).GetRoutedTraffic(t.Context(), via)
		deadline := time.Now().Add(time.Second)
		for traffic[1] != [2]int64{24, 24} && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
			via = make(map[int]map[int][2]int64)
			traffic, ips, _, e = s.kernel.(routedKernel).GetRoutedTraffic(t.Context(), via)
		}
		if traffic[1] != [2]int64{24, 24} {
			t.Fatalf("wrong authenticated payload %v", traffic)
		}
		for i, n := range via[12][1] {
			if n <= 0 || via[11][1][i] != 2*n || traffic[1][i] != 4*n {
				t.Fatalf("mixed attribution: total=%v via=%v", traffic, via)
			}
		}
		if e != nil || !ips[1]["127.0.0.2"] || len(ips[1]) != 1 {
			t.Fatalf("real peer: %v %v", ips, e)
		}
		m.Sync(t.Context(), nil)
		totals := map[int]int64{}
		for len(samples) > 0 {
			sample := <-samples
			totals[sample.ID] += sample.Traffic[1][0]
		}
		if totals[11] == 0 || totals[12] == 0 || totals[11] != totals[12]*2 {
			t.Fatalf("wrong entry attribution %v", totals)
		}
		for _, r := range rules {
			l, e := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(r.Listen))
			if e != nil {
				t.Fatalf("listener leaked: %v", e)
			}
			l.Close()
		}
	})
}

func testManagedRelayUDP(t *testing.T) {
	t.Run("encrypted", func(t *testing.T) { udpTransport(t, false) })
	t.Run("plain", func(t *testing.T) { udpTransport(t, true) })
}
func udpTransport(t *testing.T, plain bool) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	var sample relay.Report
	m := relay.New(func(r relay.Report) error { sample = r; return nil })
	defer m.Close()
	rules := testRoute(t, 22, echo.LocalAddr().String())
	for i := range rules {
		rules[i].Lanes = 3
	}
	if plain {
		key := rules[0].Seed
		for i := range rules {
			r := &rules[i]
			r.Plain = true
			r.AuthKey = key
			r.Seed = ""
			r.Peer = ""
			r.Certificate = ""
		}
	}
	m.Sync(t.Context(), rules)
	d := net.Dialer{LocalAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}}
	c, err := d.Dial("udp4", "127.0.0.1:"+strconv.Itoa(rules[1].Listen))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	echo.SetDeadline(time.Now().Add(5 * time.Second))
	for _, size := range []int{1, 1400, 32000} {
		data := bytes.Repeat([]byte{7}, size)
		if _, err = c.Write(data); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 65535)
		n, a, e := echo.ReadFromUDP(buf)
		if e != nil || !bytes.Equal(buf[:n], data) {
			t.Fatalf("UDP %d: %v", n, e)
		}
		f := relay.Lookup(echo.LocalAddr().(*net.UDPAddr).Port, a.IP.String(), uint16(a.Port))
		if f.Source("") != "127.0.0.2" {
			t.Fatal("lost datagram identity")
		}
		f.Authenticate(55)
		if _, err = echo.WriteToUDP(data, a); err != nil {
			t.Fatal(err)
		}
		n, e = c.Read(buf)
		if e != nil || !bytes.Equal(buf[:n], data) {
			t.Fatalf("UDP reply %d: %v", n, e)
		}
	}
	m.Close()
	if sample.Traffic[55] != [2]int64{33401, 33401} {
		t.Fatalf("UDP sample %+v", sample.Traffic)
	}
}
func testManagedRelayWrongPeer(t *testing.T) {
	target := localListener(t)
	defer target.Close()
	good := testRoute(t, 1, target.Addr().String())
	bad := testRoute(t, 2, target.Addr().String())
	// An entry from another assigned route knows the address but has a different certificate.
	bad[1].Destination = good[1].Destination
	bad[1].Peer = good[1].Peer
	m := relay.New(nil)
	defer m.Close()
	m.Sync(t.Context(), []relay.Rule{good[0], bad[1]})
	c, e := net.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(bad[1].Listen))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.Write([]byte("test"))
	target.(*net.TCPListener).SetDeadline(time.Now().Add(500 * time.Millisecond))
	if conn, err := target.Accept(); err == nil {
		conn.Close()
		t.Fatal("accepted a foreign certificate")
	}
}

func testManagedRelayShadowsocksUDP(t *testing.T) {
	withLocalNode(t, "shadowsocks", kernel.TLSCert{}, func(c net.Conn) { c.Close() }, func(t *testing.T, s *Service, addr string, port int) {
		echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		defer echo.Close()
		var sample relay.Report
		m := relay.New(func(r relay.Report) error { sample = r; return nil })
		defer m.Close()
		rules := testRoute(t, 33, addr)
		m.Sync(t.Context(), rules)
		d := net.Dialer{LocalAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}}
		raw, err := d.Dial("udp4", "127.0.0.1:"+strconv.Itoa(rules[1].Listen))
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		client, err := shadowaead.New("aes-128-gcm", nil, sUserOne)
		if err != nil {
			t.Fatal(err)
		}
		c := client.DialPacketConn(raw)
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		echo.SetDeadline(time.Now().Add(4 * time.Second))
		message := []byte("datagram")
		if _, err = c.WriteTo(message, echo.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		n, a, err := echo.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(buf[:n], message) {
			t.Fatalf("UDP %d: %v", n, err)
		}
		if _, err = echo.WriteToUDP(message, a); err != nil {
			t.Fatal(err)
		}
		n, _, err = c.ReadFrom(buf)
		if err != nil || !bytes.Equal(buf[:n], message) {
			t.Fatalf("UDP reply %d: %v", n, err)
		}
		via := make(map[int]map[int][2]int64)
		traffic, ips, _, e := s.kernel.(routedKernel).GetRoutedTraffic(t.Context(), via)
		if via[33][1] != traffic[1] || via[33][1][0] == 0 || via[33][1][1] == 0 {
			t.Fatalf("UDP attribution total=%v via=%v", traffic, via)
		}
		if e != nil || !ips[1]["127.0.0.2"] || len(ips[1]) != 1 {
			t.Fatalf("UDP real peer: %v %v", ips, e)
		}
		m.Close()
		if sample.Traffic[1][0] < int64(len(message)) || sample.Traffic[1][1] < int64(len(message)) {
			t.Fatalf("UDP sample %+v", sample.Traffic)
		}
	})
}

func TestLocalRelay(t *testing.T) {
	t.Run("VLESS", testManagedRelayKernels)
	t.Run("UDP", testManagedRelayUDP)
	t.Run("Shadowsocks", testManagedRelayShadowsocksUDP)
	t.Run("Untrusted", testManagedRelayWrongPeer)
}
