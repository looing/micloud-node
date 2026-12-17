package relay

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestUDPReassembly(t *testing.T) {
	source := netip.MustParseAddrPort("[2001:db8::1]:32100")
	part := func(index byte, size int) []byte {
		b := make([]byte, udpHeader+size)
		ip := source.Addr().As16()
		copy(b, ip[:])
		binary.BigEndian.PutUint16(b[16:], source.Port())
		b[22], b[23] = index, 2
		for i := udpHeader; i < len(b); i++ {
			b[i] = index + 1
		}
		return b
	}
	first, last := part(0, udpPiece), part(1, 127)
	r := make(reassembly)
	now := time.Now()
	for _, b := range [][]byte{nil, part(0, 9), part(2, 4), last, last} {
		if _, _, ok := r.decode(b, now); ok {
			t.Fatal("delivered partial or duplicate")
		}
	}
	a, b, ok := r.decode(first, now)
	if !ok || a != source || !bytes.Equal(b, append(first[udpHeader:], last[udpHeader:]...)) || len(r) != 0 {
		t.Fatal("out of order reassembly")
	}
	r.decode(first, now)
	if _, _, ok := r.decode(last, now.Add(3*time.Second)); ok {
		t.Fatal("expired fragment")
	}
}
