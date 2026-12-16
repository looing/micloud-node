package singbox

import (
	"testing"

	N "github.com/sagernet/sing/common/network"
)

func TestReplacementByteTotals(t *testing.T) {
	old := NewConnTracker(0)
	old.SetUserMap(map[string]int{"first": 1})
	old.users[1].addConn("192.0.2.1")
	old.users[1].upload.Add(30)
	next := newReplacementTracker(old)
	next.SetUserMap(map[string]int{"new": 1})
	old.users[1].upload.Add(70)
	next.users[1].download.Add(45)
	counts, ips, n := next.GetUserTraffic()
	if n != 0 || len(ips) != 0 || counts[1] != [2]int64{100, 45} {
		t.Fatalf("snapshot %v %v %d", counts, ips, n)
	}
	if old.ActiveCount() != 1 {
		t.Fatal("old active count changed")
	}
}

func TestPacketCounterDirection(t *testing.T) {
	tr := NewConnTracker(0)
	tr.SetUserMap(map[string]int{"first": 1})
	c := &trackedPacketConn{PacketConn: &testPacketConn{}, us: tr.users[1]}
	_, reads := N.UnwrapCountPacketReader(c, nil)
	_, writes := N.UnwrapCountPacketWriter(c, nil)
	if len(reads) != 1 || len(writes) != 1 {
		t.Fatal("expected a single counter per direction")
	}
	reads[0](17)
	writes[0](31)
	totals, _, _ := tr.GetUserTraffic()
	if totals[1] != [2]int64{17, 31} {
		t.Fatal(totals)
	}
}
