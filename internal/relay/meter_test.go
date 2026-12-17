package relay

import (
	"testing"
	"time"
)

func TestDistinctUsersAndUnattributed(t *testing.T) {
	rt := &route{rule: Rule{ID: 11, TargetID: 22}}
	rt.lastPeer.Store(time.Now().Unix())
	m := &rt.meter
	m.flows = make(map[*flow]bool)
	for _, uid := range []int{1, 1, 2, 0, 0} {
		f := &flow{owner: m, ip: "192.0.2.1"}
		m.flows[f] = true
		f.Authenticate(uid)
		f.up.Add(10)
	}
	s := rt.sample()
	if !s.Healthy || s.Online != 2 || s.Traffic[1][0] != 20 || s.Traffic[0][0] != 20 {
		t.Fatalf("bad data %+v", s)
	}
	if len(rt.sample().Traffic) != 0 {
		t.Fatal("double counted")
	}
	for f := range m.flows {
		f.finish()
	}
	if rt.sample().Online != 0 {
		t.Fatal("stale online count")
	}
}
