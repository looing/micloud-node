package tracker

import "testing"

func BenchmarkProcess(b *testing.B) {
	t := New()
	a, c := map[int][2]int64{}, map[int][2]int64{}
	ips := map[int]map[string]bool{}
	for i := 1; i <= 10000; i++ {
		a[i] = [2]int64{10, 20}
		c[i] = [2]int64{20, 40}
		ips[i] = map[string]bool{"192.0.2.1": true}
	}
	t.Process(a, ips, len(a))
	b.ReportAllocs()
	// Alternate increments and counter resets so all users remain active.
	for b.Loop() {
		t.Process(c, ips, len(c))
		a, c = c, a
	}
}
