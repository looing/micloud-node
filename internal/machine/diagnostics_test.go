package machine

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
)

func TestCounterRates(t *testing.T) {
	var r counterRate
	now := time.Unix(100, 0)
	for i, c := range []struct {
		offset int
		value  uint64
		want   float64
	}{
		{0, 100, -1}, {5, 100, 0}, {9, 106, 1.5}, {14, 1, -1}, {40, 200, -1}, {45, 205, 1},
	} {
		got := r.sample(now.Add(time.Duration(c.offset)*time.Second), c.value)
		if (c.want < 0 && got != nil) || (c.want >= 0 && (got == nil || *got != c.want)) {
			t.Fatalf("sample %d: %v", i, got)
		}
	}
}

func TestOptionalDiagnostics(t *testing.T) {
	d := new(diagnostics)
	d.listeners(nil)
	d.cpuWait(nil, &cpu.TimesStat{})
	if data, _ := json.Marshal(d); string(data) != "{}" {
		t.Fatalf("missing diagnostics became zeroes: %s", data)
	}
	d.cpuWait(&cpu.TimesStat{}, &cpu.TimesStat{User: 60, Guest: 20, Idle: 30, Iowait: 8, Steal: 2})
	if *d.IOWait != 8 || *d.Steal != 2 {
		t.Fatal("incorrect Linux CPU deltas")
	}
	r := new(runtimeReport)
	d.listeners(r)
	if *d.Listeners != 0 || *d.Sessions != 0 {
		t.Fatal("empty machine")
	}
	r.Details.Sessions = map[int]int{21: 14, 24: 6}
	d.listeners(r)
	if *d.Sessions != 20 {
		t.Fatal("expected sum of active connections")
	}
}

func TestMachineDiagnostics(t *testing.T) {
	m := newSampler("test")
	s, err := m.collect(time.Now())
	if err != nil || s.Diagnostics == nil || *s.Diagnostics.Goroutines < 1 || s.Diagnostics.RxDropsPerSec != nil {
		t.Fatalf("unexpected first sample: %+v, %v", s.Diagnostics, err)
	}
}
