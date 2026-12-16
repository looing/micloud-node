package tracker

import "testing"

func TestIndependentDeviceReports(t *testing.T) {
	tr := New()
	set := func(ip string) { tr.Process(nil, map[int]map[string]bool{1: {ip: true}}, 1) }
	set("192.0.2.1")
	first := tr.FlushAliveIPs()
	if len(first[1]) != 1 || len(tr.FlushDeviceIPs()[1]) != 1 {
		t.Fatal("one consumer suppressed the other")
	}
	if tr.FlushAliveIPs() != nil || tr.FlushDeviceIPs() != nil {
		t.Fatal("duplicate report")
	}
	set("192.0.2.2")
	if got := tr.FlushDeviceIPs()[1][0]; got != "192.0.2.2" {
		t.Fatal(got)
	}
	if first[1][0] != "192.0.2.1" {
		t.Fatal("in-flight report mutated")
	}
	tr.RestoreAliveIPs(first)
	if got := tr.FlushAliveIPs()[1][0]; got != "192.0.2.2" {
		t.Fatal("retry sent stale devices")
	}
	if tr.FlushDeviceIPs() != nil {
		t.Fatal("HTTP retry invalidated device push")
	}
}

func TestOnlineBeforeFirstSample(t *testing.T) {
	tr := New()
	if tr.CurrentOnline() != nil {
		t.Fatal("unsampled tracker must omit online counts")
	}
	tr.Process(nil, nil, 0)
	if tr.CurrentOnline() == nil {
		t.Fatal("empty sample must clear stale online counts")
	}
}
