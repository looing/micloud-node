package monitor

import (
	"runtime"
	"time"
)

var startTime = time.Now()

// Status contains process statistics, independent of host monitoring.
type Status struct {
	Uptime      uint64
	Goroutines  int
	NumGC       uint32
	LastPauseMS float64
}

func Collect() Status {
	s := Status{Uptime: uint64(time.Since(startTime).Seconds())}
	// GC metrics
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	s.Goroutines = runtime.NumGoroutine()
	s.NumGC = ms.NumGC
	if ms.NumGC > 0 {
		// PauseNs is a ring buffer of the most recent GC pause times.
		idx := (ms.NumGC - 1) % uint32(len(ms.PauseNs))
		s.LastPauseMS = float64(ms.PauseNs[idx]) / 1e6
	}

	return s
}
