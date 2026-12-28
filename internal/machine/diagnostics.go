package machine

import (
	"os"
	"runtime"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

// Omit unsupported values and rates without a baseline. Zero is a real measurement.
type diagnostics struct {
	LoadFive         *float64 `json:"loadFive,omitempty"`
	LoadFifteen      *float64 `json:"loadFifteen,omitempty"`
	IOWait           *float64 `json:"ioWait,omitempty"`
	Steal            *float64 `json:"steal,omitempty"`
	TCPEstablished   *int64   `json:"tcpEstablished,omitempty"`
	TCPRetransPerSec *float64 `json:"tcpRetransPerSec,omitempty"`
	RxDropsPerSec    *float64 `json:"rxDropsPerSec,omitempty"`
	TxDropsPerSec    *float64 `json:"txDropsPerSec,omitempty"`
	ProcessRSS       *int64   `json:"processRss,omitempty"`
	OpenFiles        *int64   `json:"openFiles,omitempty"`
	FileLimit        *int64   `json:"fileLimit,omitempty"`
	Goroutines       *int64   `json:"goroutines,omitempty"`
	ProcessUptime    *int64   `json:"processUptime,omitempty"`
	Listeners        *int64   `json:"listeners,omitempty"`
	Sessions         *int64   `json:"sessions,omitempty"`
}

type diagnosticSampler struct {
	proc                      *process.Process
	filesAt                   time.Time
	openFiles, fileLimit      *int64
	cpu                       *cpu.TimesStat
	retrans, rxDrops, txDrops counterRate
}

type counterRate struct {
	at    time.Time
	value uint64
}

func (r *counterRate) sample(now time.Time, value uint64) *float64 {
	elapsed, previous := now.Sub(r.at), r.value
	*r = counterRate{now, value}
	if elapsed <= 0 || elapsed > 15*time.Second || value < previous {
		return nil
	}
	return new(float64(value-previous) / elapsed.Seconds())
}

func (d *diagnostics) listeners(report *runtimeReport) {
	if report == nil {
		return
	}
	d.Listeners = new(int64(len(report.Nodes)))
	var total int64
	for _, count := range report.Details.Sessions {
		total += int64(count)
	}
	d.Sessions = &total
}

func (m *diagnosticSampler) collect(now time.Time) *diagnostics {
	d := &diagnostics{Goroutines: new(int64(runtime.NumGoroutine()))}
	if m.proc != nil {
		if info, err := m.proc.MemoryInfo(); err == nil {
			d.ProcessRSS = new(int64(info.RSS))
		}
		if start, err := m.proc.CreateTime(); err == nil && start > 0 && start <= now.UnixMilli() {
			d.ProcessUptime = new((now.UnixMilli() - start) / 1000)
		}
	}
	if runtime.GOOS != "linux" {
		return d
	}

	// Counting descriptors walks the Node process's fd directory. Keep it off the 5s path.
	if m.proc != nil && now.Sub(m.filesAt) >= 30*time.Second {
		m.filesAt, m.openFiles, m.fileLimit = now, nil, nil
		if n, err := m.proc.NumFDs(); err == nil {
			m.openFiles = new(int64(n))
		}
		if limits, err := m.proc.Rlimit(); err == nil {
			for _, limit := range limits {
				if limit.Resource == process.RLIMIT_NOFILE && int64(limit.Soft) > 0 {
					m.fileLimit = new(int64(limit.Soft))
				}
			}
		}
	}
	d.OpenFiles, d.FileLimit = m.openFiles, m.fileLimit
	if times, err := cpu.Times(false); err == nil && len(times) > 0 {
		d.cpuWait(m.cpu, &times[0])
		m.cpu = &times[0]
	} else {
		m.cpu = nil
	}
	// Read kernel totals only, without enumerating connections or their peers.
	if counters, err := net.ProtoCounters([]string{"tcp"}); err == nil {
		for _, c := range counters {
			if n, ok := c.Stats["CurrEstab"]; ok && n >= 0 {
				d.TCPEstablished = &n
			}
			if n, ok := c.Stats["RetransSegs"]; ok && n >= 0 {
				d.TCPRetransPerSec = m.retrans.sample(now, uint64(n))
			}
		}
	}
	return d
}

func (d *diagnostics) cpuWait(before, after *cpu.TimesStat) {
	if before == nil {
		return
	}
	// Guest times are already included in Linux user and nice counters.
	total := func(t *cpu.TimesStat) float64 { return t.Total() - t.Guest - t.GuestNice }
	elapsed := total(after) - total(before)
	if elapsed <= 0 {
		return
	}
	if delta := after.Iowait - before.Iowait; delta >= 0 && delta <= elapsed {
		d.IOWait = new(100 * delta / elapsed)
	}
	if delta := after.Steal - before.Steal; delta >= 0 && delta <= elapsed {
		d.Steal = new(100 * delta / elapsed)
	}
}

func newDiagnosticSampler() diagnosticSampler {
	proc, err := process.NewProcess(int32(os.Getpid()))
	if err != nil {
		return diagnosticSampler{}
	}
	return diagnosticSampler{proc: proc}
}
