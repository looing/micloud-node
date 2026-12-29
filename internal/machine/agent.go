package machine

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/gorilla/websocket"
	"github.com/looing/micloud-node/internal/nlog"
	"github.com/looing/micloud-node/internal/service"
	"github.com/looing/micloud-node/internal/thp"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"
)

type Sample struct {
	RemoteOps     *bool          `json:"remoteOps,omitempty"`
	THP           *thp.Status    `json:"thp,omitempty"`
	Diagnostics   *diagnostics   `json:"diagnostics,omitempty"`
	Runtime       *runtimeReport `json:"runtime,omitempty"`
	ProbeSummary  string         `json:"probeSummary,omitempty"`
	CPU           float64        `json:"cpu"`
	CpuCores      int            `json:"cpuCores"`
	LoadOne       float64        `json:"loadOne"`
	MemTotal      int64          `json:"memTotal"`
	MemUsed       int64          `json:"memUsed"`
	SwapTotal     int64          `json:"swapTotal"`
	SwapUsed      int64          `json:"swapUsed"`
	DiskTotal     int64          `json:"diskTotal"`
	DiskUsed      int64          `json:"diskUsed"`
	NetInSpeed    float64        `json:"netInSpeed"`
	NetOutSpeed   float64        `json:"netOutSpeed"`
	NetIn         int64          `json:"netIn"`
	NetOut        int64          `json:"netOut"`
	Uptime        int64          `json:"uptime"`
	OsId          string         `json:"osId"`
	OsVersion     string         `json:"osVersion"`
	Arch          string         `json:"arch"`
	KernelVersion string         `json:"kernelVersion"`
	CpuModel      string         `json:"cpuModel"`
	AgentVersion  string         `json:"agentVersion"`
}

type sampler struct {
	diag     diagnosticSampler
	probes   probeState
	s        Sample
	previous time.Time
	diskAt   time.Time
}

func newSampler(version string) *sampler {
	s := Sample{CpuCores: runtime.NumCPU(), Arch: runtime.GOARCH, OsId: runtime.GOOS, AgentVersion: version}
	if h, e := host.Info(); e == nil {
		if h.Platform != "" {
			s.OsId = h.Platform
		}
		s.OsVersion = h.PlatformVersion
		s.KernelVersion = h.KernelVersion
	}
	if info, e := cpu.Info(); e == nil && len(info) > 0 {
		s.CpuModel = info[0].ModelName
	}
	return &sampler{s: s, diag: newDiagnosticSampler()}
}
func (m *sampler) collect(now time.Time) (Sample, error) {
	s := m.s
	s.Diagnostics = m.diag.collect(now)
	s.ProbeSummary = m.probes.summary()
	v, err := mem.VirtualMemory()
	if err != nil {
		return s, err
	}
	s.MemTotal = int64(v.Total)
	s.MemUsed = int64(v.Total - v.Available)
	if sw, e := mem.SwapMemory(); e == nil {
		s.SwapTotal = int64(sw.Total)
		s.SwapUsed = int64(sw.Used)
	}
	if pct, e := cpu.Percent(0, false); e == nil && len(pct) > 0 {
		s.CPU = pct[0]
	}
	if l, e := load.Avg(); e == nil {
		s.LoadOne = l.Load1
		s.Diagnostics.LoadFive, s.Diagnostics.LoadFifteen = &l.Load5, &l.Load15
	}
	if u, e := host.Uptime(); e == nil {
		s.Uptime = int64(u)
	}
	if now.Sub(m.diskAt) >= time.Minute {
		if d, e := disk.Usage("/"); e == nil {
			s.DiskTotal = int64(d.Total)
			s.DiskUsed = int64(d.Used)
			m.diskAt = now
		}
	}
	if counters, e := net.IOCounters(true); e == nil {
		s.NetIn = 0
		s.NetOut = 0
		var rxDrops, txDrops uint64
		for _, c := range counters {
			if c.Name == "lo" || strings.HasPrefix(c.Name, "veth") || strings.HasPrefix(c.Name, "docker") || strings.HasPrefix(c.Name, "br-") || strings.HasPrefix(c.Name, "tun") || strings.HasPrefix(c.Name, "tap") {
				continue
			}
			s.NetIn += int64(c.BytesRecv)
			s.NetOut += int64(c.BytesSent)
			rxDrops += c.Dropin
			txDrops += c.Dropout
		}
		if runtime.GOOS == "linux" {
			s.Diagnostics.RxDropsPerSec = m.diag.rxDrops.sample(now, rxDrops)
			s.Diagnostics.TxDropsPerSec = m.diag.txDrops.sample(now, txDrops)
		}
		s.NetInSpeed = 0
		s.NetOutSpeed = 0
		if seconds := now.Sub(m.previous).Seconds(); !m.previous.IsZero() && seconds > 0 && s.NetIn >= m.s.NetIn && s.NetOut >= m.s.NetOut {
			s.NetInSpeed = float64(s.NetIn-m.s.NetIn) / seconds
			s.NetOutSpeed = float64(s.NetOut-m.s.NetOut) / seconds
		}
		m.previous = now
	}
	m.s = s
	return s, nil
}

func agentURL(base string, id int) (string, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("invalid agent URL")
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	default:
		return "", fmt.Errorf("invalid agent scheme")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/v2/server/machine/agent"
	u.RawQuery = fmt.Sprintf("machine_id=%d", id)
	return u.String(), nil
}

func (o *Orchestrator) agent(ctx context.Context) {
	target, err := agentURL(o.cfg.Panel.URL, o.cfg.Machine.MachineID)
	if err != nil {
		return
	}
	m := newSampler(o.Version)
	go m.probes.run(ctx)
	go o.thp.Run(ctx)
	delays := []time.Duration{5, 10, 30, 60, 300}
	attempt := 0
	for ctx.Err() == nil {
		started := time.Now()
		err := o.stream(ctx, target, o.cfg.Machine.Token, m)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > time.Minute {
			attempt = 0
		}
		delay := delays[attempt] * time.Second
		nlog.Core().Warn("agent disconnected, retrying", "after", delay, "error", err)
		if attempt < len(delays)-1 {
			attempt++
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (o *Orchestrator) stream(ctx context.Context, target, token string, m *sampler) error {
	dial := *websocket.DefaultDialer
	dial.HandshakeTimeout = 10 * time.Second
	c, resp, err := dial.DialContext(ctx, target, http.Header{"Authorization": {"Bearer " + token}})
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetReadLimit(1024)
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan *jobResult, 1)
	go func() {
		for {
			c.SetReadDeadline(time.Now().Add(45 * time.Second))
			_, raw, err := c.ReadMessage()
			if err != nil {
				done <- err
				return
			}
			if string(raw) == "ok" {
				continue
			}
			var job agentJob
			if json.Unmarshal(raw, &job) != nil || job.ID == "" || len(job.ID) > 48 {
				continue
			}
			result := &jobResult{ID: job.ID}
			if !strings.HasPrefix(target, "wss://") {
				result.Output = "管理操作需要 HTTPS / WSS"
			} else {
				result.Output, result.OK = o.executeJob(ctx, job.Action, token)
			}
			select {
			case results <- result:
			case <-ctx.Done():
				return
			}
		}
	}()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		s, err := m.collect(time.Now())
		if err != nil {
			return err
		}
		s.THP = o.thp.Latest()
		if !strings.HasPrefix(target, "wss://") {
			// The receive loop rejects all management actions on plaintext streams.
			s.RemoteOps = new(false)
		}
		s.Runtime = o.listenerReport()
		s.Diagnostics.listeners(s.Runtime)
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		frame := struct {
			Sample
			Result *jobResult `json:"result,omitempty"`
		}{Sample: s}
		select {
		case frame.Result = <-results:
		default:
		}
		if err = c.WriteJSON(frame); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-done:
			return err
		case <-tick.C:
		}
	}
}

type runtimeReport struct {
	Checked int64              `json:"checkedAt"`
	Nodes   []service.Listener `json:"nodes"`
	Details struct {
		Sessions map[int]int   `json:"sessions"`
		Applied  map[int]int64 `json:"applied"`
	} `json:"details"`
}

func (o *Orchestrator) listenerReport() *runtimeReport {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.nodes) > 512 {
		return nil
	}
	r := &runtimeReport{Checked: time.Now().UnixMilli(), Nodes: make([]service.Listener, 0, len(o.nodes))}
	r.Details.Sessions = make(map[int]int)
	r.Details.Applied = make(map[int]int64)
	for id, h := range o.nodes {
		if h.svc == nil {
			continue
		}
		if live, sessions, running := h.svc.LiveListener(); running {
			live.ID = id
			r.Nodes = append(r.Nodes, live)
			r.Details.Sessions[id] = sessions
			r.Details.Applied[id] = live.Applied
		}
	}
	return r
}
