package thp

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type service struct {
	path  string
	pid   string
	inode uint64
}

func canReclaim(u *Usage, current service, swap, pressure string) bool {
	if u == nil || current.pid == "" || current != u.source || u.GapBytes < 16<<20 || swap != "0" {
		return false
	}
	some, full := false, false
	for _, line := range strings.Split(pressure, "\n") {
		if strings.HasPrefix(line, "some avg10=0.00 ") {
			some = true
		}
		if strings.HasPrefix(line, "full avg10=0.00 ") {
			full = true
		}
	}
	return some && full
}

type Usage struct {
	source   service // local identity only, never included in the heartbeat
	Bytes    int64   `json:"bytes"`
	GapBytes int64   `json:"gapBytes"`
}

type Status struct {
	State        string `json:"state"`
	CheckedAt    int64  `json:"checkedAt"`
	Mode         string `json:"mode,omitempty"`
	Defrag       string `json:"defrag,omitempty"`
	MaxPtesNone  *int   `json:"maxPtesNone,omitempty"`
	OriginalMode string `json:"originalMode,omitempty"`
	AnonBytes    *int64 `json:"anonBytes,omitempty"`
	Node         *Usage `json:"node,omitempty"`
	Gost         *Usage `json:"gost,omitempty"`
}

type Manager struct {
	mu   sync.Mutex
	last atomic.Pointer[Status]
}

func (m *Manager) Latest() *Status { return m.last.Load() }

var host = system{root: "/", write: os.WriteFile}

func (m *Manager) Run(ctx context.Context) {
	timer := time.NewTicker(3 * time.Minute)
	defer timer.Stop()
	for {
		if m.mu.TryLock() {
			m.last.Store(sample(ctx))
			m.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}

func readKB(raw string, field string) *int64 {
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == field+":" && f[2] == "kB" {
			n, err := strconv.ParseInt(f[1], 10, 64)
			if err == nil && n >= 0 && n < 1<<43 {
				return new(n * 1024)
			}
		}
	}
	return nil
}

func summary(s *Status) string {
	if s.State == "unsupported" {
		return "内核未提供完整的透明大页接口"
	}
	gap := func(u *Usage) string {
		if u == nil {
			return "无数据"
		}
		return fmt.Sprintf("%.1f MiB", float64(u.GapBytes)/(1<<20))
	}
	return fmt.Sprintf("估算空隙 · Node %s · GOST %s", gap(s.Node), gap(s.Gost))
}

func (m *Manager) Execute(ctx context.Context, action string) (string, bool) {
	if action != "thp_check" && action != "thp_optimize" && action != "thp_restore" {
		return "不支持的透明大页操作", false
	}
	if !m.mu.TryLock() {
		return "正在采样，请稍后重试", false
	}
	defer m.mu.Unlock()
	before := sample(ctx)
	m.last.Store(before)
	if action == "thp_check" {
		return summary(before), before.State != "unsupported"
	}
	if ctx.Err() != nil {
		return "任务已过期，未修改", false
	}
	msg, ok := modify(ctx, action == "thp_restore", before)
	after := sample(ctx)
	m.last.Store(after)
	if ok {
		msg += "\n" + summary(before) + "\n复检 · " + summary(after)
	}
	return msg, ok
}
