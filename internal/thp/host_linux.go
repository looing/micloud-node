package thp

import (
	"context"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/looing/micloud-node/internal/installation"
)

func text(name string) string {
	raw, _ := os.ReadFile(name)
	return strings.TrimSpace(string(raw))
}

func writable() bool {
	if os.Geteuid() != 0 || text("/run/systemd/container") != "" {
		return false
	}
	for _, p := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(p); err == nil {
			return false
		}
	}
	for _, p := range []string{"/run/systemd/system", "/" + dir} {
		if st, err := os.Stat(p); err != nil || !st.IsDir() {
			return false
		}
	}
	for _, key := range keys {
		if syscall.Access("/"+sys+key, 2) != nil {
			return false
		}
	}
	return syscall.Access("/"+dir, 2) == nil
}

func target(gost bool) service {
	name := installation.Name()
	if gost {
		name = "gost"
	}
	path := "/sys/fs/cgroup/system.slice/" + name + ".service"
	pid := text(path + "/cgroup.procs")
	n, err := strconv.Atoi(pid)
	if err != nil || n < 2 || strconv.Itoa(n) != pid {
		return service{}
	}
	if (gost && text("/proc/"+pid+"/comm") != "gost") || (!gost && n != os.Getpid()) {
		return service{}
	}
	var st syscall.Stat_t
	if syscall.Stat(path, &st) != nil {
		return service{}
	}
	return service{path, pid, st.Ino}
}

func inspect(ctx context.Context, s service) *Usage {
	if s.pid == "" || ctx.Err() != nil {
		return nil
	}
	path := "/proc/" + s.pid
	maps, err := os.Open(path + "/maps")
	if err != nil {
		return nil
	}
	defer maps.Close()
	raw, err := io.ReadAll(io.LimitReader(maps, 256<<10))
	if err != nil || len(raw) >= 256<<10 {
		return nil
	}
	pm, err := os.Open(path + "/pagemap")
	if err != nil {
		return nil
	}
	defer pm.Close()
	flags, err := os.Open("/proc/kpageflags")
	if err != nil {
		return nil
	}
	defer flags.Close()
	owners, err := os.Open("/proc/kpagecgroup")
	if err != nil {
		return nil
	}
	defer owners.Close()
	u := estimate(ctx, string(raw), pm, flags, owners, s.inode)
	if u == nil || text(s.path+"/cgroup.procs") != s.pid {
		return nil
	}
	u.source = s
	return u
}

func sample(parent context.Context) *Status {
	r := &Status{CheckedAt: time.Now().UnixMilli(), State: "unsupported"}
	s, ok := host.read()
	if !ok {
		return r
	}
	r.Mode, r.Defrag = s[0], s[1]
	n, _ := strconv.Atoi(s[2])
	r.MaxPtesNone = &n
	r.AnonBytes = readKB(text("/proc/meminfo"), "AnonHugePages")
	if writable() {
		state, orig := host.state(s)
		r.State, r.OriginalMode = state, orig[0]
	} else {
		r.State = "readonly"
	}
	if os.Getpagesize() == pageSize && text("/"+sys+"hpage_pmd_size") == strconv.Itoa(thpSize) {
		ctx, cancel := context.WithTimeout(parent, 750*time.Millisecond)
		defer cancel()
		r.Node = inspect(ctx, target(false))
		r.Gost = inspect(ctx, target(true))
	}
	return r
}

// A single, minimal proactive request invites the kernel to split deferred
// THPs. No limits, cache drops, forced page outs, repeated reclaim or restart.
func reclaim(ctx context.Context, gost bool, u *Usage) bool {
	if ctx.Err() != nil || u == nil || u.GapBytes < 16<<20 {
		return false
	}
	s := target(gost)
	if s.pid == "" || !canReclaim(u, s, text(s.path+"/memory.swap.current"), text(s.path+"/memory.pressure")) {
		return false
	}
	if text(s.path+"/cgroup.procs") != s.pid {
		return false
	}
	f, err := os.OpenFile(s.path+"/memory.reclaim", os.O_WRONLY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	_, err = f.WriteString("4096\n")
	return err == nil
}

func modify(ctx context.Context, restore bool, before *Status) (string, bool) {
	if !writable() {
		return "需要 Linux 宿主机、systemd 和可写的 root 权限", false
	}
	d, err := os.Open("/" + dir)
	if err != nil {
		return "开机配置目录不可用", false
	}
	defer d.Close()
	if syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return "本机正在执行其他内存操作", false
	}
	if ctx.Err() != nil {
		return "任务已取消，未修改", false
	}
	msg, ok := host.change(restore)
	if ok && !restore && before.State != "managed" {
		a := reclaim(ctx, true, before.Gost)
		b := reclaim(ctx, false, before.Node)
		if a || b {
			msg += "，已请求内核回收空隙"
		} else {
			msg += "，未主动回收"
		}
	}
	return msg, ok
}
