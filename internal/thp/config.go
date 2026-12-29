// Package thp owns only the settings file it creates. No shell, paths or
// parameter values are accepted from the control plane.
package thp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	sys         = "sys/kernel/mm/transparent_hugepage/"
	dir         = "etc/tmpfiles.d"
	managedFile = dir + "/90-micloud-thp.conf"
)

var keys = [...]string{"enabled", "defrag", "khugepaged/max_ptes_none"}

type settings [3]string

func (s settings) valid() bool {
	n, err := strconv.Atoi(s[2])
	return (s[0] == "always" || s[0] == "madvise" || s[0] == "never") &&
		(s[1] == "always" || s[1] == "defer" || s[1] == "defer+madvise" || s[1] == "madvise" || s[1] == "never") &&
		err == nil && n >= 0 && n <= 65535 && strconv.Itoa(n) == s[2]
}

func (s settings) tuned() settings {
	// Preserve a more conservative defrag policy.
	s[0], s[2] = "madvise", "0"
	if s[1] == "always" || s[1] == "defer+madvise" {
		s[1] = "madvise"
	}
	return s
}

func (s settings) file() string {
	next := s.tuned()
	var b strings.Builder
	fmt.Fprintf(&b, "# miCloud THP v1\n# original %s %s %s\n", s[0], s[1], s[2])
	for i, k := range keys {
		fmt.Fprintf(&b, "w /%s%s - - - - %s\n", sys, k, next[i])
	}
	return b.String()
}

type system struct {
	root  string
	write func(string, []byte, os.FileMode) error
}

func (h system) path(p string) string { return filepath.Join(h.root, p) }

func (h system) read() (s settings, ok bool) {
	for i, k := range keys {
		raw, err := os.ReadFile(h.path(sys + k))
		if err != nil {
			return s, false
		}
		v := strings.TrimSpace(string(raw))
		if i < 2 {
			_, right, found := strings.Cut(v, "[")
			v, _, ok = strings.Cut(right, "]")
			if !found || !ok {
				return s, false
			}
		}
		s[i] = v
	}
	return s, s.valid()
}

// The backup is part of the boot config itself. Only a byte-for-byte match
// authorizes replacement/removal, even after an agent reinstall or reboot.
func (h system) original() (settings, error) {
	var s settings
	path := h.path(managedFile)
	info, err := os.Lstat(path)
	if err != nil {
		return s, err
	}
	if !info.Mode().IsRegular() || info.Size() > 1024 {
		return s, os.ErrInvalid
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	line := strings.SplitN(string(data), "\n", 3)
	if len(line) != 3 {
		return s, os.ErrInvalid
	}
	if _, err = fmt.Sscanf(line[1], "# original %s %s %s", &s[0], &s[1], &s[2]); err != nil || !s.valid() || s[0] == "never" || s.file() != string(data) {
		return s, os.ErrInvalid
	}
	return s, nil
}

func (h system) externalConfig() bool {
	for _, d := range []string{dir, "run/tmpfiles.d", "usr/local/lib/tmpfiles.d", "usr/lib/tmpfiles.d"} {
		files, err := os.ReadDir(h.path(d))
		if err != nil && !os.IsNotExist(err) {
			return true
		}
		for _, f := range files {
			if !strings.HasSuffix(f.Name(), ".conf") || d+"/"+f.Name() == managedFile {
				continue
			}
			path := h.path(d + "/" + f.Name())
			info, err := os.Stat(path)
			if err != nil {
				return true
			}
			if !info.Mode().IsRegular() {
				continue
			}
			if info.Size() > 1<<20 {
				return true
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return true
			}
			for _, line := range strings.Split(string(raw), "\n") {
				fields := strings.Fields(line)
				if len(fields) > 1 && !strings.HasPrefix(fields[0], "#") && strings.HasPrefix(fields[1], "/"+sys) {
					for _, k := range keys {
						if fields[1] == "/"+sys+k {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func (h system) state(s settings) (string, settings) {
	orig, err := h.original()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "conflict", settings{}
	}
	if err == nil {
		if h.externalConfig() {
			return "conflict", orig
		}
		next := orig.tuned()
		for i, v := range s {
			if v != orig[i] && v != next[i] {
				return "conflict", orig
			}
		}
		if next != s {
			return "partial", orig
		}
		return "managed", orig
	}
	if s[0] == "never" {
		return "disabled", settings{}
	}
	if s == s.tuned() {
		return "external", settings{}
	}
	if h.externalConfig() {
		return "conflict", settings{}
	}
	return "available", settings{}
}

func (h system) save(s settings) error {
	f, err := os.CreateTemp(h.path(dir), ".micloud-thp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.WriteString(s.file()); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	// Publish the complete file without replacing an existing administrator file.
	return os.Link(f.Name(), h.path(managedFile))
}

func (h system) remove(s settings) error {
	if saved, err := h.original(); err != nil || saved != s {
		return os.ErrInvalid
	}
	return os.Remove(h.path(managedFile))
}

func (h system) apply(from, to settings) bool {
	for i, k := range keys {
		if from[i] != to[i] && h.write(h.path(sys+k), []byte(to[i]), 0644) != nil {
			return false
		}
	}
	cur, ok := h.read()
	return ok && cur == to
}

func (h system) change(restore bool) (string, bool) {
	cur, ok := h.read()
	if !ok {
		return "内核未提供完整的透明大页接口", false
	}
	state, orig := h.state(cur)
	target := cur.tuned()
	if restore {
		if state != "managed" && state != "partial" {
			return "没有可安全恢复的面板备份，已保留原配置", false
		}
		target = orig
	} else {
		if state == "managed" {
			return "已优化，保留首次备份", true
		}
		if state != "available" && state != "partial" {
			return "当前策略由外部管理、已关闭或存在冲突，未修改", false
		}
		if state == "available" && h.save(cur) != nil {
			return "无法创建开机配置与备份，未修改内核", false
		}
		if state == "partial" {
			target = orig.tuned()
		}
	}
	if h.apply(cur, target) && (!restore || h.remove(orig) == nil) {
		if restore {
			return "已恢复首次优化前的设置，已移除面板开机配置", true
		}
		return "已按需启用透明大页并写入开机配置", true
	}
	// Leave the original snapshot available if rollback itself fails.
	now, ok := h.read()
	if !ok || !h.apply(now, cur) || (state == "available" && h.remove(cur) != nil) {
		return "写入或回滚不完整，请检查 90-micloud-thp.conf 并重新检测", false
	}
	return "设置未通过回读校验，已回滚", false
}
