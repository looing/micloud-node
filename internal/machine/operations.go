package machine

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/looing/micloud-node/internal/installation"
)

type agentJob struct {
	ID     string `json:"id"`
	Action string `json:"action"`
}
type jobResult struct {
	ID     string `json:"id"`
	Output string `json:"output"`
	OK     bool   `json:"ok"`
}

var privateLine = regexp.MustCompile(`(?i)(token|authorization|secret|password|private.?key|bearer |://|-----BEGIN|[a-z0-9+/=_-]{32,})`)

func safeLog(raw, token string) string {
	lines := strings.Split(strings.ToValidUTF8(raw, ""), "\n")
	for i, line := range lines {
		if privateLine.MatchString(line) || (token != "" && strings.Contains(line, token)) {
			lines[i] = "[redacted]"
		}
	}
	text := strings.Join(lines, "\n")
	if len(text) > 8192 {
		text = strings.ToValidUTF8(text[len(text)-8192:], "")
	}
	return text
}

// This protocol accepts operation names only. Never forward remote arguments to a shell.
func (o *Orchestrator) executeJob(parent context.Context, action, token string) (string, bool) {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch action {
	case "thp_check", "thp_optimize", "thp_restore":
		return o.thp.Execute(ctx, action)
	case "status":
		o.mu.Lock()
		var running, stopped []int
		for id, h := range o.nodes {
			select {
			case <-h.done:
				stopped = append(stopped, id)
			default:
				running = append(running, id)
			}
		}
		o.mu.Unlock()
		sort.Ints(running)
		sort.Ints(stopped)
		return fmt.Sprintf("Agent %s\n运行中的节点 ID：%v\n已退出的节点 ID：%v", o.Version, running, stopped), true
	case "logs":
		cmd = exec.CommandContext(ctx, "journalctl", "-u", installation.Name()+".service", "-n", "60", "--no-pager", "--output=short-iso")
	case "restart":
		cmd = exec.CommandContext(ctx, "systemd-run", "--on-active=15s", "--collect", "/usr/bin/systemctl", "restart", installation.Name()+".service")
	case "upgrade":
		cmd = exec.CommandContext(ctx, "systemd-run", "--on-active=15s", "--collect", "/usr/local/bin/xbctl", "upgrade")
	default:
		return "不支持的操作", false
	}
	out, err := cmd.Output()
	if err != nil {
		return "操作失败，请检查 systemd、命令路径和服务权限", false
	}
	if action == "logs" {
		return safeLog(string(out), token), true
	}
	return "已安排 15 秒后执行。请稍后核对 Agent 版本、状态及日志。", true
}
