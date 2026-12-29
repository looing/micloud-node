package thp

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Use real Linux sysfs only for reading. No production operation is invoked.
func TestLinuxReadOnly(t *testing.T) {
	before := text("/" + sys + "enabled")
	m := new(Manager)
	result, ok := m.Execute(t.Context(), "thp_check")
	report := m.Latest()
	if report == nil || report.CheckedAt <= 0 || result == "" {
		t.Fatal("missing diagnostic")
	}
	if before != "" && text("/"+sys+"defrag") != "" && text("/"+sys+keys[2]) != "" {
		if !ok || report.Mode == "" || !strings.Contains(before, "["+report.Mode+"]") {
			t.Fatalf("mode not read: %+v", report)
		}
	}
	if after := text("/" + sys + "enabled"); after != before {
		t.Fatal("check modified host policy")
	}
	if reclaim(context.Background(), true, nil) {
		t.Fatal("reclaimed without measurement")
	}
	t.Logf("state=%s mode=%s", report.State, report.Mode)
}

// Validate the actual systemd parser with write targets confined to TempDir.
func TestBootConfigInTemporaryDirectory(t *testing.T) {
	bin, err := exec.LookPath("systemd-tmpfiles")
	if err != nil {
		t.Skip("systemd-tmpfiles unavailable")
	}
	s := settings{"always", "always", "511"}
	h := fixture(t, s)
	data := strings.ReplaceAll(s.file(), "w /"+sys, "w "+h.root+"/"+sys)
	config := h.path(managedFile)
	if err = os.WriteFile(config, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if err = os.Truncate(h.path(sys+k), 0); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(data, "w /sys/") || !filepath.IsAbs(config) {
		t.Fatal("unsafe fixture")
	}
	out, err := exec.CommandContext(t.Context(), bin, "--create", "--prefix="+h.root, config).CombinedOutput()
	if err != nil {
		t.Fatalf("tmpfiles %v: %s", err, out)
	}
	for i, k := range keys {
		if got := text(h.path(sys + k)); got != s.tuned()[i] {
			t.Fatal(k, got)
		}
	}
}
