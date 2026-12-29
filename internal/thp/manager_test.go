package thp

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T, s settings) system {
	t.Helper()
	h := system{root: t.TempDir()}
	h.write = func(p string, b []byte, m os.FileMode) error {
		if filepath.Base(p) != "max_ptes_none" {
			b = []byte("[" + string(b) + "]")
		}
		return os.WriteFile(p, b, m)
	}
	for _, p := range []string{dir, sys + "khugepaged"} {
		if err := os.MkdirAll(h.path(p), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for i, k := range keys {
		if err := h.write(h.path(sys+k), []byte(s[i]), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func TestChangeAndRestore(t *testing.T) {
	for _, s := range []settings{{"always", "always", "511"}, {"madvise", "defer", "300"}, {"always", "never", "0"}} {
		h := fixture(t, s)
		for i := 0; i < 2; i++ {
			if msg, ok := h.change(false); !ok {
				t.Fatal(msg)
			}
			if actual, ok := h.read(); !ok || actual != s.tuned() {
				t.Fatal(actual)
			}
			if orig, e := h.original(); e != nil || orig != s {
				t.Fatal("lost original", orig, e)
			}
		}
		if msg, ok := h.change(true); !ok {
			t.Fatal(msg)
		}
		if cur, ok := h.read(); !ok || cur != s {
			t.Fatal("wrong restore", cur)
		}
		if _, e := os.Stat(h.path(managedFile)); !os.IsNotExist(e) {
			t.Fatal("persistent override remained")
		}
		if _, ok := h.change(true); ok {
			t.Fatal("restored without a backup")
		}
	}
}
func TestExternalSettings(t *testing.T) {
	for _, s := range []settings{{"never", "always", "511"}, {"madvise", "madvise", "0"}} {
		h := fixture(t, s)
		if _, ok := h.change(false); ok {
			t.Fatal("altered external policy")
		}
	}
	h := fixture(t, settings{"always", "madvise", "511"})
	if err := os.WriteFile(h.path(dir+"/90-local-thp.conf"), []byte("w /"+sys+"enabled - - - - madvise\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.change(false); ok {
		t.Fatal("overrode a different policy")
	}
	h = fixture(t, settings{"always", "always", "511"})
	if _, ok := h.change(false); !ok {
		t.Fatal("tune failed")
	}
	if err := os.WriteFile(h.path(managedFile), []byte("custom content"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.change(true); ok {
		t.Fatal("removed tampered file")
	}
	if b, _ := os.ReadFile(h.path(managedFile)); string(b) != "custom content" {
		t.Fatal("modified outside config")
	}
}

func TestRollback(t *testing.T) {
	initial := settings{"always", "always", "400"}
	h := fixture(t, initial)
	writer := h.write
	h.write = func(p string, b []byte, m os.FileMode) error {
		if strings.HasSuffix(p, "max_ptes_none") {
			return os.ErrPermission
		}
		return writer(p, b, m)
	}
	if _, ok := h.change(false); ok {
		t.Fatal("false success")
	}
	if cur, _ := h.read(); cur != initial {
		t.Fatal("partial configuration", cur)
	}
	if _, e := os.Stat(h.path(managedFile)); !os.IsNotExist(e) {
		t.Fatal("boot override survived failed write")
	}
	h.write = writer
	if err := h.save(initial); err != nil {
		t.Fatal(err)
	}
	if state, _ := h.state(initial); state != "partial" {
		t.Fatal("interrupted apply state", state)
	}
	if _, ok := h.change(false); !ok {
		t.Fatal("cannot finish interrupted apply")
	}
	if err := writer(h.path(sys+"enabled"), []byte("never"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.change(true); ok {
		t.Fatal("overrode manual policy")
	}
}

func TestGapEstimate(t *testing.T) {
	const base = pagesPerTHP
	const maps = "00000000-00200000 rw-p 00000000 00:00 0\n"
	pm := make([]byte, base*8)
	flags := make([]byte, 2*base*8)
	owners := make([]byte, 2*base*8)
	put := func(b []byte, n int, v uint64) { binary.NativeEndian.PutUint64(b[n*8:], v) }
	put(flags, base, 1<<22|1<<12|1<<15)
	put(flags, 2*base-1, 1<<22|1<<16)
	put(owners, base, 73)
	run := func(ctx context.Context) *Usage {
		return estimate(ctx, maps, bytes.NewReader(pm), bytes.NewReader(flags), bytes.NewReader(owners), 73)
	}
	if run(t.Context()) != nil {
		t.Fatal("missing pages reported as zero")
	}
	for i := 0; i < base; i++ {
		put(pm, i, 1<<63|uint64(base+i))
		if i == 31 || i == base-1 {
			u := run(t.Context())
			if u == nil || u.Bytes != thpSize || u.GapBytes != int64(base-1-i)*pageSize {
				t.Fatalf("gap: %+v", u)
			}
		}
	}
	put(owners, base, 15)
	if run(t.Context()) != nil {
		t.Fatal("unrelated cgroup")
	}
	put(owners, base, 73)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if run(ctx) != nil {
		t.Fatal("ignored budget")
	}
	put(pm, 0, 1<<63)
	if run(t.Context()) != nil {
		t.Fatal("masked PFN reported as zero")
	}
}

func TestReclaimRequiresSameServiceAndNoPressure(t *testing.T) {
	s := service{path: "unit", pid: "123", inode: 456}
	quiet := "some avg10=0.00 avg60=0.00\nfull avg10=0.00 avg60=0.00"
	u := &Usage{source: s, Bytes: 32 << 20, GapBytes: 16 << 20}
	if !canReclaim(u, s, "0", quiet) {
		t.Fatal("eligible service rejected")
	}
	if canReclaim(nil, s, "0", quiet) || canReclaim(u, s, "4096", quiet) || canReclaim(u, s, "", "") || canReclaim(u, s, "0", "") ||
		canReclaim(u, s, "0", strings.Replace(quiet, "0.00", "0.01", 1)) || canReclaim(u, service{path: "unit", pid: "124", inode: 456}, "0", quiet) ||
		canReclaim(u, service{path: "unit", pid: "123", inode: 457}, "0", quiet) {
		t.Fatal("unsafe reclaim")
	}
	data, _ := json.Marshal(u)
	if string(data) != `{"bytes":33554432,"gapBytes":16777216}` {
		t.Fatal("private measurement identity exported")
	}
	u.GapBytes--
	if canReclaim(u, s, "0", quiet) {
		t.Fatal("small gap")
	}
}

func TestFieldsAndCommands(t *testing.T) {
	if readKB("AnonHugePages: 0 kB", "AnonHugePages") == nil || readKB("AnonHugePages: -1 kB", "AnonHugePages") != nil {
		t.Fatal("meminfo")
	}
	if _, ok := new(Manager).Execute(t.Context(), "thp_restore; restart"); ok {
		t.Fatal("arbitrary action")
	}
}
