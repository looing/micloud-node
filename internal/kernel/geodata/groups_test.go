package geodata

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/srs"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

func fixture(t *testing.T, domain string) []byte {
	t.Helper()
	data, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{
		{Code: "EXAMPLE", Domain: []*geodata.Domain{
			{Type: geodata.Domain_Domain, Value: domain},
			{Type: geodata.Domain_Full, Value: "exact.invalid"},
			{Type: geodata.Domain_Substr, Value: "keyword"},
			{Type: geodata.Domain_Regex, Value: "^abc"},
		}},
		{Code: "OTHER", Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: "other.invalid"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func TestGroupLifecycle(t *testing.T) {
	dir := t.TempDir()
	old := fixture(t, "old.invalid")
	next := fixture(t, "new.invalid")
	var version atomic.Int32
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch version.Load() {
		case 0:
			w.Write(old)
		case 1:
			http.Error(w, "offline", 503)
		case 2:
			w.Write([]byte("not a database"))
		case 3:
			w.Write(next)
		case 4:
			var list geodata.GeoSiteList
			proto.Unmarshal(next, &list)
			list.Entry = list.Entry[:1]
			b, _ := proto.Marshal(&list)
			w.Write(b)
		}
	}))
	defer srv.Close()
	sing := NewGroupSource(dir, true)
	xray := NewGroupSource(dir, false)
	defer sing.Close()
	defer xray.Close()
	sing.url = srv.URL
	xray.url = srv.URL
	names := []string{"example"}
	syncNow := func(refresh bool) string {
		t.Helper()
		h, err := sing.Sync(t.Context(), names, refresh)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := syncNow(false)
	if _, err := xray.Sync(t.Context(), []string{"other"}, false); err != nil {
		t.Fatal(err)
	}
	if syncNow(true) != h || requests.Load() != 1 {
		t.Fatal("unexpected download")
	}
	db := filepath.Join(dir, "geosite.dat")
	file := filepath.Join(dir, "example.srs")
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	original := read(file)
	rules, err := srs.Read(bytes.NewReader(original), true)
	if err != nil {
		t.Fatal(err)
	}
	r := rules.Options.Rules[0].DefaultOptions
	if len(r.DomainKeyword) != 1 || len(r.DomainRegex) != 1 || len(r.DomainSuffix) != 1 || len(r.Domain) != 1 {
		t.Fatal("lost domain types")
	}
	if _, err := os.Stat(filepath.Join(dir, "other.srs")); !os.IsNotExist(err) {
		t.Fatal("unrequested SRS")
	}
	if err := os.Chtimes(db, time.Unix(1, 0), time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	for _, v := range []int32{1, 2, 4} {
		version.Store(v)
		if _, err := sing.Sync(t.Context(), names, true); err == nil {
			t.Fatal("invalid update accepted")
		}
		if !bytes.Equal(old, read(db)) || !bytes.Equal(original, read(file)) {
			t.Fatal("lost good files")
		}
	}
	version.Store(3)
	if syncNow(true) == h || !bytes.Equal(next, read(db)) {
		t.Fatal("update not applied")
	}
	for _, bad := range []string{"missing", "../escape"} {
		if _, err := sing.Sync(t.Context(), []string{bad}, false); err == nil {
			t.Fatal("invalid category accepted")
		}
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	syncNow(false)
	read(file)
}
func TestCustomSRS(t *testing.T) {
	dir := t.TempDir()
	s := NewGroupSource(dir, true)
	defer s.Close()
	s.url = "invalid"
	b, err := compileSites(fixture(t, "manual.invalid"), map[string]bool{"example": true})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "local.srs")
	if err := os.WriteFile(path, b["example"], 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sync(t.Context(), []string{"local"}, false); err != nil {
		t.Fatal(err)
	}
	if managed(path) {
		t.Fatal("overwrote manual SRS")
	}
}

// Opt-in smoke test for the published MetaCubeX database.
func TestPublishedGroupSource(t *testing.T) {
	if os.Getenv("XBOARD_TEST_GEODATA") != "1" {
		t.Skip("requires GitHub access")
	}
	src := NewGroupSource(t.TempDir(), true)
	defer src.Close()
	names := []string{"openai", "google", "netflix"}
	if _, err := src.Sync(t.Context(), names, false); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(src.dir, name+".srs"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := srs.Read(bytes.NewReader(data), false); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s.srs: %d bytes", name, len(data))
	}
}
