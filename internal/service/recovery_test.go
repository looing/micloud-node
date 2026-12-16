//go:build integration

package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/tracker"
)

func waitIdle(t *testing.T, active *atomic.Bool) {
	t.Helper()
	end := time.Now().Add(10 * time.Second)
	for active.Load() {
		if time.Now().After(end) {
			t.Fatal("panel task did not complete")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestLocalPanelRecovery(t *testing.T) {
	withKernels(t, func(t *testing.T, s *Service, addr string, port int) {
		var online atomic.Bool
		var pulls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/server/UniProxy/config":
				pulls.Add(1)
				if !online.Load() {
					w.WriteHeader(503)
					return
				}
				w.WriteHeader(304)
			case "/api/v1/server/UniProxy/user":
				json.NewEncoder(w).Encode(map[string]any{"users": []any{
					map[string]any{"id": 1, "uuid": sUserOne},
					map[string]any{"id": 2, "uuid": "22222222-2222-2222-2222-222222222222"},
				}})
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()
		s.source = localPanel(server.URL)
		s.pullResults = make(chan pullResult, 1)
		c, e := openEcho(addr, port, 0x11)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		poll := func() {
			s.pullViaAPIAsync(t.Context())
			waitIdle(t, &s.pullActive)
			if e := exchange(c, []byte("live"), time.Second); e != nil {
				t.Fatal(e)
			}
		}
		for i, skip := range []int32{1, 2, 4, 8, 8} {
			poll()
			for range skip {
				poll()
			}
			if pulls.Load() != int32(i+1) {
				t.Fatalf("after failure %d expected %d requests, got %d", i+1, i+1, pulls.Load())
			}
		}
		online.Store(true)
		poll()
		select {
		case result := <-s.pullResults:
			s.applyPullResult(t.Context(), result)
		default:
			t.Fatal("missing recovery snapshot")
		}
		fresh, e := openEcho(addr, port, 0x22)
		if e != nil {
			t.Fatal(e)
		}
		fresh.Close()
		if e := exchange(c, []byte("after sync"), time.Second); e != nil {
			t.Fatal(e)
		}
	})
}

const sUserOne = "11111111-1111-1111-1111-111111111111"

func localPanel(url string) *controlplane.PanelControlPlane {
	return controlplane.NewPanelControlPlane(config.PanelConfig{URL: url, NodeID: 1, Token: "local-test"}, config.WSConfig{}, config.KernelConfig{})
}

func TestLocalReportRecovery(t *testing.T) {
	type report struct {
		Traffic map[int][2]int64
		Alive   map[int][]string
	}
	reports := make(chan report, 8)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/server/report" {
			http.NotFound(w, r)
			return
		}
		var payload report
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		if calls.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		reports <- payload
	}))
	defer server.Close()
	s := newTestService(&fakeKernel{running: true})
	cp := localPanel(server.URL)
	s.source, s.sink = cp, cp
	s.tracker = tracker.New()
	push := func() { s.pushReportAsync(); waitIdle(t, &s.pushActive) }
	ips := map[int]map[string]bool{1: {"192.0.2.1": true}}
	s.tracker.Process(map[int][2]int64{1: {100, 200}}, ips, 1)
	push()
	if !s.tracker.HasTraffic() {
		t.Fatal("failed report lost")
	}
	s.tracker.Process(map[int][2]int64{1: {150, 280}}, ips, 1)
	push()
	if calls.Load() != 1 {
		t.Fatal("backoff ignored")
	}
	push()
	push()
	if len(reports) != 2 {
		t.Fatalf("successful reports: %d", len(reports))
	}
	first, second := <-reports, <-reports
	if first.Traffic[1] != [2]int64{150, 280} || len(second.Traffic) != 0 {
		t.Fatalf("traffic: %v then %v", first.Traffic, second.Traffic)
	}
	if len(first.Alive[1]) != 1 || first.Alive[1][0] != "192.0.2.1" {
		t.Fatalf("failed snapshot missing on retry: %v", first.Alive)
	}
}
