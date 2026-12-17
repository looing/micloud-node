//go:build integration

package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/looing/micloud-node/internal/tracker"
)

// Exercise the actual HTTP report from the real TCP stream, including a
// rejected batch still in flight when the final report is requested.
func TestLocalFinalReport(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			withKernels(t, func(t *testing.T, s *Service, addr string, port int) {
				var calls atomic.Int32
				started := make(chan struct{})
				reports := make(chan [2]int64, 4)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/api/v2/server/report" {
						http.NotFound(w, r)
						return
					}
					var p struct{ Traffic map[int][2]int64 }
					if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
						t.Error(err)
						w.WriteHeader(400)
						return
					}
					reports <- p.Traffic[1]
					if calls.Add(1) == 1 {
						close(started)
						time.Sleep(350 * time.Millisecond)
						w.WriteHeader(status)
					}
				}))
				defer server.Close()
				cp := localPanel(server.URL)
				s.source, s.sink = cp, cp
				s.tracker = tracker.New()
				c, e := openEcho(addr, port, 0x11)
				if e != nil {
					t.Fatal(e)
				}
				defer c.Close()
				if e := exchange(c, make([]byte, 4095), time.Second); e != nil {
					t.Fatal(e)
				}
				// Receiving the echo can race the kernel's post-write counter.
				// Sample the complete first exchange before starting the HTTP test.
				deadline := time.Now().Add(time.Second)
				for {
					snapshot, _, _, err := s.kernel.GetUserTraffic(t.Context())
					if err != nil {
						t.Fatal(err)
					}
					if snapshot[1] == [2]int64{4096, 4096} {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("incomplete first exchange: %v", snapshot)
					}
					time.Sleep(10 * time.Millisecond)
				}
				s.trackAndEnforce(t.Context())
				s.pushReportAsync()
				select {
				case <-started:
				case <-time.After(4 * time.Second):
					t.Fatal("no report")
				}
				if e := exchange(c, make([]byte, 9000), time.Second); e != nil {
					t.Fatal(e)
				}
				c.Close()
				s.pushReportSync()
				waitIdle(t, &s.pushActive)
				if len(reports) != 2 {
					t.Fatalf("expected two requests, got %d", len(reports))
				}
				first, final := <-reports, <-reports
				want := int64(9000)
				if status == http.StatusServiceUnavailable {
					want += 4096
				}
				if first != [2]int64{4096, 4096} || final != [2]int64{want, want} || s.tracker.HasTraffic() {
					t.Fatalf("first=%v final=%v pending=%v", first, final, s.tracker.HasTraffic())
				}
			})
		})
	}
}
