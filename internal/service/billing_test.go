package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/looing/micloud-node/internal/config"
	"github.com/looing/micloud-node/internal/controlplane"
	"github.com/looing/micloud-node/internal/panel"
	"github.com/looing/micloud-node/internal/tracker"
)

func TestMachineBillingRetry(t *testing.T) {
	type sample struct {
		Batch   string `json:"billing_batch"`
		Traffic map[int][2]int64
		Via     tracker.Entries
	}
	received := make(chan sample, 6)
	codes := make(chan int, 6)
	for _, code := range []int{503, 503, 200, 200, 422, 200} {
		codes <- code
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var s sample
		if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
			t.Error(err)
		}
		received <- s
		w.WriteHeader(<-codes)
	}))
	defer server.Close()
	client := panel.NewClient(config.PanelConfig{URL: server.URL, NodeID: 8, MachineID: 3})
	s := &Service{tracker: tracker.New(), sink: controlplane.NewMachinePanelControlPlane(client, config.KernelConfig{}, nil, nil)}
	send := func(n int64) error {
		s.tracker.ProcessRouted(map[int][2]int64{7: {n, 2 * n}}, tracker.Entries{9: {7: {n / 2, n}}}, nil, 0)
		total, via := s.tracker.FlushBilling()
		return s.sendBilling(controlplane.ReportPayload{Traffic: total, Via: via})
	}
	if send(10) == nil || send(20) == nil || send(30) != nil {
		t.Fatal("unexpected retry state")
	}
	a, b, c, d := <-received, <-received, <-received, <-received
	if len(a.Batch) != 32 || !reflect.DeepEqual(a, b) || !reflect.DeepEqual(b, c) || a.Batch == d.Batch || d.Traffic[7] != [2]int64{20, 40} || d.Via[9][7] != [2]int64{10, 20} {
		t.Fatalf("changed replay, lost delta or mismatched splits %+v %+v %+v %+v", a, b, c, d)
	}
	if send(40) == nil || s.retry != nil || send(50) != nil {
		t.Fatal("stale route blocked later traffic")
	}
}
