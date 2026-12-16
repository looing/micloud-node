package xray

import (
	"sync"
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
	xrayCore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
)

func TestAccountingMultipleManagers(t *testing.T) {
	x, current := newStatsBackedXray(t, []model.UserSpec{{ID: 1}}, nil)
	prior := newStatsManager(t)
	x.draining = map[*xrayCore.Instance]drainingInstance{new(xrayCore.Instance): {stats: prior}}
	currentUp := mustRegisterCounter(t, current, counterName(1, "uplink"))
	oldUp := mustRegisterCounter(t, prior, counterName(1, "uplink"))
	oldDown := mustRegisterCounter(t, prior, counterName(2, "downlink"))
	other := mustRegisterCounter(t, current, "inbound>>>vless-in>>>traffic>>>uplink")
	other.Add(123)
	var wg sync.WaitGroup
	for _, c := range []stats.Counter{currentUp, oldUp, oldDown} {
		wg.Go(func() {
			for range 1000 {
				c.Add(1)
			}
		})
	}
	for range 50 {
		if _, _, _, err := x.GetUserTraffic(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	for range 2 {
		m, _, _, err := x.GetUserTraffic(t.Context())
		if err != nil || m[1] != [2]int64{2000, 0} || m[2] != [2]int64{0, 1000} || other.Value() != 123 {
			t.Fatalf("counts %v, other %d, err %v", m, other.Value(), err)
		}
		m[1] = [2]int64{}
	}
}
