package xray

import (
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/app/stats"
)

// A relay entry has its own native counters. Never add the same bytes to
// the direct manager as well. All dispatchers share routes and user limits.
type entryDispatcher struct {
	*dispatcher.DefaultDispatcher
	stats *stats.Instance
}

func (d *LimitDispatcher) newDispatcher(sm *stats.Instance) *dispatcher.DefaultDispatcher {
	inst := d.instance
	dd := new(dispatcher.DefaultDispatcher)
	dd.Init(limitedOutbounds{inst.Outbound, d}, inst.Router, inst.Policy, sm, inst.FakeDNS)
	return dd
}

func (d *LimitDispatcher) forEntry(id int) routing.Dispatcher {
	if id <= 0 || d.instance == nil {
		return d.innerDisp
	}
	if v, ok := d.entries.Load(id); ok {
		return v.(*entryDispatcher)
	}
	sm, _ := stats.NewManager(d.instance.Ctx, &stats.Config{})
	v, _ := d.entries.LoadOrStore(id, &entryDispatcher{d.newDispatcher(sm), sm})
	return v.(*entryDispatcher)
}
