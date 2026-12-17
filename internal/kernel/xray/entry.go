package xray

import (
	"strconv"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/features/bandwidth"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
)

// Prefix only the stats keys. Keep the authenticated email and the real
// bandwidth manager, routing policy and mux pipes shared with direct users.
type entryStats struct {
	stats.Manager
	prefix string
}

func (s entryStats) GetCounter(name string) stats.Counter {
	return s.Manager.GetCounter(s.prefix + name)
}
func (s entryStats) RegisterCounter(name string) (stats.Counter, error) {
	c, err := s.Manager.RegisterCounter(s.prefix + name)
	if err != nil {
		if existing := s.GetCounter(name); existing != nil {
			return existing, nil
		}
	}
	return c, err
}
func (d *LimitDispatcher) forEntry(id int) routing.Dispatcher {
	if id <= 0 || d.instance == nil {
		return d.innerDisp
	}
	if v, ok := d.entries.Load(id); ok {
		return v.(routing.Dispatcher)
	}
	// DefaultDispatcher is an immutable set of feature references after Init.
	// Copy it first to retain the optional fake DNS engine.
	clone := *d.innerDisp.(*dispatcher.DefaultDispatcher)
	sm := entryStats{d.instance.GetFeature(stats.ManagerType()).(stats.Manager), "relay>>>" + strconv.Itoa(id) + ">>>"}
	_ = clone.Init(&dispatcher.Config{}, d.instance.GetFeature(outbound.ManagerType()).(outbound.Manager),
		d.instance.GetFeature(routing.RouterType()).(routing.Router),
		d.instance.GetFeature(policy.ManagerType()).(policy.Manager), sm,
		d.instance.GetFeature(bandwidth.ManagerType()).(bandwidth.Manager))
	v, _ := d.entries.LoadOrStore(id, &clone)
	return v.(routing.Dispatcher)
}
