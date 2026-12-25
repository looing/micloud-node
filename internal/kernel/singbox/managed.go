package singbox

import (
	"context"
	"errors"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
)

type userUpdater[T any] interface{ UpdateUsers([]T) error }

// Give each listener its own upstream scope so that the old router can
// finish in-flight traffic after we unbind the port. Scope.Close is idempotent.
type managedRegistry struct{ adapter.InboundRegistry }
type managedInbound struct {
	adapter.Inbound
	scope *adapter.Scope
}

func (r managedRegistry) Create(ctx context.Context, router adapter.Router, l log.ContextLogger, tag, kind string, options any) (adapter.Inbound, error) {
	in, err := r.InboundRegistry.Create(ctx, router, l, tag, kind, options)
	if err != nil {
		return nil, err
	}
	return &managedInbound{in, adapter.NewScope(ctx, l)}, nil
}
func (m *managedInbound) Start(stage adapter.StartStage, parent *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		parent.Add(m.scope.Close)
	}
	return m.Inbound.Start(stage, m.scope)
}
func closeInbounds(inst *box.Box) error {
	var err error
	for _, in := range inst.Inbound().Inbounds() {
		if m, ok := in.(*managedInbound); ok {
			err = errors.Join(err, m.scope.Close())
		}
	}
	return err
}
