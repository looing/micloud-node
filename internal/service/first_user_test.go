package service

import (
	"context"
	"errors"
	"testing"

	"github.com/looing/micloud-node/internal/config"
	"github.com/looing/micloud-node/internal/controlplane"
	"github.com/looing/micloud-node/internal/model"
)

type emptyUserSource struct {
	controlplane.Source
	bootstrap controlplane.Bootstrap
}

func (emptyUserSource) SupportsPolling() bool { return false }

func (s emptyUserSource) Initial(context.Context, func() map[string]interface{}, chan<- controlplane.Event, chan<- controlplane.StatusChange) (controlplane.Bootstrap, error) {
	return s.bootstrap, nil
}

func TestFirstUserStartsIdleNode(t *testing.T) {
	for _, method := range []string{"machine", "bootstrap-race", "machine-delta", "delta", "poll"} {
		t.Run(method, func(t *testing.T) {
			ctx := t.Context()
			k := &fakeKernel{}
			s := newTestService(k)
			s.cfg = &config.Config{Kernel: config.KernelConfig{Type: "xray"}}
			n := &model.NodeSpec{Protocol: "vless", ServerPort: 2087, ConfigRevision: 8, KernelLogLevel: "warning"}
			mb := controlplane.NewNodeMailbox()
			s.source = emptyUserSource{bootstrap: controlplane.Bootstrap{Config: n, Mailbox: mb}}
			first := []model.UserSpec{{ID: 1, UUID: "first", SpeedLimit: 4}}
			full := controlplane.Event{Type: controlplane.EventSyncUsers, Users: first}
			if method == "bootstrap-race" {
				mb.Apply(full)
			}
			if err := s.initialSetup(ctx); err != nil {
				t.Fatal(err)
			}
			if method != "bootstrap-race" && (k.running || k.startCalls != 0) {
				t.Fatal("started without users")
			}
			switch method {
			case "machine":
				mb.Apply(full)
				s.drainMachineMailbox(ctx)
			case "machine-delta":
				mb.Apply(controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: first})
				s.drainMachineMailbox(ctx)
			case "delta":
				s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUserDelta, DeltaAction: "add", DeltaUsers: first})
			case "poll":
				s.applyPullResult(ctx, pullResult{users: first, userHash: computeUserHash(first)})
			}
			if !k.running || k.startCalls != 1 || len(s.appliedState.Users) != 1 || s.appliedState.Users[0].ID != first[0].ID {
				t.Fatalf("first user did not start kernel: starts=%d, users=%d", k.startCalls, len(s.appliedState.Users))
			}
			if s.lastUserHash != computeUserHash(first) || k.speedLimitFunc("first") == nil || s.cfg.Kernel.LogLevel != n.KernelLogLevel {
				t.Fatal("missing user state, limiter or panel overrides")
			}
			if l := s.listener.Load(); l == nil || l.Revision != n.ConfigRevision || l.Port != n.ServerPort {
				t.Fatal("missing listener status")
			}
			s.handleWSEvent(ctx, full)
			if k.startCalls != 1 || k.addCalls != 0 || k.updateCalls != 0 {
				t.Fatal("first snapshot applied more than once")
			}
		})
	}
}

func TestFirstUserBeforeConfig(t *testing.T) {
	k := &fakeKernel{}
	s := newTestService(k)
	s.cfg = &config.Config{Kernel: config.KernelConfig{Type: "xray"}}
	s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{{ID: 1, UUID: "first"}}})
	if k.startCalls != 0 {
		t.Fatal("started without configuration")
	}
	s.handleWSEvent(t.Context(), controlplane.Event{Type: controlplane.EventSyncConfig, Config: &model.NodeSpec{Protocol: "vless", ServerPort: 2087}})
	if !k.running || k.startCalls != 1 || len(s.appliedState.Users) != 1 {
		t.Fatal("users received before configuration were lost")
	}
}

func TestFirstUserFailedStartCanRetry(t *testing.T) {
	k := &fakeKernel{startErr: errors.New("port busy")}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 2087}
	s.updateUserState(nil)
	empty := s.lastUserHash
	event := controlplane.Event{Type: controlplane.EventSyncUsers, Users: []model.UserSpec{{ID: 1, UUID: "first", SpeedLimit: 4}}}
	s.handleWSEvent(t.Context(), event)
	if k.startCalls != 1 || k.running || len(s.lastUsers) != 0 || s.lastUserHash != empty || k.speedLimitFunc("first") != nil || s.listener.Load() != nil {
		t.Fatal("failed start must roll back users, hash and limiter")
	}
	k.startErr = nil
	s.handleWSEvent(t.Context(), event)
	if !k.running || k.startCalls != 2 || len(s.lastUsers) != 1 {
		t.Fatal("identical snapshot did not retry startup")
	}
}
