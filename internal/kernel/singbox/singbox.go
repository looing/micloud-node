package singbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"
	singJSON "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"golang.org/x/time/rate"

	"github.com/looing/micloud-node/internal/config"
	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/model"
	"github.com/looing/micloud-node/internal/nlog"
)

// drainTimeout is how long stop() waits for in-flight connections to finish
// naturally after closing all listen sockets, before hard-killing them.
const drainTimeout = 5 * time.Second

// SingBox implements kernel.Kernel by embedding sing-box as a Go library.
//
// User updates use typed adapters, independently of box lifecycle changes.
type SingBox struct {
	cfg config.KernelConfig

	mu     sync.RWMutex
	box    *box.Box
	ctx    context.Context
	cancel context.CancelFunc

	users      []model.UserSpec
	nodeConfig *model.NodeSpec
	tls        kernel.TLSCert

	// connTracker is our lightweight in-process byte/IP tracker.
	// Created fresh on every Start (full restart).
	// Survives Reload (hot-swap) since live connections persist.
	connTracker *ConnTracker
	draining    map[*ConnTracker]struct{}

	// speedLimitFunc resolves a user UUID to a *rate.Limiter.
	// Set once by SetSpeedLimitFunc and forwarded to every new ConnTracker.
	speedLimitFunc func(string) *rate.Limiter

	// deviceLimitFunc resolves a user UUID to (limit, hasLimit) for gate-keeping.
	// Set once by SetDeviceLimitFunc and forwarded to every new ConnTracker.
	deviceLimitFunc func(string) (int, bool)
}

func New(cfg config.KernelConfig) *SingBox {
	return &SingBox{cfg: cfg}
}

var _ kernel.Kernel = (*SingBox)(nil)

func (s *SingBox) Name() string { return "sing-box" }

func (s *SingBox) Capabilities() kernel.Capabilities {
	return kernel.Capabilities{
		PerUserSpeedLimit:    true,
		DeviceLimit:          true,
		BuiltInTrafficStats:  false,
		AliveIPTracking:      true,
		ForceCloseConnection: false,
		ForceCloseUser:       true,
	}
}

func (s *SingBox) Protocols() []string {
	return []string{
		"vmess", "vless", "trojan", "shadowsocks",
		"hysteria", "hysteria2", "tuic", "naive", "socks", "http", "anytls", "mieru", "shadowquic",
	}
}

func (s *SingBox) Start(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.startLocked(nodeConfig, users, tls, false)
}

func (s *SingBox) startLocked(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert, restoring bool) error {
	data, err := json.Marshal(buildConfig(s.cfg, nodeConfig, users, tls))
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	nlog.Core().Debug("sing-box config generated", "len", len(data))

	ctx, cancel := context.WithCancel(context.Background())
	ctx = nodeContext(ctx)

	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		cancel()
		return fmt.Errorf("parse sing-box options: %w", err)
	}

	// Save old state before creating the new instance.
	oldBox := s.box
	oldCancel := s.cancel

	oldTracker := s.connTracker

	instance, err := box.New(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		cancel()
		return fmt.Errorf("create sing-box instance: %w", err)
	}

	// Register before opening the new listener, once per new router.
	nextTracker := newReplacementTracker(oldTracker)
	nextTracker.relayPort = nodeConfig.ServerPort
	nextTracker.SetUserMap(buildUserMap(users))
	if s.speedLimitFunc != nil {
		nextTracker.SetSpeedLimitFunc(s.speedLimitFunc)
	}
	if s.deviceLimitFunc != nil {
		nextTracker.SetDeviceLimitFunc(s.deviceLimitFunc)
	}
	instance.Router().AppendTracker(nextTracker)
	// The official manager owns immutable registrations. Prepare a complete
	// successor before closing a same-port listener. An unsuccessful bind
	// restores the previous configuration including its latest credentials.
	samePort := oldBox != nil && s.nodeConfig.ServerPort == nodeConfig.ServerPort
	if samePort && !restoring {
		if err := closeInbounds(oldBox); err != nil {
			instance.Close()
			cancel()
			return errors.Join(err, s.startLocked(s.nodeConfig, s.users, s.tls, true))
		}
	}
	if err := instance.Start(); err != nil {
		instance.Close()
		cancel()
		if samePort && !restoring {
			err = errors.Join(err, s.startLocked(s.nodeConfig, s.users, s.tls, true))
		}
		return fmt.Errorf("start sing-box: %w", err)
	}
	if oldBox != nil && !samePort {
		_ = closeInbounds(oldBox)
	}
	// New instance started successfully — swap state.
	s.box = instance
	s.ctx = ctx
	s.cancel = cancel
	s.users = users
	s.nodeConfig = nodeConfig
	s.tls = tls

	s.connTracker = nextTracker

	// Recycle old instance in background — drain then close.
	if oldBox != nil {
		if s.draining == nil {
			s.draining = make(map[*ConnTracker]struct{})
		}
		if oldTracker != nil {
			s.draining[oldTracker] = struct{}{}
		}
		go func() {
			recycleOldBox(oldBox, oldCancel, oldTracker)
			s.mu.Lock()
			delete(s.draining, oldTracker)
			s.mu.Unlock()
		}()
	}

	nlog.Core().Debug("sing-box started", "users", len(users))
	return nil
}

// recycleOldBox gracefully shuts down a previous sing-box instance in the
// background. It closes listen sockets first, waits for connections to drain,
// then hard-closes. This avoids blocking the new instance's startup.
func recycleOldBox(oldBox *box.Box, oldCancel context.CancelFunc, oldTracker *ConnTracker) {
	// Step 2: drain in-flight connections (best-effort).
	if oldTracker != nil {
		deadline := time.Now().Add(drainTimeout)
		for time.Now().Before(deadline) {
			if oldTracker.ActiveCount() == 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Step 3: hard-close everything.
	oldBox.Close()
	if oldCancel != nil {
		oldCancel()
	}
	nlog.Core().Debug("sing-box: old instance recycled")
}

// Reload leaves user-only changes on the live listener. Changes to
// routing or transports use a new box because the upstream route table
// and inbound manager no longer support in-place replacement.
func (s *SingBox) Reload(nc *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.box == nil {
		return fmt.Errorf("not running")
	}
	if !nc.GroupRoutesChanged(s.users, users) && reflect.DeepEqual(s.nodeConfig, nc) && bytes.Equal(s.tls.CertPEM, tls.CertPEM) && bytes.Equal(s.tls.KeyPEM, tls.KeyPEM) {
		if err := s.reloadInboundsLocked(users); err != nil {
			return err
		}
		s.users = users
		return nil
	}
	return s.startLocked(nc, users, tls, false)
}

func (s *SingBox) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stop()
}

func (s *SingBox) stop() {
	if s.box == nil {
		return
	}

	_ = closeInbounds(s.box)
	// Step 2: wait for in-flight connections to drain naturally (best-effort).
	if s.connTracker != nil {
		deadline := time.Now().Add(drainTimeout)
		for time.Now().Before(deadline) {
			if s.connTracker.ActiveCount() == 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Step 3: hard-close everything that is still open.
	s.box.Close()
	s.box = nil
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	s.ctx = nil
}

func (s *SingBox) IsRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.box != nil
}

// connTrackerLocked returns the connTracker under a read-optimised lock.
func (s *SingBox) connTrackerSafe() *ConnTracker {
	s.mu.Lock()
	ct := s.connTracker
	s.mu.Unlock()
	return ct
}

// SetSpeedLimitFunc configures per-user bandwidth throttling.
func (s *SingBox) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.speedLimitFunc = fn
	if s.connTracker != nil {
		s.connTracker.SetSpeedLimitFunc(fn)
	}
}

// SetDeviceLimitFunc configures per-user device limit gate-keeping.
// Connections exceeding the limit are rejected at connect time.
func (s *SingBox) SetDeviceLimitFunc(fn func(uuid string) (int, bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deviceLimitFunc = fn
	if s.connTracker != nil {
		s.connTracker.SetDeviceLimitFunc(fn)
	}
}

// UpdateGlobalDevices updates the global device state from panel (for multi-node).
func (s *SingBox) UpdateGlobalDevices(users map[int][]string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.connTracker != nil {
		s.connTracker.UpdateGlobalDevices(users)
	}
}

// ClearGlobalDevices clears the global device state (on WS disconnect).
func (s *SingBox) ClearGlobalDevices() {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.connTracker != nil {
		s.connTracker.ClearGlobalDevices()
	}
}

// ─── User management (non-disruptive) ───────────────────────────────────────

// AddUsers hot-swaps users into running inbounds. Zero connection disruption.
func (s *SingBox) AddUsers(users []model.UserSpec) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, fmt.Errorf("not running")
	}

	existing := make(map[int]struct{}, len(s.users))
	for _, u := range s.users {
		existing[u.ID] = struct{}{}
	}
	var toAdd []model.UserSpec
	for _, u := range users {
		if _, dup := existing[u.ID]; !dup {
			toAdd = append(toAdd, u)
		}
	}
	if len(toAdd) == 0 {
		return 0, nil
	}

	merged := append(append([]model.UserSpec{}, s.users...), toAdd...)
	if err := s.reloadInboundsLocked(merged); err != nil {
		return 0, err
	}
	s.users = merged
	return len(toAdd), nil
}

// RemoveUsers hot-swaps users out of running inbounds. Zero connection disruption
// for remaining users.
func (s *SingBox) RemoveUsers(users []model.UserSpec) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, fmt.Errorf("not running")
	}

	removeSet := make(map[int]struct{}, len(users))
	for _, u := range users {
		removeSet[u.ID] = struct{}{}
	}
	var kept []model.UserSpec
	removed := 0
	for _, u := range s.users {
		if _, rm := removeSet[u.ID]; rm {
			removed++
		} else {
			kept = append(kept, u)
		}
	}
	if removed == 0 {
		return 0, nil
	}

	if err := s.reloadInboundsLocked(kept); err != nil {
		return 0, err
	}
	s.users = kept
	return removed, nil
}

// UpdateUsers replaces the entire user set atomically via hot-swap.
func (s *SingBox) UpdateUsers(users []model.UserSpec) (added, removed int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, 0, fmt.Errorf("not running")
	}

	toAdd, toRemove := kernel.UserDiff(s.users, users)
	added, removed = len(toAdd), len(toRemove)

	if added == 0 && removed == 0 {
		// Only limits may have changed — update tracker map.
		if s.connTracker != nil {
			s.connTracker.SetUserMap(buildUserMap(users))
		}
		s.users = users
		return 0, 0, nil
	}

	if err = s.reloadInboundsLocked(users); err != nil {
		return 0, 0, err
	}
	s.users = users
	return
}

// Called with s.mu held. Keep traffic tracking attached to the live router.
func (s *SingBox) reloadInboundsLocked(users []model.UserSpec) error {
	if s.applyInboundUsersLocked(users) {
		if s.connTracker != nil {
			s.connTracker.SetUserMap(buildUserMap(users))
		}
		nlog.Core().Debug("sing-box users hot-swapped", "users", len(users))
		return nil
	}
	return s.startLocked(s.nodeConfig, users, s.tls, false)
}

func (s *SingBox) applyInboundUsersLocked(users []model.UserSpec) bool {
	nc := s.nodeConfig
	if nc == nil {
		return false
	}
	im := service.FromContext[adapter.InboundManager](s.ctx)
	if im == nil {
		return false
	}
	existing, ok := im.Get(nc.Protocol + "-in")
	if !ok {
		return false
	}

	if scoped, ok := existing.(*managedInbound); ok {
		existing = scoped.Inbound
	}
	var err error
	switch nc.Protocol {
	case "vmess":
		v, ok := existing.(userUpdater[option.VMessUser])
		if !ok {
			return false
		}
		err = v.UpdateUsers(vmessUsers(users))
	case "vless":
		v, ok := existing.(userUpdater[option.VLESSUser])
		if !ok {
			return false
		}
		err = v.UpdateUsers(vlessUsers(users, nc.Flow))
	case "trojan":
		v, ok := existing.(userUpdater[option.TrojanUser])
		if !ok {
			return false
		}
		err = v.UpdateUsers(trojanUsers(users))
	case "hysteria", "hysteria2":
		if nc.Protocol == "hysteria" && nc.Version != 2 {
			return false
		}
		v, ok := existing.(userUpdater[option.Hysteria2User])
		if !ok {
			return false
		}
		err = v.UpdateUsers(hysteria2Users(users))
	case "tuic":
		v, ok := existing.(userUpdater[option.TUICUser])
		if !ok {
			return false
		}
		err = v.UpdateUsers(tuicUsers(users))
	case "shadowquic":
		v, ok := existing.(userUpdater[string])
		if !ok {
			return false
		}
		ids := make([]string, 0, len(users))
		for _, u := range users {
			ids = append(ids, u.UUID)
		}
		err = v.UpdateUsers(ids)
	case "anytls":
		v, ok := existing.(userUpdater[option.AnyTLSUser])
		if !ok {
			return false
		}
		err = v.UpdateUsers(anyTLSUsers(users))
	case "shadowsocks":
		opts := shadowsocksUsers(nc.Cipher, users)
		switch v := existing.(type) {
		case interface {
			UpdateUsers([]string, []string) error
		}:
			names, keys := make([]string, len(opts)), make([]string, len(opts))
			for i, u := range opts {
				names[i], keys[i] = u.Name, u.Password
			}
			err = v.UpdateUsers(names, keys)
		default:
			return false
		}
	case "naive":
		v, ok := existing.(userUpdater[auth.User])
		if !ok {
			return false
		}
		err = v.UpdateUsers(naiveUsers(users))
	case "socks", "http":
		v, ok := existing.(userUpdater[auth.User])
		if !ok {
			return false
		}
		err = v.UpdateUsers(uuidAuthUsers(users))
	default:
		return false
	}
	if err != nil {
		nlog.Core().Warn("incremental user update failed, rebuilding inbound",
			"protocol", nc.Protocol, "error", err)
		return false
	}
	return true
}

// ─── Observability ──────────────────────────────────────────────────────────
func (s *SingBox) GetUserTraffic(ctx context.Context) (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int, err error) {
	return s.GetRoutedTraffic(ctx, nil)
}

func (s *SingBox) GetRoutedTraffic(_ context.Context, via map[int]map[int][2]int64) (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int, err error) {
	s.mu.RLock()
	ct := s.connTracker
	var retired []*ConnTracker
	for old := range s.draining {
		retired = append(retired, old)
	}
	s.mu.RUnlock()
	if ct == nil {
		return nil, nil, 0, nil
	}
	traffic, aliveIPs, connCount = ct.getTraffic(via)
	// Shared byte totals are already included in the current snapshot.
	for _, old := range retired {
		_, ips, n := old.GetUserTraffic()
		aliveIPs = kernel.MergeAliveIPs(aliveIPs, ips)
		connCount += n
	}
	return traffic, aliveIPs, connCount, nil
}

// CloseConnection is a no-op: sing-box does not track per-connection IDs.
func (s *SingBox) CloseConnection(_ context.Context, _ string) error {
	return nil
}

// CloseUserConnections terminates all connections for a user UUID.
func (s *SingBox) CloseUserConnections(_ context.Context, uuid string) error {
	ct := s.connTrackerSafe()
	if ct == nil {
		return nil
	}
	ct.CloseByUUID(uuid)
	return nil
}

// buildUserMap creates a UUID→userID mapping used by ConnTracker to attribute
// connections to the correct user. All sing-box protocols use the user's UUID
// as the inbound name/username, so this covers every protocol.
func buildUserMap(users []model.UserSpec) map[string]int {
	m := make(map[string]int, len(users))
	for _, u := range users {
		m[u.UUID] = u.ID
	}
	return m
}
