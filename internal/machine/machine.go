// Package machine implements the machine-mode orchestrator that dynamically
// discovers nodes from the panel's machine API and manages their lifecycles.
package machine

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/looing/micloud-node/internal/config"
	"github.com/looing/micloud-node/internal/controlplane"
	"github.com/looing/micloud-node/internal/model"
	"github.com/looing/micloud-node/internal/nlog"
	"github.com/looing/micloud-node/internal/panel"
	"github.com/looing/micloud-node/internal/relay"
	"github.com/looing/micloud-node/internal/service"
	"github.com/looing/micloud-node/internal/thp"
)

// nodeHandle tracks a running node service.
type nodeHandle struct {
	svc     *service.Service
	cancel  context.CancelFunc
	done    chan struct{}
	mailbox *controlplane.NodeMailbox
	kernel  config.KernelConfig // effective kernel selected for this listener, protected by o.mu
}

// Orchestrator manages all nodes bound to a panel machine. It:
//   - discovers nodes via GET /machine/nodes
//   - starts / stops Service instances as nodes are added / removed
//   - maintains a shared WS connection that demuxes events by node_id
//   - streams machine telemetry even when no proxy nodes are attached
type Orchestrator struct {
	Version string
	thp     thp.Manager
	cfg     *config.Config
	client  *panel.Client // machine-level client (no node_id)

	mu    sync.Mutex
	nodes map[int]*nodeHandle // node_id → handle

	eventsMu sync.RWMutex
	statuses map[int]chan<- controlplane.StatusChange

	// Shared WS client (nil when WS is disabled).
	ws       atomic.Pointer[panel.WSClient]
	wsCancel context.CancelFunc

	// Serialize discovery with scheduled refreshes on the main loop.
	refresh chan struct{}

	discoveryMu  sync.Mutex
	relays       *relay.Manager
	pullInterval time.Duration
	baseConfig   panel.MachineBaseConfig
}

// New creates a machine orchestrator from the given config.
func New(cfg *config.Config) *Orchestrator {
	panelCfg := config.PanelConfig{
		URL:       cfg.Panel.URL,
		Token:     cfg.Machine.Token,
		MachineID: cfg.Machine.MachineID,
	}
	client := panel.NewClient(panelCfg)
	return &Orchestrator{
		cfg:      cfg,
		client:   client,
		relays:   relay.New(client.ReportRelay),
		nodes:    make(map[int]*nodeHandle),
		statuses: make(map[int]chan<- controlplane.StatusChange),
	}
}

// Run is the main loop. It blocks until ctx is cancelled.
func (o *Orchestrator) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	o.refresh = make(chan struct{}, 1)
	go o.agent(ctx)
	nodesResp, err := o.client.GetMachineNodes()
	for delay := 5 * time.Second; err != nil; delay = min(delay*2, 5*time.Minute) {
		nlog.Core().Warn("initial discovery unavailable; will retry", "after", delay)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
		nodesResp, err = o.client.GetMachineNodes()
	}
	o.applyIntervals(nodesResp.BaseConfig)
	o.relays.Sync(ctx, nodesResp.Relays)
	defer o.relays.Close()
	nlog.Core().Info(fmt.Sprintf("machine %d: discovered %d nodes",
		o.cfg.Machine.MachineID, len(nodesResp.Nodes)))

	// Start machine-level WS as early as possible so sync.nodes can reach an
	// empty machine before the first node is attached.
	o.tryStartWS(ctx)

	// Start initial nodes.
	for _, n := range nodesResp.Nodes {
		o.startNode(ctx, n)
	}

	discoveryTicker := time.NewTicker(o.pullInterval)
	defer discoveryTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			o.stopAll()
			return nil

		case <-o.refresh:
			o.rediscover(ctx)
		case <-discoveryTicker.C:
			if o.ws.Load() == nil {
				o.tryStartWS(ctx)
			}
			o.rediscover(ctx)

		}
	}
}

// ─── Node lifecycle ──────────────────────────────────────────────────────

func (o *Orchestrator) startNode(ctx context.Context, mn panel.MachineNode) {
	o.mu.Lock()
	if previous, exists := o.nodes[mn.ID]; exists {
		select {
		case <-previous.done:
			// Failed startup must not leave a permanent placeholder.
			previous.cancel()
		default:
			o.mu.Unlock()
			return
		}
	}

	nodeCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	mb := controlplane.NewNodeMailbox()
	o.nodes[mn.ID] = &nodeHandle{cancel: cancel, done: done, mailbox: mb}
	o.mu.Unlock()

	nodeCfg := o.cfg.ExpandMachineNode(mn.ID, mn.Type)
	if nodeCfg.Node.PullInterval == 0 {
		nodeCfg.Node.PullInterval = o.baseConfig.PullInterval
	}
	if nodeCfg.Node.PushInterval == 0 {
		nodeCfg.Node.PushInterval = o.baseConfig.PushInterval
	}

	perNodeClient := o.client.ForNode(mn.ID)

	// Pre-fetch node config to detect transport-based kernel requirements.
	// If the transport (e.g. xhttp) is incompatible with the configured kernel
	// (e.g. singbox), auto-switch to the required kernel for this node.
	cfgSnapshot, err := perNodeClient.GetConfig()
	if err == nil && cfgSnapshot != nil {
		if resolved := model.ResolveKernelForTransport(cfgSnapshot.Network, nodeCfg.Kernel.Type); resolved != nodeCfg.Kernel.Type {
			nlog.Core().Info(fmt.Sprintf("machine: auto-switching kernel for node %d (%s→%s, transport=%s)",
				mn.ID, nodeCfg.Kernel.Type, resolved, cfgSnapshot.Network))
			nodeCfg.Kernel.Type = resolved
		}
	}
	// Keep existing nodes subscribed if the first handshake fails and a later one succeeds.
	push := &machineNodePush{nodeID: mn.ID, ws: &o.ws}

	// The registerFn is called by MachinePanelControlPlane.Initial() to expose
	// the node mailbox + status channel to the Service.
	nodeID := mn.ID
	registerFn := func(st chan<- controlplane.StatusChange) *controlplane.NodeMailbox {
		o.registerNode(nodeID, st)
		return mb
	}

	cp := controlplane.NewMachinePanelControlPlane(perNodeClient, nodeCfg.Kernel, push, registerFn)
	cp.SetInitialConfig(cfgSnapshot)
	svc := service.NewWithControlPlane(nodeCfg, cp)
	o.mu.Lock()
	if handle := o.nodes[mn.ID]; handle != nil && handle.done == done {
		handle.svc = svc
		handle.kernel = nodeCfg.Kernel
	}
	o.mu.Unlock()

	nlog.Core().Info(fmt.Sprintf("machine: starting node %d (%s/%s)",
		mn.ID, mn.Type, mn.Name))

	go func() {
		defer close(done)
		defer o.unregisterNode(mn.ID)
		if err := svc.Run(nodeCtx); err != nil {
			nlog.Core().Error("machine node exited with error",
				"node_id", mn.ID, "error", err)
		}
	}()
}

func (o *Orchestrator) stopNode(nodeID int) {
	o.mu.Lock()
	h, ok := o.nodes[nodeID]
	if !ok {
		o.mu.Unlock()
		return
	}
	delete(o.nodes, nodeID)
	o.mu.Unlock()

	nlog.Core().Info(fmt.Sprintf("machine: stopping node %d", nodeID))
	h.cancel()
	<-h.done
}

func (o *Orchestrator) stopAll() {
	o.mu.Lock()
	handles := make(map[int]*nodeHandle, len(o.nodes))
	for id, h := range o.nodes {
		handles[id] = h
	}
	o.mu.Unlock()

	for id, h := range handles {
		nlog.Core().Info(fmt.Sprintf("machine: stopping node %d", id))
		h.cancel()
	}
	for _, h := range handles {
		<-h.done
	}

	if o.wsCancel != nil {
		o.wsCancel()
	}
}

// ─── Node discovery ──────────────────────────────────────────────────────

func (o *Orchestrator) rediscover(ctx context.Context) {
	o.discoveryMu.Lock()
	defer o.discoveryMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	nodesResp, err := o.client.GetMachineNodes()
	if err != nil {
		o.relays.Expire()
		nlog.Core().Warn("machine node discovery failed", "error", err)
		return
	}

	if ctx.Err() != nil {
		return
	}
	o.relays.Sync(ctx, nodesResp.Relays)
	wanted := make(map[int]panel.MachineNode, len(nodesResp.Nodes))
	for _, n := range nodesResp.Nodes {
		wanted[n.ID] = n
	}

	o.mu.Lock()
	var toRemove []int
	for id := range o.nodes {
		if _, ok := wanted[id]; !ok {
			toRemove = append(toRemove, id)
		}
	}
	o.mu.Unlock()

	for _, id := range toRemove {
		o.stopNode(id)
	}

	for _, n := range nodesResp.Nodes {
		o.startNode(ctx, n) // no-op if already running
	}
}

// ─── WS mux ─────────────────────────────────────────────────────────────

func (o *Orchestrator) tryStartWS(ctx context.Context) {
	hs, err := o.client.Handshake()
	if err != nil {
		nlog.Core().Warn("machine ws handshake failed, REST only", "error", err)
		return
	}
	if !hs.WebSocket.Enabled || hs.WebSocket.WSURL == "" {
		nlog.Core().Info("machine: ws disabled by panel, REST only")
		return
	}

	wsCfg := panel.WSClientConfig{
		StatusInterval:   time.Duration(o.cfg.WS.StatusInterval) * time.Second,
		HandshakeTimeout: time.Duration(o.cfg.WS.HandshakeTimeout) * time.Second,
		BackoffInitial:   time.Duration(o.cfg.WS.BackoffInitial) * time.Second,
		BackoffMax:       time.Duration(o.cfg.WS.BackoffMax) * time.Second,
		MachineID:        o.cfg.Machine.MachineID,
	}

	client := panel.NewWSClient(
		hs.WebSocket.WSURL,
		o.cfg.Machine.Token,
		0, // no single node_id
		wsCfg,
		o.onWSEvent,
		o.onWSStatus,
		nil, // machine resource metrics travel on the Agent stream
	)

	wsCtx, wsCancel := context.WithCancel(ctx)
	o.wsCancel = wsCancel
	o.ws.Store(client)
	go client.Run(wsCtx)

	nlog.Core().Info("machine: ws mux started")
}

// onWSEvent routes a WS event to the correct node's channel.
// sync.nodes is a machine-level event that triggers immediate rediscovery.
func (o *Orchestrator) onWSEvent(event panel.WSEvent) {
	// sync.nodes is a machine-level event, not per-node
	if event.Type == panel.WSEventSyncNodes {
		nlog.Core().Info("machine received sync.nodes, triggering immediate rediscovery")
		select {
		case o.refresh <- struct{}{}:
		default:
		}
		return
	}

	nodeID := event.NodeID
	if nodeID == 0 {
		nlog.Core().Debug("machine ws event missing node_id, dropping", "type", event.Type)
		return
	}

	o.mu.Lock()
	h := o.nodes[nodeID]
	if h == nil {
		o.mu.Unlock()
		return
	}
	kcfg, mailbox := h.kernel, h.mailbox
	o.mu.Unlock()
	// An initial WS snapshot can race the REST fetch that selects this node's
	// kernel. Apply the same transport resolution until the service is ready.
	if kcfg.Type == "" && event.Config != nil {
		kcfg = o.cfg.ExpandMachineNode(nodeID, event.Config.Protocol).Kernel
		kcfg.Type = model.ResolveKernelForTransport(event.Config.Network, kcfg.Type)
	}
	translated, err := controlplane.TranslateWSEvent(event, kcfg)
	if err != nil {
		nlog.Core().Warn("machine ws event translation failed",
			"type", event.Type, "node_id", nodeID, "error", err)
		return
	}
	mailbox.Apply(translated)
}

// onWSStatus broadcasts WS connectivity changes to all registered nodes.
func (o *Orchestrator) onWSStatus(status panel.WSStatusChange) {
	change := controlplane.StatusChange{Connected: status.Connected}
	o.eventsMu.RLock()
	defer o.eventsMu.RUnlock()
	for _, ch := range o.statuses {
		select {
		case ch <- change:
		default:
		}
	}
}

func (o *Orchestrator) registerNode(nodeID int, st chan<- controlplane.StatusChange) {
	o.eventsMu.Lock()
	o.statuses[nodeID] = st
	o.eventsMu.Unlock()
}

func (o *Orchestrator) unregisterNode(nodeID int) {
	o.eventsMu.Lock()
	delete(o.statuses, nodeID)
	o.eventsMu.Unlock()
}

func (o *Orchestrator) applyIntervals(bc panel.MachineBaseConfig) {
	o.baseConfig = bc
	o.pullInterval = time.Duration(bc.PullInterval) * time.Second
	if o.pullInterval < 30*time.Second {
		o.pullInterval = 60 * time.Second
	}

}

// ─── Virtual PushClient ─────────────────────────────────────────────────

// machineNodePush implements controlplane.PushClient for a single node
// backed by the shared machine WS connection. Events are routed by the
// WS mux directly to the Service's channels; this adapter only provides
// connectivity status and send capabilities.
type machineNodePush struct {
	nodeID int
	ws     *atomic.Pointer[panel.WSClient]
}

func (p *machineNodePush) Run(ctx context.Context) {
	// The shared WS mux pushes events into our channels; we just wait.
	<-ctx.Done()
}

func (p *machineNodePush) IsConnected() bool {
	ws := p.ws.Load()
	return ws != nil && ws.IsConnected()
}

func (p *machineNodePush) SendDeviceReport(devices map[int][]string) {
	ws := p.ws.Load()
	if ws == nil {
		return
	}
	payload := map[string]interface{}{
		"node_id": p.nodeID,
	}
	// Flatten into the standard format with node_id wrapper.
	strDevices := make(map[string][]string, len(devices))
	for uid, ips := range devices {
		strDevices[fmt.Sprintf("%d", uid)] = ips
	}
	payload["devices"] = strDevices
	data, _ := json.Marshal(payload)
	ws.SendRaw(panel.WSEventReportDevices, data)
}
