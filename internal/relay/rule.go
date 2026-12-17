// Package relay manages authenticated, fixed-destination forwarding in machine mode.
package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/looing/micloud-node/internal/nlog"
	"github.com/sagernet/quic-go"
)

type Rule struct {
	Plain         bool   `json:"plain,omitempty"`
	MaxActive     int    `json:"max_active,omitempty"`
	MaxHandshakes int    `json:"max_handshakes,omitempty"`
	Pool          int    `json:"pool,omitempty"`
	Lanes         int    `json:"lanes,omitempty"`
	AuthKey       string `json:"auth_key,omitempty"`
	ID            int    `json:"id"`
	TargetID      int    `json:"target_id"`
	Role          string `json:"role"`
	Listen        int    `json:"listen"`
	Destination   string `json:"destination"`
	Version       string `json:"version"`
	Seed          string `json:"seed"`
	Certificate   string `json:"certificate"`
	Peer          string `json:"peer"`
}

func (r Rule) tlsConfig() (*tls.Config, error) {
	if r.ID <= 0 || r.TargetID <= 0 || r.Listen < 1 || r.Listen > 65535 || len(r.Version) != 64 || (r.Role != "entry" && r.Role != "landing") {
		return nil, errors.New("invalid relay rule")
	}
	host, port, err := net.SplitHostPort(r.Destination)
	p, e := strconv.Atoi(port)
	if err != nil || e != nil || p < 1 || p > 65535 || host == "" || (r.Role == "landing" && (host != "127.0.0.1" || p == r.Listen)) {
		return nil, errors.New("invalid relay destination")
	}
	decode := base64.StdEncoding.DecodeString
	if r.Plain {
		k, e := decode(r.AuthKey)
		if e != nil || len(k) != 32 || r.Seed != "" || r.Certificate != "" || r.Peer != "" {
			return nil, errors.New("invalid plain relay key")
		}
		return nil, nil
	}
	if r.AuthKey != "" {
		return nil, errors.New("unexpected key in TLS mode")
	}
	seed, err := decode(r.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid relay identity")
	}
	key := ed25519.NewKeyFromSeed(seed)
	self, err := decode(r.Certificate)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(self)
	if err != nil {
		return nil, err
	}
	if !key.Public().(ed25519.PublicKey).Equal(leaf.PublicKey) {
		return nil, errors.New("wrong relay identity")
	}
	peer, err := decode(r.Peer)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(peer)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{self}, PrivateKey: key, Leaf: leaf}},
		NextProtos: []string{"micloud-relay/1"},
		VerifyConnection: func(s tls.ConnectionState) error {
			if s.NegotiatedProtocol != "micloud-relay/1" || len(s.PeerCertificates) != 1 || !bytes.Equal(s.PeerCertificates[0].Raw, peer) {
				return errors.New("unexpected relay peer")
			}
			return nil
		},
	}
	if r.Role == "entry" {
		cfg.ServerName = "landing.micloud.invalid"
		cfg.RootCAs = roots
		cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	} else {
		cfg.ClientCAs = roots
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}

type key struct {
	id   int
	role string
}
type Manager struct {
	mu      sync.Mutex
	routes  map[key]*route
	report  func(Report) error
	updated time.Time
}

func New(report func(Report) error) *Manager {
	return &Manager{routes: make(map[key]*route), report: report}
}

// Sync runs after successful discovery. A transient failure does not interrupt
// existing sessions, but expired assignments are never served indefinitely.
func (m *Manager) Sync(ctx context.Context, rules []Rule) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.updated = time.Now()
	wanted := make(map[key]Rule, len(rules))
	for _, r := range rules {
		wanted[key{r.ID, r.Role}] = r
	}
	for k, rt := range m.routes {
		if wanted[k] != rt.rule || rt.ctx.Err() != nil {
			rt.stop()
			delete(m.routes, k)
		}
	}
	if ctx.Err() != nil {
		return
	}
	for _, r := range rules {
		k := key{r.ID, r.Role}
		if m.routes[k] != nil {
			continue
		}
		rt, err := start(ctx, r, m.report)
		if err != nil {
			nlog.Core().Error("cannot start relay", "id", r.ID, "role", r.Role, "error", err)
			continue
		}
		m.routes[k] = rt
		nlog.Core().Info("started relay", "id", r.ID, "role", r.Role, "port", r.Listen)
	}
}
func (m *Manager) Expire() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if time.Since(m.updated) > 5*time.Minute {
		m.closeLocked()
	}
}
func (m *Manager) Close() { m.mu.Lock(); defer m.mu.Unlock(); m.closeLocked() }
func (m *Manager) closeLocked() {
	for _, rt := range m.routes {
		rt.cancel()
	}
	for k, rt := range m.routes {
		rt.stop()
		delete(m.routes, k)
	}
}

type route struct {
	idle       chan idleTunnel
	refill     chan struct{}
	reserved   chan struct{}
	authKey    []byte
	links      sync.Map
	stats      counters
	rule       Rule
	tls        *tls.Config
	ctx        context.Context
	cancel     context.CancelFunc
	tcp        net.Listener
	udp        *net.UDPConn
	wg         sync.WaitGroup
	done       chan struct{}
	active     chan struct{}
	handshakes chan struct{}
	listener   *quic.Listener
	meter      meter
	lastPeer   atomic.Int64
}

func start(parent context.Context, r Rule, report func(Report) error) (*route, error) {
	active, hs := r.MaxActive, r.MaxHandshakes
	if active == 0 {
		active = 4096
	}
	if hs == 0 {
		hs = 128
	}
	if active < 16 || active > 65536 || hs < 1 || hs > min(1024, active) || r.Pool < 0 || r.Pool > min(64, active/4) || r.Lanes < 0 || r.Lanes > 8 {
		return nil, errors.New("invalid relay limits")
	}
	cfg, err := r.tlsConfig()
	if err != nil {
		return nil, err
	}
	addr := fmt.Sprintf(":%d", r.Listen)
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	rt := &route{
		rule: r, tls: cfg, ctx: ctx, cancel: cancel, tcp: tcp, done: make(chan struct{}),
		active: make(chan struct{}, active), handshakes: make(chan struct{}, hs),
	}
	rt.authKey, _ = base64.StdEncoding.DecodeString(r.AuthKey)
	rt.meter.entryID = r.ID
	rt.reserved = make(chan struct{}, r.Pool)
	if r.Role == "entry" && r.Pool > 0 {
		rt.idle = make(chan idleTunnel, r.Pool)
		rt.refill = make(chan struct{}, 1)
	}
	if err = rt.startUDP(cfg, addr); err != nil {
		cancel()
		tcp.Close()
		return nil, err
	}
	if r.Role == "entry" {
		rt.wg.Go(rt.probe)
		if rt.idle != nil {
			rt.wg.Go(rt.fillPool)
		}
	}
	rt.wg.Go(rt.accept)
	go func() {
		defer close(rt.done)
		var reporter sync.WaitGroup
		if r.Role == "landing" && report != nil {
			reporter.Go(func() { rt.publish(report) })
		}
		<-ctx.Done()
		tcp.Close()
		if rt.listener != nil {
			rt.listener.Close()
		}
		if rt.udp != nil {
			rt.udp.Close()
		}
		rt.wg.Wait()
		reporter.Wait()
	}()
	return rt, nil
}
func (rt *route) stop() { rt.cancel(); <-rt.done }
