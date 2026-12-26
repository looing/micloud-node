package service

import (
	"context"
	"github.com/looing/micloud-node/internal/cdn"
	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/model"
	"github.com/looing/micloud-node/internal/nlog"
	"github.com/looing/micloud-node/internal/realitysite"
	"maps"
	"reflect"
)

func (s *Service) stopKernel() {
	s.stopTransport()
	s.site.Close()
	s.site = nil
}

func (s *Service) stopTransport() {
	s.listener.Store(nil)
	s.gate.Close()
	s.gate = nil
	s.kernel.Stop()
}

func (s *Service) configureInbound(ctx context.Context, n *model.NodeSpec, users []model.UserSpec, material kernel.TLSCert, reload bool) error {
	dir := ""
	if s.cfg != nil {
		dir = s.cfg.Kernel.ConfigDir
	}
	site, effective, err := realitysite.Start(ctx, n, dir, material)
	if err != nil {
		return err
	}
	if err = s.configureTransport(effective, users, material, site, reload); err != nil {
		site.Close()
		return err
	}
	s.site.Close()
	s.site = site
	return nil
}

func (s *Service) configureTransport(n *model.NodeSpec, users []model.UserSpec, cert kernel.TLSCert, site *realitysite.Site, reload bool) error {
	gate, inner, err := cdn.Prepare(n, cert)
	if err != nil {
		return err
	}
	if gate == nil && s.gate == nil {
		if reload {
			return s.kernel.Reload(n, users, cert)
		}
		return s.kernel.Start(n, users, cert)
	}
	s.stopTransport()
	if gate != nil {
		cert = kernel.TLSCert{}
	}
	if err = s.kernel.Start(inner, users, cert); err != nil {
		return err
	}
	if gate != nil {
		if err = gate.Start(n, site); err != nil {
			s.kernel.Stop()
			return err
		}
		s.gate = gate
	}
	return nil
}

// Do not tear down live XHTTP sessions when only the website has changed.
func (s *Service) updateWebsite(next *model.NodeSpec, hash string) bool {
	prev := s.appliedState.Config
	if prev == nil || s.site == nil || !s.kernel.IsRunning() {
		return false
	}
	withoutPage := func(n *model.NodeSpec) model.NodeSpec {
		c := *n
		c.ConfigRevision = 0
		c.TLSSettings = maps.Clone(n.TLSSettings)
		if site, ok := n.TLSSettings["site"].(map[string]any); ok {
			fields := maps.Clone(site)
			delete(fields, "template")
			delete(fields, "title")
			delete(fields, "files")
			c.TLSSettings["site"] = fields
		}
		return c
	}
	if !reflect.DeepEqual(withoutPage(prev), withoutPage(next)) {
		return false
	}
	cfg, err := next.LocalSite()
	if err != nil || cfg == nil {
		return false
	}
	if err := s.site.Replace(cfg, s.cfg.Kernel.ConfigDir); err != nil {
		nlog.Core().Warn("website update rejected; retaining previous version", "error", err)
		return true
	}
	s.metricsMu.Lock()
	s.lastConfig = next
	s.metricsMu.Unlock()
	s.lastConfigHash = hash
	s.appliedState.Config = next
	s.markListening(next)
	return true
}
