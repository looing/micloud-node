package service

import (
	"github.com/looing/micloud-node/internal/cdn"
	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/model"
)

func (s *Service) stopKernel() {
	s.gate.Close()
	s.gate = nil
	s.kernel.Stop()
}

func (s *Service) configureInbound(n *model.NodeSpec, users []model.UserSpec, cert kernel.TLSCert, reload bool) error {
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
	s.stopKernel()
	if gate != nil {
		cert = kernel.TLSCert{}
	}
	if err = s.kernel.Start(inner, users, cert); err != nil {
		return err
	}
	if gate != nil {
		if err = gate.Start(n); err != nil {
			s.kernel.Stop()
			return err
		}
		s.gate = gate
	}
	return nil
}
