package service

import (
	"github.com/looing/micloud-node/internal/config"
	"github.com/looing/micloud-node/internal/model"
	"github.com/looing/micloud-node/internal/realitysite"
	"testing"
)

func TestPageOnlyUpdateKeepsKernel(t *testing.T) {
	k := &fakeKernel{running: true}
	s := newTestService(k)
	s.cfg = &config.Config{}
	s.site = &realitysite.Site{}
	spec := func(home string) *model.NodeSpec {
		return &model.NodeSpec{Protocol: "vless", TLS: 2, ServerPort: 443, TLSSettings: map[string]any{
			"server_name": "www.example.com", "site": map[string]any{"template": "upload", "certificate": "node", "files": map[string]any{"index.html": home}},
		}}
	}
	s.appliedState.Config = spec("YQ==")
	next := spec("Yg==")
	if !s.updateWebsite(next, "version") || s.lastConfig != next || s.appliedState.Config != next || s.lastConfigHash != "version" || k.startCalls != 0 || !k.running {
		t.Fatal("website not hot swapped")
	}
	changed := spec("YQ==")
	changed.ServerPort = 10555
	if s.updateWebsite(changed, "other") {
		t.Fatal("listener change ignored")
	}
	changed = spec("YQ==")
	changed.TLSSettings["site"].(map[string]any)["certificate"] = "http"
	if s.updateWebsite(changed, "other") {
		t.Fatal("certificate change ignored")
	}
}
