package machine

import (
	"context"
	"github.com/gorilla/websocket"
	"github.com/looing/micloud-node/internal/config"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEmptyMachineStreams(t *testing.T) {
	got := make(chan Sample, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/machine/nodes":
			w.Write([]byte(`{"nodes":[],"base_config":{"pull_interval":60,"push_interval":60}}`))
		case "/api/v2/server/handshake":
			w.Write([]byte(`{"enabled":false}`))
		case "/api/v2/server/machine/agent":
			if r.Header.Get("Authorization") != "Bearer fixture" || r.URL.RawQuery != "machine_id=7" {
				t.Error("wrong credential transport")
				return
			}
			up := websocket.Upgrader{}
			c, e := up.Upgrade(w, r, nil)
			if e != nil {
				t.Error(e)
				return
			}
			defer c.Close()
			var s Sample
			if e = c.ReadJSON(&s); e != nil {
				t.Error(e)
				return
			}
			c.WriteMessage(websocket.TextMessage, []byte("ok"))
			got <- s
		}
	}))
	defer srv.Close()
	cfg := new(config.Config)
	cfg.Panel.URL = srv.URL
	cfg.Machine = new(config.MachineConfig)
	cfg.Machine.MachineID = 7
	cfg.Machine.Token = "fixture"
	o := New(cfg)
	o.Version = "test"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()
	select {
	case s := <-got:
		if s.RemoteOps == nil || *s.RemoteOps {
			t.Fatal("plaintext stream must be monitor-only")
		}
		if s.AgentVersion != "test" || s.MemTotal <= 0 || s.CpuCores <= 0 {
			t.Fatal(s)
		}
	case <-ctx.Done():
		t.Fatal("no sample")
	}
	cancel()
	if err := <-done; err != nil || len(o.nodes) != 0 {
		t.Fatal("empty machine did not stop cleanly", err)
	}
}
