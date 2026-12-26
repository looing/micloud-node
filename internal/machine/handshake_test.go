package machine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/looing/micloud-node/internal/config"
)

func TestExistingNodePicksUpLateMachineWS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/handshake":
			if attempts.Add(1) == 1 {
				http.Error(w, "try later", http.StatusServiceUnavailable)
				return
			}
			w.Write([]byte(`{"websocket":{"enabled":true}}`))
		case "/api/v2/server/machine/ws":
			c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			if c.WriteJSON(map[string]string{"event": "auth.success"}) == nil {
				<-ctx.Done()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	cfg := new(config.Config)
	cfg.Panel.URL = server.URL
	cfg.Machine = &config.MachineConfig{MachineID: 7, Token: "test-only"}
	o := New(cfg)
	o.tryStartWS(ctx)
	p := machineNodePush{nodeID: 1, ws: &o.ws}
	if o.ws.Load() != nil || p.IsConnected() {
		t.Fatal("unexpected WS after rejected handshake")
	}
	o.tryStartWS(ctx)
	defer o.stopAll()
	for !p.IsConnected() {
		select {
		case <-ctx.Done():
			t.Fatal("existing node did not pick up WS")
		case <-time.After(10 * time.Millisecond):
		}
	}
}
