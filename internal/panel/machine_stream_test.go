package panel

import (
	"context"
	"github.com/gorilla/websocket"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMachineStream(t *testing.T) {
	ready := make(chan bool, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer local-example" || r.URL.Query().Get("machine_id") != "12" || r.URL.Query().Has("token") {
			http.Error(w, "bad identity", 403)
			return
		}
		c, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for _, msg := range []string{
			`{"event":"auth.success"}`,
			`{"event":"sync.config","data":{"node_id":71,"config":{"protocol":"vless","config_revision":9,"tls_settings":{"site":{"files":{"index.html":"YQ=="}}}}}}`,
			`{"event":"sync.users","data":{"node_id":71,"users":[]}}`,
			`{"event":"ping"}`,
		} {
			if c.WriteMessage(websocket.TextMessage, []byte(msg)) != nil {
				return
			}
		}
		var pong wsMessage
		c.SetReadDeadline(time.Now().Add(4 * time.Second))
		ready <- c.ReadJSON(&pong) == nil && pong.Event == "pong"
	}))
	defer server.Close()
	events := make(chan WSEvent, 4)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	client := NewWSClient("ws"+strings.TrimPrefix(server.URL, "http"), "local-example", 0, WSClientConfig{MachineID: 12}, func(event WSEvent) { events <- event }, func(WSStatusChange) {}, nil)
	go client.Run(ctx)
	for _, kind := range []string{"sync.config", "sync.users"} {
		select {
		case ev := <-events:
			if ev.Type != kind || ev.NodeID != 71 {
				t.Fatalf("unexpected event %s", ev.Type)
			}
			if kind == "sync.config" && (ev.Config == nil || ev.Config.ConfigRevision != 9 || ev.Config.TLSSettings["site"] == nil) {
				t.Fatal("invalid configuration")
			}
			if kind == "sync.users" && ev.Users == nil {
				t.Fatal("empty users dropped")
			}
		case <-ctx.Done():
			t.Fatal("no " + kind)
		}
	}
	select {
	case ok := <-ready:
		if !ok {
			t.Fatal("missing pong")
		}
	case <-ctx.Done():
		t.Fatal("missing heartbeat")
	}
}
