package service

import (
	"github.com/looing/micloud-node/internal/model"
	"time"
)

// Listener contains only the public facts of a successfully applied configuration.
type Listener struct {
	ID       int    `json:"id"`
	Revision uint32 `json:"revision"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Network  string `json:"network"`
	Security string `json:"security"`
	Vision   bool   `json:"vision"`
	Applied  int64  `json:"-"`
}

func (s *Service) markListening(n *model.NodeSpec) {
	l := Listener{Revision: n.ConfigRevision, Port: n.ServerPort, Protocol: n.Protocol, Network: n.Network, Security: "none", Vision: n.Flow == "xtls-rprx-vision", Applied: time.Now().UnixMilli()}
	switch n.TLS {
	case 1:
		l.Security = "tls"
	case 2:
		l.Security = "reality"
	}
	switch l.Network {
	case "", "raw":
		l.Network = "tcp"
	case "websocket":
		l.Network = "ws"
	case "http":
		l.Network = "h2"
	case "splithttp":
		l.Network = "xhttp"
	}
	if l.Network == "tcp" {
		if h, ok := n.NetworkSettings["header"].(map[string]any); ok && h["type"] == "http" {
			l.Network = "tcp-http"
		}
	}
	if l.Network == "xhttp" && n.NetworkSettings["dualEntry"] == nil {
		for _, v := range []map[string]any{n.NetworkSettings, n.TLSSettings} {
			if v["http3"] == true {
				l.Network = "xhttp-h3"
			}
			if a, ok := v["alpn"].([]any); ok {
				for _, i := range a {
					if i == "h3" {
						l.Network = "xhttp-h3"
					}
				}
			}
		}
	}
	switch n.Protocol {
	case "hysteria", "shadowquic":
		l.Network = "quic"
		l.Security = "tls"
	case "anytls":
		l.Network = "tcp"
		l.Security = "tls"
	case "trojan":
		if n.TLS == 0 {
			l.Security = "tls"
		}
	case "mieru":
		l.Network = "tcp"
		l.Security = "none"
		if n.Transport == "UDP" {
			l.Network = "udp"
		}
	}
	s.listener.Store(&l)
}

func (s *Service) LiveListener() (Listener, int, bool) {
	l := s.listener.Load()
	if l == nil || !s.kernel.IsRunning() {
		return Listener{}, 0, false
	}
	return *l, s.tracker.ActiveConnections(), true
}
