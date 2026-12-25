package kernel_test

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/looing/micloud-node/internal/kernel/geodata"
	xgeo "github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/looing/micloud-node/internal/config"
	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/kernel/singbox"
	"github.com/looing/micloud-node/internal/kernel/xray"
	"github.com/looing/micloud-node/internal/model"
)

// Loopback only. The stub terminates SOCKS CONNECT locally and never dials the destination.
func mockProxy(t *testing.T) *net.TCPListener {
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(4 * time.Second))
				var b [260]byte
				if _, err := io.ReadFull(c, b[:2]); err != nil {
					return
				}
				if _, err := io.ReadFull(c, b[:int(b[1])]); err != nil {
					return
				}
				c.Write([]byte{5, 0})
				if _, err := io.ReadFull(c, b[:5]); err != nil || b[3] != 3 {
					return
				}
				size := int(b[4])
				if _, err := io.ReadFull(c, b[:size+2]); err != nil || string(b[:size]) != "go.invalid" {
					return
				}
				c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
				if _, err := c.Read(b[:]); err == nil {
					c.Write([]byte("SOCK"))
				}
			}()
		}
	}()
	return l
}

func routeAssets(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", dir)
	sites := &xgeo.GeoSiteList{Entry: []*xgeo.GeoSite{{Code: "SAMPLE", Domain: []*xgeo.Domain{{Type: xgeo.Domain_Domain, Value: "go.invalid"}}}}}
	data, err := proto.Marshal(sites)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), data, 0600); err != nil {
		t.Fatal(err)
	}
	source := geodata.NewGroupSource(dir, true)
	defer source.Close()
	if _, err := source.Sync(t.Context(), []string{"sample"}, false); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestGroupUserRouting(t *testing.T) {
	for _, name := range []string{"singbox", "xray"} {
		t.Run(name, func(t *testing.T) {
			proxy := mockProxy(t)
			slot, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := slot.Addr().(*net.TCPAddr).Port
			slot.Close()
			kcfg := config.KernelConfig{Type: name, LogLevel: "warn", GeoDataDir: routeAssets(t)}
			var k interface {
				Start(*model.NodeSpec, []model.UserSpec, kernel.TLSCert) error
				Reload(*model.NodeSpec, []model.UserSpec, kernel.TLSCert) error
				Stop()
			} = singbox.New(kcfg)
			if name == "xray" {
				k = xray.New(kcfg)
			}
			n := model.NodeSpec{Protocol: "vless", Network: "tcp", ListenIP: "127.0.0.1", ServerPort: port}
			users := []model.UserSpec{{ID: 1, UUID: "279d4f89-3a2c-488d-a67c-2d39a72acdde", GroupIDs: []int{0, 10}}, {ID: 2, UUID: "4d5965c8-a60c-452a-a943-af83ec0bb0db", GroupIDs: []int{0}}}
			if err := k.Start(&n, users, kernel.TLSCert{}); err != nil {
				t.Fatal(err)
			}
			defer k.Stop()
			enabled := n
			match := model.GroupMatch{DomainSuffix: []string{"go.invalid"}}
			enabled.GroupRoutes = []model.GroupRoute{{GroupIDs: []int{10}, Match: match, Action: "route", Protocol: "socks", Settings: map[string]any{"server": "127.0.0.1", "server_port": proxy.Addr().(*net.TCPAddr).Port}}, {AllUsers: true, Match: match, Action: "reject"}}
			reload := func(enabled model.NodeSpec) {
				if err := k.Reload(&enabled, users, kernel.TLSCert{}); err != nil {
					if err := k.Start(&enabled, users, kernel.TLSCert{}); err != nil {
						t.Fatal(err)
					}
				}
			}
			original := users[0].GroupIDs
			users[0].GroupIDs = nil
			reload(enabled)
			users = append([]model.UserSpec(nil), users...)
			users[0].GroupIDs = original
			if err := k.Reload(&enabled, users, kernel.TLSCert{}); err != nil {
				t.Fatal(err)
			}
			check := func(index int, allowed bool) {
				t.Helper()
				conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(4 * time.Second))
				uuid, _ := hex.DecodeString(strings.ReplaceAll(users[index].UUID, "-", ""))
				data := append([]byte{0}, uuid...)
				data = append(data, 0, 1, 0, 80, 2, 10)
				data = append(data, "go.invalidGET / HTTP/1.1\r\nHost: go.invalid\r\n\r\n"...)
				if _, err := conn.Write(data); err != nil {
					t.Fatal(err)
				}
				var reply [6]byte
				_, err = io.ReadFull(conn, reply[:])
				if (err == nil && string(reply[2:]) == "SOCK") != allowed {
					t.Fatalf("user %d, want SOCK=%v, got %v (%v)", index, allowed, reply, err)
				}
			}
			check(0, true)
			check(1, false)
			users = []model.UserSpec{users[0], users[1]}
			users[0].GroupIDs, users[1].GroupIDs = users[1].GroupIDs, users[0].GroupIDs
			byFile := n
			byFile.GroupRoutes = append([]model.GroupRoute(nil), enabled.GroupRoutes...)
			for i := range byFile.GroupRoutes {
				byFile.GroupRoutes[i].Match = model.GroupMatch{RuleSets: []string{"sample"}}
			}
			reload(byFile)
			check(0, false)
			check(1, true)
			// Explicit group blocks must precede other group routing.
			preset := n
			preset.GroupRoutes = []model.GroupRoute{
				{Preset: "micloud-ai-v1", GroupIDs: []int{10}, Match: match, Action: "reject"},
				{AllUsers: true, Match: match, Action: "route", Protocol: "socks", Settings: enabled.GroupRoutes[0].Settings},
			}
			reload(preset)
			check(0, true)
			check(1, false)
			proxy.Close()
			check(0, false)
		})
	}
}
