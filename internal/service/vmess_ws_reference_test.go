//go:build integration

package service

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Opt-in only. An explicitly requested comparison must never silently skip
// a missing executable or fall back to the libraries linked into Node.
func wsReferences(t *testing.T) map[string]string {
	t.Helper()
	binaries := map[string]string{"sing-box": os.Getenv("MICLOUD_TEST_SINGBOX"), "xray": os.Getenv("MICLOUD_TEST_XRAY")}
	if binaries["sing-box"] == "" && binaries["xray"] == "" {
		return nil
	}
	for name, path := range binaries {
		if !filepath.IsAbs(path) {
			t.Fatalf("set both reference paths to absolute paths (missing %s)", name)
		}
	}
	return binaries
}

// Use an isolated working directory and a fixed loopback destination. Never
// use the machine's installed profiles or depend on an existing proxy.
func launchWSReference(t *testing.T, binary string, makeConfig func(int) string) string {
	t.Helper()
	listener := localListener(t)
	addr := listener.Addr().(*net.TCPAddr)
	dir := t.TempDir()
	file := filepath.Join(dir, "fixture.json")
	if err := os.WriteFile(file, []byte(makeConfig(addr.Port)), 0600); err != nil {
		listener.Close()
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), binary, "run", "-c", file)
	cmd.Dir = dir
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	cmd.WaitDelay = 2 * time.Second
	listener.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-done })
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			t.Fatalf("reference exited during startup: %s", log.String())
		default:
		}
		if c, e := net.DialTimeout("tcp4", addr.String(), 150*time.Millisecond); e == nil {
			c.Close()
			return addr.String()
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatal("reference listener did not start")
	return ""
}

func testWSReferences(t *testing.T) {
	binaries := wsReferences(t)
	if binaries == nil {
		t.Log("external clients and servers disabled; set MICLOUD_TEST_SINGBOX and MICLOUD_TEST_XRAY to enable")
	}
	for name, path := range binaries {
		t.Run("official-"+name, func(t *testing.T) {
			listener := localListener(t)
			defer listener.Close()
			var echo wsEcho
			go func() {
				for {
					c, err := listener.Accept()
					if err != nil {
						return
					}
					go func() { defer c.Close(); echo.serve(c) }()
				}
			}()
			port := listener.Addr().(*net.TCPAddr).Port
			addr := launchWSReference(t, path, func(listen int) string {
				if name == "sing-box" {
					return fmt.Sprintf(`{
      "inbounds":[{"type":"vmess","listen":"127.0.0.1","listen_port":%d,
       "users":[{"name":"1","uuid":%q,"alterId":0}],"transport":{"type":"ws","path":"/","headers":{"Host":%q}}}],
      "outbounds":[{"tag":"direct","type":"direct"}],
      "route":{"rules":[{"ip_cidr":["127.0.0.1/32"],"port":%d,"action":"route","outbound":"direct"},{"action":"reject"}]}
     }`, listen, sUserOne, wsTestHost, port)
				}
				return fmt.Sprintf(`{
     "inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vmess","settings":{"users":[{"id":%q,"alterId":0}]},
      "streamSettings":{"network":"ws","wsSettings":{"path":"/","host":%q}}}],
     "outbounds":[{"protocol":"freedom","settings":{"firewall":[
      {"action":"allow","ip":["127.0.0.1/32"],"port":"%d"},{"action":"block"}]}}]
    }`, listen, sUserOne, wsTestHost, port)
			})
			wsContract(t, name, addr, port, &echo, nil)
		})
	}
}

func runWSClients(t *testing.T, addr string, port int, echo *wsEcho) {
	for name, path := range wsReferences(t) {
		t.Run("client-"+name, func(t *testing.T) {
			inbound, err := net.ResolveTCPAddr("tcp4", addr)
			if err != nil {
				t.Fatal(err)
			}
			// A fixed local TCP forwarder lets the real client perform the entire
			// VMess and WS negotiation without exposing an unrestricted proxy.
			local := launchWSReference(t, path, func(listen int) string {
				if name == "sing-box" {
					return fmt.Sprintf(`{
      "inbounds":[{"type":"direct","listen":"127.0.0.1","listen_port":%d,"network":"tcp",
       "override_address":"127.0.0.1","override_port":%d}],
      "outbounds":[{"type":"vmess","server":"127.0.0.1","server_port":%d,"uuid":%q,"security":"auto",
       "transport":{"type":"ws","path":"/","headers":{"Host":%q}}}]
     }`, listen, port, inbound.Port, sUserOne, wsTestHost)
				}
				return fmt.Sprintf(`{
     "inbounds":[{"protocol":"tunnel","listen":"127.0.0.1","port":%d,
      "settings":{"allowedNetwork":"tcp","rewriteAddress":"127.0.0.1","rewritePort":%d}}],
     "outbounds":[{"protocol":"vmess","settings":{"address":"127.0.0.1","port":%d,"id":%q,"security":"auto"},
      "streamSettings":{"network":"ws","wsSettings":{"path":"/","host":%q}}}]
    }`, listen, port, inbound.Port, sUserOne, wsTestHost)
			})
			var verified int
			for i := 0; i < 2; i++ {
				c, err := net.DialTimeout("tcp4", local, wsTimeout)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				for _, n := range []int{426, 32769} {
					if err = exchange(c, bytes.Repeat([]byte{byte(i + 1)}, n), wsTimeout); err != nil {
						t.Fatal(err)
					}
					verified += n
				}
				c.Close()
				echo.wait(t, 0)
			}
			t.Logf("2 streams, verified %d B each way", verified)
		})
	}
}
