//go:build integration

package service

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/model"
	ws "golang.org/x/net/websocket"
)

const wsTestHost = "echo.test"
const wsTimeout = 8 * time.Second

// Count connections at the destination independently of Node's accounting.
// An HTTP 101 alone is not proof of an authenticated VMess connection.
type wsEcho struct {
	opened atomic.Int32
	live   atomic.Int32
}

func (e *wsEcho) serve(c net.Conn) {
	e.opened.Add(1)
	e.live.Add(1)
	defer e.live.Add(-1)
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	var cmd [1]byte
	if _, err := io.ReadFull(c, cmd[:]); err != nil {
		return
	}
	if _, err := c.Write(cmd[:]); err != nil || cmd[0] == 0xff {
		return
	}
	_, _ = io.Copy(c, c)
}

func (e *wsEcho) wait(t *testing.T, n int32) {
	t.Helper()
	deadline := time.Now().Add(wsTimeout)
	for e.live.Load() != n {
		if time.Now().After(deadline) {
			t.Fatalf("echo sockets: live=%d, want %d", e.live.Load(), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestLocalVMessWS(t *testing.T) {
	var echo wsEcho
	withLocalNode(t, "vmess-ws", kernel.TLSCert{}, echo.serve, func(t *testing.T, s *Service, addr string, port int) {
		wsContract(t, s.kernel.Name(), addr, port, &echo, s)
	})
	testWSReferences(t)
}

func checkUpgrade(t *testing.T, addr, host, path string, want int) *websocket.Conn {
	t.Helper()
	d := websocket.Dialer{HandshakeTimeout: wsTimeout}
	c, resp, err := d.DialContext(t.Context(), "ws://"+addr+path, http.Header{"Host": {host}})
	if resp == nil {
		t.Fatalf("no HTTP response: %v", err)
	}
	defer resp.Body.Close()
	if c != nil {
		t.Cleanup(func() { c.Close() })
	}
	if resp.StatusCode != want || (want == 101) != (err == nil && c != nil) {
		t.Fatalf("upgrade HTTP %d want %d: %v", resp.StatusCode, want, err)
	}
	if want != 101 && !errors.Is(err, websocket.ErrBadHandshake) {
		t.Fatalf("expected handshake rejection, got %v", err)
	}
	t.Logf("HTTP %d", resp.StatusCode)
	return c
}

// A ping and an orderly WebSocket close are control frames, not VMess data.
func wsControlFrames(t *testing.T, addr string) {
	c := checkUpgrade(t, addr, wsTestHost, "/", http.StatusSwitchingProtocols)
	end := time.Now().Add(wsTimeout)
	if err := c.SetReadDeadline(end); err != nil {
		t.Fatal(err)
	}
	pong := false
	c.SetPongHandler(func(payload string) error {
		pong = payload == "ping"
		return c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), end)
	})
	if err := c.WriteControl(websocket.PingMessage, []byte("ping"), end); err != nil {
		t.Fatal(err)
	}
	_, _, err := c.ReadMessage()
	if !pong || !websocket.IsCloseError(err, websocket.CloseNormalClosure) {
		t.Fatalf("control frames: pong=%v, close=%v", pong, err)
	}
	t.Logf("pong=%v close=%v", pong, err)
}

func openVMessWS(t *testing.T, addr string, port int, user string) (net.Conn, net.Conn) {
	t.Helper()
	raw, err := net.DialTimeout("tcp4", addr, wsTimeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	if err = raw.SetDeadline(time.Now().Add(wsTimeout)); err != nil {
		t.Fatal(err)
	}
	cfg, err := ws.NewConfig("ws://"+wsTestHost+"/", "http://localhost/")
	if err != nil {
		t.Fatal(err)
	}
	socket, err := ws.NewClient(cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	socket.PayloadType = ws.BinaryFrame
	return protocolStream(t, socket, "vmess", port, user), raw
}

func expectWSClose(t *testing.T, c net.Conn, rejected bool) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(wsTimeout)); err != nil {
		t.Fatal(err)
	}
	n, err := c.Read(make([]byte, 1))
	// Rejecting an unknown user can leave unread request bytes. The OS
	// may reset that socket instead of sending a FIN. A successfully
	// authenticated stream must still end cleanly on destination EOF.
	reset := errors.Is(err, syscall.ECONNRESET) ||
		(runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10054))) // WSAECONNRESET
	if n != 0 || !(errors.Is(err, io.EOF) || (rejected && reset)) {
		t.Fatalf("expected close without payload, got %d bytes, %v", n, err)
	}
	t.Logf("peer closed: %v", err)
}

func rejectVMess(t *testing.T, addr string, port int, user string, echo *wsEcho) {
	t.Helper()
	before := echo.opened.Load()
	c, _ := openVMessWS(t, addr, port, user)
	defer c.Close()
	// DialConn has sent a complete request, including its destination.
	expectWSClose(t, c, true)
	if echo.opened.Load() != before {
		t.Fatal("rejected account reached echo server")
	}
}

func wsTotals(t *testing.T, s *Service, live int, want map[int]int64) {
	t.Helper()
	end := time.Now().Add(wsTimeout)
	for {
		counters, _, n, err := s.kernel.GetUserTraffic(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		ok := n == live
		for id, b := range want {
			ok = ok && counters[id] == [2]int64{b, b}
		}
		for id, pair := range counters {
			if pair != [2]int64{want[id], want[id]} {
				ok = false
			}
		}
		if ok {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("live=%d bytes=%v, want live=%d each way=%v", n, counters, live, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func wsContract(t *testing.T, name, addr string, port int, echo *wsEcho, s *Service) {
	t.Helper()
	start := echo.opened.Load()
	t.Run("upgrade-then-disconnect", func(t *testing.T) { checkUpgrade(t, addr, wsTestHost, "/", 101) })
	t.Run("control-frames", func(t *testing.T) { wsControlFrames(t, addr) })
	t.Run("wrong-path", func(t *testing.T) { checkUpgrade(t, addr, wsTestHost, "/not-configured", 404) })
	t.Run("other-host", func(t *testing.T) {
		// sing-box sets response headers; Xray validates the configured Host.
		code := 101
		if name == "xray" {
			code = 404
		}
		checkUpgrade(t, addr, "other.test", "/", code)
	})
	t.Run("missing-upgrade", func(t *testing.T) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = wsTestHost
		client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: wsTimeout}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("plain GET: %s", resp.Status)
		}
		t.Logf("HTTP %d", resp.StatusCode)
	})
	const userB = "22222222-2222-2222-2222-222222222222"
	t.Run("unknown-user", func(t *testing.T) { rejectVMess(t, addr, port, userB, echo) })
	if echo.opened.Load() != start {
		t.Fatal("unauthenticated connection reached destination")
	}
	if s != nil {
		wsTotals(t, s, 0, nil)
	}
	expected := map[int]int64{}
	send := func(t *testing.T, c net.Conn, id int, b []byte) {
		t.Helper()
		if err := exchange(c, b, wsTimeout); err != nil {
			t.Fatal(err)
		}
		expected[id] += int64(len(b))
	}
	t.Run("lifecycle", func(t *testing.T) {
		a, _ := openVMessWS(t, addr, port, sUserOne)
		defer a.Close()
		for _, size := range []int{1, 426, 4096, 65537} {
			data := make([]byte, size)
			for i := range data {
				data[i] = byte((i*31 + size) % 251)
			}
			send(t, a, 1, data)
		}
		b, raw := openVMessWS(t, addr, port, sUserOne)
		send(t, b, 1, []byte("second stream"))
		echo.wait(t, 2)
		if s != nil {
			wsTotals(t, s, 2, expected)
		}
		// Sample close-to-drain time for the report. Only the bounded drain
		// is a contract; the cores have different half-close policies.
		started := time.Now()
		if err := raw.Close(); err != nil {
			t.Fatal(err)
		}
		echo.wait(t, 1)
		dropped := time.Since(started)
		send(t, a, 1, []byte("still open"))
		started = time.Now()
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		echo.wait(t, 0)
		closed := time.Since(started)
		c, _ := openVMessWS(t, addr, port, sUserOne)
		defer c.Close()
		started = time.Now()
		send(t, c, 1, []byte{0xff}) // Echo one byte, then the destination closes first.
		expectWSClose(t, c, false)
		echo.wait(t, 0)
		t.Logf("drain ms: dropped=%d closed=%d target=%d", dropped.Milliseconds(), closed.Milliseconds(), time.Since(started).Milliseconds())
		for i := 0; i < 3; i++ {
			fresh, _ := openVMessWS(t, addr, port, sUserOne)
			send(t, fresh, 1, bytes.Repeat([]byte{byte(i + 1)}, 426))
			fresh.Close()
			echo.wait(t, 0)
		}
		if got := echo.opened.Load() - start; got != 6 {
			t.Fatalf("destination saw %d connections, want 6", got)
		}
		if s != nil {
			wsTotals(t, s, 0, expected)
			// Reading counters again must not alter the accumulated bytes.
			wsTotals(t, s, 0, expected)
		}
		t.Logf("6 streams, verified %d B each way, echo sockets drained", expected[1])
	})
	if t.Failed() {
		return
	}
	if s != nil {
		t.Run("hot-users", func(t *testing.T) {
			a, _ := openVMessWS(t, addr, port, sUserOne)
			defer a.Close()
			send(t, a, 1, []byte("before"))
			users := []model.UserSpec{{ID: 2, UUID: userB}}
			s.applyUserDelta(t.Context(), "add", users)
			b, _ := openVMessWS(t, addr, port, userB)
			send(t, b, 2, []byte("added"))
			send(t, a, 1, []byte("during"))
			wsTotals(t, s, 2, expected)
			b.Close()
			echo.wait(t, 1)
			s.applyUserDelta(t.Context(), "remove", users)
			rejectVMess(t, addr, port, userB, echo)
			send(t, a, 1, []byte("after"))
			a.Close()
			echo.wait(t, 0)
			wsTotals(t, s, 0, expected)
			t.Logf("after hot update: %v B each way", expected)
		})
	}
	runWSClients(t, addr, port, echo)
}
