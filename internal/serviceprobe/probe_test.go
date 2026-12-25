package serviceprobe

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProbeLeaseAndPrivacy(t *testing.T) {
	token := strings.Repeat("Z", 43)
	for _, url := range []string{"http://panel.test", "https://a:b@panel.test", "https://panel.test/?s=a"} {
		if _, err := newWorker(url, token); err == nil {
			t.Fatal("accepted unsafe endpoint")
		}
	}
	calls, runs := 0, 0
	lease := strings.Repeat("f", 32)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "POST" || r.Header.Get("X-Probe-Token") != token {
			t.Error("bad request")
		}
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), token) || strings.Contains(string(body), "RAW") {
			t.Error("leaked data")
		}
		switch calls {
		case 1:
			io.WriteString(w, "{\"code\":200,\"data\":{}}")
		case 2:
			json.NewEncoder(w).Encode(map[string]any{"code": 200, "data": map[string]string{"lease": lease}})
		case 3:
			var report struct {
				Lease   string
				Results map[string]string
			}
			if err := json.Unmarshal(body, &report); err != nil || r.URL.Path != "/api/service-probe/result" || report.Lease != lease || len(report.Results) != 6 || report.Results["YouTube Premium"] != "ok" || report.Results["Netflix"] != "ok" || report.Results["Disney+"] != "unsupported" || report.Results["Claude"] != "error" {
				t.Errorf("report: %+v", report)
			}
			io.WriteString(w, "{\"code\":200,\"data\":true}")
		default:
			http.Redirect(w, r, "/untrusted", http.StatusTemporaryRedirect)
		}
	}))
	defer server.Close()
	w, err := newWorker(server.URL+"/api/", token)
	if err != nil {
		t.Fatal(err)
	}
	w.client.Transport = server.Client().Transport
	w.detect = func(context.Context) (string, error) {
		runs++
		return "RAW\nNetflix: YES\nYouTube Premium: Yes\nDisney+ NO\nClaude YES\nClaude NO", nil
	}
	if w.poll(t.Context()) != nil || runs != 0 {
		t.Fatal("idle worker ran")
	}
	if w.poll(t.Context()) != nil || runs != 1 || calls != 3 {
		t.Fatal("lease not executed once")
	}
	if w.poll(t.Context()) == nil || calls != 4 {
		t.Fatal("followed redirect")
	}
}
