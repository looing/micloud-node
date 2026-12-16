package panel

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestReportOnlinePresence(t *testing.T) {
	received := make(chan string, 3)
	server, client := newTestServer(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		if e := json.NewDecoder(r.Body).Decode(&body); e != nil {
			t.Error(e)
			w.WriteHeader(400)
			return
		}
		if _, ok := body["status"]; ok {
			t.Error("unexpected host telemetry")
		}
		received <- string(body["online"])
	})
	defer server.Close()
	for _, tc := range []struct {
		online map[int]int
		want   string
	}{
		{map[int]int{1: 2}, `{"1":2}`},
		{map[int]int{}, "{}"},
		{nil, ""},
	} {
		if e := client.Report(nil, nil, tc.online, nil); e != nil {
			t.Fatal(e)
		}
		if got := <-received; got != tc.want {
			t.Errorf("online %q, expected %q", got, tc.want)
		}
	}
}
