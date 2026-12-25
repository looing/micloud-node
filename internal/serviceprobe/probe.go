// Package serviceprobe optionally runs the existing Panel service-probe lease
// protocol. It has no dependency on node configuration, traffic or routing.
package serviceprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/looing/micloud-node/internal/nlog"
)

var (
	tokenPattern = regexp.MustCompile("^[a-zA-Z0-9_-]{43}$")
	leasePattern = regexp.MustCompile("^[a-f0-9]{32}$")
	ansi         = regexp.MustCompile("\x1b\\[[0-9;]*m")
	patterns     = map[string]*regexp.Regexp{
		"ChatGPT":         statusPattern("openai(?:\\s+chatgpt)?|chat\\s*gpt"),
		"Claude":          statusPattern("(?:anthropic\\s+)?claude"),
		"Gemini":          statusPattern("(?:google\\s+)?gemini"),
		"Netflix":         statusPattern("netflix"),
		"YouTube Premium": statusPattern("youtube\\s+premium"),
		"Disney+":         statusPattern("disney\\s*(?:\\+|plus)"),
	}
)

func statusPattern(name string) *regexp.Regexp {
	return regexp.MustCompile("(?i)^(?:" + name + ")[\\s:：|]+(yes|no)\\b")
}
func parse(output string) map[string]string {
	results := make(map[string]string, len(patterns))
	for _, line := range strings.FieldsFunc(ansi.ReplaceAllString(output, ""), func(r rune) bool { return r == '\r' || r == '\n' }) {
		line = strings.TrimLeft(line, " \t|*•")
		for name, pattern := range patterns {
			match := pattern.FindStringSubmatch(line)
			if match == nil {
				continue
			}
			state := "unsupported"
			if strings.EqualFold(match[1], "yes") {
				state = "ok"
			}
			if previous := results[name]; previous != "" && previous != state {
				state = "error"
			}
			results[name] = state
		}
	}
	for name := range patterns {
		if results[name] == "" {
			results[name] = "error"
		}
	}
	return results
}

type worker struct {
	base, token string
	client      *http.Client
	detect      func(context.Context) (string, error)
}

func newWorker(base, token string) (*worker, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || !tokenPattern.MatchString(token) {
		return nil, errors.New("invalid service probe configuration")
	}
	return &worker{base: strings.TrimRight(base, "/") + "/service-probe/", token: token, client: &http.Client{
		Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, detect: detect}, nil
}

func (w *worker) post(ctx context.Context, path string, body any) (json.RawMessage, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.base+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Probe-Token", w.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var result struct {
		Code int
		Data json.RawMessage
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&result) != nil || result.Code != 200 {
		return nil, errors.New("probe request rejected")
	}
	return result.Data, nil
}

func (w *worker) poll(ctx context.Context) error {
	data, err := w.post(ctx, "poll", struct{}{})
	if err != nil {
		return err
	}
	var job struct{ Lease string }
	if json.Unmarshal(data, &job) != nil {
		return errors.New("invalid probe response")
	}
	if job.Lease == "" {
		return nil
	}
	if !leasePattern.MatchString(job.Lease) {
		return errors.New("invalid probe lease")
	}
	output, err := w.detect(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		output = ""
		nlog.Core().Warn("service probe: local unlock-test failed")
	}
	_, err = w.post(ctx, "result", map[string]any{"lease": job.Lease, "results": parse(output)})
	return err
}

// The worker never passes node or probe credentials to the local detector.
func detect(parent context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "unlock-test", "-m", "4")
	cmd.WaitDelay = 2 * time.Second
	for _, key := range []string{"PATH", "HOME", "LANG"} {
		cmd.Env = append(cmd.Env, key+"="+os.Getenv(key))
	}
	cmd.Stdin = strings.NewReader("0 11\n")
	var out cappedOutput
	cmd.Stdout = &out
	err := cmd.Run()
	return out.String(), err
}

type cappedOutput struct{ b bytes.Buffer }

func (o *cappedOutput) Write(p []byte) (int, error) {
	if o.b.Len()+len(p) > 1<<20 {
		return 0, errors.New("excessive detector output")
	}
	return o.b.Write(p)
}
func (o *cappedOutput) String() string { return o.b.String() }

func Run(ctx context.Context) {
	base, token := os.Getenv("MICLOUD_PROBE_URL"), os.Getenv("MICLOUD_PROBE_TOKEN")
	if base == "" && token == "" {
		return
	}
	w, err := newWorker(base, token)
	if err != nil {
		nlog.Core().Warn("service probe disabled: check MICLOUD_PROBE_URL and MICLOUD_PROBE_TOKEN")
		return
	}
	defer w.client.CloseIdleConnections()
	for ctx.Err() == nil {
		if w.poll(ctx) != nil && ctx.Err() == nil {
			nlog.Core().Warn("service probe request failed; check Panel URL and credential")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}
