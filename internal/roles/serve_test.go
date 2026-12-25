package roles

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// logBuffer collects JSON log lines.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) logger() *slog.Logger { return slog.New(slog.NewJSONHandler(b, nil)) }

// line returns the first log line with this message, or nil.
func (b *logBuffer) line(msg string) map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	for raw := range bytes.Lines(b.buf.Bytes()) {
		var line map[string]any
		if json.Unmarshal(raw, &line) == nil && line["msg"] == msg {
			return line
		}
	}
	return nil
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// process is a running Serve.
type process struct {
	base string // of the health endpoint's URLs
	log  *logBuffer
	stop context.CancelFunc
	done chan error
}

func start(t *testing.T, env map[string]string, selected ...Role) *process {
	t.Helper()
	all := map[string]string{"PANOPTES_HEALTH_ADDR": "127.0.0.1:0"}
	for name, value := range env {
		all[name] = value
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &process{log: &logBuffer{}, stop: cancel, done: make(chan error, 1)}
	go func() { p.done <- Serve(ctx, selected, settingsFrom(all), p.log.logger()) }()
	t.Cleanup(cancel)
	eventually(t, "the health endpoint listens", func() bool {
		line := p.log.line("health endpoint listening")
		if line == nil {
			return false
		}
		p.base = "http://" + line["addr"].(string)
		return true
	})
	return p
}

// wait returns what Serve did.
func (p *process) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-p.done:
		return err
	case <-time.After(30 * time.Second):
		t.Fatal("Serve didn't return")
		return nil
	}
}

func (p *process) get(t *testing.T, path string) (int, report) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, p.base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var r report
	if path == "/readyz" {
		if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode, r
}

func (p *process) waitReady(t *testing.T) {
	t.Helper()
	eventually(t, "the process is ready", func() bool { code, _ := p.get(t, "/readyz"); return code == http.StatusOK })
}

// role returns a role that does this when it runs.
func role(name string, run RunFunc) Role {
	return Role{Name: name, Setup: func(*Env) (RunFunc, error) { return run, nil }}
}

func untilCancelled(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

func TestServe(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var events []string
	note := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, s)
	}
	worker := func(name string, last error) Role {
		return role(name, func(ctx context.Context) error {
			note(name + " runs")
			<-ctx.Done()
			note(name + " stops")
			return last
		})
	}
	p := start(t, nil, worker("a", nil), worker("b", context.Canceled))
	p.waitReady(t)
	if _, r := p.get(t, "/readyz"); !r.Ready || r.Status != "running" {
		t.Errorf("while it runs, /readyz says %+v", r)
	}
	eventually(t, "both roles run", func() bool { mu.Lock(); defer mu.Unlock(); return len(events) == 2 })
	p.stop()
	if err := p.wait(t); err != nil {
		t.Errorf("Serve: %v, want nil after a clean shutdown", err)
	}
	slices.Sort(events)
	if want := []string{"a runs", "a stops", "b runs", "b stops"}; !slices.Equal(events, want) {
		t.Errorf("the roles went through %q, want %q", events, want)
	}
}

func TestServeReportsEverySetupProblem(t *testing.T) {
	t.Parallel()
	ran := func(context.Context) error { t.Error("a role ran, though another's setup failed"); return nil }
	err := Serve(t.Context(), []Role{
		role("fine", ran),
		{Name: "unset", Setup: func(env *Env) (RunFunc, error) {
			env.Settings.Required("ONE_THING")
			env.Settings.Required("ANOTHER")
			return ran, nil
		}},
		{Name: "database", Setup: func(env *Env) (RunFunc, error) {
			_, err := env.DB()
			return ran, err
		}},
		{Name: "bus", Setup: func(env *Env) (RunFunc, error) {
			_, err := env.NATS()
			return ran, err
		}},
		{Name: "broken", Setup: func(*Env) (RunFunc, error) { return nil, errors.New("out of paper") }},
		role("empty", nil),
	}, settingsFrom(map[string]string{"PANOPTES_SHUTDOWN_TIMEOUT": "soon"}), slog.New(slog.DiscardHandler))
	if err == nil {
		t.Fatal("Serve succeeded")
	}
	for _, want := range []string{
		"PANOPTES_SHUTDOWN_TIMEOUT", "role unset", "PANOPTES_ONE_THING", "PANOPTES_ANOTHER",
		"role database: PANOPTES_DB_URL is required", "role bus: PANOPTES_NATS_URL is required",
		"role broken: out of paper", "role empty",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error doesn't mention %q:\n%v", want, err)
		}
	}
}

func TestServeStopsWhenARoleDoes(t *testing.T) {
	t.Parallel()
	for what, result := range map[string]error{"with an error": errors.New("boom"), "without one": nil} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			fail := make(chan struct{})
			stopped := make(chan struct{})
			p := start(t, nil,
				role("failing", func(context.Context) error { <-fail; return result }),
				role("steady", func(ctx context.Context) error { <-ctx.Done(); close(stopped); return nil }))
			p.waitReady(t)
			close(fail)
			err := p.wait(t)
			if err == nil || !strings.Contains(err.Error(), "role failing") {
				t.Errorf("Serve: %v, want an error that names the role", err)
			}
			if result != nil && !errors.Is(err, result) {
				t.Errorf("Serve: %v, want the role's own error in it", err)
			}
			select {
			case <-stopped:
			default:
				t.Error("Serve returned before the other role had stopped")
			}
		})
	}
}

func TestServeIsNotReadyWhileStopping(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	p := start(t, map[string]string{"PANOPTES_SHUTDOWN_TIMEOUT": "1m"},
		role("slow", func(ctx context.Context) error { <-ctx.Done(); <-release; return nil }))
	p.waitReady(t)
	p.stop()
	eventually(t, "it reports that it's stopping", func() bool {
		code, r := p.get(t, "/readyz")
		return code == http.StatusServiceUnavailable && !r.Ready && r.Status == "stopping"
	})
	if code, _ := p.get(t, "/healthz"); code != http.StatusOK {
		t.Errorf("/healthz answers %d while stopping, want 200: it's still alive", code)
	}
	close(release)
	if err := p.wait(t); err != nil {
		t.Errorf("Serve: %v", err)
	}
}

func TestServeGivesUpOnAStuckRole(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	p := start(t, map[string]string{"PANOPTES_SHUTDOWN_TIMEOUT": "50ms"},
		role("stuck", func(context.Context) error { <-release; return nil }), role("steady", untilCancelled))
	p.waitReady(t)
	p.stop()
	err := p.wait(t)
	if !errors.Is(err, errStuck) || !strings.Contains(err.Error(), "stuck") || strings.Contains(err.Error(), "steady") {
		t.Errorf("Serve: %v, want it to name the stuck role, and only that one", err)
	}
}

func TestServeReportsAFailureWhileStopping(t *testing.T) {
	t.Parallel()
	boom := errors.New("couldn't save")
	p := start(t, nil, role("a", untilCancelled), role("b", func(ctx context.Context) error { <-ctx.Done(); return boom }))
	p.waitReady(t)
	p.stop()
	if err := p.wait(t); !errors.Is(err, boom) {
		t.Errorf("Serve: %v, want the role's error", err)
	}
}

func TestServeNeedsItsHealthAddress(t *testing.T) {
	t.Parallel()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	settings := settingsFrom(map[string]string{"PANOPTES_HEALTH_ADDR": ln.Addr().String()})
	if err := Serve(t.Context(), []Role{role("a", untilCancelled)}, settings, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("Serve ran without its health endpoint")
	}
}

func TestReadinessChecks(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	trouble := errors.New("queue is full")
	p := start(t, nil, Role{Name: "a", Setup: func(env *Env) (RunFunc, error) {
		env.Ready("queue", func(context.Context) error { mu.Lock(); defer mu.Unlock(); return trouble })
		env.Ready("disk", func(context.Context) error { return nil })
		return untilCancelled, nil
	}})
	eventually(t, "the role runs", func() bool { _, r := p.get(t, "/readyz"); return r.Status == "running" })
	code, r := p.get(t, "/readyz")
	if code != http.StatusServiceUnavailable || r.Ready || r.Checks["queue"] != "queue is full" || r.Checks["disk"] != "ok" {
		t.Errorf("with a check failing, /readyz answers %d with %+v", code, r)
	}
	mu.Lock()
	trouble = nil
	mu.Unlock()
	if code, r := p.get(t, "/readyz"); code != http.StatusOK || !r.Ready || r.Checks["queue"] != "ok" {
		t.Errorf("with every check passing, /readyz answers %d with %+v", code, r)
	}
}

func TestAReadinessCheckThatHangs(t *testing.T) {
	t.Parallel()
	h := newHealth()
	h.setPhase("")
	release := make(chan struct{})
	defer close(release)
	h.add("hung", func(context.Context) error { <-release; return nil })
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if r := h.report(ctx); r.Ready || r.Checks["hung"] != "no answer in time" {
		t.Errorf("the report is %+v, want it not ready because of the hung check", r)
	}
}
