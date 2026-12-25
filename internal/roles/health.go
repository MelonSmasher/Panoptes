package roles

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"
)

// checkTimeout is how long all the readiness checks together may take.
const checkTimeout = 3 * time.Second

// health answers whether the process is alive, and whether it's ready.
type health struct {
	mu     sync.Mutex
	phase  string // why it isn't ready, whatever the checks say; "" while the roles run
	checks map[string]func(context.Context) error
}

func newHealth() *health {
	return &health{phase: "starting", checks: map[string]func(context.Context) error{}}
}

func (h *health) add(name string, check func(context.Context) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.checks[name] = check
}

func (h *health) setPhase(phase string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.phase = phase
}

// report is the body of /readyz.
type report struct {
	Ready bool `json:"ready"`
	// Status is "running", "starting" or "stopping".
	Status string `json:"status"`
	// Checks has "ok" or the error for each check.
	Checks map[string]string `json:"checks"`
}

func (h *health) report(ctx context.Context) report {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()

	h.mu.Lock()
	r := report{Ready: h.phase == "", Status: h.phase, Checks: make(map[string]string, len(h.checks))}
	if r.Status == "" {
		r.Status = "running"
	}
	type result struct {
		name string
		err  error
	}
	results := make(chan result, len(h.checks))
	for name, check := range h.checks {
		r.Checks[name] = "no answer in time"
		go func() { results <- result{name, check(ctx)} }()
	}
	h.mu.Unlock()

	for range len(r.Checks) {
		select {
		case res := <-results:
			r.Checks[res.name] = "ok"
			if res.err != nil {
				r.Checks[res.name] = res.err.Error()
				r.Ready = false
			}
		case <-ctx.Done():
			r.Ready = false
			return r
		}
	}
	return r
}

// handler serves /healthz, which answers 200 as long as the process can answer at all, and
// /readyz, which answers 200 while it's running and every check passes, and 503 otherwise.
// Its errors name hosts and users, so it belongs on an internal address.
func (h *health) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, req *http.Request) {
		r := h.report(req.Context())
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if !r.Ready {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(r)
	})
	return mux
}
