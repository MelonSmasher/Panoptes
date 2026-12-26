package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/melonsmasher/panoptes/internal/eye"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

const (
	supervisorPort = ":8098"
	maxLogBytes    = 2 << 20
)

type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len()+len(p) > maxLogBytes {
		drop := b.buf.Len() + len(p) - maxLogBytes
		if drop >= b.buf.Len() {
			b.buf.Reset()
		} else {
			b.buf.Next(drop)
		}
	}
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// supervisor runs internal/eye.Run in-process so PID 1 retains its container CAP_NET_RAW under
// nonroot + no-new-privileges while still supporting full clean restarts via POST /restart.
type supervisor struct {
	logs logBuffer

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

func runSupervisor(ctx context.Context, _ []string) error {
	s := &supervisor{}
	s.start(ctx)
	defer s.stop()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /restart", func(w http.ResponseWriter, _ *http.Request) {
		s.restart(ctx)
		slog.Info("restarted supervised eye")
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /logs", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, s.logs.String())
	})

	srv := &http.Server{Addr: supervisorPort, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	context.AfterFunc(ctx, func() { _ = srv.Close() })
	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *supervisor) eyeOptions() eye.Options {
	log := slog.New(slog.NewJSONHandler(io.MultiWriter(os.Stdout, &s.logs), nil))
	return eye.Options{
		StateDir:                 cmp.Or(os.Getenv("PANOPTES_STATE_DIR"), "/var/lib/panoptes"),
		GuardDir:                 cmp.Or(os.Getenv("PANOPTES_HOSTGUARD_STATUS_DIR"), status.DefaultDir),
		AllowContainerInterfaces: os.Getenv("PANOPTES_ALLOW_CONTAINER_INTERFACES") == "1",
		Version:                  "e2e",
		Log:                      log,
	}
}

func (s *supervisor) start(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.startLocked(ctx)
}

func (s *supervisor) startLocked(ctx context.Context) {
	childCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	s.cancel, s.done = cancel, done
	opts := s.eyeOptions()
	go func() {
		defer close(done)
		for childCtx.Err() == nil {
			err := eye.Run(childCtx, opts)
			if childCtx.Err() != nil {
				return
			}
			if err != nil {
				opts.Log.Error("supervised eye stopped", "error", err)
			}
			select {
			case <-childCtx.Done():
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
	}()
}

func (s *supervisor) stopLocked() {
	if s.cancel == nil {
		return
	}
	cancel, done := s.cancel, s.done
	s.cancel, s.done = nil, nil
	cancel()
	<-done
}

func (s *supervisor) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
}

func (s *supervisor) restart(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
	s.startLocked(ctx)
}
