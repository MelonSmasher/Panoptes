package roles

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
)

const (
	// DefaultHealthAddr is where the health endpoints listen unless HEALTH_ADDR says
	// otherwise. In a container, only its own health check can reach it.
	DefaultHealthAddr = "127.0.0.1:8099"

	// defaultShutdownTimeout is how long the roles have to finish. Docker kills a container
	// 10 seconds after asking it to stop.
	defaultShutdownTimeout = 8 * time.Second
)

// Serve runs roles until ctx is cancelled, then gives them SHUTDOWN_TIMEOUT to finish. It
// returns nil after a clean shutdown.
//
// If a role stops on its own, Serve stops the others and returns an error: whatever
// supervises the process then starts all of them again, which beats running without one
// of them unnoticed.
func Serve(ctx context.Context, selected []Role, settings *Settings, log *slog.Logger) error {
	h := newHealth()
	sh := &shared{settings: settings, log: log, health: h}
	addr := settings.String("HEALTH_ADDR", DefaultHealthAddr)
	timeout := settings.Duration("SHUTDOWN_TIMEOUT", defaultShutdownTimeout)

	runs, err := setup(selected, settings, sh, h, log)
	if err != nil {
		sh.close()
		return err
	}

	stopHealth, err := listen(ctx, addr, h, log)
	if err != nil {
		sh.close()
		return err
	}
	defer stopHealth()

	if err := sh.waitForDB(ctx); err != nil {
		sh.close()
		if ctx.Err() != nil {
			return nil //nolint:nilerr // told to stop before it had started
		}
		return err
	}

	runErr := runAll(ctx, selected, runs, h, timeout, log)
	if errors.Is(runErr, errStuck) {
		return runErr // a role still holds connections, so closing them could take forever
	}
	sh.close()
	return runErr
}

// setup sets every role up, and reports everything that's wrong with any of them.
func setup(selected []Role, settings *Settings, sh *shared, h *health, log *slog.Logger) ([]RunFunc, error) {
	problems := []error{settings.Err()} // Serve's own settings
	runs := make([]RunFunc, len(selected))
	for i, role := range selected {
		run, err := role.Setup(&Env{Settings: settings, Log: log.With("role", role.Name), shared: sh, health: h})
		if missing := settings.Err(); missing != nil {
			// What Setup made of the gap is no news.
			err = missing
		} else if err == nil && run == nil {
			err = errors.New("its Setup returned nothing to run")
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("role %s: %w", role.Name, err))
		}
		runs[i] = run
	}
	return runs, errors.Join(problems...)
}

func listen(ctx context.Context, addr string, h *health, log *slog.Logger) (stop func(), err error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("the health endpoint: %w", err)
	}
	log.Info("health endpoint listening", "addr", ln.Addr().String())
	srv := &http.Server{Handler: h.handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			log.Error("the health endpoint stopped", "error", err)
		}
	}()
	return func() { _ = srv.Close() }, nil
}

// finished reports whether a role that was told to stop did so cleanly. Passing on the
// cancellation is as good as nil.
func finished(err error) bool { return err == nil || errors.Is(err, context.Canceled) }

// errStuck means a role didn't stop in time.
var errStuck = errors.New("didn't stop in time")

func runAll(ctx context.Context, selected []Role, runs []RunFunc, h *health, timeout time.Duration, log *slog.Logger) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type exit struct {
		name string
		err  error
	}
	exits := make(chan exit, len(runs))
	running := make([]string, len(runs))
	for i, run := range runs {
		name := selected[i].Name
		running[i] = name
		go func() { exits <- exit{name, run(ctx)} }()
	}
	log.Info("running", "roles", running)
	h.setPhase("")

	// The first role to stop, or the signal to, ends it for all of them.
	var problems []error
	select {
	case <-ctx.Done():
		log.Info("shutting down", "timeout", timeout)
	case e := <-exits:
		running = slices.DeleteFunc(running, func(name string) bool { return name == e.name })
		if ctx.Err() != nil && finished(e.err) {
			break // it was just quicker than the case above
		}
		if e.err == nil {
			e.err = errors.New("stopped by itself")
		}
		problems = append(problems, fmt.Errorf("role %s: %w", e.name, e.err))
		log.Error("a role failed; shutting down", "role", e.name, "error", e.err)
	}
	h.setPhase("stopping")
	cancel()

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for len(running) > 0 {
		select {
		case e := <-exits:
			running = slices.DeleteFunc(running, func(name string) bool { return name == e.name })
			if !finished(e.err) {
				problems = append(problems, fmt.Errorf("role %s, while stopping: %w", e.name, e.err))
			}
		case <-deadline.C:
			return errors.Join(append(problems, fmt.Errorf("%s: %w", strings.Join(running, ", "), errStuck))...)
		}
	}
	return errors.Join(problems...)
}
