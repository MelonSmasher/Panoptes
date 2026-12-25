//go:build integration

package worker

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

// A worker's life in a small installation: it enrolls, does a job that comes through the
// outbox, and gets shut out. The job's target is loopback, so that nothing gets connected to.
func TestIntegrationAWorkerInAnInstallation(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	workerID, token := i.Worker(t, "Scanner", "home")
	dir, guard := filepath.Join(t.TempDir(), "state"), t.TempDir()
	guardSays(t, guard, status.Status{State: status.Failed, Problem: "a test"}, 0)
	ended := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { ended <- Run(ctx, Options{StateDir: dir, GuardDir: guard, Log: slog.New(slog.DiscardHandler)}) }()
	// It can be running already when somebody enrolls it.
	eventually(t, "it says what it's waiting for", func() bool { h, err := ReadHealth(dir); return err == nil && !h.OK && h.Message == notEnrolled })
	if _, err := client.EnrollWorker(t.Context(), client.WorkerRequest{Dir: dir, Server: i.URL, Token: token.Text()}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "it's healthy", func() bool { h, err := ReadHealth(dir); return err == nil && h.OK })
	var problem string
	if err := i.DB.App.QueryRow(t.Context(), `SELECT guard_problem FROM workers WHERE worker_id = $1`, workerID).Scan(&problem); err != nil || problem != "hostguard's rules aren't in place: a test" {
		t.Errorf("about its host's firewall guard, the server knows %q, %v", problem, err)
	}
	// It's idle, and has places all the same.
	var places int
	if err := i.DB.App.QueryRow(t.Context(), `SELECT places FROM workers WHERE worker_id = $1`, workerID).Scan(&places); err != nil || places != defaultJobs {
		t.Errorf("the server knows of %d places, %v; it has %d", places, err, defaultJobs)
	}
	if err := Run(t.Context(), Options{StateDir: dir, Log: slog.New(slog.DiscardHandler)}); err == nil {
		t.Error("two workers run with the same identity")
	}

	i.Tx(t, func(tx pgx.Tx) error {
		var out outbox.Batch
		out.EnrichJob("acme", "home", "dev-1", job("1", "home", "127.0.0.1"))
		return out.Write(t.Context(), tx)
	})
	next := (&plant{nats: i.NATS}).results(t)
	refused := next()
	if refused.WorkerID != workerID || len(refused.GetTargets()) != 1 || refused.GetTargets()[0].GetRefusal() != enrichv1.TargetRefusal_TARGET_REFUSAL_FORBIDDEN {
		t.Errorf("got %+v", refused)
	}
	if last := next(); last.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_REFUSED {
		t.Errorf("got %+v", last)
	}

	i.Tx(t, func(tx pgx.Tx) error { return server.RevokeWorker(t.Context(), tx, "acme", workerID) })
	select {
	case err := <-ended:
		if !errors.Is(err, client.ErrRevoked) {
			t.Errorf("Run returned %v, want ErrRevoked", err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the worker hasn't noticed that it was revoked")
	}
}
