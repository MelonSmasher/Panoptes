//go:build integration

package devices

import (
	"context"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
)

func TestIntegrationSupportClassification(t *testing.T) {
	w := newWorld(t)
	w.device("switch", 1, "")
	// Hold a replacement open until the classifier is blocked by this exact transaction.
	replacing, err := w.pool.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = replacing.Rollback(w.ctx) }()
	if err = catalog.LockSupport(w.ctx, replacing); err != nil {
		t.Fatal(err)
	}
	w.exec(`INSERT INTO classify_queue(org_id,device_id,baseline) VALUES ('acme','switch',true) ON CONFLICT DO NOTHING`)
	pid := make(chan int, 1)
	done := make(chan error, 1)
	go func() {
		done <- w.e.store.Update(w.ctx, "acme", func(ctx context.Context, tx *inventory.Tx) error {
			pid <- int(tx.Conn().PgConn().PID())
			return w.e.look(ctx, tx, job{org: "acme", id: "switch"})
		})
	}()
	var worker int
	select {
	case worker = <-pid:
	case err := <-done:
		t.Fatalf("classification finished during replacement: %v", err)
	}
	limit := time.After(5 * time.Second)
	for {
		var blocked bool
		if err = replacing.QueryRow(w.ctx, "SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))", worker).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("classification didn't wait for replacement: %v", err)
		case <-limit:
			t.Fatal("classifier didn't wait on the support snapshot")
		case <-time.After(time.Millisecond):
		}
	}
	if _, err := replacing.Exec(w.ctx, `SELECT device_id FROM devices WHERE device_id='switch' FOR UPDATE NOWAIT`); err != nil {
		t.Fatalf("classifier locked the device before support: %v", err)
	}
	if err = replacing.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	facts := []classify.Fact{{Fact: "os", Value: "ios-xe", Rule: "one", Confidence: 1}, {Fact: "firmware", Value: "17.9.4a", Rule: "one", Confidence: 1}}
	write := func() error {
		return w.e.store.Update(w.ctx, "acme", func(ctx context.Context, tx *inventory.Tx) error {
			return writeFacts(ctx, tx, job{org: "acme", id: "switch"}, facts)
		})
	}
	if err := write(); err != nil {
		t.Fatal(err)
	}
	version := func() int { return w.count("SELECT version FROM devices WHERE device_id='switch'") }
	for _, k := range []int{1, 0} {
		before := version()
		facts[k].Rule = "two"
		if err := write(); err != nil {
			t.Fatal(err)
		}
		if version() <= before {
			t.Errorf("a change to the %s rule left search untouched", facts[k].Fact)
		}
	}
}
