//go:build integration

package api

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/api/signon"
)

// Disabling a user must be able to remove the session while the provider
// callback waits for the user's row. The callback must then see the sign-out.
func TestIntegrationLinkWhileDisabling(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	f.as("acme-member")
	ctx := t.Context()
	f.exec(`INSERT INTO sign_on_providers (org_id, provider_id, issuer, from_files) VALUES ('acme', 'from-files', 'https://example.org', true)`)
	from := &signOn{orgID: "acme", row: "from-files", revision: 1}
	tr := trip{orgID: "acme"}
	if err := f.pool.QueryRow(ctx, "SELECT session_id FROM sessions WHERE user_id='acme-member'").Scan(&tr.sessionID); err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "UPDATE users SET disabled_at=now() WHERE user_id='acme-member'"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	var end string
	go func() {
		var linkErr error
		end, linkErr = f.srv.holdLink(ctx, tr, &signon.Identity{Issuer: "https://example.org", Subject: "member"}, from)
		done <- linkErr
	}()
	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		select {
		case err := <-done:
			t.Fatalf("callback returned without waiting: %q, %v", end, err)
		default:
		}
		var waiting bool
		if err := f.pool.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))", int32(tx.Conn().PgConn().PID())).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("callback did not wait for user")
		}
	}
	if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE user_id='acme-member'"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || end != endSignedOut {
		t.Fatalf("link returned %q, %v, want signed out", end, err)
	}
}
