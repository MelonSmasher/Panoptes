//go:build integration

package eye

import (
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

// Somebody restores a backup from before an eye enrolled, notices that it's the wrong one, and restores
// the right one. The eye was told that it's shut out, and comes back by itself.
func TestIntegrationAnEyeThatIsKnownAgain(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	dir := filepath.Join(t.TempDir(), "eye")
	id, err := client.Enroll(t.Context(), client.EnrollRequest{Dir: dir, Server: i.URL, Token: i.Token(t, server.TokenRequest{SiteID: "hq"}).Text(), Name: "East"})
	if err != nil {
		t.Fatal(err)
	}
	known := func(is bool) {
		t.Helper()
		i.Tx(t, func(tx pgx.Tx) error {
			if !is {
				return server.RevokeEye(t.Context(), tx, "acme", id.EyeID)
			}
			_, err := tx.Exec(t.Context(), `UPDATE eye_keys SET revoked_at = NULL WHERE eye_id = $1`, id.EyeID)
			return err
		})
	}
	run := func(askAgain time.Duration) (stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		var running sync.WaitGroup
		running.Go(func() {
			if err := Run(ctx, Options{StateDir: dir, GuardDir: t.TempDir(), Log: slog.New(slog.DiscardHandler), askAgain: askAgain}); err != nil {
				t.Errorf("Run returned %v", err)
			}
		})
		stop = sync.OnceFunc(func() { cancel(); running.Wait() })
		t.Cleanup(stop)
		return stop
	}
	says := func(words string) func() bool {
		return func() bool {
			h, err := ReadHealth(dir)
			return err == nil && strings.Contains(h.Message, words)
		}
	}
	const revoked, collecting = "has been revoked", "guard"

	known(false)
	eye, err := client.Open(dir, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := eye.Readmitted(t.Context()); err != client.ErrRevoked { //nolint:errorlint // this very one
		t.Fatalf("an eye that's shut out is told %v", err)
	}
	stop := run(time.Hour)
	waitFor(t, "it's revoked", says(revoked))
	stop()
	stop = run(time.Hour)
	waitFor(t, "it still is after a restart", says(revoked))
	stop()

	run(100 * time.Millisecond)
	waitFor(t, "it still is, however often it asks", says(revoked))
	known(true)
	waitFor(t, "it's back", says(collecting))
}
