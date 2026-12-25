//go:build integration

package server_test

import (
	"log/slog"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

// A token that was made while the server's clock was ahead would be good until it gets there.
func TestIntegrationTokensFromAWrongClock(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	eye := func() string {
		return i.Token(t, server.TokenRequest{SiteID: "hq"}).Text()
	}
	worker := func() (token string) {
		i.Tx(t, func(tx pgx.Tx) error {
			id, err := server.CreateWorker(t.Context(), tx, "acme", "worker "+token, nil)
			if err != nil {
				return err
			}
			made, err := server.CreateWorkerToken(t.Context(), tx, i.CA.Cert, "acme", id, 0)
			token = made.Token.Text()
			return err
		})
		return token
	}
	early := []string{eye(), worker()}
	owner := i.DB.Owner(t)
	for _, table := range []string{"enrollment_tokens", "worker_tokens"} {
		if _, err := owner.Exec(t.Context(), `UPDATE `+table+` SET created_at = created_at + interval '300 days', expires_at = expires_at + interval '300 days'`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := owner.Exec(t.Context(), `UPDATE workers SET name = 'another'`); err != nil {
		t.Fatal(err)
	}
	good := []string{eye(), worker()}
	// The installation has a finisher of its own, which may be quicker. Then this one finds nothing to do.
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler)}
	if err := f.Finish(t.Context()); err != nil {
		t.Fatal(err)
	}
	revoked := func(text string) (is bool) {
		t.Helper()
		token, err := enroll.ParseToken(text)
		if err != nil {
			t.Fatal(err)
		}
		if err := i.DB.App.QueryRow(t.Context(), `SELECT revoked_at IS NOT NULL FROM (
			SELECT secret_hash, revoked_at FROM enrollment_tokens UNION ALL SELECT secret_hash, revoked_at FROM worker_tokens) t WHERE secret_hash = $1`,
			enroll.SecretHash(token.Secret[:])).Scan(&is); err != nil {
			t.Fatal(err)
		}
		return is
	}
	for n, token := range append(early, good...) {
		if is := revoked(token); is != (n < len(early)) {
			t.Errorf("token %d is revoked: %v", n, is)
		}
	}
}
