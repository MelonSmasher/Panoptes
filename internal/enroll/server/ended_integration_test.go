//go:build integration

package server_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

// Exclusions are noted when they end, whether gear is read or not. While it isn't, nobody asks because of them, and old ones go all
// the same.
func TestIntegrationOldExclusionsGoWithoutGear(t *testing.T) {
	t.Parallel()
	for what, on := range map[string]bool{"it's switched off": false, "there's no management network": true} {
		t.Run(what, func(t *testing.T) { t.Parallel(); oldExclusionsGo(t, on) })
	}
}

func oldExclusionsGo(t *testing.T, on bool) {
	t.Helper()
	i := enrolltest.Start(t, enrolltest.Options{})
	i.SetAPI(false) // so that nobody else tidies up
	if _, err := enrollWith(t, dial(t, i), newKeys(t).request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East")); err != nil {
		t.Fatal(err)
	}
	i.Tx(t, func(tx pgx.Tx) error {
		for _, sql := range []string{
			`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'old', '192.0.2.8'), ('acme', 'new', '192.0.2.9')`,
			`DELETE FROM exclusions`,
			`UPDATE exclusions_ended SET ended_at = now() - interval '8 days' WHERE exclusion_id = 'old'`,
		} {
			if _, err := tx.Exec(t.Context(), sql); err != nil {
				return err
			}
		}
		return nil
	})
	configs := i.Configs
	configs.ReadsGear = on
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	f := &server.Finisher{Configs: configs, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler), Every: 50 * time.Millisecond}
	go func() { defer close(done); f.Run(ctx) }()
	defer func() { stop(); <-done }()
	left := ""
	for until := time.Now().Add(20 * time.Second); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
		if err := i.DB.App.QueryRow(t.Context(), `SELECT coalesce(string_agg(exclusion_id, ',' ORDER BY exclusion_id), '') FROM exclusions_ended`).Scan(&left); err != nil {
			t.Fatal(err)
		}
		if left == "new" {
			return
		}
	}
	t.Errorf("what's left is %q, want new", left)
}
