//go:build integration

package ingest

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// Which days count for a community string: those on which it was asked in vain since it last answered. An eye that has no way there or may
// not send doesn't ask, and whatever comes in late changes nothing that's newer.
func TestIntegrationDaysWithoutAnAnswer(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'old', 'Old', '192.0.2.1', 'hq', 'lan'), ('acme', 'signs', 'Signs', '192.0.2.2', 'hq', 'lan')`,
		`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version) VALUES ('acme', 'old', 'x', 'v2c')`,
		`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'signs', 'x', 'v3', 'reader', 'sha256', 'aes128')`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) VALUES ('acme', 'old', '2025-12-01')`,
	} {
		if _, err := app.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	const (
		silent = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT
		noWay  = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE
		guard  = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD
	)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fails := func(hour int, how envelopev1.SnapshotErrorCode) {
		t.Helper()
		for _, id := range []string{"old", "signs"} {
			r := &run{header: &envelopev1.SnapshotHeader{Errors: []*envelopev1.SnapshotError{{Code: how}}}, rows: &envelopev1.SnapshotChunk{}, started: start.Add(time.Duration(hour) * time.Hour)}
			r.org = "acme"
			if err := pgx.BeginFunc(t.Context(), app, func(tx pgx.Tx) error { return r.noteUnanswered(t.Context(), tx, id) }); err != nil {
				t.Fatal(err)
			}
		}
	}
	answers := func(hour int) {
		t.Helper()
		if _, err := app.Exec(t.Context(), `UPDATE infrastructure_state SET answered_at = greatest(answered_at, $1)`, start.Add(time.Duration(hour)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	days := func(what string, want int) {
		t.Helper()
		var got, signs int
		if err := app.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE infrastructure_device_id = 'old' AND at > (SELECT answered_at FROM infrastructure_state)), count(*) FILTER (WHERE infrastructure_device_id = 'signs') FROM infrastructure_unanswered_days`).Scan(&got, &signs); err != nil {
			t.Fatal(err)
		}
		if got != want || signs != 0 {
			t.Errorf("%s: %d days count, want %d, and %d for what's read over SNMPv3", what, got, want, signs)
		}
	}
	answers(1)
	fails(2, silent)
	fails(3, silent)
	days("two tries on one day", 1)
	fails(24+1, noWay)
	fails(48+1, guard)
	days("nobody could ask", 1)
	fails(5*24+1, silent)
	days("its eye was off in between, and what counted before still does", 2)
	answers(5*24 + 5)
	days("it has answered", 0)
	fails(5*24+4, silent)
	days("a try from before that comes in late", 0)
	fails(6*24+1, silent)
	fails(7*24+1, silent)
	answers(6*24 + 5)
	days("an answer that comes in late, from in between", 1)
	fails(8*24+1, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH)
	fails(9*24+1, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER)
	fails(10*24+1, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE)
	days("what turns the question down or says nonsense hasn't answered, and nothing was sent to another device", 3)
}
