//go:build integration

package api

import (
	"net/netip"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// The clock jumps ahead by 100 days, right after a device has turned a login down, and while nobody could tell who's at another address. That
// isn't long ago because of it: otherwise the login would go to the first one again, and the second one wouldn't be marked any more.
func TestIntegrationWhatWasTriedOutlastsAClockThatJumps(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	y := newYardOn(t, d, func(c *Config) { c.trusted, c.trustedAtFirst = inventory.Trusted, inventory.TrustedAtFirst })
	y.first()
	y.clock.advance(10 * time.Minute)
	y.there(5, "10.0.0.5", true)
	y.answers("10.0.0.5", engineNo(5))
	y.there(9, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(1))
	y.tend()
	y.ends("10.0.0.5", "refused")
	y.says(1, "10.0.0.9")
	y.clock.advance(time.Minute)
	y.answered()
	y.tend()
	y.state("before the jump, nobody can tell", "10.0.0.9", apiv1.GearState_GEAR_STATE_UNCLEAR, "looks like ap-1")

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := d.Owner(t).Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE gear_tries SET state = 'unclear', ended_at = answered_at WHERE ip = '10.0.0.9' AND state = 'trying' AND looks_like IS NOT NULL`)
	// All of that was 100 days ago by the database's clock.
	ago := (100*24*time.Hour - time.Since(y.clock.now())).Seconds()
	exec(`UPDATE gear_tries SET made_at = made_at - make_interval(secs => $1), answered_at = answered_at - make_interval(secs => $1), ended_at = ended_at - make_interval(secs => $1)`, ago)
	exec(`UPDATE engine_answers SET answered_at = answered_at - make_interval(secs => $1)`, ago)
	exec(`UPDATE clock_state SET trusted = (now() AT TIME ZONE 'UTC')::date - 100, last = (now() AT TIME ZONE 'UTC')::date, watched = 1, skipped = 99, person = true`)
	y.clock.advance(time.Since(y.clock.now()))
	looks := func(what string, refused int, open bool) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), y.pool, func(tx pgx.Tx) error {
			tender, err := infrastructureService{y.srv}.newTender(t.Context(), tx, "acme")
			if err != nil {
				return err
			}
			m, err := getManagementNetwork(t.Context(), tx, "acme", y.id)
			if err != nil {
				return err
			}
			n, err := tender.loadGearNetwork(t.Context(), tx, "acme", m, tender.round)
			if err != nil {
				return err
			}
			if is := n.isOpen(netip.MustParseAddr("10.0.0.9"), "", []engineAnswer{{engine: []byte(engineNo(1))}}); is != open {
				t.Errorf("%s, the address where nobody could tell is marked: %t", what, is)
			}
			if err := tender.forget(t.Context()); err != nil {
				return err
			}
			var kept int
			if err := tx.QueryRow(t.Context(), `SELECT count(*) FROM gear_tries WHERE state = 'refused'`).Scan(&kept); err != nil {
				return err
			}
			if kept != refused {
				t.Errorf("%s, %d refusals are known, want %d", what, kept, refused)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	looks("while there's doubt", 1, true)
	exec(`SELECT clock_right((now() AT TIME ZONE 'UTC')::date)`)
	looks("once the date is right", 0, false)
}
