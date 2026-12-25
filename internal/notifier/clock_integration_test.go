//go:build integration

package notifier

import (
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Every channel says once that somebody has to look at the date, and once more after a week. Days that pass by themselves are nobody's business.
func TestIntegrationSomebodyHasToLookAtTheDate(t *testing.T) {
	t.Parallel()
	w := newWorldOn(t, dbtest.New(t))
	n := w.notifier(t, &outside{})
	one, off := w.hook(t, "one"), w.hook(t, "off")
	w.exec(t, `UPDATE notification_channels SET enabled = false WHERE channel_id = $1`, off.ID)
	w.exec(t, `INSERT INTO disk_samples (disk, measured_at, holds, total_bytes, free_bytes, parts) VALUES ('database', now(), '{database}', 107374182400, 42949672960, '{}')`)
	owner, err := pgx.Connect(t.Context(), w.ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(t.Context()) }()
	step := func(what, sql string, alerts string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := n.tellOfClock(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		w.want(t, what, `SELECT count(*)::text FROM alerts`, alerts)
	}
	w.exec(t, `UPDATE notification_channels SET enabled = false`)
	step("nobody can be told", `UPDATE clock_state SET watched = 1, person = true`, "0")
	w.want(t, "and that isn't forgotten", `SELECT count(*)::text FROM clock_state WHERE told_at IS NULL`, "1")
	w.exec(t, `UPDATE notification_channels SET enabled = true WHERE channel_id = $1`, one.ID)
	step("without doubt", `UPDATE clock_state SET watched = NULL, person = false`, "0")
	step("while it takes some days", `UPDATE clock_state SET trusted = '2027-01-01', last = '2027-02-01', watched = 1, skipped = 30`, "0")
	step("once it takes a person", `UPDATE clock_state SET person = true`, "1")
	step("six days later", `UPDATE clock_state SET told_at = told_at - interval '6 days'`, "1")
	step("a week later", `UPDATE clock_state SET told_at = told_at - interval '2 days'`, "2")
	step("told by a clock that was ahead", `UPDATE clock_state SET told_at = now() + interval '1 year'`, "3")
	step("somebody has looked", `SELECT clock_right((now() AT TIME ZONE 'UTC')::date)`, "3")
	w.want(t, "who gets it", `SELECT DISTINCT channel_id FROM alert_deliveries`, slices.Sorted(slices.Values([]string{one.ID}))...)
	w.want(t, "why", `SELECT DISTINCT content -> 'event' -> 'details' ->> 'trusted_day' FROM alerts`, "2027-01-01")
	w.want(t, "how much room there is", `SELECT DISTINCT content -> 'event' -> 'details' ->> 'free_bytes' FROM alerts`, "42949672960")
}

// If the clock jumps ahead, every outage seems to be old. They stay until there's no doubt about the date.
func TestIntegrationOutagesWaitForTheClock(t *testing.T) {
	t.Parallel()
	w := newWorldOn(t, dbtest.New(t))
	n := w.notifier(t, nil)
	n.cfg.Now, n.cfg.trusted = time.Now, inventory.Trusted
	owner, err := pgx.Connect(t.Context(), w.ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(t.Context()) }()
	w.exec(t, `INSERT INTO eye_outages (org_id, eye_id, last_heard_at, declared_at, ended_at) VALUES ('acme', 'east', $1::timestamptz - interval '2 hours', $1::timestamptz - interval '1 hour', $1)`,
		time.Now().Add(-inventory.MissedKept-48*time.Hour))
	for _, x := range []struct {
		what, sql string
		want      []string
	}{
		{"while there's doubt", `UPDATE clock_state SET trusted = (now() AT TIME ZONE 'UTC')::date - 365, last = (now() AT TIME ZONE 'UTC')::date, watched = 1, skipped = 364, person = true`, []string{"east"}},
		{"once the date is right", `SELECT clock_right((now() AT TIME ZONE 'UTC')::date)`, nil},
	} {
		if _, err := owner.Exec(t.Context(), x.sql); err != nil {
			t.Fatal(err)
		}
		if err := n.tidy(t.Context()); err != nil {
			t.Fatal(err)
		}
		w.want(t, "an old outage "+x.what, `SELECT eye_id FROM eye_outages`, x.want...)
	}
}
