//go:build integration

package disk

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// told returns the events in one organization's log, and checks that they're published too.
func told(t *testing.T, d *dbtest.DB, org string) (all []*eventsv1.Event) {
	t.Helper()
	rows, err := d.App.Query(t.Context(), `SELECT type, event, (SELECT count(*) FROM outbox o WHERE o.id = e.event_id) FROM events e WHERE org_id = $1 ORDER BY occurred_at`, org)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var kind string
		var raw []byte
		var published int
		ev := &eventsv1.Event{}
		if err := errors.Join(rows.Scan(&kind, &raw, &published), proto.Unmarshal(raw, ev)); err != nil {
			t.Fatal(err)
		}
		if want := map[bool]string{true: "disk.filling", false: "disk.freed"}[ev.GetDiskFilling() != nil]; kind != want || published != 1 {
			t.Errorf("an event of type %s, published %d times: %v", kind, published, ev)
		}
		all = append(all, ev)
	}
	return all
}

func TestIntegrationPeopleAreToldOnce(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme'), ('other', 'Other')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) SELECT 'acme', n, 'hq', n, 'lan' FROM unnest(ARRAY['wild', 'paused', 'calm']) AS n`,
		`INSERT INTO eye_allowances (org_id, eye_id, bytes, filled_at) VALUES ('acme', 'wild', 1000, '2026-12-04 00:00Z'), ('acme', 'calm', 3e9, '2026-12-04 00:00Z')`,
		`INSERT INTO eye_pauses (org_id, eye_id, paused_from, paused_until) VALUES ('acme', 'paused', '2026-12-03 00:00Z', '2026-12-03 01:00Z')`,
	} {
		if _, err := d.App.Exec(t.Context(), stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	now, free, history := start, 60.0*gb, 1.0*gb
	w := &Watcher{
		Pool: d.App, Every: time.Hour, Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return now },
		Measure: func(_ context.Context, at time.Time) ([]Sample, error) {
			return []Sample{{At: at, Holds: []string{Database, Messages}, Total: 100 * gb, Free: int64(free), Parts: map[string]int64{History: int64(history)}}}, nil
		},
	}
	pass := func(hours int, perDay float64) {
		t.Helper()
		for range hours {
			now, free, history = now.Add(time.Hour), free-perDay*gb/24, history+perDay*gb/24
			// Twice, as if there were two processes.
			for range 2 {
				if err := w.once(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	pass(72, 0.1)
	if all := told(t, d, "acme"); len(all) > 0 {
		t.Fatalf("there's enough room, and people are told %v", all)
	}
	pass(60, 6)
	all := told(t, d, "acme")
	if len(all) != 1 || all[0].GetDiskFilling().GetUrgent() || all[0].GetDiskFilling().DaysLeft == nil || all[0].GetDiskFilling().GetDaysLeft() > 14 || all[0].GetDiskFilling().GetFastest() != History {
		t.Fatalf("it's going to be full, and people are told %v", all)
	}
	if other := told(t, d, "other"); len(other) != 1 || len(other[0].GetDiskFilling().GetLoudEyes()) > 0 {
		t.Errorf("another organization is told %v", other)
	}
	pass(130, 6)
	all = told(t, d, "acme")
	if len(all) != 2 || !all[1].GetDiskFilling().GetUrgent() {
		t.Fatalf("it's nearly full, and people are told %v", all)
	}
	free = 15 * gb // some room, but not much
	pass(5, 0)
	if all := told(t, d, "acme"); len(all) != 2 {
		t.Fatalf("it's not over yet, and people are told %v", all)
	}
	free = 80 * gb
	pass(100, 0)
	all = told(t, d, "acme")
	if len(all) != 3 || all[2].GetDiskFreed() == nil {
		t.Fatalf("it's over, and people are told %v", all)
	}

	var samples int
	if err := d.App.QueryRow(t.Context(), "SELECT count(*) FROM disk_samples").Scan(&samples); err != nil {
		t.Fatal(err)
	}
	if samples != 72+60+130+5+100 {
		t.Errorf("%d measurements are stored", samples)
	}

	// The clock is wrong for a while, and then right again.
	right := now
	now = now.Add(10 * 24 * time.Hour)
	pass(1, 0)
	now = right
	pass(3, 0)
	var newest time.Time
	if err := d.App.QueryRow(t.Context(), "SELECT count(*), max(measured_at) FROM disk_samples").Scan(&samples, &newest); err != nil {
		t.Fatal(err)
	}
	if samples != 72+60+130+5+100+3 || !newest.Equal(now) {
		t.Errorf("after a wrong clock, %d measurements are stored, the newest from %s, want 3 more, and %s", samples, newest, now)
	}
}

func TestIntegrationLoudEyes(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	at := start
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme'), ('other', 'Other')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) SELECT 'acme', n, 'hq', n, 'lan' FROM unnest(ARRAY['wild', 'paused', 'calm', 'long-ago', 'small']) AS n`,
		`INSERT INTO eye_allowances (org_id, eye_id, at_once, bytes, filled_at) VALUES ('acme', 'wild', NULL, 1000, '2026-12-01 00:00Z'), ('acme', 'calm', NULL, 3e9, '2026-12-01 00:00Z'),
			('acme', 'long-ago', NULL, 1000, '2026-11-01 00:00Z'), ('acme', 'small', 1000, 900, '2026-12-01 00:00Z')`,
		`INSERT INTO eye_allowances (org_id, eye_id, pool, bytes, filled_at) VALUES ('acme', 'wild', 'heard eth0', 10, '2026-12-01 00:00Z'), ('acme', 'wild', 'heard eth1', 10, '2026-12-01 00:00Z')`,
		`INSERT INTO eye_pauses (org_id, eye_id, paused_from, paused_until) VALUES ('acme', 'paused', '2026-11-30 00:00Z', '2026-11-30 01:00Z'), ('acme', 'calm', '2026-10-30 00:00Z', '2026-10-30 01:00Z')`,
	} {
		if _, err := d.App.Exec(t.Context(), stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	for org, want := range map[string]string{"acme": "wild paused", "other": ""} {
		eyes, err := loudEyes(t.Context(), d.App, org, at)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range eyes {
			names = append(names, e.GetName())
		}
		if got := strings.Join(names, " "); got != want {
			t.Errorf("in %s, these send a lot: %q, want %q", org, got, want)
		}
	}
}

func TestIntegrationMeasure(t *testing.T) {
	t.Parallel()
	d, pictures := dbtest.New(t), t.TempDir()
	if err := os.WriteFile(filepath.Join(pictures, "one"), make([]byte, 5000), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Meter{Pool: d.App, PictureDir: pictures, Dirs: map[string]string{Database: pictures, Pictures: pictures, Messages: "/no/such/directory"}}
	got, err := m.Measure(t.Context(), start)
	if err == nil || !strings.Contains(err.Error(), Messages) {
		t.Errorf("a directory that isn't there: %v", err)
	}
	if len(got) != 1 || len(got[0].Holds) != 2 || got[0].Total <= 0 || got[0].Free <= 0 || got[0].Parts[Pictures] != 5000 || got[0].Parts[History] <= 0 || got[0].Parts[Database] <= 0 {
		t.Errorf("it measures %+v", got)
	}
}
