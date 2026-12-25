//go:build integration

package arrivals

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationArrivals(t *testing.T) {
	t.Parallel()
	pool := dbtest.New(t).App
	now := time.Now().Truncate(time.Second)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'acme'), ('other', 'other')`)
	for _, a := range []struct {
		org, device, into string
		ago               time.Duration
		news              bool
	}{
		{"acme", "news", "", time.Hour, true}, {"acme", "baseline", "", time.Hour, false}, {"other", "baseline", "", time.Hour, true},
		{"acme", "both", "", 3 * time.Hour, false}, {"acme", "later", "both", time.Hour, true}, {"acme", "earlier", "both", 9 * time.Hour, false},
		{"acme", "known", "", time.Hour, false}, {"acme", "stranger", "known", 2 * time.Hour, true},
	} {
		exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, merged_into)
			VALUES ($1, $2, 1, 'mac', CASE $3 WHEN '' THEN 'active' ELSE 'merged' END, $4, false, $4, $4, $4, nullif($3, ''))`, a.org, a.device, a.into, now.Add(-a.ago))
		if a.into != "" {
			exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ($1, $2, $3, $4)`, a.org, a.device, a.into, now)
		}
		exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ($1, $2, $3, 'device.new', $2, $4, '')`, a.org, a.device, now.Add(-a.ago), !a.news)
	}
	// Others that have been around for long. Those that turned out to be the same came days later.
	for device, news := range map[string]bool{"old": true, "furniture": false} {
		exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $3, 1, 'mac', 'active', $2, false, $1, $2, $2)`,
			now.Add(-600*time.Hour), now, device)
		exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, merged_into) VALUES ('acme', $3::text || '-2', 1, 'mac', 'merged', $2, false, $1, $2, $2, $3)`,
			now.Add(-500*time.Hour), now, device)
		exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1::text || '-2', $1, $2)`, device, now)
		// One eye saw it a little later than another one, which has heard of it since.
		exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ('acme', $1, $2, 'device.new', $1, $3, ''), ('acme', $1::text || '-2', $4, 'device.new', $1::text || '-2', NOT $3, '')`,
			device, now.Add(-600*time.Hour-5*time.Minute), !news, now.Add(-500*time.Hour))
	}
	exec(`UPDATE devices SET first_seen = $1, last_seen = $2 WHERE org_id = 'acme' AND device_id = 'both'`, now.Add(-9*time.Hour), now)
	for device, want := range map[string]time.Duration{"news": time.Hour, "baseline": 0, "both": 9 * time.Hour, "known": 0, "old": 600 * time.Hour, "furniture": 0} {
		var arrived *time.Time
		if err := pool.QueryRow(t.Context(), `SELECT `+Arrived("d.org_id", "d.device_id", "d.first_seen")+` FROM devices d WHERE org_id = 'acme' AND device_id = $1`, device).Scan(&arrived); err != nil {
			t.Fatal(err)
		}
		if (arrived == nil) != (want == 0) || arrived != nil && !arrived.Equal(now.Add(-want)) {
			t.Errorf("%s arrived at %v, want %v before %v", device, arrived, want, now)
		}
	}
	for device, want := range map[string]bool{"news": true, "baseline": false, "both": true, "known": false, "nobody": false, "old": false, "furniture": true, "old-2": false} {
		var one, all bool
		if err := pool.QueryRow(t.Context(), `SELECT `+WasNews("$1", "$2::text")+`, coalesce((SELECT news FROM (`+Newest("$1", "true")+`) n WHERE device_id = $2), false)`, "acme", device).Scan(&one, &all); err != nil {
			t.Fatal(err)
		}
		if one != want || all != want {
			t.Errorf("%s: %v by itself, and %v among all, want %v", device, one, all, want)
		}
	}
}
