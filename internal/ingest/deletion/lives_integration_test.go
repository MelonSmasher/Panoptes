//go:build integration

package deletion

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// Devices as people have them, and whether each is still there on the day when it's needed again. It goes by the days that the
// organization starts with, and by longer ones.
func TestIntegrationDevicesOfALife(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name             string
		kept, randomized int
		gone             string
	}{
		{"two years and half a year", 730, 180, "cabin-tablet laptop-private-14-months left-behind scrapped"},
		{"the least that's allowed", 180, 90, "cabin-printer cabin-tablet cabinet-switch laptop-14-months laptop-private-14-months left-behind school-phone-long scrapped yearly-server"},
		{"as it begins", int(DefaultKept / day), int(DefaultRandomized / day), "left-behind scrapped"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.exec(`INSERT INTO deletion_settings (org_id, by_age, kept_days, randomized_days, set_at) VALUES ('acme', true, $1, $2, now())`, c.kept, c.randomized)
			f.told("8 days")
			f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'warehouse', 'Warehouse', 'lan'), ('acme', 'old-office', 'Old office', 'lan'), ('acme', 'dark-cabin', 'Cabin', 'lan')`)
			f.watched("barn", 1000, 0)         // a cabin whose eye is on all year
			f.watched("dark-cabin", 1000, 270) // one whose eye is switched off with the rest
			f.watched("old-office", 1000, 800) // everybody moved, and the eye was revoked
			f.watched("warehouse", 1000, 190)  // its eye was off for four months
			f.watched("warehouse", 69, 0)
			for id, d := range map[string]struct {
				site       string
				randomized bool
				unseen     int
			}{
				"cabin-printer":            {"barn", false, 274}, // from the end of August until June
				"cabin-tablet":             {"barn", true, 274},
				"dark-cabin-tablet":        {"dark-cabin", true, 274},
				"school-phone":             {"hq", true, 75}, // the summer holidays
				"school-phone-long":        {"hq", true, 100},
				"office-phone":             {"old-office", true, 810},
				"office-printer":           {"old-office", false, 810},
				"left-behind":              {"hq", false, 810}, // the site stayed the same, and its eye moved along
				"warehouse-scanner":        {"warehouse", true, 192},
				"laptop-14-months":         {"hq", false, 425},
				"laptop-private-14-months": {"hq", true, 425},
				"cabinet-switch":           {"hq", false, 600}, // a spare that was never read, only seen
				"tagged-switch":            {"hq", false, 900},
				"yearly-server":            {"hq", false, 370},
				"scrapped":                 {"hq", false, 900},
			} {
				f.device("acme", id, "retired", d.randomized, time.Duration(d.unseen)*day, nil)
				f.exec(`UPDATE devices SET site_id = $2, status_at = least(status_at + interval '90 days', now() - interval '8 days') WHERE device_id = $1`, id, d.site)
			}
			f.exec(`INSERT INTO device_tags (org_id, device_id, tag) VALUES ('acme', 'tagged-switch', 'spare')`)
			orders, err := Old(t.Context(), f.app, "acme", now, BatchLimit)
			if err != nil {
				t.Fatal(err)
			}
			var gone []string
			for _, o := range orders {
				if why := f.delete(o); why != "" {
					t.Errorf("%s: %q", o.Device, why)
				}
				gone = append(gone, o.Device)
			}
			slices.Sort(gone)
			if got := strings.Join(gone, " "); got != c.gone {
				t.Errorf("gone are\n%s\nwant\n%s", got, c.gone)
			}
		})
	}
}

// Nothing goes on the first night, however old it is: days only count since Panoptes notes them. Then all of them go at once.
func TestIntegrationTheFirstNights(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.settle()
	f.exec(`DELETE FROM watched_days`)
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'phone-' || n, 1, 'mac', 'retired', at, true, 'hq', at, at, at FROM (SELECT n, now() - (200 + n) * interval '1 day' AS at FROM generate_series(1, 1200) n) x`)
	f.oldBindings()
	due := func() int {
		t.Helper()
		orders, err := Old(t.Context(), f.app, "acme", now, 100000)
		if err != nil {
			t.Fatal(err)
		}
		return len(orders)
	}
	for _, c := range []struct{ from, to, want int }{{0, 0, 0}, {178, 1, 0}, {179, 179, 1200}} {
		f.watched("hq", c.from, c.to)
		f.super("ANALYZE devices; ANALYZE bindings; ANALYZE watched_days; ANALYZE network_watches")
		if got := due(); got != c.want {
			t.Errorf("once %d days ago counts, %d are due, want %d", c.from, got, c.want)
		}
	}
	// It can be stopped between any two of them.
	orders, err := Old(t.Context(), f.app, "acme", now, 3)
	if err != nil || len(orders) != 3 {
		t.Fatal(orders, err)
	}
	began := time.Now()
	if why := f.delete(orders[0]); why != "" {
		t.Errorf("the first: %q", why)
	}
	t.Logf("one took %s in an empty database", time.Since(began))
	f.exec(`UPDATE deletion_settings SET by_age = false`)
	if why := f.delete(orders[1]); why != Off {
		t.Errorf("after it was turned off: %q", why)
	}
}

// The server's clock jumps a year ahead. Everybody seems to have been away for a year longer, but nobody was watching in that year. It's
// as if everything before were a year older than it is.
func TestIntegrationAClockThatJumpsAYear(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.settle()
	f.exec(`DELETE FROM watched_days`)
	f.watched("hq", 365+700, 365)
	f.watched("hq", 0, 0) // the first hours after the jump
	for id, unseen := range map[string]int{"everyday-server": 0, "spare-for-600-days": 600, "phone-of-yesterday": 1, "phone-for-170-days": 170, "phone-for-200-days": 200} {
		f.device("acme", id, "retired", strings.HasPrefix(id, "phone"), time.Duration(365+unseen)*day, nil)
		f.exec(`UPDATE devices SET site_id = 'hq' WHERE device_id = $1`, id)
	}
	orders, err := Old(t.Context(), f.app, "acme", now, BatchLimit)
	if err != nil || len(orders) != 1 || orders[0].Device != "phone-for-200-days" { // it was due before the jump
		t.Errorf("due are %v (%v)", orders, err)
	}
	for _, id := range []string{"everyday-server", "spare-for-600-days", "phone-of-yesterday", "phone-for-170-days"} {
		if why := f.delete(Order{Org: "acme", Device: id, How: ByAge}); why != NotOld {
			t.Errorf("%s: %q", id, why)
		}
	}
}

func (f *fixture) oldBindings() {
	f.Helper()
	f.exec(`INSERT INTO bindings(org_id,binding_id,address_space_id,ip,device_id,generation,opened_at,closed_at,close_reason,last_observed,source_interval,relevant_until)
 SELECT org_id,'old-'||device_id,'lan','192.0.2.90',device_id,1,last_seen,last_seen,'absent',last_seen,'5 minutes',last_seen FROM devices WHERE org_id='acme'`)
}

// Time the same count used for the hourly selection, with the same
// number of covered days but many more devices than the batch limit.
func TestIntegrationWatchedSinceFiveThousand(t *testing.T) {
	f := newFixture(t)
	f.exec(`INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,site_id,first_seen,last_seen,indexed_last_seen)
 SELECT 'acme','old-'||n,1,'mac','retired',at,false,'hq',at,at,at FROM (SELECT n,now()-interval '900 days' AS at FROM generate_series(1,5000) n) x`)
	f.oldBindings()
	f.super("ANALYZE devices; ANALYZE bindings; ANALYZE watched_days; ANALYZE network_watches")
	began := time.Now()
	var n int
	if err := f.app.QueryRow(t.Context(), `SELECT count(*) FROM devices WHERE watched_since(org_id,site_id,last_seen,device_id)>=730`).Scan(&n); err != nil || n != 5000 {
		t.Fatalf("due %d: %v", n, err)
	}
	t.Logf("counting days for 5000 devices on one network took %s", time.Since(began))
}
