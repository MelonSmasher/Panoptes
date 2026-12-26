//go:build integration

package deletion

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The version before knows nothing of the notice, and asks for a deletion right away. After a way back to it, people still have
// their week: the database says so.
func TestIntegrationTheWeekHoldsForTheVersionBefore(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.settle()
	f.device("acme", "old", "retired", false, 900*day, nil)
	try := func(what string, want Refusal) {
		t.Helper()
		if why := f.delete(Order{Org: "acme", Device: "old", How: ByAge}); why != want {
			t.Errorf("%s: %q, want %q", what, why, want)
		}
	}
	f.exec(`UPDATE deletion_state SET announced_at = NULL`)
	try("nobody was told", Off)
	f.told("6 days 23 hours")
	try("before the week is over", Off)
	f.told("-1 day")
	try("told by a clock that was ahead", Off)
	f.told("7 days 1 minute")
	try("after the week", "")
}

// Somebody turns it off, or has devices go sooner, while one is being deleted. That one still goes, and the change waits for it. The next
// one doesn't go any more. It's the same for the version before, which doesn't ask for the notice itself.
func TestIntegrationTheSwitchWhileADeviceGoes(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]string{
		"off": `UPDATE deletion_settings SET by_age = false`, "off and on": `UPDATE deletion_settings SET by_age = false; UPDATE deletion_settings SET by_age = true`, "sooner": `UPDATE deletion_settings SET kept_days = 200`,
	} {
		for _, asks := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, asking %t", name, asks), func(t *testing.T) {
				t.Parallel()
				f := newFixture(t)
				f.settle()
				f.device("acme", "first", "retired", false, 900*day, nil)
				f.device("acme", "second", "retired", false, 900*day, nil)
				state, err := StateOf(t.Context(), f.app, "acme")
				if err != nil {
					t.Fatal(err)
				}
				tx, err := f.app.Begin(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(t.Context()) }()
				remove := func() {
					t.Helper()
					if why, err := Delete(t.Context(), tx, Order{Org: "acme", Device: "first", How: ByAge}); err != nil || why != "" {
						t.Fatalf("the first: %q, %v", why, err)
					}
				}
				if asks {
					if ok, err := HoldNotice(t.Context(), tx, "acme", state.Announced); err != nil || !ok {
						t.Fatal(ok, err)
					}
				} else {
					remove()
				}
				done := make(chan error, 1)
				go func() {
					_, err := f.app.Exec(t.Context(), change, pgx.QueryExecModeSimpleProtocol)
					done <- err
				}()
				for start, waits := time.Now(), false; !waits; time.Sleep(5 * time.Millisecond) {
					if err := f.owner.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY (pg_blocking_pids(pid)))`, tx.Conn().PgConn().PID()).Scan(&waits); err != nil {
						t.Fatal(err)
					}
					if time.Since(start) > 20*time.Second {
						t.Fatal("the change doesn't wait for the device")
					}
				}
				if asks {
					remove()
				}
				if err := tx.Commit(t.Context()); err != nil {
					t.Fatal(err)
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if why := f.delete(Order{Org: "acme", Device: "second", How: ByAge}); why != Off {
					t.Errorf("the second, after the change: %q", why)
				}
				if left := f.there(); left != "second" {
					t.Errorf("%q are left", left)
				}
			})
		}
	}
}

// An old device was a part of another one for years. Once somebody undoes that, it's hidden as it was before, and has all of its days. Nobody
// could see it in a forecast, so it stays for a month.
func TestIntegrationAnUndoneMergeStaysAMonth(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.boss()
	for _, id := range []string{"half", "other", "whole", "apart", "away"} {
		f.device("acme", id, "retired", false, 900*day, nil)
	}
	f.device("acme", "part", "merged", false, 900*day, "whole")
	f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'part', 'whole', now())`)
	f.exec(`INSERT INTO device_decisions (org_id, decision_id, kind, device_id, other_device_id, had, past, said, decided_by, decided_at, undone_by, undone_at) VALUES
		('acme', 'm', 'merge', 'other', 'half', '{}', '{}', '{}', 'boss', now() - interval '2 years', 'boss', now() - interval '10 days'),
		('acme', 's', 'split', 'away', 'part', '{}', NULL, NULL, 'boss', now() - interval '2 years', 'boss', now() - interval '31 days'),
		('acme', 'a', 'apart', 'apart', 'away', NULL, NULL, NULL, 'boss', now() - interval '2 years', 'boss', now() - interval '1 day')`)
	due := func() string {
		t.Helper()
		orders, err := Old(t.Context(), f.app, "acme", now, 10)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, o := range orders {
			ids = append(ids, o.Device)
		}
		slices.Sort(ids)
		return strings.Join(ids, " ")
	}
	if got := due(); got != "apart away whole" {
		t.Errorf("due are %q", got)
	}
	for _, id := range []string{"half", "other"} {
		if why := f.delete(Order{Org: "acme", Device: id, How: ByAge}); why != Kept {
			t.Errorf("%s: %q, want kept", id, why)
		}
		at, err := First(t.Context(), f.app, "acme", id, now, rules)
		if err != nil || at == nil || (at.Sub(now)-20*day).Abs() > time.Hour {
			t.Errorf("%s can go at %v (%v)", id, at, err)
		}
	}
	if err := pgx.BeginFunc(t.Context(), f.app, func(tx pgx.Tx) error {
		for ahead, want := range map[time.Duration]string{0: "3 go, 2 stay", 25 * day: "5 go, 0 stay"} {
			if got, err := many(Foresee(t.Context(), tx, "acme", now.Add(ahead), now, rules)); err != nil || got != want {
				t.Errorf("in %s: %s (%v), want %s", ahead, got, err, want)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE device_decisions SET undone_at = now() - interval '31 days' WHERE decision_id = 'm'`)
	if got := due(); got != "apart away half other whole" {
		t.Errorf("after a month, due are %q", got)
	}
}

// A device only goes if somebody would see it, were it back. The query leaves the others out, and the database refuses them.
func TestIntegrationNobodyIsLookingThereNow(t *testing.T) {
	t.Parallel()
	const today = `(now() AT TIME ZONE 'UTC')::date`
	quiet := `UPDATE eye_reception SET heard_until = now() - interval '2 hours' WHERE eye_id = 'north'`
	for what, c := range map[string]struct {
		change []string
		want   Refusal
	}{
		"all is well": {nil, ""},
		"today has only begun, and yesterday counts":     {[]string{`DELETE FROM watched_days WHERE day = ` + today}, ""},
		"its range was turned off, and another is there": {[]string{`DELETE FROM network_watches WHERE day > ` + today + ` - 2`, `INSERT INTO network_watches (org_id, site_id, day, address_space_id, network) SELECT 'acme', 'hq', ` + today + ` - n, 'lan', '198.51.100.0/24' FROM generate_series(0, 1) n`}, Unwatched},
		"its eye was revoked":                            {[]string{`DELETE FROM watched_days WHERE day > ` + today + ` - 2`, `UPDATE eye_keys SET revoked_at = now() WHERE eye_id = 'east'`}, Unwatched},
		"its eye is back since half an hour":             {[]string{`UPDATE eye_reception SET heard_since = now() - interval '30 minutes' WHERE eye_id = 'east'`}, Unwatched},
		"it was skipped since yesterday":                 {[]string{`UPDATE network_watches SET skipped = '{192.0.2.80/28}' WHERE day > ` + today + ` - 2`}, Unwatched},
		"an eye of another site is silent":               {[]string{quiet}, ""},
		"and has a range here":                           {[]string{quiet, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'annex', 'hq', 'lan', 'north', 'attached', '192.0.2.0/24', 'vlan30')`}, Unwatched},
		"and reads a switch here":                        {[]string{quiet, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ('acme', 'sw', 'sw', '192.0.2.9', 'hq', 'lan', 'north')`}, Unwatched},
		"and has read a switch here":                     {[]string{quiet, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ('acme', 'sw', 'sw', '192.0.2.9', 'hq', 'lan', 'north')`, `UPDATE infrastructure_devices SET out_of_service_at = now()`}, ""},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.settle()
			f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan'), ('acme', 'north', 'barn', 'North', 'lan')`)
			f.exec(`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at) VALUES ('acme', 'east', 'U' || repeat('A', 55), 'X' || repeat('A', 55), now()), ('acme', 'north', 'U' || repeat('B', 55), 'X' || repeat('B', 55), now())`)
			f.exec(`INSERT INTO eye_reception (org_id, eye_id, last_received, heard_since, heard_until) VALUES ('acme', 'east', now(), now() - interval '1 day', now()), ('acme', 'north', now(), now() - interval '1 day', now())`)
			f.device("acme", "old", "retired", false, 900*day, nil)
			for _, sql := range c.change {
				f.super(sql)
			}
			orders, err := Old(t.Context(), f.app, "acme", now, 10)
			if err != nil || len(orders) == 1 != (c.want == "") {
				t.Errorf("%d are looked for (%v)", len(orders), err)
			}
			if err := pgx.BeginFunc(t.Context(), f.app, func(tx pgx.Tx) error {
				o, err := Foresee(t.Context(), tx, "acme", now, now, rules)
				if err == nil && (len(o.Held) == 1) != (c.want != "") {
					t.Errorf("%q are held", o.Held)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if why := f.delete(Order{Org: "acme", Device: "old", How: ByAge}); why != c.want {
				t.Errorf("%q, want %q", why, c.want)
			}
		})
	}
}

// Nobody has seen a device for years, but a DHCP server, a sign-in or the directory still knows it. So it's somewhere that no eye looks at.
func TestIntegrationSomebodyStillKnowsIt(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.loose()
	f.settle()
	ago := func(days int) time.Time { return now.Add(-time.Duration(days) * day) }
	mac := func(n int) string { return fmt.Sprintf("00:00:5e:00:53:%02x", n) }
	lease := func(state string, days int) func(n int, id string) {
		return func(n int, _ string) {
			f.insert("dhcp_leases", map[string]any{"server_id": "one", "ip": fmt.Sprintf("192.0.2.%d", n+1), "mac": mac(n), "state": state, "confirmed_at": ago(days)})
		}
	}
	signin := func(days int) func(n int, id string) {
		return func(n int, _ string) {
			f.insert("signin_seen", map[string]any{"server_id": "one", "mac": mac(n), "kind": "computer", "first_at": ago(600), "last_at": ago(days)})
		}
	}
	computer := func(given map[string]any) func(n int, id string) {
		return func(_ int, id string) {
			f.insert("device_names", map[string]any{"device_id": id, "source": "dhcp", "name": id + ".corp.example.com", "first_seen": ago(900), "last_seen": ago(900)})
			f.insert("directory_computers", merged(map[string]any{"source_id": "ad", "object_id": id, "cn": strings.ToUpper(id), "account_name": strings.ToUpper(id) + "$", "last_logon_at": ago(5)}, given))
		}
	}
	cases := []struct {
		id   string
		tell func(n int, id string)
		want Refusal
	}{
		{"nobody", func(int, string) {}, ""},
		{"lease", lease("active", 2), Kept},
		{"reserved", lease("reserved_active", 2), Kept},
		{"unused", lease("reserved_inactive", 2), ""},
		{"old-lease", lease("active", 31), ""},
		{"signs-in", signin(29), Kept},
		{"signed-in", signin(31), ""},
		{"computer", computer(nil), Kept},
		{"long-name", computer(map[string]any{"cn": "Reception"}), Kept},
		{"idle", computer(map[string]any{"last_logon_at": ago(31)}), ""},
		{"never", computer(map[string]any{"last_logon_at": nil}), ""},
		{"removed", computer(map[string]any{"gone_at": ago(1)}), ""},
	}
	want := map[string]bool{}
	for n, c := range cases {
		f.device("acme", c.id, "retired", false, 900*day, nil)
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, mac(n), c.id)
		c.tell(n, c.id)
		want[c.id] = c.want == ""
	}
	orders, err := Old(t.Context(), f.app, "acme", now, 100)
	if err != nil {
		t.Fatal(err)
	}
	due := map[string]bool{}
	for _, o := range orders {
		due[o.Device] = true
	}
	for _, c := range cases {
		if due[c.id] != want[c.id] {
			t.Errorf("%s is looked for: %t", c.id, due[c.id])
		}
		if why := f.delete(Order{Org: "acme", Device: c.id, How: ByAge}); why != c.want {
			t.Errorf("%s: %q, want %q", c.id, why, c.want)
		}
	}
}

func merged(a, b map[string]any) map[string]any {
	maps.Copy(a, b)
	return a
}

// While there's doubt about the date, the week goes by the last date without doubt, for the notice and for those that had one of their own.
func TestIntegrationTheWeekHoldsWhileTheClockIsInDoubt(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.settle()
	f.device("acme", "old", "retired", false, 900*day, nil)
	f.device("acme", "held", "retired", false, 900*day, nil)
	f.super(`UPDATE clock_state SET trusted = (now() AT TIME ZONE 'UTC')::date - 3`)
	f.exec(`INSERT INTO deletion_held (org_id, device_id, told_at) VALUES ('acme', 'held', now() - interval '8 days')`)
	try := func(what, id string, want Refusal) {
		t.Helper()
		if why := f.delete(Order{Org: "acme", Device: id, How: ByAge}); why != want {
			t.Errorf("%s: %q, want %q", what, why, want)
		}
	}
	try("eight days after the notice, of which two are in doubt", "old", Off)
	f.told("11 days")
	try("eleven days after it", "old", "")
	try("eight days after its own notice", "held", NotTold)
	f.exec(`UPDATE deletion_held SET told_at = NULL`)
	try("without one", "held", NotTold)
	f.exec(`UPDATE deletion_held SET told_at = now() - interval '11 days'`)
	try("eleven days after its own", "held", "")
	var left int
	if err := f.app.QueryRow(t.Context(), `SELECT count(*) FROM deletion_held`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d are still noted after they went (%v)", left, err)
	}
}

// The days of many devices are counted together, and those of one when it's deleted. Both say the same, whatever was watched.
func TestIntegrationDaysCountedTogether(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.exec(`DELETE FROM network_watches`)
	f.exec(`DELETE FROM watched_days`)
	f.exec(`SELECT setseed(0.4)`)
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) SELECT 'acme', 'sw' || n, 'sw' || n, '192.0.2.200'::inet + n, 'hq', 'lan' FROM generate_series(1, 3) n`)
	// Some days have too few hours, some aren't there, and one is still to come.
	f.exec(`INSERT INTO watched_days (org_id, site_id, day, hours) SELECT 'acme', s, (now() AT TIME ZONE 'UTC')::date - n, CASE WHEN random() < 0.2 THEN 31 ELSE 63 END FROM unnest('{hq,barn}'::text[]) s, generate_series(-1, 200) n WHERE random() < 0.9`)
	// Networks that hold each other, in two address spaces, with addresses that were skipped on some days.
	f.exec(`INSERT INTO network_watches (org_id, site_id, day, address_space_id, network, skipped) SELECT w.org_id, w.site_id, w.day, a, n::cidr, CASE WHEN random() < 0.3 THEN '{192.0.2.0/27,192.0.2.96/30}'::cidr[] ELSE '{}' END
		FROM watched_days w, unnest('{lan,lab}'::text[]) a, unnest('{192.0.2.0/24,192.0.2.0/25,192.0.2.64/26}'::text[]) n WHERE random() < 0.4`)
	f.exec(`INSERT INTO network_watches (org_id, site_id, day, address_space_id, switch_id) SELECT w.org_id, w.site_id, w.day, 'lan', 'sw' || k FROM watched_days w, generate_series(1, 3) k WHERE w.site_id = 'hq' AND random() < 0.4`)
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || n, 1, 'mac', 'retired', at, false, (ARRAY['hq', 'hq', 'hq', 'barn', NULL])[1 + n % 5], at, at, at FROM (SELECT n, now() - random() * interval '220 days' AS at FROM generate_series(0, 299) n) x`)
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, closed_at, close_reason, last_observed, source_interval, relevant_until)
		SELECT org_id, 'b' || k || device_id, CASE WHEN random() < 0.3 THEN 'lab' ELSE 'lan' END, '192.0.2.0'::inet + (random() * 180)::integer, device_id, 1, last_seen, last_seen, 'absent', last_seen, '5 minutes', last_seen
		FROM devices, generate_series(1, 2) k WHERE substr(device_id, 2)::integer % 4 <> 0`)
	// Some share their MAC address, so nobody knows whose port it was.
	f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) SELECT 'acme', ('00:00:5e:00:' || lpad(to_hex(n / 256), 2, '0') || ':' || lpad(to_hex(n % 256), 2, '0'))::macaddr, '', 'd' || n FROM generate_series(0, 299) n`)
	f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) SELECT 'acme', mac, 'lab', 'd299' FROM device_macs WHERE substr(device_id, 2)::integer % 7 = 0 AND device_id <> 'd299'`)
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) SELECT m.org_id, m.mac, 1, 'sw' || (1 + substr(m.device_id, 2)::integer % 3), 'd299', 'Gi1/0/1', d.last_seen - interval '2 hours', d.last_seen + CASE WHEN random() < 0.8 THEN interval '1 hour' ELSE interval '-1 hour' END, true
		FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.address_space_id = '' AND random() < 0.6`)
	rows, _ := f.app.Query(t.Context(), counted+`SELECT d.device_id, watched.days, watched_since(d.org_id, d.site_id, d.last_seen, d.device_id), watched.lately, watched_lately(d.org_id, d.site_id, d.last_seen, d.device_id) FROM devices d`+watched+` WHERE d.org_id = $1`, "acme")
	var id string
	var together, alone *int
	var latelyTogether, latelyAlone bool
	n, unknown, lately, different := 0, 0, 0, map[int]bool{}
	if _, err := pgx.ForEachRow(rows, []any{&id, &together, &alone, &latelyTogether, &latelyAlone}, func() error {
		n++
		if latelyAlone {
			lately++
		}
		if latelyTogether != latelyAlone {
			t.Errorf("somebody is looking at %s now: %t together with others, and %t alone", id, latelyTogether, latelyAlone)
		}
		switch {
		case (together == nil) != (alone == nil) || together != nil && *together != *alone:
			t.Errorf("%s has %v days together with others, and %v alone", id, said(together), said(alone))
		case alone == nil:
			unknown++
		default:
			different[*alone] = true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n != 300 || unknown == 0 || len(different) < 50 || lately == 0 || lately == n {
		t.Errorf("%d devices, of which nobody knows the network of %d, with %d different numbers of days, and somebody is looking at %d: that says little", n, unknown, len(different), lately)
	}
}

func said(days *int) string {
	if days == nil {
		return "unknown"
	}
	return fmt.Sprint(*days)
}
