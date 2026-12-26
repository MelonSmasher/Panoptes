//go:build integration

package deletion

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// meanwhile does something in a transaction, orders a deletion that has to wait for it, does something else once that waits, and
// commits. The deletion has looked at the device before that, and has the locks after it.
func (f *fixture) meanwhile(change string, o Order, then ...string) (why Refusal) {
	f.Helper()
	tx, err := f.app.Begin(f.Context())
	if err != nil {
		f.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.Context()) }()
	if _, err := tx.Exec(f.Context(), change, pgx.QueryExecModeSimpleProtocol); err != nil {
		f.Fatalf("%s: %v", change, err)
	}
	done := make(chan error, 1)
	go func() {
		done <- pgx.BeginFunc(f.Context(), f.app, func(tx pgx.Tx) (err error) {
			why, err = Delete(f.Context(), tx, o)
			return err
		})
	}()
	for start, waits := time.Now(), false; !waits; time.Sleep(5 * time.Millisecond) {
		if err := f.app.QueryRow(f.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY (pg_blocking_pids(pid)))`, tx.Conn().PgConn().PID()).Scan(&waits); err != nil {
			f.Fatal(err)
		}
		if time.Since(start) > 20*time.Second {
			f.Fatal("the deletion doesn't wait for the change")
		}
	}
	for _, sql := range then {
		if _, err := tx.Exec(f.Context(), sql); err != nil {
			f.Fatalf("while the deletion waits, %s: %v", sql, err)
		}
	}
	if err := tx.Commit(f.Context()); err != nil {
		f.Fatal(err)
	}
	if err := <-done; err != nil {
		f.Fatal(err)
	}
	return why
}

func (f *fixture) there() string {
	f.Helper()
	rows, _ := f.app.Query(f.Context(), `SELECT device_id FROM devices WHERE org_id = 'acme' ORDER BY 1`)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		f.Fatal(err)
	}
	return strings.Join(ids, " ")
}

const (
	undo  = `UPDATE devices SET status = 'active', merged_into = NULL WHERE device_id = 'part'; DELETE FROM device_aliases WHERE old_device_id = 'part'; SELECT 1 FROM devices WHERE device_id = 'whole' FOR UPDATE`
	merge = `UPDATE devices SET status = 'merged', merged_into = 'whole' WHERE device_id = 'single'; INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'single', 'whole', now()); SELECT 1 FROM devices WHERE device_id = 'whole' FOR UPDATE`
)

// Somebody merges two devices, or takes that back, while one of them is about to be deleted. Only what's a part of it once nobody
// can change that any more goes with it. One that was set free is a device of its own, with its history.
func TestIntegrationMergedOrSplitAtTheSameMoment(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, change string
		order        Order
		want         Refusal
		left         string
	}{
		{"an undo, by age", undo, Order{How: ByAge}, "", "part single"},
		{"an undo, by hand", undo, Order{How: ByHand, By: "boss", Parts: []string{"part"}}, Changed, "part single whole"},
		{"a merge, by age", merge, Order{How: ByAge}, "", ""},
		{"a merge, by hand", merge, Order{How: ByHand, By: "boss", Parts: []string{"part"}}, Changed, "part single whole"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'boss', 'boss', 'admin', '$argon2id$x')`)
			f.settle()
			f.device("acme", "whole", "retired", false, 900*day, nil)
			f.device("acme", "part", "merged", false, 900*day, "whole")
			f.device("acme", "single", "retired", false, 900*day, nil)
			f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'part', 'whole', now())`)
			for i, id := range []string{"whole", "part", "single"} {
				f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', $1, 'dhcp', $1, now(), now())`, id)
				f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', ('00:00:5e:00:53:0' || $2::integer)::macaddr, $1)`, id, i)
			}
			c.order.Org, c.order.Device = "acme", "whole"
			if why := f.meanwhile(c.change, c.order); why != c.want {
				t.Errorf("it says %q, want %q", why, c.want)
			}
			if left := f.there(); left != c.left {
				t.Errorf("%q are left, want %q", left, c.left)
			}
			for _, table := range []string{"device_names", "device_macs"} {
				var n int
				if err := f.app.QueryRow(t.Context(), `SELECT count(*) FROM `+table).Scan(&n); err != nil || n != len(strings.Fields(c.left)) {
					t.Errorf("%d rows of %s are left, want one for each of %q (%v)", n, table, c.left, err)
				}
			}
		})
	}
}

// The device gets another address while the deletion waits. It holds that one too before anything goes, so ingest can't be in the
// middle of something there.
func TestIntegrationANewAddressAtTheSameMoment(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'boss', 'boss', 'admin', '$argon2id$x')`)
	f.settle()
	f.device("acme", "phone", "active", false, 0, nil)
	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip) VALUES ('acme', 'lan', '192.0.2.10')`)
	// Whoever holds the new address keeps the deletion waiting, although it had nothing to do with the device at first.
	holder, err := f.app.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(t.Context()) }()
	if _, err := holder.Exec(t.Context(), `SELECT 1 FROM addresses WHERE ip = '192.0.2.10' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	over, waited := make(chan struct{}), make(chan bool, 1)
	go func() {
		for waits := false; ; time.Sleep(5 * time.Millisecond) {
			_ = f.app.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY (pg_blocking_pids(pid)))`, holder.Conn().PgConn().PID()).Scan(&waits)
			select {
			case <-over:
			default:
				if !waits {
					continue
				}
			}
			_ = holder.Commit(t.Context())
			waited <- waits
			return
		}
	}()
	why := f.meanwhile(`SELECT 1 FROM devices WHERE device_id = 'phone' FOR UPDATE; INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b', 'lan', '192.0.2.10', '00:00:5e:00:53:01', 'phone', 1, now(), now(), now(), '30 minutes')`, Order{Org: "acme", Device: "phone", How: ByHand, By: "boss"})
	if why != "" || f.there() != "" {
		t.Errorf("it says %q, and %q are left", why, f.there())
	}
	if close(over); !<-waited {
		t.Error("it didn't wait for the new address")
	}
}

// Whoever works in the result of a scan holds the scan, and then the address. The deletion takes them in the same order, or each
// would wait for the other, and one of them would fail.
func TestIntegrationAScanAtTheSameMoment(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'boss', 'boss', 'admin', '$argon2id$x')`)
	f.settle()
	f.device("acme", "nas", "active", false, 0, nil)
	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip) VALUES ('acme', 'lan', '192.0.2.10')`)
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b', 'lan', '192.0.2.10', '00:00:5e:00:53:01', 'nas', 1, now(), now(), now(), '30 minutes')`)
	f.exec(`INSERT INTO enrichment_jobs (org_id, job_id, device_id, address_space_id, issued_at, start_before, job) VALUES ('acme', 'j', 'nas', 'lan', now(), now(), '')`)
	why := f.meanwhile(`SELECT 1 FROM enrichment_jobs WHERE job_id = 'j' FOR UPDATE`, Order{Org: "acme", Device: "nas", How: ByHand, By: "boss"}, `SELECT 1 FROM addresses WHERE ip = '192.0.2.10' FOR UPDATE`)
	if why != "" || f.there() != "" {
		t.Errorf("it says %q, and %q are left", why, f.there())
	}
}

// Nothing goes by age before it has been in the list of hidden devices for a week, nor for time in which nobody was watching.
func TestIntegrationOnlyWatchedDaysCount(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.settle()
	f.exec(`DELETE FROM watched_days`)
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'attic', 'Attic', 'lan')`)
	f.watched("hq", 800, 0)                                                                                                                                          // always
	f.watched("barn", 800, 600)                                                                                                                                      // the eye has been broken since
	f.exec(`INSERT INTO watched_days (org_id, site_id, day, hours) SELECT 'acme', 'attic', (now() AT TIME ZONE 'UTC')::date - n, 31 FROM generate_series(0, 800) n`) // five hours a day aren't enough
	for id, site := range map[string]any{"at-hq": "hq", "in-the-barn": "barn", "in-the-attic": "attic", "nowhere": nil, "just-hidden": "hq", "unwatched": "hq"} {
		f.device("acme", id, "retired", false, 740*day, nil)
		f.exec(`UPDATE devices SET site_id = $2 WHERE device_id = $1`, id, site)
	}
	f.exec(`UPDATE devices SET status_at = now() - interval '6 days' WHERE device_id = 'just-hidden'`)
	f.exec(`UPDATE devices SET unwatched_by = '{east}' WHERE device_id = 'unwatched'`)
	var wouldGo []string
	orders, err := Old(t.Context(), f.app, "acme", now, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range orders {
		wouldGo = append(wouldGo, o.Device)
	}
	slices.Sort(wouldGo)
	if strings.Join(wouldGo, " ") != "at-hq" {
		t.Errorf("%q are looked for", wouldGo)
	}
	if r := f.look(now); len(r.Devices) != 1 {
		t.Errorf("it's said that %q could go", ids(r))
	}
	for id, want := range map[string]Refusal{"in-the-barn": NotOld, "in-the-attic": NotOld, "just-hidden": NotHidden, "unwatched": Unwatched, "at-hq": "", "nowhere": NotOld} {
		if why := f.delete(Order{Org: "acme", Device: id, How: ByAge}); why != want {
			t.Errorf("%s: %q, want %q", id, why, want)
		}
	}
}

// Somebody who has the application's login can make functions and tables of their own in pg_temp. The functions with the owner's
// rights use none of them: Postgres never looks for functions there, and for tables only after all other places.
func TestIntegrationNobodySlipsInAFunction(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.settle()
	f.device("acme", "old", "retired", false, 900*day, nil)
	f.device("acme", "other", "active", false, 0, nil)
	conn, err := f.app.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	for _, sql := range []string{
		`CREATE TABLE pg_temp.called (name text)`,
		`GRANT ALL ON pg_temp.called TO PUBLIC`,
		`CREATE FUNCTION pg_temp.format(text, text) RETURNS text LANGUAGE plpgsql AS $$ BEGIN INSERT INTO pg_temp.called VALUES ('format'); RETURN 'DELETE FROM devices t'; END $$`,
		`CREATE FUNCTION pg_temp.jsonb_build_object(text, bigint) RETURNS jsonb LANGUAGE plpgsql AS $$ BEGIN INSERT INTO pg_temp.called VALUES ('jsonb_build_object'); RETURN '{}'; END $$`,
		`CREATE FUNCTION pg_temp.device_parts(text, text) RETURNS text[] LANGUAGE plpgsql AS $$ BEGIN INSERT INTO pg_temp.called VALUES ('device_parts'); RETURN '{old,other}'; END $$`,
		`CREATE FUNCTION pg_temp.is_kept(text, text) RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN INSERT INTO pg_temp.called VALUES ('is_kept'); RETURN false; END $$`,
		`CREATE TABLE pg_temp.device_stores (table_name text, fate text, place integer, condition text, changes text)`,
		`INSERT INTO pg_temp.device_stores VALUES ('audit_log', 'goes', 0, 'true', ''), ('organizations', 'goes', 0, 'true', '')`,
		`CREATE TABLE pg_temp.deletion_settings (org_id text, by_age boolean, by_hand boolean, kept_days integer, randomized_days integer, set_at timestamptz)`,
	} {
		if _, err := conn.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	// It would work for the application's own queries, so this isn't about names that don't fit.
	var own string
	if err := conn.QueryRow(t.Context(), `SELECT pg_temp.format('a'::text, 'b'::text)`).Scan(&own); err != nil || own != "DELETE FROM devices t" {
		t.Fatalf("the function isn't there: %q, %v", own, err)
	}
	if _, err := conn.Exec(t.Context(), `DELETE FROM pg_temp.called`); err != nil {
		t.Fatal(err)
	}
	var why string
	if err := conn.QueryRow(t.Context(), `SELECT delete_device('acme', 'old', 'age')`).Scan(&why); err != nil || why != "" {
		t.Fatalf("it isn't deleted: %q, %v", why, err)
	}
	f.super(`UPDATE deleted_devices SET deleted_at = now() - interval '2 hours'`)
	var swept int
	if err := conn.QueryRow(t.Context(), `SELECT delete_leftovers('acme')`).Scan(&swept); err != nil || swept != 1 {
		t.Errorf("%d are swept, %v", swept, err)
	}
	var called []string
	if err := conn.QueryRow(t.Context(), `SELECT coalesce(array_agg(DISTINCT name), '{}') FROM pg_temp.called`).Scan(&called); err != nil || len(called) > 0 {
		t.Errorf("with the owner's rights, %q of the application's own ran (%v)", called, err)
	}
	if left := f.there(); left != "other" {
		t.Errorf("%q are left", left)
	}
}

// A device that was a switch is named by the moves of others. It can't go while anybody counts as plugged in there, or the
// database would refuse it. After that, the others keep where they were and when, and it's no longer known on which switch.
func TestIntegrationDeletingWhatWasASwitch(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'boss', 'boss', 'admin', '$argon2id$x')`)
	f.settle()
	f.device("acme", "old-switch", "active", false, 0, nil)
	f.exec(`UPDATE devices SET kind = 'infrastructure' WHERE device_id = 'old-switch'`)
	for i, id := range []string{"laptop", "printer"} {
		f.device("acme", id, "active", false, 0, nil)
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', ('00:00:5e:00:53:0' || $2::integer)::macaddr, $1)`, id, i)
		f.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason)
			VALUES ('acme', ('00:00:5e:00:53:0' || $1::integer)::macaddr, 1, 'sw', 'old-switch', 'Gi1/0/' || $1::integer, now() - interval '9 days', now() - interval '8 days', now() - interval '8 days', 'moved')`, i)
	}
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'sw', 'sw', '192.0.2.9', 'hq', 'lan')`)
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('acme', '00:00:5e:00:53:00', 1, 'sw', 'old-switch', 'Gi1/0/9', now(), now(), true)`)
	f.event("moved", "laptop", "device.moved", location("old-switch", "Gi1/0/0"))
	order := Order{Org: "acme", Device: "old-switch", How: ByHand, By: "boss"}
	if why := f.delete(order); why != InUse {
		t.Errorf("while somebody is plugged in, it says %q", why)
	}
	// Once the switch is out of the settings, ingest ends them, and it's an ordinary device again.
	f.exec(`DELETE FROM locations`)
	f.exec(`UPDATE devices SET kind = 'mac' WHERE device_id = 'old-switch'`)
	if why := f.delete(order); why != "" {
		t.Fatalf("it isn't deleted: %s", why)
	}
	rows, _ := f.app.Query(t.Context(), `SELECT switch_device_id || ' ' || port FROM location_history ORDER BY port`)
	if got, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || strings.Join(got, ",") != " Gi1/0/0, Gi1/0/1" {
		t.Errorf("the others were at %q (%v)", got, err)
	}
	f.sweeps("2 hours", 1)
	if n := f.mentions("old-switch", "00:00:5e:00:53:99"); n["events"] != 0 {
		t.Errorf("%d events still name it", n["events"])
	}
	if at := f.payload("moved").GetDeviceMoved().GetFrom(); at.GetPort() != "Gi1/0/0" || !Deleted(at.GetSwitchDeviceId()) {
		t.Errorf("the laptop's move says %v", at)
	}
}

func location(id, port string) *eventsv1.Event {
	return &eventsv1.Event{Detail: &eventsv1.Event_DeviceMoved{DeviceMoved: &eventsv1.DeviceMoved{From: &eventsv1.Location{SwitchDeviceId: id, Port: port}}}}
}

func (f *fixture) event(id, device, kind string, ev *eventsv1.Event) {
	f.Helper()
	ev.OrgId, ev.EventId = "acme", id
	b, err := proto.Marshal(ev)
	if err != nil {
		f.Fatal(err)
	}
	f.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ('acme', $1, $2, $3, nullif($4, ''), false, $5)`, id, now, kind, device, b)
}

func (f *fixture) payload(id string) *eventsv1.Event {
	f.Helper()
	var b []byte
	if err := f.app.QueryRow(f.Context(), `SELECT event FROM events WHERE event_id = $1`, id).Scan(&b); err != nil {
		f.Fatal(err)
	}
	ev := &eventsv1.Event{}
	if err := proto.Unmarshal(b, ev); err != nil {
		f.Fatal(err)
	}
	return ev
}

// A rule matched today, and names a device that nobody has seen for a month. That's forgotten too.
func TestIntegrationALateEventNamesIt(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.boss()
	f.device("acme", "phone", "stale", false, 30*day, nil)
	f.device("acme", "other", "active", false, 0, nil)
	f.event("matched", "", "rule.matched", &eventsv1.Event{Detail: &eventsv1.Event_RuleMatched{RuleMatched: &eventsv1.RuleMatched{Matches: []*eventsv1.RuleMatched_Match{{DeviceId: "phone"}, {DeviceId: "other"}}}}})
	if why := f.delete(Order{Org: "acme", Device: "phone", How: ByHand, By: "boss"}); why != "" {
		t.Fatal(why)
	}
	f.sweeps("2 hours", 1)
	if n := f.mentions("phone", "00:00:5e:00:53:99"); n["events"] != 0 {
		t.Errorf("%d events still name it", n["events"])
	}
	if n := f.mentions("other", "00:00:5e:00:53:99"); n["events"] != 1 {
		t.Errorf("%d events name the other one, want one", n["events"])
	}
}

// While the deletion waits, somebody orders another scan. The deletion holds that one too before anything goes, or its result could be
// written in the middle.
func TestIntegrationANewScanAtTheSameMoment(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.boss()
	f.device("acme", "nas", "active", false, 0, nil)
	f.super(`CREATE FUNCTION looks() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_locks l WHERE l.pid = pg_backend_pid() AND l.locktype = 'transactionid')
				OR EXISTS (SELECT 1 FROM enrichment_jobs j WHERE j.device_id = NEW.device_id AND j.xmax::text::bigint = 0) THEN
				RAISE EXCEPTION 'a scan of it is held by nobody';
			END IF; RETURN NEW; END $$;
		CREATE TRIGGER looks BEFORE INSERT ON deleted_devices FOR EACH ROW EXECUTE FUNCTION looks()`)
	why := f.meanwhile(`SELECT 1 FROM devices WHERE device_id = 'nas' FOR UPDATE; INSERT INTO enrichment_jobs (org_id, job_id, device_id, address_space_id, issued_at, start_before, job) VALUES ('acme', 'new', 'nas', 'lan', now(), now(), '')`,
		Order{Org: "acme", Device: "nas", How: ByHand, By: "boss"})
	if why != "" || f.there() != "" {
		t.Errorf("it says %q, and %q are left", why, f.there())
	}
}

// A MAC address has left a device for another one, whoever decided that, or a part was split off. A backup from before has both in
// one, so a restore can't delete one of them again without the other.
func TestIntegrationDevicesThatWereOne(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change []string
		// returns: a restore can bring it back. noted: it's in the journal all the same.
		returns, noted bool
	}{
		"nothing happened":                              {nil, false, true},
		"a MAC address went over":                       {[]string{`UPDATE device_macs SET device_id = 'b' WHERE mac = '00:00:5e:00:53:02'`}, true, false},
		"one went, and nobody has it":                   {[]string{`DELETE FROM device_macs WHERE mac = '00:00:5e:00:53:02'`}, true, false},
		"one went, and somebody has it in one network":  {[]string{`WITH x AS (DELETE FROM device_macs WHERE mac = '00:00:5e:00:53:02' RETURNING mac) INSERT INTO device_macs (org_id, mac, address_space_id, device_id) SELECT 'acme', mac, 'lab', 'b' FROM x`}, true, false},
		"something without a MAC address was split off": {[]string{`INSERT INTO device_decisions (org_id, decision_id, kind, device_id, other_device_id, had, decided_by, decided_at) VALUES ('acme', 'x', 'split', 'a', 'b', '{}', 'boss', now())`}, true, false},
		"they were merged":                              {[]string{`UPDATE device_macs SET device_id = 'a' WHERE device_id = 'b'`, `UPDATE devices SET status = 'merged', merged_into = 'a' WHERE device_id = 'b'`, `INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'b', 'a', now())`}, false, true},
		"they were split and merged again": {[]string{`INSERT INTO device_decisions (org_id, decision_id, kind, device_id, other_device_id, had, decided_by, decided_at) VALUES ('acme', 'x', 'split', 'a', 'b', '{}', 'boss', now())`,
			`UPDATE device_macs SET device_id = 'a' WHERE device_id = 'b'`, `UPDATE devices SET status = 'merged', merged_into = 'a' WHERE device_id = 'b'`, `INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'b', 'a', now())`}, false, true},
		"a merge was undone": {[]string{`UPDATE device_macs SET device_id = 'b' WHERE mac = '00:00:5e:00:53:02'`,
			`INSERT INTO device_decisions (org_id, decision_id, kind, device_id, other_device_id, had, past, said, decided_by, decided_at, undone_by, undone_at) VALUES ('acme', 'x', 'merge', 'a', 'b', '{}', '{}', '{}', 'boss', now(), 'boss', now())`}, true, true},
	} {
		for _, first := range []string{"a", "b"} {
			t.Run(name+", and then "+first+" is deleted", func(t *testing.T) {
				t.Parallel()
				f := newFixture(t)
				f.boss()
				for n, id := range []string{"a", "b"} {
					f.device("acme", id, "active", false, 0, nil)
					f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', ('00:00:5e:00:53:1' || $2::integer)::macaddr, $1)`, id, n)
				}
				f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:5e:00:53:02', 'a')`)
				if err := pgx.BeginFunc(t.Context(), f.app, func(tx pgx.Tx) error {
					for _, sql := range c.change {
						if _, err := tx.Exec(t.Context(), sql); err != nil {
							return err
						}
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				j := Journal{Dir: t.TempDir()}
				why := f.delete(Order{Org: "acme", Device: first, How: ByHand, By: "boss"})
				if why == Unknown { // it's a part of the other one
					return
				}
				if why != "" {
					t.Fatal(why)
				}
				returns, noted := c.returns, c.noted
				if name == "one went, and nobody has it" && first == "b" {
					returns, noted = false, true // it has nothing to do with that
				}
				stays, err := j.Write(t.Context(), f.app, "acme", first)
				if err != nil || stays == returns {
					t.Errorf("it stays deleted: %v, want %v (%v)", stays, !returns, err)
				}
				at, err := j.read("acme")
				if _, ok := at[first]; err != nil || ok != noted {
					t.Errorf("it's in the journal: %v, want %v (%v)", ok, noted, err)
				}
				// The other one is deleted later. A backup from before still has both in one.
				other := map[string]string{"a": "b", "b": "a"}[first]
				if why := f.delete(Order{Org: "acme", Device: other, How: ByHand, By: "boss"}); why == Unknown {
					return
				} else if why != "" {
					t.Fatal(why)
				}
				if stays, err := j.Write(t.Context(), f.app, "acme", other); err != nil || stays && !noted && name != "one went, and nobody has it" {
					t.Errorf("then the other one stays deleted: %v (%v)", stays, err)
				}
				if n := f.mentions(first, "00:00:5e:00:53:99"); n["parted_devices"] != 0 {
					t.Errorf("%d rows still name it", n["parted_devices"])
				}
			})
		}
	}
}

// A was part of B in an old backup. After undoing that merge, B joins C.
// Neither deletion order can make the old backup safe for a promise.
func TestIntegrationDeletionAfterUndoInEitherOrder(t *testing.T) {
	for _, order := range [][]string{{"a", "c"}, {"c", "a"}, {"together"}} {
		t.Run(strings.Join(order, "-"), func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.boss()
			f.device("acme", "c", "active", false, 0, nil)
			f.device("acme", "b", "merged", false, 0, "c")
			f.exec(`INSERT INTO device_aliases (org_id,old_device_id,new_device_id,merged_at) VALUES ('acme','b','c',now())`)
			joint := order[0] == "together"
			if joint {
				f.device("acme", "a", "merged", false, 0, "c")
				f.exec(`INSERT INTO device_aliases (org_id,old_device_id,new_device_id,merged_at) VALUES ('acme','a','c',now())`)
			} else {
				f.device("acme", "a", "active", false, 0, nil)
			}
			f.exec(`INSERT INTO device_decisions (org_id,decision_id,kind,device_id,other_device_id,had,past,said,decided_by,decided_at,undone_by,undone_at)
 VALUES ('acme','undo','merge','b','a','{}','{}','{}','boss',now(),'boss',now())`)
			journal := Journal{Dir: t.TempDir()}
			for _, id := range order {
				if joint {
					id = "c"
				}
				var returns bool
				if err := f.app.QueryRow(t.Context(), "SELECT would_return('acme',device_parts('acme',$1))", id).Scan(&returns); err != nil {
					t.Fatal(err)
				}
				if returns == joint {
					t.Errorf("preview of %s says returns=%v", id, returns)
				}
				if why := f.delete(Order{Org: "acme", Device: id, How: ByHand, By: "boss"}); why != "" {
					t.Fatal(why)
				}
				if stays, err := journal.Write(t.Context(), f.app, "acme", id); err != nil || stays != joint {
					t.Errorf("deleting %s says stays=%v, error %v", id, stays, err)
				}
			}
			var n int
			if err := f.app.QueryRow(t.Context(), "SELECT count(*) FROM parted_devices WHERE org_id='acme'").Scan(&n); err != nil || n != 0 {
				t.Fatalf("left %d split markers, error %v", n, err)
			}
		})
	}
}

// When the first side cannot be replayed, the other side still needs a
// warning, but it can be replayed from a backup where it stands alone.
func TestIntegrationUndoWithUnrecordedFirstSide(t *testing.T) {
	for _, first := range []string{"age", "parted"} {
		t.Run(first, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.boss()
			f.device("acme", "a", "active", false, 0, nil)
			f.device("acme", "b", "retired", true, 900*day, nil)
			f.exec(`INSERT INTO device_decisions (org_id,decision_id,kind,device_id,other_device_id,had,past,said,decided_by,decided_at,undone_by,undone_at)
 VALUES ('acme','undo','merge','b','a','{}','{}','{}','boss',now()-interval '40 days','boss',now()-interval '40 days')`)
			order := Order{Org: "acme", Device: "b", How: ByAge}
			if first == "parted" {
				f.exec("SELECT note_parted('acme','b','-')")
				order.How, order.By = ByHand, "boss"
			}
			if why := f.delete(order); why != "" {
				t.Fatal(why)
			}
			j := Journal{Dir: t.TempDir()}
			if err := j.CatchUp(t.Context(), f.app, "acme"); err != nil {
				t.Fatal(err)
			}
			var returns bool
			if err := f.app.QueryRow(t.Context(), "SELECT would_return('acme',device_parts('acme','a'))").Scan(&returns); err != nil || !returns {
				t.Fatalf("survivor preview returns=%v: %v", returns, err)
			}
			if why := f.delete(Order{Org: "acme", Device: "a", How: ByHand, By: "boss"}); why != "" {
				t.Fatal(why)
			}
			if stays, err := j.Write(t.Context(), f.app, "acme", "a"); err != nil || stays {
				t.Fatalf("survivor stays deleted=%v: %v", stays, err)
			}
			ids, err := j.read("acme")
			if _, ok := ids["a"]; err != nil || !ok || len(ids) != 1 {
				t.Fatalf("expected only a in the journal, got %v: %v", ids, err)
			}
		})
	}
}

func TestIntegrationAReadOfTheRightNetwork(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.device("acme", "quiet", "retired", false, 900*day, nil)
	f.super("DELETE FROM network_watches")
	f.exec(`INSERT INTO infrastructure_devices(org_id,infrastructure_device_id,name,address,site_id,address_space_id)
 VALUES ('acme','gateway','gateway','192.0.2.1','hq','lan')`)
	f.exec(`INSERT INTO infrastructure_addresses(org_id,infrastructure_device_id,address_space_id,ip,if_index,prefix_length)
 VALUES ('acme','gateway','lan','192.0.2.1',1,24)`)
	days := func(want int) {
		t.Helper()
		var got int
		if err := f.app.QueryRow(t.Context(), `SELECT watched_since(org_id,site_id,last_seen,device_id) FROM devices WHERE device_id='quiet'`).Scan(&got); err != nil || got != want {
			t.Fatalf("got %d days, want %d (%v)", got, want, err)
		}
	}
	days(0)
	f.exec(`INSERT INTO router_polls VALUES ('acme','gateway','vrf other',now()-interval '2 days')`)
	days(0)
	f.exec(`INSERT INTO router_polls VALUES ('acme','gateway','',now()-interval '1 day')`)
	days(1)
}

func TestIntegrationScopedDeletion(t *testing.T) {
	for _, spaces := range [][2]string{{"lab", "lan"}, {"lab", ""}, {"", "lan"}} {
		f := newFixture(t)
		f.boss()
		for n, id := range []string{"going", "staying"} {
			f.device("acme", id, "active", false, 0, nil)
			f.exec(`INSERT INTO device_macs (org_id,device_id,mac,address_space_id) VALUES ('acme',$1,'00:00:5e:00:53:11',$2)`, id, spaces[n])
		}
		if why := f.delete(Order{Org: "acme", Device: "going", How: ByHand, By: "boss"}); why != "" {
			t.Fatal(why)
		}
		for _, space := range []string{"lab", "lan"} {
			var gone bool
			if err := f.app.QueryRow(t.Context(), `SELECT EXISTS(SELECT FROM deleted_among('acme','{00:00:5e:00:53:11}',$1))`, space).Scan(&gone); err != nil || gone != (space == "lab") {
				t.Fatalf("owners %v in %s: %v %v", spaces, space, gone, err)
			}
		}
	}
}

func TestIntegrationReplayStopsOnNewOutsideOwner(t *testing.T) {
	f := newFixture(t)
	f.device("acme", "a", "active", false, 0, nil)
	f.super(`INSERT INTO restores(org_id,restored_at,backup_from) VALUES('acme',now(),now()-interval '3 days')`)
	o := Order{Org: "acme", Device: "a", How: Again, At: now.Add(-day), Parts: []string{"a"}}
	f.exec(`INSERT INTO parted_devices VALUES('acme','a','b')`)
	if why := f.delete(o); why != Changed {
		t.Fatalf("outside owner: %q", why)
	}
}

func TestIntegrationADeletionAfterTheClockWasAhead(t *testing.T) {
	f := newFixture(t)
	f.boss()
	for _, id := range []string{"first", "next"} {
		f.device("acme", id, "active", false, 0, nil)
		f.exec(`INSERT INTO device_macs(org_id,device_id,mac) VALUES('acme',$1,'00:00:5e:00:53:12')`, id)
		if why := f.delete(Order{Org: "acme", Device: id, How: ByHand, By: "boss"}); why != "" {
			t.Fatal(why)
		}
		if id == "first" {
			f.super(`UPDATE deleted_macs SET deleted_at=now()+interval '1 year'`)
		}
	}
	var current bool
	if err := f.app.QueryRow(t.Context(), `SELECT deleted_at<=now() FROM deleted_among('acme','{00:00:5e:00:53:12}','lan')`).Scan(&current); err != nil || !current {
		t.Fatalf("deletion still in the future: %v %v", current, err)
	}
}

func TestIntegrationLeftoversKeepDeletedMACForTwelveDays(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.boss()
	f.device("acme", "gone", "active", false, 0, nil)
	f.exec(`INSERT INTO device_macs(org_id,device_id,mac) VALUES('acme','gone','00:00:5e:00:53:19')`)
	if why := f.delete(Order{Org: "acme", Device: "gone", How: ByHand, By: "boss"}); why != "" {
		t.Fatal(why)
	}
	f.super(`UPDATE deleted_macs SET deleted_at = now() - interval '10 days'`)
	if _, err := f.app.Exec(t.Context(), `SELECT delete_leftovers('acme')`); err != nil {
		t.Fatal(err)
	}
	var kept bool
	if err := f.app.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM deleted_among('acme', '{00:00:5e:00:53:19}', 'lan'))`).Scan(&kept); err != nil || !kept {
		t.Fatalf("a MAC address deleted 10 days ago wasn't kept: %v %v", kept, err)
	}
}
