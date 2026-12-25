//go:build integration

package inventory

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// SQLSTATE codes the schema's constraints fail with.
const (
	foreignKey = "23503"
	unique     = "23505"
	check      = "23514"
	denied     = "42501"
)

// seed adds an organization "acme" with the address spaces "lan" and "lab", the sites "hq"
// and "branch", and the eyes "east" and "west". Another organization, "other", has "o-lan"
// and "o-hq".
func seed(t testing.TB, app *pgxpool.Pool) {
	t.Helper()
	must(t, app, `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme'), ('other', 'Other')`)
	must(t, app, `INSERT INTO address_spaces (org_id, address_space_id, name) VALUES
		('acme', 'lan', 'LAN'), ('acme', 'lab', 'Lab'), ('other', 'o-lan', 'LAN')`)
	must(t, app, `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES
		('acme', 'hq', 'HQ', 'lan'), ('acme', 'branch', 'Branch', 'lan'), ('other', 'o-hq', 'HQ', 'o-lan')`)
	must(t, app, `INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES
		('acme', 'east', 'hq', 'East', 'lan'), ('acme', 'west', 'hq', 'West', 'lan')`)
}

func must(t testing.TB, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func codeOf(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

type write struct {
	what string
	code string // "" if the write must succeed
	sql  string
	args []any
}

// try runs each write in a transaction of its own and rolls it back.
func try(t *testing.T, app *pgxpool.Pool, writes []write) {
	t.Helper()
	rollback := errors.New("roll back")
	for _, w := range writes {
		var got error
		err := pgx.BeginFunc(t.Context(), app, func(tx pgx.Tx) error {
			_, got = tx.Exec(t.Context(), w.sql, w.args...)
			return rollback
		})
		if !errors.Is(err, rollback) {
			t.Fatalf("%s: %v", w.what, err)
		}
		if (got == nil) != (w.code == "") || codeOf(got) != w.code {
			t.Errorf("%s: got %v, want SQLSTATE %q", w.what, got, w.code)
		}
	}
}

const (
	insertDevice = `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id,
			first_seen, last_seen, indexed_last_seen, merged_into)
		VALUES ($1, $2, 1, $3, $4, now(), false, $5, now(), now(), now(), $6)`
	insertBinding = `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation,
			opened_at, closed_at, close_reason, last_bound, last_observed, source_interval, relevant_until)
		VALUES ('acme', $1, $2, $3::text::inet, '00:00:5e:00:53:01', $4, 1,
			'2026-12-01', $5::text::timestamptz, $6, '2026-12-01', '2026-12-01', '30 minutes', $5::text::timestamptz)`
)

func TestIntegrationDeviceTables(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	seed(t, app)
	must(t, app, insertDevice, "acme", "d1", "mac", "active", "hq", nil)
	must(t, app, insertDevice, "acme", "d2", "mac", "stale", nil, nil)
	must(t, app, insertDevice, "other", "o1", "mac", "active", "o-hq", nil)
	const (
		mac   = `INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', '00:00:5e:00:53:01', $1, $2)`
		alias = `INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, $2, now())`
	)
	must(t, app, mac, "", "d1")
	try(t, app, []write{
		{"a device ID with a dot", check, insertDevice, []any{"acme", "a.b", "mac", "active", nil, nil}},
		{"a device at another organization's site", foreignKey, insertDevice, []any{"acme", "d3", "mac", "active", "o-hq", nil}},
		{"a kind that doesn't exist", check, insertDevice, []any{"acme", "d3", "printer", "active", nil, nil}},
		{"a merged device", "", insertDevice, []any{"acme", "d3", "mac", "merged", nil, "d1"}},
		{"a merged device that's gone nowhere", check, insertDevice, []any{"acme", "d3", "mac", "merged", nil, nil}},
		{"an active device that's part of another", check, insertDevice, []any{"acme", "d3", "mac", "active", nil, "d1"}},
		{"merging into another organization's device", foreignKey, insertDevice, []any{"acme", "d3", "mac", "merged", nil, "o1"}},
		{"deleting a device", denied, `DELETE FROM devices`, nil},

		{"one MAC for two devices", unique, mac, []any{"", "d2"}},
		{"a cloned MAC, split off in one address space", "", mac, []any{"lab", "d2"}},
		{"another organization's device", foreignKey, mac, []any{"lab", "o1"}},

		{"an alias", "", alias, []any{"d2", "d1"}},
		{"an alias to itself", check, alias, []any{"d1", "d1"}},
		{"an alias to nothing", foreignKey, alias, []any{"d2", "d9"}},
	})

	// Deleting a site doesn't take its devices along, or fail because of them.
	must(t, app, insertDevice, "acme", "d4", "mac", "active", "branch", nil)
	must(t, app, `DELETE FROM sites WHERE org_id = 'acme' AND site_id = 'branch'`)
	var site *string
	if err := app.QueryRow(t.Context(), `SELECT site_id FROM devices WHERE device_id = 'd4'`).Scan(&site); err != nil {
		t.Fatal(err)
	}
	if site != nil {
		t.Errorf("the device is still at site %s, which is gone", *site)
	}
}

func TestIntegrationBindingTables(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	seed(t, app)
	must(t, app, insertDevice, "acme", "d1", "mac", "active", "hq", nil)
	must(t, app, insertDevice, "acme", "d2", "mac", "active", "hq", nil)
	must(t, app, insertBinding, "b1", "lan", "192.0.2.10", "d1", nil, nil)
	const address = `INSERT INTO addresses (org_id, address_space_id, ip, claim_since, claim_last, claim_hold_until, provisional_device_id)
		VALUES ('acme', 'lan', $1::text::inet, $2::text::timestamptz, $2::text::timestamptz, $3::text::timestamptz, $4)`
	try(t, app, []write{
		{"two holders of one address", unique, insertBinding, []any{"b2", "lan", "192.0.2.10", "d2", nil, nil}},
		{"the same address in another address space", "", insertBinding, []any{"b2", "lab", "192.0.2.10", "d2", nil, nil}},
		{"a past holder", "", insertBinding, []any{"b2", "lan", "192.0.2.10", "d2", "2026-12-02", "taken"}},
		{"closed without a reason", check, insertBinding, []any{"b2", "lan", "192.0.2.11", "d2", "2026-12-02", nil}},
		{"closed before it opened", check, insertBinding, []any{"b2", "lan", "192.0.2.11", "d2", "2026-11-02", "taken"}},
		{"a network as the address", check, insertBinding, []any{"b2", "lan", "192.0.2.0/24", "d2", nil, nil}},
		{"a gateway address, which has no device", "", insertBinding, []any{"b2", "lan", "192.0.2.1", nil, nil, nil}},
		{"a closed binding that's contested", check, `UPDATE bindings SET contested = true, closed_at = now(), close_reason = 'taken', relevant_until = now()`, nil},

		{"an address nobody claims", "", address, []any{"192.0.2.10", nil, nil, nil}},
		{"a pending claim", "", address, []any{"192.0.2.10", "2026-12-01", "2026-12-02", nil}},
		{"half a claim", check, address, []any{"192.0.2.10", "2026-12-01", nil, nil}},
		{"a claim beside a provisional device", check, address, []any{"192.0.2.10", "2026-12-01", "2026-12-02", "d1"}},
		{"an IPv6 address", "", address, []any{"2001:db8::1", nil, nil, nil}},
		{"an IPv6 prefix", check, address, []any{"2001:db8::/64", nil, nil, nil}},

		{"deleting an address space with bindings in it", foreignKey, `DELETE FROM address_spaces WHERE address_space_id = 'lan' AND org_id = 'acme'`, nil},
	})
}

// Nobody can change what happened and when, or take any of it away. Only whose it was can be put right in some of it, for
// when users split a device: see writePartings. And if they undo a merge, an address that both have used since is
// divided: see writeArchived.
func TestIntegrationHistoryCannotBeRewritten(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	for name, column := range map[string]string{
		"binding_history": "ip = '192.0.2.1'", "device_name_history": "name = 'x'", "passive_service_history": "data = 'x'", "active_service_history": "data = 'x'", "events": "device_id = 'x'",
	} {
		try(t, app, []write{
			{"changing " + name, denied, "UPDATE " + name + " SET " + column, nil},
			{"deleting from " + name, denied, "DELETE FROM " + name, nil},
		})
	}
}

// partitions returns the partitions of a table and how many rows each has.
func partitions(t *testing.T, pool *pgxpool.Pool, table string) map[string]int {
	t.Helper()
	rows, err := pool.Query(t.Context(), `SELECT c.relname::text FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
		WHERE i.inhparent = $1::text::regclass`, table)
	if err != nil {
		t.Fatal(err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, name := range names {
		var n int
		if err := pool.QueryRow(t.Context(), "SELECT count(*) FROM "+pgx.Identifier{name}.Sanitize()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		out[name] = n
	}
	return out
}

func TestIntegrationMaintainPartitions(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	seed(t, d.App)
	owner := d.Owner(t)
	const sighting = `INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac)
		VALUES ('acme', 'lan', '192.0.2.10', $1, '00:00:5e:00:53:01')`
	now := time.Now().UTC()
	for _, at := range []time.Time{now, now.AddDate(0, 0, -20), now.AddDate(0, 0, -2)} {
		must(t, d.App, sighting, at)
	}
	// One that this function made a month ago.
	old := now.AddDate(0, -1, 0).Truncate(24 * time.Hour)
	must(t, owner, fmt.Sprintf(`CREATE TABLE sightings_p%s PARTITION OF sightings FOR VALUES FROM ('%s') TO ('%s')`,
		old.Format("20060102"), old.Format(time.RFC3339), old.Add(24*time.Hour).Format(time.RFC3339)))

	// The records of runs are evidence as well, and the events are history.
	past := now.AddDate(0, -3, 1-now.Day()).Truncate(24 * time.Hour)
	for _, name := range []string{"collection_runs", "events"} {
		must(t, owner, fmt.Sprintf(`CREATE TABLE %[1]s_p%[2]s PARTITION OF %[1]s FOR VALUES FROM ('%[3]s') TO ('%[4]s')`,
			name, past.Format("200601"), past.Format(time.RFC3339), past.AddDate(0, 1, 0).Format(time.RFC3339)))
	}

	for range 2 { // the second time, there's nothing left to do
		if err := MaintainPartitions(t.Context(), d.App, Retention{}); err != nil {
			t.Fatal(err)
		}
		got := partitions(t, owner, "sightings")
		today := "sightings_p" + now.Format("20060102")
		if got[today] != 1 {
			t.Errorf("today's partition has %d rows, want the one that was waiting for it: %v", got[today], got)
		}
		if got["sightings_default"] != 1 {
			t.Errorf("the default partition has %d rows, want only the one from two days ago: %v", got["sightings_default"], got)
		}
		if len(got) != 9 { // the default one, today, and seven days ahead
			t.Errorf("there are %d partitions, want 9: %v", len(got), got)
		}
		if _, ok := got["sightings_p"+old.Format("20060102")]; ok {
			t.Error("last month's partition is still there")
		}
	}
	for _, tb := range tables {
		want := 4 // the default one, this month, and two ahead
		switch {
		case tb.step == "day":
			want = 9
		case tb.name == "events":
			want = 5 // and the one from three months ago
		}
		if got := partitions(t, owner, tb.name); len(got) != want {
			t.Errorf("%s has %d partitions, want %d: %v", tb.name, len(got), want, got)
		}
	}
	// Rows go where they belong from now on, through the parent.
	must(t, d.App, sighting, now.AddDate(0, 0, 1))
	if got := partitions(t, owner, "sightings"); got["sightings_p"+now.AddDate(0, 0, 1).Format("20060102")] != 1 {
		t.Errorf("tomorrow's sighting isn't in its partition: %v", got)
	}
}

// Rows that move to a partition of their own never go missing, not even for a query that was
// waiting for them to move.
func TestIntegrationMaintainPartitionsHidesNothing(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	seed(t, d.App)
	must(t, d.App, `INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac)
		VALUES ('acme', 'lan', '192.0.2.10', now(), '00:00:5e:00:53:01')`)
	tx, err := d.App.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := tx.Exec(t.Context(), `SELECT maintain_partitions('sightings', 'day', '30 days')`); err != nil {
		t.Fatal(err)
	}
	const count = `SELECT count(*) FROM sightings`
	type answer struct {
		n   int
		err error
	}
	answered := make(chan answer, 1)
	go func() {
		var a answer
		a.err = d.App.QueryRow(t.Context(), count).Scan(&a.n)
		answered <- a
	}()
	deadline := time.Now().Add(20 * time.Second)
	for waiting := false; !waiting; time.Sleep(5 * time.Millisecond) {
		if err := d.App.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM pg_locks
			WHERE NOT granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatal("the query doesn't wait, so this test shows nothing")
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a := <-answered; a.err != nil || a.n != 1 {
		t.Errorf("a query that waited for the partitions found %d rows and got %v, want the one there is", a.n, a.err)
	}
}

// The function runs as the table owner, so it mustn't do anything else for the application.
func TestIntegrationMaintainPartitionsRefusesOtherWork(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	const call = `SELECT maintain_partitions($1, $2, $3::text::interval)`
	const refused = "P0001" // raise_exception
	try(t, app, []write{
		{"the table itself", "", call, []any{"events", "month", "1 year"}},
		{"a table that isn't partitioned", refused, call, []any{"devices", "month", "1 year"}},
		{"a table that doesn't exist", refused, call, []any{"nothing", "month", "1 year"}},
		{"a partition", refused, call, []any{"events_default", "month", "1 year"}},
		{"a step it doesn't know", refused, call, []any{"events", "hour", "1 year"}},
		{"throwing everything away", refused, call, []any{"events", "month", "0"}},
		{"a retention that's missing", refused, call, []any{"events", "month", nil}},
	})
}

// Devices that were there before device_days was have the day on which they were last seen: the
// engine only tells of others.
func TestIntegrationDaysOfOlderDevices(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	seed(t, d.App)
	must(t, d.App, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || n, 1, 'mac', 'active', at, false, at - interval '30 days', at, at FROM generate_series(0, 20) n, LATERAL (SELECT now() - make_interval(days => n) AS at) x`)
	files, err := fs.Glob(db.Migrations(), "*_ingest_device_days.sql")
	if err != nil || len(files) != 1 {
		t.Fatalf("the migration is %v, %v", files, err)
	}
	raw, err := fs.ReadFile(db.Migrations(), files[0])
	if err != nil {
		t.Fatal(err)
	}
	up, down, _ := strings.Cut(string(raw), "-- +goose Down")
	must(t, d.Owner(t), down)
	must(t, d.Owner(t), up)
	var known, others int
	if err := d.App.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE day = (last_seen AT TIME ZONE 'UTC')::date), count(*) FILTER (WHERE day <> (last_seen AT TIME ZONE 'UTC')::date)
		FROM device_days JOIN devices USING (org_id, device_id)`).Scan(&known, &others); err != nil {
		t.Fatal(err)
	}
	if known != 21 || others > 1 { // between midnight and two, whoever is here now was here yesterday
		t.Errorf("%d devices have the day on which they were last seen, and there are %d other days; want 21 and at most 1", known, others)
	}
}
