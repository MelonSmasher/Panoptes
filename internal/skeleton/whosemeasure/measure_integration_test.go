//go:build integration

// Package whosemeasure isn't committed: it says how long the hourly run would read.
package whosemeasure

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/whose"
)

func TestIntegrationMeasure(t *testing.T) {
	d := dbtest.New(t)
	admin, err := pgxpool.New(t.Context(), d.OwnerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	exec := func(what, sql string, args ...any) {
		t.Helper()
		start := time.Now()
		if _, err := admin.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if what != "" {
			fmt.Printf("  %-46s %6d ms\n", what, time.Since(start).Milliseconds())
		}
	}
	exec("", `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Example')`)
	exec("", `INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east')`)
	// Day by day, as they come in: so one device's rows are all over the table. A tenth are rooms with many people.
	fill := func(devices, days, accounts int) {
		exec("filling", `INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
			SELECT 'acme', 'east', ('02:00:5e:00:' || lpad(to_hex(m / 256), 2, '0') || ':' || lpad(to_hex(m % 256), 2, '0'))::macaddr, 'person', 'S-1-5-21-1111111111-2222222222-333333333-' || p, 'Staff', date '2026-01-01' + d,
				timestamptz '2026-01-01 08:00Z' + d * interval '1 day', timestamptz '2026-01-01 15:00Z' + d * interval '1 day', 3, 1, 1, 'EXAMPLE\person-' || p, 'ap-12', '192.0.2.12', 'Wi-Fi', 'PEAP', 'Windows'
			FROM generate_series(1, $2::integer) d CROSS JOIN generate_series(0, $1::integer - 1) m CROSS JOIN LATERAL generate_series(1, CASE WHEN m % 10 = 0 THEN $3::integer ELSE 1 END) n
			CROSS JOIN LATERAL (SELECT CASE WHEN m % 10 = 0 THEN (m * 7 + n * 13 + d * n) % 3000 ELSE m END AS p) x ON CONFLICT DO NOTHING`, devices, days, accounts)
		exec("", `ANALYZE signin_days`)
	}
	exec("", `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) SELECT 'acme', 'd' || m, 1, 'mac', 'active', now(), false, now(), now(), now() FROM generate_series(0, 4999) m`)
	exec("", `INSERT INTO device_macs (org_id, mac, device_id) SELECT 'acme', ('02:00:5e:00:' || lpad(to_hex(m / 256), 2, '0') || ':' || lpad(to_hex(m % 256), 2, '0'))::macaddr, 'd' || m FROM generate_series(0, 4999) m`)
	cfg := d.App.Config()
	tr := &tracer{spent: map[string]time.Duration{}}
	cfg.ConnConfig.Tracer = tr
	app, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	run := func(what string, now time.Time) {
		t.Helper()
		defer tr.tell()
		start := time.Now()
		c, err := whose.Run(t.Context(), app, "acme", now)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("  %-46s %6d ms, %d devices, %d changed\n", what, time.Since(start).Milliseconds(), c.Devices, c.Changed)
	}
	for _, c := range []struct{ days, accounts int }{{150, 6}} {
		exec("", `TRUNCATE signin_days`)
		fill(5000, c.days, c.accounts)
		var n, bytes int64
		if err := admin.QueryRow(t.Context(), `SELECT count(*), pg_total_relation_size('signin_days') FROM signin_days`).Scan(&n, &bytes); err != nil {
			t.Fatal(err)
		}
		fmt.Printf("%d rows, %d MB with its indexes\n", n, bytes>>20)
		exec("", `TRUNCATE signin_seen, device_whose, whose_runs`)
		now := time.Date(2026, 1, 1, 16, 0, 0, 0, time.UTC).AddDate(0, 0, c.days)
		run("the first run of all", now)
		exec("", `VACUUM ANALYZE signin_seen, device_whose, devices, device_macs`)
		run("an hour later", now.Add(time.Hour))
		exec("", `TRUNCATE device_whose`)
		run("all answers written again, with statistics", now.Add(time.Hour))
		exec("", `VACUUM ANALYZE signin_days`)
		run("another hour later, after a vacuum", now.Add(2*time.Hour))
		// Another day for everybody, so that one is too many for each who has 150.
		exec("one more day of sign-ins", `INSERT INTO signin_days SELECT org_id, server_id, mac, kind, identity_key, policy, day + 1, first_at + interval '1 day', last_at + interval '1 day', total, number, ticks, account, nas, nas_address, port, authentication, provider
			FROM signin_days WHERE day = (SELECT max(day) FROM signin_days) ON CONFLICT DO NOTHING`)
		run("a day later, with throwing away", now.Add(24*time.Hour))
		run("an hour after that", now.Add(25*time.Hour))
		exec("", `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'admin', 'admin', 'admin', '$argon2id$') ON CONFLICT DO NOTHING`)
		exec("", `INSERT INTO signin_policies (org_id, server_id, policy, personal, set_by, set_at) VALUES ('acme', 'east', 'Staff', true, 'admin', now())`)
		run("a policy that touches every device", now.Add(26*time.Hour))
		exec("", `DELETE FROM signin_policies`)
		var days, seen, answers int64
		if err := admin.QueryRow(t.Context(), `SELECT pg_relation_size('signin_days') >> 20, pg_total_relation_size('signin_seen') >> 20, pg_total_relation_size('device_whose') >> 20`).Scan(&days, &seen, &answers); err != nil {
			t.Fatal(err)
		}
		fmt.Printf("  MB: signin_days without its indexes %d, signin_seen %d, device_whose %d\n", days, seen, answers)
	}
}

type tracer struct {
	mu    sync.Mutex
	spent map[string]time.Duration
}

type key struct{}
type began struct {
	sql string
	at  time.Time
}

func (r *tracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, key{}, began{strings.Join(strings.Fields(d.SQL), " "), time.Now()})
}

func (r *tracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	b, _ := ctx.Value(key{}).(began)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.spent[b.sql] += time.Since(b.at)
}

func (r *tracer) tell() {
	for sql, d := range r.spent {
		if d > 700*time.Millisecond {
			fmt.Printf("      %6d ms  %.150s\n", d.Milliseconds(), sql)
		}
	}
	clear(r.spent)
}
