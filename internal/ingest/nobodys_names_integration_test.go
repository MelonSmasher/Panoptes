//go:build integration

package ingest

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// An eye from before asks its own computer's resolver, and that has made up a name for the gateway. It's stored nowhere.
func TestIntegrationAnOlderEyeBringsNobodysName(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	looked := func(minute float64, names ...string) *envelopev1.Envelope {
		return w.run("east", w.at(minute), envelopev1.Method_METHOD_REVERSE_DNS, rangeTarget("office", "192.0.2.0/24"), func(c *envelopev1.SnapshotChunk) {
			c.Rows = &envelopev1.SnapshotChunk_ReverseDns{ReverseDns: &envelopev1.ReverseDnsRows{Rows: []*envelopev1.ReverseDnsRow{{
				Ip: addr("192.0.2.1"), LookedUpAt: timestamppb.New(w.at(minute)), Outcome: envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_NAMES, Names: names,
			}}}}
		})
	}
	const called = `SELECT name AS a FROM device_names WHERE source = 'rdns'`
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.1"), looked(1, "_gateway."))
	w.want(t, "the gateway's name", called)
	w.want(t, "what's kept with its address", `SELECT count(*) AS a FROM bindings WHERE lookups::text LIKE '%\_gateway%'`, "0")
	w.deliver(t, i, looked(5, "_gateway.", "core.example."))
	w.want(t, "its name, once it has one", called, "core.example")
}

// Those that are stored go with the upgrade, and nothing else does.
func TestIntegrationNobodysNamesGo(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	before := int64(0) // the trains give it another number
	for _, s := range provider.ListSources() {
		if strings.HasSuffix(s.Path, "_ingest_nobodys_names.sql") {
			break
		}
		before = s.Version
	}
	if _, err := provider.UpTo(t.Context(), before); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
			SELECT 'acme', x, 1, 'mac', 'active', now(), false, now(), now(), now() FROM unnest(ARRAY['d1', 'd2', 'd3']) x`,
		`INSERT INTO device_names (org_id, device_id, source, name, reporter, first_seen, last_seen) VALUES
			('acme', 'd1', 'rdns', '_gateway', 'east', now(), now()), ('acme', 'd2', 'rdns', 'core.example', 'east', now(), now()), ('acme', 'd3', 'user', '_gateway', 'east', now(), now())`,
		`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval, lookups)
			SELECT 'acme', 'b' || n, 'lan', ('192.0.2.' || n)::inet, 'd' || n, 1, now(), now(), '1 hour', l::jsonb FROM (VALUES
				(1, '[{"at": "2028-01-05T10:00:00Z", "names": ["_gateway"], "reporter": "east"}, {"at": "2028-01-05T11:00:00Z", "reporter": "west"}]'),
				(2, '[{"at": "2028-01-05T10:00:00Z", "names": ["_gateway", "core.example", "www.example"], "reporter": "east"}]'),
				(3, '[{"at": "2028-01-05T10:00:00Z", "names": ["my_gateway.example"], "reporter": "east"}]')) v (n, l)`,
		`INSERT INTO addresses (org_id, address_space_id, ip, waiting_lookups) VALUES ('acme', 'lan', '192.0.2.4', '[{"at": "2028-01-05T10:00:00Z", "names": ["_outbound"], "reporter": "east"}]')`,
	} {
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	if err := db.Migrate(t.Context(), d.OwnerURL, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	for what, tc := range map[string]struct{ sql, want string }{
		"the names": {`SELECT string_agg(device_id || ' ' || source || ' ' || name, ', ' ORDER BY device_id) FROM device_names`, "d2 rdns core.example, d3 user _gateway"},
		"one with nothing else": {`SELECT lookups::text FROM bindings WHERE binding_id = 'b1'`,
			`[{"at": "2028-01-05T10:00:00Z", "reporter": "east"}, {"at": "2028-01-05T11:00:00Z", "reporter": "west"}]`},
		"one next to real names": {`SELECT lookups::text FROM bindings WHERE binding_id = 'b2'`, `[{"at": "2028-01-05T10:00:00Z", "names": ["core.example", "www.example"], "reporter": "east"}]`},
		"one that looks like it": {`SELECT lookups::text FROM bindings WHERE binding_id = 'b3'`, `[{"at": "2028-01-05T10:00:00Z", "names": ["my_gateway.example"], "reporter": "east"}]`},
		"one that waits":         {`SELECT waiting_lookups::text FROM addresses WHERE host(ip) = '192.0.2.4'`, `[{"at": "2028-01-05T10:00:00Z", "reporter": "east"}]`},
	} {
		var got string
		if err := owner.QueryRow(t.Context(), tc.sql).Scan(&got); err != nil || got != tc.want {
			t.Errorf("%s: %s (%v)\nwant %s", what, got, err, tc.want)
		}
	}
}
