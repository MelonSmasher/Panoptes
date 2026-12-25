//go:build integration

package dbtest

import (
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The neighbor always has what its kind says, and nobody can touch it by mistake.
func TestIntegrationNeighbors(t *testing.T) {
	t.Parallel()
	for kind, want := range map[Neighbor]struct{ devices, macs, names []string }{
		OwnIDs:      {[]string{"nd2 active 12:00"}, []string{"nd2 00:00:5e:00:53:02 Two"}, []string{"nd2 dhcp two"}},
		SameIDs:     {[]string{"d2 active 12:00"}, []string{"d2 00:00:5e:00:53:02 Two"}, []string{"d2 dhcp two"}},
		OtherValues: {[]string{"nd2 active 12:07"}, []string{"nd2 00:00:5e:00:53:02 xTwo"}, []string{"nd2 dhcp two"}},
		Double:      {[]string{"d2 active 12:07"}, []string{"d2 00:00:5e:00:53:02 xTwo"}, []string{"d2 dhcp two"}},
		OnlyFirst: {[]string{"nd1 active 12:00", "nd2 active 12:00"}, []string{"nd1 00:00:5e:00:53:01 One", "nd2 00:00:5e:00:53:02 Two"},
			[]string{"nd1 dhcp one", "nd2 dhcp first"}},
	} {
		t.Run(string(kind), func(t *testing.T) {
			t.Parallel()
			d := NewBeside(t, kind, "exclusions", "-saved_searches")
			exec := func(pool *pgxpool.Pool, sql string) error {
				_, err := pool.Exec(t.Context(), sql)
				return err
			}
			for _, sql := range []string{
				`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme'), ('elsewhere', 'Elsewhere')`,
				`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
					SELECT o, id, 1, 'mac', 'active', '2026-12-01 12:00Z', false, '2026-12-01 12:00Z', '2026-12-01 12:00Z', '2026-12-01 12:00Z'
					FROM (VALUES ('acme', 'd1'), ('acme', 'd2'), ('elsewhere', 'd1')) v (o, id)`,
				`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', '00:00:5e:00:53:01', 'd1', 'One'), ('acme', '00:00:5e:00:53:02', 'd2', 'Two')`,
				`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES
					('acme', 'd1', 'dhcp', 'one', '2026-12-01 12:00Z', '2026-12-01 12:00Z'), ('acme', 'd2', 'dhcp', 'first', '2026-12-01 12:00Z', '2026-12-01 12:00Z')`,
				`UPDATE device_names SET name = 'two' WHERE device_id = 'd2'`,
				`DELETE FROM device_macs WHERE device_id = 'd1'`, `DELETE FROM device_names WHERE device_id = 'd1'`,
			} {
				if err := exec(d.Seen, sql); err != nil {
					t.Fatalf("%s: %v", sql, err)
				}
			}
			if err := exec(d.Owner(t), `DELETE FROM devices WHERE org_id = 'acme' AND device_id = 'd1'`); err != nil {
				t.Fatal(err)
			}
			rows := func(pool *pgxpool.Pool, sql string) []string {
				t.Helper()
				r, _ := pool.Query(t.Context(), sql)
				list, err := pgx.CollectRows(r, pgx.RowTo[string])
				if err != nil {
					t.Fatal(err)
				}
				return list
			}
			for what, sql := range map[*[]string]string{
				&want.devices: `SELECT concat_ws(' ', device_id, status, to_char(last_seen AT TIME ZONE 'UTC', 'HH24:MI')) FROM devices WHERE org_id = 'neighbor' ORDER BY 1`,
				&want.macs:    `SELECT concat_ws(' ', device_id, mac, vendor) FROM device_macs WHERE org_id = 'neighbor' ORDER BY 1`,
				&want.names:   `SELECT concat_ws(' ', device_id, source, name) FROM device_names WHERE org_id = 'neighbor' ORDER BY 1`,
			} {
				if got := rows(d.App, sql); !slices.Equal(got, *what) {
					t.Errorf("the neighbor has %q, want %q", got, *what)
				}
			}
			// Whoever takes the first row that there is gets the neighbor's.
			if got := rows(d.App, `SELECT org_id FROM device_macs WHERE mac = '00:00:5e:00:53:02' LIMIT 1`); !slices.Equal(got, []string{"neighbor"}) {
				t.Errorf("the first row is of %q", got)
			}
			// The test itself sees nothing of it, and it isn't among the organizations.
			if got := rows(d.Seen, `SELECT org_id || ' ' || device_id FROM devices ORDER BY 1`); !slices.Equal(got, []string{"acme d2", "elsewhere d1"}) {
				t.Errorf("the test sees the devices %q", got)
			}
			if got := rows(d.App, `SELECT org_id FROM organizations ORDER BY 1`); !slices.Equal(got, []string{"acme", "elsewhere"}) {
				t.Errorf("the organizations are %q", got)
			}
			if AppOf(d.Seen) != d.App || AppOf(d.App) != d.App {
				t.Error("AppOf gives another pool than App")
			}

			// Whoever forgets the organization fails, and changes nothing.
			for _, sql := range []string{
				`UPDATE devices SET version = version + 1`, `DELETE FROM device_names`,
				`INSERT INTO device_macs (org_id, mac, device_id, vendor) SELECT org_id, '00:00:5e:00:53:03', max(device_id), '' FROM devices GROUP BY 1`,
			} {
				if err := exec(d.App, sql); err == nil || !strings.Contains(err.Error(), "another organization") {
					t.Errorf("%s: %v", sql, err)
				}
			}
			// Unless it's a table that's worked on for all of them at once. In some, the neighbor has nothing.
			if err := exec(d.App, `INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'e1', '192.0.2.1')`); err != nil {
				t.Fatal(err)
			}
			if err := exec(d.App, `DELETE FROM exclusions`); err != nil {
				t.Errorf("a table for all of them: %v", err)
			}
			if err := exec(d.App, `INSERT INTO saved_searches (org_id, search_id, name, query, normalized, shared) VALUES ('acme', 's1', 'One', 'port:22', 'port:22', true)`); err != nil {
				t.Fatal(err)
			}
			if got := rows(d.App, `SELECT org_id FROM saved_searches`); !slices.Equal(got, []string{"acme"}) {
				t.Errorf("saved searches are of %q", got)
			}
		})
	}
}
