//go:build integration

package called_test

import (
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity/called"
)

// Postgres and Go read the pattern the same way.
func TestIntegrationPattern(t *testing.T) {
	t.Parallel()
	pool := dbtest.New(t).App
	for want, names := range map[bool][]string{true: generic, false: telling} {
		for _, name := range names {
			for _, name := range []string{name, name + ".example.test"} {
				var got bool
				if err := pool.QueryRow(t.Context(), `SELECT `+called.Generic("$1::text"), name).Scan(&got); err != nil {
					t.Fatal(err)
				}
				if got != want {
					t.Errorf("%q: generic is %t, want %t", name, got, want)
				}
			}
		}
	}
}

func TestIntegrationNames(t *testing.T) {
	t.Parallel()
	pool := dbtest.New(t).App
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'Office'), ('acme', 'guest', 'Guests')`)
	const none = "00:00:00:00:00:00"
	type mac struct{ mac, space string }
	type name struct{ source, name string }
	want := map[string]string{}
	add := func(id, called string, macs []mac, names []name, ips ...string) {
		t.Helper()
		want[id] = called
		kind := "mac"
		if len(macs) == 0 {
			kind = "provisional"
		}
		exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, $2, 'active', now(), false, now(), now(), now())`, id, kind)
		for _, m := range macs {
			exec(`INSERT INTO device_macs (org_id, device_id, mac, address_space_id) VALUES ('acme', $1, $2::text::macaddr, $3)`, id, m.mac, m.space)
		}
		for i, n := range names {
			exec(`INSERT INTO device_names (org_id, device_id, source, mac, name, first_seen, last_seen) VALUES ('acme', $1, $2, $3::text::macaddr, $4, now(), now() - $5 * interval '1 hour')`,
				id, n.source, none, n.name, i)
		}
		for _, ip := range ips {
			exec(`INSERT INTO addresses (org_id, address_space_id, ip) VALUES ('acme', 'lan', $1)`, ip)
			exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval) VALUES ('acme', $1 || host($2::text::inet), 'lan', $2::text::inet, $1, 1, now(), now(), '1 hour')`, id, ip)
		}
	}
	add("phone", "iPhone ·91:3f:a2", []mac{{"da:a1:19:91:3f:a2", ""}}, []name{{"dhcp", "iPhone"}})
	add("another", "iPhone ·00:53:07", []mac{{"da:a1:19:00:53:07", ""}}, []name{{"mdns", "iPhone"}})
	add("in-a-domain", "iPhone.example.test ·00:53:08", []mac{{"da:a1:19:00:53:08", ""}}, []name{{"rdns", "iPhone.example.test"}})
	add("somebodys", "Annas-iPhone", []mac{{"da:a1:19:00:53:09", ""}}, []name{{"dhcp", "Annas-iPhone"}})
	add("named-by-people", "iPhone", []mac{{"da:a1:19:00:53:0a", ""}}, []name{{"dhcp", "Pixel-8"}, {"user", "iPhone"}})
	add("several-MACs", "MacBook-Pro ·00:53:20", []mac{{"02:00:5e:00:53:01", ""}, {"00:00:5e:00:53:21", ""}, {"00:00:5e:00:53:20", ""}}, []name{{"dhcp", "MacBook-Pro"}})
	add("only-made-up-MACs", "iPad ·00:53:30", []mac{{"da:a1:19:00:53:31", ""}, {"da:a1:19:00:53:30", ""}}, []name{{"dhcp", "iPad"}})
	add("in-the-office", "PC ·00:53:40 (Office)", []mac{{"00:00:5e:00:53:40", "lan"}}, []name{{"dhcp", "PC"}})
	add("in-the-guest-network", "PC ·00:53:40 (Guests)", []mac{{"00:00:5e:00:53:40", "guest"}}, []name{{"dhcp", "PC"}})
	add("without-a-MAC", "android ·192.0.2.7", nil, []name{{"rdns", "android"}}, "192.0.2.7")
	add("pretends", "iPhone ·91:3f:a2 ·00:53:50", []mac{{"da:a1:19:00:53:50", ""}}, []name{{"dhcp", "iPhone ·91:3f:a2"}})
	add("without-a-name", "192.0.2.8", []mac{{"00:00:5e:00:53:60", ""}}, nil, "192.0.2.8")
	add("only-a-MAC", "00:00:5e:00:53:61", []mac{{"00:00:5e:00:53:61", ""}}, nil)

	check := func(what, sql string, want map[string]string, args ...any) {
		t.Helper()
		rows, _ := pool.Query(t.Context(), sql, args...)
		var id, name string
		seen := 0
		if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error {
			if seen++; want[id] != name {
				t.Errorf("%s: %s is called %q, want %q", what, id, name, want[id])
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if seen != len(want) {
			t.Errorf("%s: %d devices, want %d", what, seen, len(want))
		}
	}
	check("in a query", `SELECT device_id, `+called.Name+` FROM devices d WHERE org_id = 'acme'`, want)

	// Whoever lists devices with their MAC address shows the one that's in the name.
	check("the MAC address", `SELECT d.device_id, m.mac FROM devices d CROSS JOIN LATERAL (`+called.MAC+`) m WHERE d.org_id = 'acme' AND d.device_id = ANY ($1)`,
		map[string]string{"phone": "da:a1:19:91:3f:a2", "several-MACs": "00:00:5e:00:53:20", "only-made-up-MACs": "da:a1:19:00:53:30"}, []string{"phone", "several-MACs", "only-made-up-MACs", "without-a-MAC"})

	// Whoever knows the names already gets the same, for those that need more.
	ids, names, sources := []string{"phone", "somebodys", "named-by-people", "without-a-MAC", "pretends", "gone"}, []string{"iPhone", "Annas-iPhone", "iPhone", "android", "iPhone ·91:3f:a2", "iPhone"},
		[]string{"dhcp", "dhcp", "user", "rdns", "dhcp", "dhcp"}
	check("for names that are known", called.Again, map[string]string{"phone": want["phone"], "without-a-MAC": want["without-a-MAC"], "pretends": want["pretends"]}, "acme", ids, names, sources)
}
