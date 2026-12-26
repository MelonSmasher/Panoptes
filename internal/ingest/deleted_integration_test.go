//go:build integration

package ingest

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

// deletedStory is three hosts, one behind a router without a MAC address, and years later nobody has seen any of them again,
// but for B. Something of every kind points to them: open and closed bindings, addresses that a router says they have, ones that
// are theirs until somebody knows more, a contest, a device that became a part of one, and what somebody decided about two.
func deletedStory(t *testing.T) (w *world, i *Ingest, old []string, owner *pgxpool.Pool) {
	t.Helper()
	d := dbtest.New(t)
	w, owner = newWorldOn(t, d), d.Owner(t)
	i = w.ingest(t, Config{})
	host := "tank"
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10", macB+" 192.0.2.11"), w.dhcp(w.at(1), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST, macA, func(e *envelopev1.DhcpEvent) {
		e.Hostname, e.RequestedIp = &host, addr("192.0.2.10")
	}), w.arp(w.at(2), macC, "192.0.2.10"), w.arp(w.at(3), macA, "192.0.2.10"), w.arp(w.at(4), macC, "192.0.2.10"), w.answers(w.at(5), "198.51.100.7"))
	w.want(t, "devices", `SELECT count(*) AS n FROM devices WHERE status <> 'merged'`, "4")
	const of = `(SELECT device_id FROM device_macs WHERE mac = $1)`
	w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, merged_into) SELECT 'acme', 'part', 1, 'mac', 'merged', now(), false, now(), now(), now(), `+of, macA)
	w.exec(t, `INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) SELECT 'acme', 'part', `+of+`, now()`, macA)
	w.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	w.exec(t, `INSERT INTO device_decisions (org_id, decision_id, kind, device_id, other_device_id, decided_by, decided_at) SELECT 'acme', 'apart', 'apart', `+of+`, (SELECT device_id FROM device_macs WHERE mac = '`+macB+`'), 'u1', now()`, macA)
	w.exec(t, `INSERT INTO addresses (org_id, address_space_id, ip, router_device_id) SELECT 'acme', 'lan', '192.0.2.20', `+of, macC)
	w.exec(t, `INSERT INTO addresses (org_id, address_space_id, ip, provisional_device_id) SELECT 'acme', 'lan', '192.0.2.21', `+of, macC)
	w.exec(t, `UPDATE devices SET status = CASE status WHEN 'merged' THEN 'merged' ELSE 'retired' END, first_seen = now() - interval '4 years', last_seen = now() - interval '3 years'
		WHERE device_id NOT IN `+of, macB)
	w.exec(t, `UPDATE devices SET status_at = now() - interval '2 years', unwatched_by = '{}' WHERE status = 'retired'`)
	w.exec(t, `INSERT INTO watched_days (org_id, site_id, day, hours) SELECT 'acme', 'hq', (now() AT TIME ZONE 'UTC')::date - n, 63 FROM generate_series(0, 1500) n`)
	w.exec(t, `UPDATE device_decisions SET undone_at=now(),undone_by='u1' WHERE kind='apart'`)
	w.exec(t, `UPDATE devices SET site_id='hq',site_at=last_seen WHERE status='retired'`)
	w.exec(t, `INSERT INTO network_watches(org_id,site_id,day,address_space_id,network)
 SELECT org_id,site_id,day,'lan','192.0.2.0/24' FROM watched_days ON CONFLICT DO NOTHING`)
	w.exec(t, `INSERT INTO network_watches(org_id,site_id,day,address_space_id,network)
 SELECT org_id,site_id,day,'lan','198.51.100.0/24' FROM watched_days ON CONFLICT DO NOTHING`)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_age, by_hand, set_at) VALUES ('acme', true, true, now())`)
	w.exec(t, `INSERT INTO deletion_state (org_id, announced_at) VALUES ('acme', now() - interval '8 days')`)
	// Autovacuum does this anywhere else. Without statistics, each deletion compares all of these days with each other.
	if _, err := owner.Exec(t.Context(), `ANALYZE watched_days, network_watches`); err != nil {
		t.Fatal(err)
	}
	return w, i, w.query(t, `SELECT device_id AS a FROM devices WHERE status = 'retired' ORDER BY 1`), owner
}

// aWhileAgo has the deletions happen before the rest of the story, which takes place in the past.
func aWhileAgo(t *testing.T, owner *pgxpool.Pool) {
	t.Helper()
	if _, err := owner.Exec(t.Context(), `UPDATE deleted_macs SET deleted_at = now() - interval '12 hours'`); err != nil {
		t.Fatal(err)
	}
}

// goesOn delivers what comes in after that: B gets A's address, C comes back at one of its own, somebody answers where nobody's
// MAC address was known, the addresses that only routers knew have hosts, and A is there again too.
func (w *world) goesOn(t *testing.T, i *Ingest) {
	t.Helper()
	for _, env := range []*envelopev1.Envelope{
		w.sweep(w.at(60), macB+" 192.0.2.10", macC+" 192.0.2.12"), w.sweep(w.at(90), macB+" 192.0.2.10", macC+" 192.0.2.12"),
		w.answers(w.at(91), "198.51.100.7"), w.arp(w.at(92), macA, "192.0.2.10"), w.arp(w.at(93), macB, "192.0.2.10"), w.arp(w.at(94), macB, "192.0.2.20"), w.arp(w.at(95), macC, "192.0.2.21"),
	} {
		w.deliver(t, i, env)
	}
}

// Once a device is deleted, ingest goes on with everything about the addresses it had: a new device can have them, and so
// can the same one, which is a new one then. If anything still pointed to the old one, every message about such an
// address would fail, for everybody.
func TestIntegrationIngestGoesOnAfterADeletion(t *testing.T) {
	t.Parallel()
	w, i, old, owner := deletedStory(t)
	if len(old) != 3 {
		t.Fatalf("%d devices are old, want 3", len(old))
	}
	for _, id := range old {
		if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
			why, err := deletion.Delete(t.Context(), tx, deletion.Order{Org: "acme", Device: id, How: deletion.ByAge})
			if why != "" {
				t.Errorf("one isn't deleted: %s", why)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	aWhileAgo(t, owner)
	w.want(t, "what's left", `SELECT mac::text AS mac FROM device_macs`, macB)
	w.goesOn(t, i)
	w.want(t, "devices", `SELECT count(*) AS n FROM devices WHERE status <> 'merged'`, "4")
	w.want(t, "old ones", `SELECT d.device_id FROM devices d JOIN deleted_devices USING (org_id, device_id)`)
}

// Whatever a deletion forgets, ingest goes on. For each table with something about these devices, this leaves that one out. If
// anything there would stop ingest, the database refuses the whole deletion, by a foreign key, and nothing has changed.
func TestIntegrationAForgottenTableStopsNobody(t *testing.T) {
	t.Parallel()
	w, _, old, _ := deletedStory(t)
	// Each deletion says what it took from which table. It's taken back, so that the next one finds everything again.
	var tables []string
	took := func(id string) []string {
		t.Helper()
		tx, err := w.pool.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
		var why string
		if err := tx.QueryRow(t.Context(), `SELECT delete_device('acme', $1, 'age')`, id).Scan(&why); err != nil || why != "" {
			t.Fatalf("%s: %q, %v", id, why, err)
		}
		rows, _ := tx.Query(t.Context(), `SELECT s.table_name FROM (SELECT DISTINCT table_name FROM device_stores) s JOIN deleted_devices d ON (d.took ->> s.table_name)::integer > 0 WHERE d.org_id = 'acme' AND d.device_id = $1`, id)
		list, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	for _, id := range old {
		tables = append(tables, took(id)...)
	}
	slices.Sort(tables)
	tables = slices.Compact(tables)
	for _, must := range []string{"addresses", "bindings", "device_aliases", "device_decisions", "device_macs", "device_names", "devices"} {
		if !slices.Contains(tables, must) {
			t.Fatalf("the story has nothing in %s, only in %q", must, tables)
		}
	}
	refused := make(chan string, len(tables))
	t.Run("one", func(t *testing.T) {
		for _, table := range tables {
			t.Run(table, func(t *testing.T) {
				t.Parallel()
				w, i, old, owner := deletedStory(t)
				if _, err := owner.Exec(t.Context(), `UPDATE device_stores SET condition = 'false' WHERE table_name = $1`, table); err != nil {
					t.Fatal(err)
				}
				for _, id := range old {
					var why string
					if err := w.pool.QueryRow(t.Context(), `SELECT delete_device('acme', $1, 'age')`, id).Scan(&why); err != nil {
						if !strings.Contains(err.Error(), "foreign key") {
							t.Fatal(err)
						}
						refused <- table
						if left := w.query(t, `SELECT device_id FROM devices WHERE device_id = $1`, id); len(left) != 1 {
							t.Errorf("the deletion failed, and the device is gone")
						}
					}
				}
				aWhileAgo(t, owner)
				w.goesOn(t, i) // it fails the test if a message can't be worked on
			})
		}
	})
	close(refused)
	var by []string
	for table := range refused {
		by = append(by, table)
	}
	slices.Sort(by)
	t.Logf("of %d tables, the database refuses to forget %q", len(tables), slices.Compact(by))
	for _, must := range []string{"addresses", "bindings", "device_aliases", "device_decisions", "device_macs"} {
		if !slices.Contains(by, must) {
			t.Errorf("a deletion that forgets %s isn't refused", must)
		}
	}
}
