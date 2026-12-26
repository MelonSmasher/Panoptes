//go:build integration

package ingest

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

// Somebody deletes a device, or its time is over, and a router goes on listing it, because it never forgets anybody. That made the
// device again at the next reading, with an alert. Now it takes a sign of the device: the router reaches it, or lists it anew, or
// somebody else sees it. Then it's there at once.
func TestIntegrationAnOldEntryBringsNobodyBack(t *testing.T) {
	t.Parallel()
	const last = 3*24*60 + 60 // the next readings are from after the deletion, which is now
	type step struct {
		does  string // what happens before the reading, if anything
		first state
		there bool // whether the device is there after it
	}
	for name, tt := range map[string]struct {
		how   deletion.How
		tells bool // whether the router says whom it reaches
		steps []step
	}{
		"by hand, and the router reaches it later": {deletion.ByHand, true, []step{{"", stale, false}, {"", stale, false}, {"", reachable, true}, {"", stale, true}}},
		"by age, and the router reaches it later":  {deletion.ByAge, true, []step{{"", stale, false}, {"", stale, false}, {"", reachable, true}, {"", stale, true}}},
		"it's reached at the first reading":        {deletion.ByHand, true, []step{{"", reachable, true}}},
		"the router lists it anew":                 {deletion.ByHand, true, []step{{"", stale, false}, {"forgets", stale, false}, {"learns", stale, true}}},
		"it doesn't tell, and lists it anew":       {deletion.ByHand, false, []step{{"", noState, false}, {"", noState, false}, {"forgets", noState, false}, {"learns", noState, true}}},
		"by age, and it doesn't tell":              {deletion.ByAge, false, []step{{"", noState, false}, {"forgets", noState, false}, {"learns", noState, true}}},
		"a reading is cut off before it":           {deletion.ByHand, true, []step{{"", stale, false}, {"is cut off", stale, false}, {"is whole again", stale, false}}},
		"it passes for one that speaks for others": {deletion.ByHand, true, []step{{"", stale, false}, {"speaks for others", stale, false}, {"speaks for itself", stale, false}, {"", reachable, true}}},
		"its VRF is unknown for a while":           {deletion.ByHand, true, []step{{"", stale, false}, {"loses its VRF", stale, false}, {"has its VRF again", stale, false}, {"", reachable, true}}},
		"an eye sees it":                           {deletion.ByHand, true, []step{{"", stale, false}, {"seen", stale, true}, {"", stale, true}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, i, r, read := onlyKnownToARouter(t, 3, -3000)
			const inVRF = `INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id) VALUES ('acme', 'router-1', 'lab', 'lab')`
			if name == "its VRF is unknown for a while" {
				r.vrf = "lab"
				w.exec(t, inVRF)
			}
			read(0, tt.tells, stale)
			read(20, tt.tells, stale)
			const news = `SELECT count(*) AS a FROM events WHERE type = 'device.new'`
			w.want(t, "who's new", news, "3") // with the router itself; a deleted device takes its own along
			w.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
			w.exec(t, `INSERT INTO deletion_settings (org_id, by_age, by_hand, set_at) VALUES ('acme', true, true, now())`)
			id := w.query(t, `SELECT device_id AS a FROM device_macs WHERE mac = $1`, macB)[0]
			o := deletion.Order{Org: "acme", Device: id, How: tt.how}
			if tt.how == deletion.ByHand {
				o.By = "u1"
			} else { // nobody has seen it for three years, and people were told
				w.exec(t, `INSERT INTO deletion_state (org_id, announced_at) VALUES ('acme', now() - interval '8 days')`)
				w.exec(t, `UPDATE devices SET status = 'retired', status_at = now() - interval '2 years', unwatched_by = '{}', first_seen = now() - interval '4 years', last_seen = now() - interval '3 years', site_id = 'hq', site_at = now() - interval '3 years' WHERE device_id = $1`, id)
				w.exec(t, `INSERT INTO watched_days (org_id, site_id, day, hours) SELECT 'acme', 'hq', (now() AT TIME ZONE 'UTC')::date - n, 63 FROM generate_series(0, 1500) n ON CONFLICT DO NOTHING`)
				w.exec(t, `INSERT INTO network_watches (org_id, site_id, day, address_space_id, network) SELECT org_id, site_id, day, 'lan', '192.0.2.0/24' FROM watched_days ON CONFLICT DO NOTHING`)
			}
			if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
				why, err := deletion.Delete(t.Context(), tx, o)
				if why != "" {
					t.Errorf("it isn't deleted: %s", why)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			w.want(t, "after the deletion", bothMACs, macC+" active")
			for n, s := range tt.steps {
				m := float64(last + 20*n)
				switch s.does {
				case "forgets":
					delete(r.cache, "192.0.2.50")
				case "learns":
					r.cache["192.0.2.50"] = macB
				case "is cut off": // that doesn't say that the router has forgotten it
					delete(r.cache, "192.0.2.50")
					r.cut = true
				case "is whole again":
					r.cache["192.0.2.50"], r.cut = macB, false
				case "speaks for others":
					w.exec(t, `INSERT INTO responders (org_id, address_space_id, kind, mac, eye_id, target, addresses, since, last_seen) VALUES ('acme', 'lan', 'proxy_arp', $1, 'east', 'office', 20, $2, $2)`, macB, w.at(m-5))
				case "speaks for itself":
					w.exec(t, `DELETE FROM responders`)
				case "loses its VRF":
					w.exec(t, `DELETE FROM infrastructure_vrfs`)
				case "has its VRF again":
					w.exec(t, inVRF)
				case "seen":
					w.deliver(t, i, w.arp(w.at(m-5), macB, "192.0.2.50"))
				}
				read(m, tt.tells, s.first)
				want, events := []string{macC + " active"}, "2"
				if s.there {
					want, events = []string{macB + " active", macC + " active"}, "3"
				}
				w.want(t, name, bothMACs, want...)
				w.want(t, "who's new after that", news, events)
			}
		})
	}
}

// What the router had said before the deletion can arrive later than what it says after it. It isn't taken for a reading in which the
// router had forgotten the device.
func TestIntegrationAnOldEntryAndALateReading(t *testing.T) {
	t.Parallel()
	w, _, _, read := onlyKnownToARouter(t, 3, -3000)
	read(0, true, stale)
	read(20, true, stale)
	w.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, now())`)
	id := w.query(t, `SELECT device_id AS a FROM device_macs WHERE mac = $1`, macB)[0]
	if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		_, err := deletion.Delete(t.Context(), tx, deletion.Order{Org: "acme", Device: id, How: deletion.ByHand, By: "u1"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	read(40, true, stale)
	read(3*24*60+60, true, stale)
	w.want(t, "who's there", bothMACs, macC+" active")
}

// Once a router forgets a deleted device, a late reading from between the deletion and that moment still doesn't bring the
// device back, and tidy removes the note only after the late-reading window has passed.
func TestIntegrationLateReadingAfterForgetAndTidy(t *testing.T) {
	t.Parallel()
	const last = 3*24*60 + 60
	w, i, r, read := onlyKnownToARouter(t, 3, -3000)
	read(0, true, stale)
	read(20, true, stale)
	w.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, now())`)
	id := w.query(t, `SELECT device_id AS a FROM device_macs WHERE mac = $1`, macB)[0]
	if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		_, err := deletion.Delete(t.Context(), tx, deletion.Order{Org: "acme", Device: id, How: deletion.ByHand, By: "u1"})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// The application role cannot list deleted_entries directly.
	var pgErr *pgconn.PgError
	if _, err := w.pool.Exec(t.Context(), `SELECT 1 FROM deleted_entries`); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("direct SELECT on deleted_entries: got %v, want 42501", err)
	}

	hasNote := func() bool {
		t.Helper()
		var ok bool
		if err := w.pool.QueryRow(t.Context(), `SELECT has_deleted_entries('acme', 'router-1', '')`).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}

	// While the router still remembers the device (until IS NULL), tidy never drops the note.
	if err := i.tidy(t.Context(), "acme", w.at(last).Add(30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !hasNote() {
		t.Fatal("tidy removed an unreleased deleted_entries row")
	}

	// The router forgets the device at last+20; a late reading from last+10 (still listing it) stays dropped.
	delete(r.cache, "192.0.2.50")
	read(last+20, true, stale)
	r.cache["192.0.2.50"] = macB
	read(last+10, true, stale)
	w.want(t, "after late reading from before forget", bothMACs, macC+" active")

	// A new reading after the router forgot it counts again.
	read(last+40, true, stale)
	w.want(t, "after re-listed anew", bothMACs, macB+" active", macC+" active")

	// Tidy keeps the released row during the late-reading window and removes it once that window passes.
	if err := i.tidy(t.Context(), "acme", w.at(last+20).Add(lateReadings-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !hasNote() {
		t.Fatal("tidy removed deleted_entries row before lateReadings passed")
	}
	if err := i.tidy(t.Context(), "acme", w.at(last+20).Add(lateReadings+time.Hour)); err != nil {
		t.Fatal(err)
	}
	if hasNote() {
		t.Fatal("tidy kept deleted_entries row after lateReadings passed")
	}
}

// A router that calls every entry reachable has never shown that it distinguishes reachable from stale, so its
// "reachable" after a deletion does not bring the device back; it must forget the entry and list it anew first.
func TestIntegrationRouterCallingEverybodyReachableBringsNobodyBack(t *testing.T) {
	t.Parallel()
	const last = 3*24*60 + 60
	w, _, r, read := onlyKnownToARouter(t, 3, -3000)
	// Skip minute 20 so the router never reports a non-reachable state (router_states.shown stays false).
	read(0, true, reachable)
	read(10, true, reachable)
	w.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, now())`)
	id := w.query(t, `SELECT device_id AS a FROM device_macs WHERE mac = $1`, macB)[0]
	if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		_, err := deletion.Delete(t.Context(), tx, deletion.Order{Org: "acme", Device: id, How: deletion.ByHand, By: "u1"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	read(last, true, reachable)
	read(last+20, true, reachable)
	w.want(t, "still suppressed while router calls every entry reachable", bothMACs, macC+" active")

	delete(r.cache, "192.0.2.50")
	read(last+40, true, reachable)
	r.cache["192.0.2.50"] = macB
	read(last+60, true, reachable)
	w.want(t, "back once router forgets and lists anew", bothMACs, macB+" active", macC+" active")
}
