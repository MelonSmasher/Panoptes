//go:build integration

package ingest

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/results"
)

const (
	// decided is what counts for whoever has an address.
	decided = `SELECT host(b.ip) AS a, coalesce(b.mac::text, 'no MAC') AS b, concat_ws(' ', CASE WHEN e.off THEN 'off' END, 'every ' || e.every, nullif(e.profile, 'default'),
			(SELECT string_agg(concat(p.kind, ' ', p.allowed), ' ' ORDER BY p.kind) FROM picture_choices p WHERE p.org_id = b.org_id AND p.device_id = b.device_id)) AS c
		FROM bindings b LEFT JOIN enrichment_choices e USING (org_id, device_id) WHERE b.closed_at IS NULL ORDER BY b.ip`
	stillWaits = `SELECT device_id AS a, array_to_string(macs, ',') AS b, jsonb_array_length(places) AS c, cardinality(lent) AS d FROM waiting_choices ORDER BY 1`
)

// afterARestore is a world in which what people have decided about these devices waits, and nobody has found them yet. Each is "ID, MAC addresses, address".
func afterARestore(t *testing.T, devices ...[3]string) (*world, *Ingest) {
	t.Helper()
	w := newWorld(t)
	for _, d := range devices {
		w.exec(t, `INSERT INTO waiting_choices (org_id, device_id, off, profile, camera, macs, places) VALUES ('acme', $1, true, 'default', '{"allowed":false,"by":"u","at":"2026-02-01T00:00:00Z"}', $2::text::macaddr[],
			CASE WHEN $3 = '' THEN '[]' ELSE jsonb_build_array(jsonb_build_object('space', 'lan', 'ip', $3::text)) END)`, d[0], "{"+d[1]+"}", d[2])
	}
	return w, w.ingest(t, Config{Enrich: func(ctx context.Context, tx pgx.Tx, org identity.OrgID, r identity.EnrichRequest) error {
		// Whoever asks for a scan has to see what was decided already.
		var waits bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM waiting_choices w JOIN device_macs m ON m.org_id = w.org_id AND m.mac = ANY (w.macs) WHERE m.device_id = $1
			AND (w.places = '[]' OR EXISTS (SELECT FROM bindings b WHERE b.device_id=m.device_id AND b.org_id=m.org_id AND b.closed_at IS NULL)))`, r.Device).Scan(&waits); err != nil {
			return err
		}
		if waits {
			t.Errorf("a scan of %s is asked for, and what was decided about it still waits", r.Device)
		}
		return results.Ask(ctx, tx, org, r.Device, r.Space, r.Reason)
	}})
}

func (w *world) time(t *testing.T, i *Ingest) {
	t.Helper()
	if err := i.passTime(t.Context(), "acme", time.Now()); err != nil {
		t.Fatal(err)
	}
}

// Somebody has turned off scans of a device, and after that the database was restored from a backup that doesn't know it.
func TestIntegrationADecisionWaitsForItsDevice(t *testing.T) {
	t.Parallel()
	w, i := afterARestore(t, [3]string{"before", macA, "192.0.2.99"}, [3]string{"two cards", macC + "," + macR, ""})
	w.exec(t, `UPDATE waiting_choices SET off = false, every = '7 days', profile = 'full', vnc = '{"allowed":true,"by":"u","at":"2026-02-01T00:00:00Z"}', camera = NULL WHERE device_id = 'two cards'`)
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"), w.arp(w.at(0), macB, "192.0.2.11"), w.arp(w.at(0), macC, "192.0.2.12"))
	w.want(t, "what's decided", decided, "192.0.2.10 "+macA+" off camera f", "192.0.2.11 "+macB+" ", "192.0.2.12 "+macC+" ")
	w.want(t, "what still waits", stillWaits, "two cards "+macR+" 0 0")
	// Somebody turns it on again. Nothing brings that back.
	w.exec(t, `DELETE FROM enrichment_settings WHERE off`)
	w.deliver(t, i, w.arp(w.at(5), macA, "192.0.2.20"), w.arp(w.at(6), macR, "192.0.2.13"))
	w.want(t, "what's decided later", decided, "192.0.2.10 "+macA+" camera f", "192.0.2.11 "+macB+" ", "192.0.2.12 "+macC+" ", "192.0.2.13 "+macR+" ", "192.0.2.20 "+macA+" camera f")
	w.want(t, "what waits in the end", stillWaits)
}

// Many devices are first seen by their address only. Until somebody knows which one it is, nobody scans it. Then the router is read, which knows.
func TestIntegrationADeviceThatIsOnlyAnAddressYet(t *testing.T) {
	t.Parallel()
	const at, beside = "198.51.100.10", "198.51.100.11 no MAC "
	type story struct {
		*world
		i *Ingest
		n *lan
	}
	router := func(mac string) func(*testing.T, story) {
		return func(t *testing.T, s story) {
			s.n.boxes["router-1"].cache[at] = mac
			s.n.reads(t, s.world, s.i, 4, "router-1")
		}
	}
	const reallyDecided = `SELECT * FROM (` + decided + `) x WHERE a NOT IN ('192.0.2.1', '198.51.100.1')` // without the router itself
	for name, c := range map[string]struct {
		then  []func(t *testing.T, s story)
		want  []string
		waits []string
	}{
		"it's the one":     {[]func(*testing.T, story){router(farA)}, []string{at + " " + farA + " off camera f", beside}, nil},
		"it's another one": {[]func(*testing.T, story){router(farB)}, []string{at + " " + farB + " ", beside}, []string{"before " + farA + " 1 0"}},
		"somebody explicitly opts out before it proves to be another device": {[]func(*testing.T, story){func(t *testing.T, s story) {
			s.exec(t, `DELETE FROM enrichment_settings`)
			s.exec(t, `INSERT INTO enrichment_settings (org_id, device_id, off, every) SELECT org_id, device_id, true, '4 days' FROM bindings WHERE ip = '198.51.100.10'`)
			s.exec(t, `UPDATE picture_choices SET revision = DEFAULT, said_by = 'other', said_at = now()`)
			s.exec(t, `INSERT INTO picture_choices (org_id, device_id, kind, allowed, said_by, said_at)
				SELECT org_id, device_id, 'vnc', false, 'other', now() FROM bindings WHERE ip = '198.51.100.10'`)
		}, router(farB)}, []string{at + " " + farB + " off every 4 days camera f vnc f", beside}, []string{"before " + farA + " 1 0"}},
		"it's the one, and somebody has turned it on by then": {[]func(*testing.T, story){func(t *testing.T, s story) { s.exec(t, `DELETE FROM enrichment_settings`) }, router(farA)},
			[]string{at + " " + farA + " camera f", beside}, nil},
		"that one turns up somewhere else": {[]func(*testing.T, story){func(t *testing.T, s story) { s.deliver(t, s.i, s.arp(s.at(3), farA, "192.0.2.10")) }},
			[]string{"192.0.2.10 " + farA + " off camera f", at + " no MAC ", beside}, nil},
		"it's one that was there already": {[]func(*testing.T, story){func(t *testing.T, s story) { s.deliver(t, s.i, s.arp(s.at(3), farB, "192.0.2.10")) }, router(farB)},
			[]string{"192.0.2.10 " + farB + " ", at + " " + farB + " ", beside}, []string{"before " + farA + " 1 0"}},
		// Whoever is there can still be that one.
		"that one is only heard": {[]func(*testing.T, story){func(t *testing.T, s story) { s.deliver(t, s.i, s.arp(s.at(3), farA, at)) }}, []string{at + " no MAC off camera f", beside}, []string{"before " + farA + " 1 1"}},
		"that one is heard, and then the router knows": {[]func(*testing.T, story){func(t *testing.T, s story) { s.deliver(t, s.i, s.arp(s.at(3), farA, at)) }, router(farA)},
			[]string{at + " " + farA + " off camera f", beside}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, i := afterARestore(t, [3]string{"before", farA, at})
			n := newLAN()
			r := n.add("router-1", 1)
			r.serves, r.cache = "198.51.100.1", map[string]string{}
			w.deliver(t, i, w.answers(w.at(0), at, "198.51.100.11"))
			w.time(t, i)
			w.want(t, "what's decided at first", decided, at+" no MAC off camera f", beside)
			w.want(t, "what waits", stillWaits, "before "+farA+" 1 1")
			for _, then := range c.then {
				then(t, story{w, i, n})
			}
			w.want(t, "what's decided", reallyDecided, c.want...)
			w.want(t, "what waits then", stillWaits, c.waits...)
		})
	}
}

// Behind some routers, nobody ever learns a MAC address. Then the address is all there is.
func TestIntegrationADeviceThatNeverHadAMAC(t *testing.T) {
	t.Parallel()
	w, i := afterARestore(t, [3]string{"before", "", "198.51.100.10"})
	w.exec(t, `UPDATE waiting_choices SET every = '7 days', profile = 'full', vnc = '{"allowed":true,"by":"u","at":"2026-02-01T00:00:00Z"}'`)
	w.deliver(t, i, w.answers(w.at(0), "198.51.100.10", "198.51.100.11"))
	w.time(t, i)
	w.want(t, "what's decided", decided, "198.51.100.10 no MAC off camera f", "198.51.100.11 no MAC ")
	w.want(t, "what waits", stillWaits)
}

// Whoever deletes a device deletes what waits for it, too.
func TestIntegrationADecisionGoesWithItsDevice(t *testing.T) {
	t.Parallel()
	w, i := afterARestore(t, [3]string{"before", macA + "," + macC, ""})
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"))
	w.want(t, "what waits", stillWaits, "before "+macC+" 0 0")
	w.exec(t, `INSERT INTO device_macs (org_id, mac, address_space_id, device_id) SELECT 'acme', '`+macC+`', '', device_id FROM devices`)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, now())`)
	w.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	id := w.query(t, `SELECT device_id AS a FROM devices`)[0]
	if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		why, err := deletion.Delete(t.Context(), tx, deletion.Order{Org: "acme", Device: id, How: deletion.ByHand, By: "u1"})
		if why != "" {
			t.Errorf("it isn't deleted: %s", why)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w.want(t, "what waits once it's deleted", stillWaits)
}

func TestIntegrationChoicesInEitherDiscoveryOrder(t *testing.T) {
	t.Parallel()
	t.Run("address-only history matches even if the MAC is already known", func(t *testing.T) {
		t.Parallel()
		w, i := afterARestore(t, [3]string{"before", "", "192.0.2.10"})
		w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"))
		w.want(t, "address-only denial", decided, "192.0.2.10 "+macA+" off camera f")
		w.want(t, "address-only choice consumed", stillWaits)
	})
	t.Run("unbound MAC before address", func(t *testing.T) {
		t.Parallel()
		const at = "198.51.100.10"
		w, i := afterARestore(t, [3]string{"before", farA, at})
		w.deliver(t, i, w.arp(w.at(0), farA, at))
		w.deliver(t, i, w.answers(w.at(1), at))
		w.time(t, i)
		w.want(t, "late address", decided, at+" no MAC off camera f")
	})
}
