//go:build integration

package ingest

import (
	"context"
	"testing"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// The first saved device has no binding. Only the second would normally
// ask for an address. By then the first device is already locked.
func TestIntegrationSavedPollOrder(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO devices (org_id,device_id,version,kind,status,status_at,randomized,site_id,first_seen,last_seen,indexed_last_seen)
		SELECT 'acme',id,1,'infrastructure','active',$1,false,'hq',$1,$1,$1 FROM unnest(ARRAY['one','two']) id`, w.at(1))
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id)
		VALUES ('acme','a','first','192.0.2.1','hq','lan','east','one'),('acme','b','second','192.0.2.2','hq','lan','east','two')`)
	w.exec(t, `INSERT INTO addresses (org_id,address_space_id,ip,generation) VALUES ('acme','lan','192.0.2.2',1)`)
	w.exec(t, `INSERT INTO bindings (org_id,binding_id,address_space_id,ip,device_id,generation,opened_at,last_bound,last_observed,source_interval)
		VALUES ('acme','b2','lan','192.0.2.2','two',1,$1,$1,$1,'30 minutes')`, w.at(1))
	tries := 0
	err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		tries++
		if err := lockSwitches(ctx, tx, "acme"); err != nil {
			return err
		}
		n, err := loadNetwork(ctx, tx, "acme")
		if err != nil {
			return err
		}
		sw := newSwitches(tx, "acme", n, i.engineFor(n), newEvidence("acme", w.at(10), n, &i.cfg, nil))
		for _, id := range []string{"a", "b"} {
			p, err := sw.device(ctx, id)
			if err != nil {
				return err
			}
			p.answered = w.at(8)
		}
		return sw.settle(ctx)
	})
	if err != nil {
		t.Fatal(err)
	}
	if tries != 1 {
		t.Errorf("settlement took %d attempts, want one", tries)
	}
	w.want(t, "the two owners", `SELECT router_device_id FROM addresses WHERE org_id = 'acme' ORDER BY ip`, "one", "two")
}

// If the second poll splits an owner, the third can see an older
// binding on what remains. Planning all three would retry forever.
func TestIntegrationSavedPollBoundary(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	m := identity.MustParseMAC("00:00:5e:00:53:01")
	err := i.store.Try(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		s := &switches{Tx: tx, devices: map[string]*polled{
			"a": {deviceRow: deviceRow{Device: "one"}, answered: w.at(1)},
			"b": {deviceRow: deviceRow{Device: "two"}, answered: w.at(1), macs: []identity.MAC{m}},
			"c": {deviceRow: deviceRow{Device: "three"}, answered: w.at(1)},
		}}
		plan, last, err := s.reservePolls(ctx, []string{"a", "b", "c"})
		if err != nil {
			return err
		}
		if plan == nil || last != s.devices["b"] {
			t.Fatal("expected planning to end at the first poll with interface MACs")
		}
		return plan.Check()
	})
	if err != nil {
		t.Fatal(err)
	}
}

// X answered, although the device no longer lists it. A shares X with
// B, and B shares another MAC with C. Starting at A alone misses C.
// A second, equally early answer would reach F instead.
func TestIntegrationSavedPollAnswer(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO devices (org_id,device_id,version,kind,status,status_at,randomized,site_id,first_seen,last_seen,indexed_last_seen)
		SELECT 'acme',id,1,CASE WHEN id IN ('a','d') THEN 'infrastructure' ELSE 'mac' END,'active',$1,false,'hq',$1,$1,$1
		FROM unnest(ARRAY['a','b','c','d','e','f']) id`, w.at(1))
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id)
		VALUES ('acme','first','first','192.0.2.1','hq','lan','east','d'),('acme','last','last','192.0.2.2','hq','lan','east','a')`)
	w.exec(t, `INSERT INTO device_macs (org_id,mac,address_space_id,device_id) VALUES
		('acme','00:00:5e:00:53:01','','a'),('acme','00:00:5e:00:53:01','lab','b'),
		('acme','00:00:5e:00:53:02','','b'),('acme','00:00:5e:00:53:02','lab','c'),
		('acme','00:00:5e:00:53:03','','a'),('acme','00:00:5e:00:53:03','lab','e'),
		('acme','00:00:5e:00:53:04','','e'),('acme','00:00:5e:00:53:04','lab','f')`)
	w.exec(t, `INSERT INTO interface_sightings (org_id,mac,address_space_id,ip,first_at,last_at) VALUES
		('acme','00:00:5e:00:53:01','lan','192.0.2.2',$1,$1),('acme','00:00:5e:00:53:03','lan','192.0.2.2',$1,$1)`, w.at(2))
	w.exec(t, `INSERT INTO bindings (org_id,binding_id,address_space_id,ip,mac,device_id,generation,opened_at,last_bound,last_observed,source_interval) VALUES
		('acme','bc','lab','192.0.2.11','00:00:5e:00:53:02','c',1,$1,$1,$1,'30 minutes'),
		('acme','bf','lab','192.0.2.12','00:00:5e:00:53:04','f',1,$1,$1,$1,'30 minutes')`, w.at(1))
	check := func(want string, interfaces bool) {
		t.Helper()
		attempts := 0
		err := i.store.Try(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			attempts++
			if err := lockSwitches(ctx, tx, "acme"); err != nil {
				return err
			}
			n, err := loadNetwork(ctx, tx, "acme")
			if err != nil {
				return err
			}
			s := newSwitches(tx, "acme", n, i.engineFor(n), newEvidence("acme", w.at(10), n, &i.cfg, nil))
			ids := []string{"first", "last"}
			for _, id := range ids {
				p, err := s.device(ctx, id)
				if err != nil {
					return err
				}
				p.answered = w.at(8)
				if interfaces && id == "last" {
					p.macs = []identity.MAC{identity.MustParseMAC("00:00:5e:00:53:05")}
				}
			}
			plan, last, err := s.reservePolls(ctx, ids)
			if err != nil {
				return err
			}
			if plan == nil || last != s.devices["last"] {
				t.Fatal("the preview must cover both devices")
			}
			for _, id := range ids {
				if err := s.enroll(ctx, s.devices[id], plan, false); err != nil {
					return err
				}
			}
			if err := plan.Check(); err != nil {
				return err
			}
			var got string
			if err := tx.QueryRow(ctx, `SELECT coalesce(string_agg(host(ip),',' ORDER BY ip),'') FROM addresses WHERE org_id='acme' AND address_space_id='lab'`).Scan(&got); err != nil {
				return err
			}
			if got != want {
				t.Errorf("reservation left %q, want %q", got, want)
			}
			return nil
		})
		if err != nil || attempts != 1 {
			t.Fatalf("settling took %d attempts: %v", attempts, err)
		}
	}
	check("192.0.2.11", true)
	w.exec(t, `UPDATE interface_sightings SET first_at=$1 WHERE org_id='acme' AND mac='00:00:5e:00:53:03'`, w.at(1))
	check("192.0.2.12", true)
	check("", false)
}
