//go:build integration

package ingest

import (
	"slices"
	"testing"
)

// A switch goes out of service, another takes its name and its address, and then the first one is brought back. While
// it's away, everything is as if it had been deleted, and afterwards as if nothing had happened.
func TestIntegrationOutOfServiceAndBack(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	review := func(minutes float64) {
		t.Helper()
		if err := i.reviewSwitches(t.Context(), "acme", w.at(minutes)); err != nil {
			t.Fatal(err)
		}
	}
	review(1)
	w.exec(t, `UPDATE devices SET notes = 'in the basement' WHERE device_id = (SELECT device_id FROM infrastructure_devices WHERE infrastructure_device_id = 'access-1')`)
	const its = ` WHERE infrastructure_device_id = 'access-1'`
	place := w.query(t, `SELECT device_id AS a FROM infrastructure_devices`+its)
	kept := func() (all []string) {
		t.Helper()
		for _, sql := range []string{
			`SELECT count(*) AS a FROM infrastructure_interfaces` + its, `SELECT count(*) AS a FROM infrastructure_neighbors` + its, `SELECT count(*) AS a FROM forwarding_runs` + its,
			`SELECT count(*) AS a FROM port_states` + its, `SELECT count(*) AS a FROM infrastructure_hardware` + its, `SELECT system_name AS a FROM infrastructure_state` + its,
			`SELECT notes AS b, (SELECT count(*) FROM device_macs m WHERE m.device_id = d.device_id) AS c FROM devices d WHERE device_id = '` + place[0] + `'`,
		} {
			all = append(all, w.query(t, sql)...)
		}
		return all
	}
	was, everyone := kept(), w.query(t, whereEveryoneIs)

	w.exec(t, `UPDATE infrastructure_devices SET out_of_service_at = $1`+its, w.at(1.5))
	w.want(t, "who reads it", `SELECT poller_eye_id AS a, last_poller_eye_id AS b FROM infrastructure_devices`+its, "- east")
	review(2)
	behind := pc + " 30 core-1:0/8 here"
	w.want(t, "where everyone is without it", whereEveryoneIs, behind, pc2+" 40 core-1:0/8 here", printer+" 30 core-1:0/1 here", n.boxes["access-1"].mac(0)+" 1 core-1:0/8 here")
	w.want(t, "where they were", `SELECT count(*) AS a, min(end_reason) AS b FROM location_history`+its, "2 removed")
	w.want(t, "whom core-1 is connected to", `SELECT remote_device_id AS a FROM infrastructure_neighbors WHERE infrastructure_device_id = 'core-1'`, "-")
	w.want(t, "what it is in the inventory", `SELECT kind AS a, status AS b, (SELECT count(*) FROM bindings b WHERE b.device_id = d.device_id AND closed_at IS NULL) AS c
		FROM devices d WHERE device_id = '`+place[0]+`'`, "infrastructure stale 0")
	if is := kept(); !slices.Equal(is, was) {
		t.Errorf("out of service, this is left of it:\n%q\nwant\n%q", is, was)
	}
	if err := i.tidySwitches(t.Context(), "acme", w.at(60*24*400)); err != nil {
		t.Fatal(err)
	}

	// What its eye still had on the way isn't taken.
	for _, d := range w.deliver(t, i, n.read(t, w, w.at(3), "access-1")...) {
		if d.refused == nil {
			t.Error("a reading of a device that's out of service is taken")
		}
	}

	// Its name and its address are free, and nothing of the old one is mixed into the new one.
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
		SELECT org_id, 'new-1', name, address, site_id, address_space_id, 'east' FROM infrastructure_devices`+its)
	review(4)
	w.want(t, "what's known of the new one", `SELECT count(*) AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'new-1'`, "0")

	// It answers at the same address, and has it now.
	n.add("new-1", 3)
	n.boxes["new-1"].ip = "192.0.2.2"
	w.one(t, i, n.read(t, w, w.at(4.2), "new-1")...)
	w.one(t, i, n.read(t, w, w.at(4.5), "new-1")...)
	w.want(t, "who has the address", `SELECT i.infrastructure_device_id AS a, i.device_id <> '`+place[0]+`' AS b FROM bindings b JOIN infrastructure_devices i USING (device_id)
		WHERE host(b.ip) = '192.0.2.2' AND b.closed_at IS NULL`, "new-1 true")

	// The first one comes back, once the new one is out of service.
	w.exec(t, `UPDATE infrastructure_devices SET out_of_service_at = now() WHERE infrastructure_device_id = 'new-1'`)
	w.exec(t, `UPDATE infrastructure_devices SET poller_eye_id = last_poller_eye_id`+its)
	w.want(t, "it's in service", `SELECT out_of_service_at IS NULL AS a, poller_eye_id AS b, last_poller_eye_id AS c FROM infrastructure_devices`+its, "true east -")
	w.one(t, i, n.read(t, w, w.at(5), "core-1", "access-1")...)
	review(6)
	if is := w.query(t, whereEveryoneIs); !slices.Equal(is, everyone) {
		t.Errorf("once it's back, everyone is at\n%q\nwant\n%q", is, everyone)
	}
	w.want(t, "it's active", `SELECT kind AS a, status AS b FROM devices WHERE device_id = '`+place[0]+`'`, "infrastructure active")
	if is := w.query(t, `SELECT device_id AS a FROM infrastructure_devices`+its); !slices.Equal(is, place) {
		t.Errorf("it's another device in the inventory: %v, not %v", is, place)
	}
	if is := kept(); !slices.Equal(is, was) {
		t.Errorf("once it's back, this is known of it:\n%q\nwant\n%q", is, was)
	}
}
