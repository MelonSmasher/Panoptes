//go:build integration

package indexer

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// Access points of different makers say very different things about themselves. On each port of the switch core is one
// of them, or something that could be taken for one, and a client that's plugged in there.
func TestIntegrationAccessPointsOfManyMakers(t *testing.T) {
	t.Parallel()
	const all = "{bridge,wlan_access_point}"
	pool := inventory(t)
	const org = "acme"
	polled := func(id, name, typ string) {
		device(t, pool, org, id+"-dev", "infrastructure", "active")
		exec(t, pool, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id)
			VALUES ($1, $2, $3, ('192.0.2.' || (SELECT count(*) + 1 FROM infrastructure_devices))::inet, 'hq', 'lan', $2 || '-dev')`, org, id, name)
		exec(t, pool, `INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at) VALUES ($1, $2, $2, $3)`, org, id, noon)
		if typ != "" {
			exec(t, pool, `INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ($1, $2 || '-dev', $3, 0.9, 'x', '[]', 1, $4)`, org, id, typ, noon)
		}
	}
	type neighbor struct{ protocol, id, name, capabilities, remote string }
	polled("core", "Core", "switch")
	polled("other", "Other switch", "switch")
	clients := 0
	want, got := map[string]string{}, map[string]string{}
	client := func(what, on, port, ap string) {
		clients++
		id, mac := fmt.Sprintf("client-%02d", clients), fmt.Sprintf("00:00:5e:00:53:%02x", clients)
		device(t, pool, org, id, "mac", "active")
		exec(t, pool, `INSERT INTO device_macs (org_id, mac, device_id) VALUES ($1, $2::text::macaddr, $3)`, org, mac, id)
		exec(t, pool, `INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ($1, $2::text::macaddr, 30, $3, $3 || '-dev', $4, $5, $5, true)`,
			org, mac, on, port, noon)
		want[id+" "+what] = ap
	}
	port := 0
	on := func(what, ap string, list ...neighbor) string {
		port++
		name := fmt.Sprintf("0/%d", port)
		exec(t, pool, `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical) VALUES ($1, 'core', $2, $3, 6, true)`, org, name, port)
		for _, n := range list {
			exec(t, pool, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current, remote_device_id)
				VALUES ($1, 'core', $2, $3, $4, 'eth0', $5, $6, $7, $7, true, nullif($8, ''))`, org, name, n.protocol, n.id, n.name, n.capabilities, noon, n.remote)
		}
		client(what, "core", name, ap)
		return name
	}

	polled("attic", "Attic", "WAP")
	on("one that's polled and says what it is", "attic-dev Attic", neighbor{"lldp", "a", "AP-0a1b", all, "attic"})
	polled("hall", "Hall", "WAP")
	on("one that only says that it bridges", "hall-dev Hall", neighbor{"lldp", "b", "ap-hall", "{bridge}", "hall"})
	polled("home", "Home router", "broadband router")
	on("a router with Wi-Fi", "home-dev Home router", neighbor{"lldp", "c", "router", "{bridge,router,wlan_access_point}", "home"})
	polled("fresh", "Fresh", "")
	on("one that nobody has a type for yet", "fresh-dev Fresh", neighbor{"lldp", "d", "ap-fresh", all, "fresh"})
	on("one that isn't polled", " ap-loft", neighbor{"lldp", "e", "ap-loft", all, ""})
	on("one that speaks both protocols, by two names", " ap-shed.example.org", neighbor{"lldp", "02:00:5e:00:00:01", "ap-shed.example.org", all, ""}, neighbor{"cdp", "ap-shed", "ap-shed", "{}", ""})
	on("one without a name", "", neighbor{"lldp", "f", "", all, ""})
	on("a telephone", "", neighbor{"lldp", "g", "phone-7", "{bridge,telephone}", ""})
	on("a telephone and an access point", "", neighbor{"lldp", "h", "phone-8", "{bridge,telephone}", ""}, neighbor{"lldp", "a", "AP-0a1b", all, "attic"})
	on("two with the name that they came with", "", neighbor{"lldp", "i", "OpenWrt", all, ""}, neighbor{"lldp", "j", "OpenWrt", all, ""})
	polled("liar", "Liar", "switch")
	on("a switch that calls itself one", "", neighbor{"lldp", "k", "liar", all, "liar"})
	on("nobody", "")

	// One with two cables, which are a LAG.
	exec(t, pool, `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, lag) VALUES
		($1, 'core', '0/51', 51, 6, true, 'lag1'), ($1, 'core', '0/52', 52, 6, true, 'lag1'), ($1, 'core', 'lag1', 60, 161, false, NULL)`, org)
	exec(t, pool, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current) VALUES
		($1, 'core', '0/51', 'lldp', 'l', 'eth0', 'ap-dome', $3, $2, $2, true), ($1, 'core', '0/52', 'lldp', 'l', 'eth1', 'ap-dome', $3, $2, $2, true)`, org, noon, all)
	client("two cables", "core", "lag1", " ap-dome")

	// One that knows its clients itself, and one that's polled but silent: only its address is on the port.
	client("on its own radio", "attic", "ath0", "attic-dev Attic")
	polled("mute", "Mute", "WAP")
	quiet := on("one that doesn't announce itself", "mute-dev Mute")
	exec(t, pool, `UPDATE infrastructure_state SET carries = jsonb_build_object('mute', jsonb_build_array($2::text)) WHERE org_id = $1 AND infrastructure_device_id = 'core'`, org, quiet)

	// One that isn't polled isn't connected through itself.
	device(t, pool, org, "loft", "mac", "active")
	exec(t, pool, `INSERT INTO device_macs (org_id, mac, device_id) VALUES ($1, '02:00:5e:00:00:05', 'loft')`, org)
	exec(t, pool, `UPDATE infrastructure_neighbors SET mac = '02:00:5e:00:00:05' WHERE neighbor = 'e'`)
	exec(t, pool, `INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ($1, '02:00:5e:00:00:05', 1, 'core', 'core-dev', '0/5', $2, $2, true)`, org, noon)
	want["loft"] = ""

	// Somebody announces the address of that one on a port where it isn't. That doesn't make it an access point.
	exec(t, pool, `INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ($1, 'loft', 'WAP', 0.9, 'x', '[]', 1, $2)`, org, noon)
	impostor := on("somebody with an access point's address", "", neighbor{"lldp", "m", "me", "{station_only}", ""})
	exec(t, pool, `UPDATE infrastructure_neighbors SET mac = '02:00:5e:00:00:05' WHERE port = $1`, impostor)

	// One that isn't polled, and announces a MAC that it doesn't use, but its address.
	device(t, pool, org, "porch", "mac", "active")
	exec(t, pool, `INSERT INTO device_macs (org_id, mac, device_id) VALUES ($1, '02:00:5e:00:00:06', 'porch')`, org)
	exec(t, pool, `INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ($1, 'porch', 'WAP', 0.9, 'x', '[]', 1, $2)`, org, noon)
	exec(t, pool, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ($1, 'porch', 'lan', '198.51.100.6', '02:00:5e:00:00:06', 'porch', 1, $2, $2, $2, '1 minute')`, org, noon)
	known := on("one that's known by its address", " ap-porch", neighbor{"lldp", "n", "ap-porch", "{bridge}", ""})
	exec(t, pool, `UPDATE infrastructure_neighbors SET mac = '02:00:5e:00:00:99', addresses = '{198.51.100.6}' WHERE port = $1`, known)
	exec(t, pool, `INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ($1, '02:00:5e:00:00:06', 1, 'core', 'core-dev', $3, $2, $2, true)`, org, noon, known)
	want["porch"] = ""

	// at_access_point says the same as announced_on_port for every port, though it doesn't ask it about most. One of them is a LAG that
	// another switch shares, and only that one has heard the access point.
	exec(t, pool, `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, twin_device, twin_port) VALUES ($1, 'other', 'lag9', 60, 161, false, 'core', 'lag1')`, org)
	var shared bool
	if err := pool.QueryRow(t.Context(), `SELECT at_access_point($1, 'other', 'lag9')`, org).Scan(&shared); err != nil || !shared {
		t.Errorf("a LAG that two switches share has an access point: %t, %v", shared, err)
	}
	var ports, there, wrong int
	if err := pool.QueryRow(t.Context(), `SELECT count(*), count(*) FILTER (WHERE a), count(*) FILTER (WHERE a IS DISTINCT FROM b) FROM (
			SELECT at_access_point(p.org_id, p.infrastructure_device_id, p.port) AS a, coalesce(is_access_point(p.org_id, p.infrastructure_device_id), false)
				OR EXISTS (SELECT 1 FROM announced_on_port(p.org_id, p.infrastructure_device_id, p.port, NULL) x WHERE x.access_point) AS b
			FROM (SELECT org_id, infrastructure_device_id, name AS port FROM infrastructure_interfaces UNION SELECT org_id, infrastructure_device_id, port FROM locations) p) x`).Scan(&ports, &there, &wrong); err != nil {
		t.Fatal(err)
	}
	if wrong != 0 || there < 5 || there > ports-3 {
		t.Errorf("of %d ports, %d have an access point, and for %d it's not what announced_on_port says", ports, there, wrong)
	}

	var keys []Key
	names := map[string]string{}
	for k := range want {
		var id string
		_, _ = fmt.Sscan(k, &id)
		names[id] = k
		keys = append(keys, Key{org, id})
	}
	devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), keys)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devices {
		locations := Project(d).Locations
		if len(locations) != 1 {
			t.Fatalf("%s is at %v", names[d.DeviceID], locations)
		}
		got[names[d.DeviceID]] = ""
		if ap := locations[0].AP; ap != nil {
			got[names[d.DeviceID]] = ap.ID + " " + ap.Name
		}
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("what they're connected through (-want +got):\n%s", diff)
	}

	// Once it's another kind of device, those who are connected through it have to be indexed again.
	for ap, port := range map[string]string{"loft": "0/5", "porch": known} {
		var missing []string
		if err := dbtest.AppOf(pool).QueryRow(t.Context(), `SELECT coalesce(array_agg(m.device_id), '{}') FROM locations l JOIN device_macs m USING (org_id, mac)
			WHERE l.org_id = $1 AND l.infrastructure_device_id = 'core' AND l.port = $3 AND m.device_id NOT IN (SELECT connected_through($1, $2))`, org, ap, port).Scan(&missing); err != nil || len(missing) > 0 {
			t.Errorf("%v are connected through %s, but it doesn't know them: %v", missing, ap, err)
		}
	}
}

// Asked about the past, a port has who was on it then.
func TestIntegrationWhoWasOnThePort(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	device(t, pool, "acme", "core-dev", "infrastructure", "active")
	exec(t, pool, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', 'core', 'Core', '192.0.2.1', 'hq', 'lan', 'core-dev')`)
	exec(t, pool, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current) VALUES
		('acme', 'core', '0/1', 'lldp', 'a', '', 'ap-old', '{wlan_access_point}', $1, $1::timestamptz + interval '10 hours', false),
		('acme', 'core', '0/1', 'lldp', 'b', '', 'ap-new', '{wlan_access_point}', $1::timestamptz + interval '20 hours', $1::timestamptz + interval '21 hours', true)`, noon)
	for hours, want := range map[string]string{
		"-2": "", "-0.5": "1 ap-old", "5": "1 ap-old", "10.5": "1 ap-old", "15": "", "19.5": "1 ap-new", "100": "1 ap-new",
	} {
		var got string
		if err := dbtest.AppOf(pool).QueryRow(t.Context(), `SELECT coalesce((SELECT how_many || ' ' || name FROM announced_on_port('acme', 'core', '0/1', $1::timestamptz + $2::text::float8 * interval '1 hour')), '')`,
			noon, hours).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("after %s hours, there's %q on the port, want %q", hours, got, want)
		}
	}
}

// What the Wi-Fi is called that a device is on: by its own sign-in, or else by its VLAN, if there's an access point.
func TestIntegrationNamesOfWiFi(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	const org = "acme"
	device(t, pool, org, "core-dev", "infrastructure", "active")
	exec(t, pool, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ($1, 'core', 'Core', '192.0.2.1', 'hq', 'lan', 'core-dev')`, org)
	exec(t, pool, `INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at) VALUES ($1, 'core', 'core', $2)`, org, noon)
	exec(t, pool, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current) VALUES
		($1, 'core', 'ap', 'lldp', 'a', 'eth0', 'ap-a', '{wlan_access_point}', $2, $2, true),
		($1, 'core', 'two', 'lldp', 'b', 'eth0', 'ap-b', '{wlan_access_point}', $2, $2, true), ($1, 'core', 'two', 'lldp', 'c', 'eth0', 'ap-c', '{wlan_access_point}', $2, $2, true)`, org, noon)
	exec(t, pool, `INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ($1, 'nps', 'NPS', 'x')`, org)
	exec(t, pool, `INSERT INTO wifi_names (org_id, site_id, vlan, name) VALUES ($1, 'hq', 30, 'Guests'), ($1, 'hq', 30, 'Lab')`, org)
	exec(t, pool, `INSERT INTO wifi_learned (org_id, site_id, vlan, name) VALUES ($1, 'hq', 30, 'Lab'), ($1, 'hq', 30, 'Staff')`, org)
	want := map[string][]string{}
	n := 0
	at := func(id, port string, vlan int, names ...string) (mac string) {
		n++
		mac = fmt.Sprintf("00:00:5e:00:53:%02x", n)
		device(t, pool, org, id, "mac", "active")
		exec(t, pool, `INSERT INTO device_macs (org_id, mac, device_id) VALUES ($1, $2::text::macaddr, $3)`, org, mac, id)
		exec(t, pool, `INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ($1, $2::text::macaddr, $3, 'core', 'core-dev', $4, $5, $5, true)`,
			org, mac, vlan, port, noon)
		want[id] = names
		return mac
	}
	at("by-its-VLAN", "ap", 30, "Guests", "Lab", "Staff")
	at("behind-one-of-two", "two", 30, "Guests", "Lab", "Staff")
	at("on-a-cable", "desk", 30)
	at("in-a-VLAN-without-a-name", "ap", 31)
	at("in-an-unknown-VLAN", "ap", 0)
	gone := at("was-there", "ap", 30)
	exec(t, pool, `UPDATE locations SET current = false WHERE mac = $1::text::macaddr`, gone)
	own := at("by-its-own-sign-in", "ap", 30, "Staff")
	cable := at("signed-in-and-on-a-cable-now", "desk", 30)
	for _, mac := range []string{own, cable} {
		exec(t, pool, `INSERT INTO signin_wifi (org_id, mac, server_id, name, since, last_at, number, ticks, nas) VALUES ($1, $2::text::macaddr, 'nps', 'Staff', $3, $3, 1, 1, '')`, org, mac, noon)
	}
	exec(t, pool, `INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
		VALUES ($1, 'nps', $2::text::macaddr, 'person', 'S-1-5-21-1', '', $3::timestamptz::date, $3, $3, 1, 2, 2, 'EXAMPLE\sam', '', '', 'Ethernet', '', '')`, org, cable, noon.Add(time.Minute))
	var keys []Key
	for id := range want {
		keys = append(keys, Key{org, id})
	}
	source := NewPostgres(dbtest.AppOf(pool))
	devices, err := source.Devices(t.Context(), keys)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, d := range devices {
		got[d.DeviceID] = Project(d).WiFi
	}
	if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	// A sign-in isn't about any address space.
	some, err := source.DevicesWithin(t.Context(), []Key{{org, "by-its-own-sign-in"}}, []string{"lan"})
	if err != nil || len(some) != 1 || some[0].OwnWiFi != "" {
		t.Errorf("somebody who may only see the LAN gets %+v, %v", some, err)
	}
}

// An access point that's read says what its Wi-Fi is called. That counts for whoever is on a radio with one name, and behind it if it has only
// one. Of a VLAN's names, only those count that it has, unless it can have others.
func TestIntegrationNamesFromAccessPoints(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	const org = "acme"
	for i, id := range []string{"core", "single", "several", "partial", "nowhere"} {
		device(t, pool, org, id+"-dev", "infrastructure", "active")
		exec(t, pool, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ($1, $2, $2, ('192.0.2.' || $3::integer)::inet, 'hq', 'lan', $2 || '-dev')`, org, id, i+1)
		exec(t, pool, `INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at) VALUES ($1, $2, $2, $3)`, org, id, noon)
		if id != "core" {
			exec(t, pool, `INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ($1, $2 || '-dev', 'WAP', 0.9, 'x', '[]', 1, $3)`, org, id, noon)
			exec(t, pool, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current, remote_device_id)
				VALUES ($1, 'core', 'to-' || $2, 'lldp', $2, 'eth0', $2, '{wlan_access_point}', $3, $3, true, $2)`, org, id, noon)
		}
	}
	exec(t, pool, `INSERT INTO infrastructure_wifi (org_id, infrastructure_device_id, name, port, more, since, read_at) VALUES
		($1, 'single', 'Home', 'wlan0', false, $2, $2), ($1, 'single', 'Home', 'wlan1', false, $2, $2), ($1, 'several', 'Home', 'wlan0', false, $2, $2), ($1, 'several', 'Guests', 'wlan1', false, $2, $2),
		($1, 'several', 'Home', 'wlan2', false, $2, $2), ($1, 'partial', 'Corp', 'wlan0', true, $2, $2), ($1, 'nowhere', 'Home', '', false, $2, $2)`, org, noon)
	// It doesn't say which interface has the name. Its radio says that it's Ethernet, like most.
	exec(t, pool, `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical) VALUES ($1, 'nowhere', 'eth0', 1, 6, true), ($1, 'nowhere', 'ath0', 2, 6, true), ($1, 'nowhere', 'attic', 3, 71, false)`, org)
	exec(t, pool, `INSERT INTO wifi_learned (org_id, site_id, vlan, name, signed, taught) VALUES ($1, 'hq', 30, 'Staff', true, false), ($1, 'hq', 50, 'Guests', false, true), ($1, 'hq', 50, 'Lab', true, false)`, org)
	// Another access point is connected to this radio.
	exec(t, pool, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current)
		VALUES ($1, 'several', 'wlan2', 'lldp', 'mesh', 'eth0', 'ap-mesh', '{wlan_access_point}', $2, $2, true)`, org, noon)
	want := map[string][]string{}
	var keys []Key
	at := func(id, on, port string, vlan int, names ...string) {
		mac := fmt.Sprintf("00:00:5e:00:53:%02x", len(keys)+1)
		device(t, pool, org, id, "mac", "active")
		exec(t, pool, `INSERT INTO device_macs (org_id, mac, device_id) VALUES ($1, $2::text::macaddr, $3)`, org, mac, id)
		exec(t, pool, `INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ($1, $2::text::macaddr, $3, $4, $4 || '-dev', $5, $6, $6, true)`, org, mac, vlan, on, port, noon)
		want[id], keys = names, append(keys, Key{org, id})
	}
	at("behind-one-with-one-name", "core", "to-single", 0, "Home")
	at("in-a-VLAN-whose-name-it-doesnt-have", "core", "to-single", 30, "Home")
	at("in-a-VLAN-with-one-that-it-has", "core", "to-several", 50, "Guests")
	at("behind-one-that-can-have-others", "core", "to-partial", 40)
	at("and-in-a-VLAN-with-a-name", "core", "to-partial", 30, "Staff")
	at("on-a-radio-that-can-have-others", "partial", "wlan0", 40)
	at("on-a-radio-with-another-access-point", "several", "wlan2", 40)
	at("behind-one-with-two", "core", "to-several", 40)
	at("on-a-radio", "several", "wlan1", 30, "Guests")
	at("on-a-port-that-is-no-radio", "several", "eth1", 40)
	at("on-a-cable", "core", "desk", 30)
	at("behind-one-that-doesnt-say-where", "core", "to-nowhere", 40, "Home")
	at("on-its-radio", "nowhere", "ath0", 40, "Home")
	at("on-its-other-one", "nowhere", "attic", 40, "Home")
	at("on-its-cable", "nowhere", "eth0", 40)
	devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), keys)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, d := range devices {
		got[d.DeviceID] = Project(d).WiFi
	}
	if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}
