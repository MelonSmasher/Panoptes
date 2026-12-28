//go:build integration

package ingest

import (
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Another switch at the same place is noticed once an hour has passed, and a stack that has lost its master isn't one.
func TestIntegrationWhatWasThereBefore(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	target := &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "access-1"}}}
	started := -10.0
	// interfaces delivers a reading of the ports of these switches, three each, and one that's virtual.
	interfaces := func(m float64, units ...byte) {
		t.Helper()
		var rows []*envelopev1.InterfaceRow
		for _, u := range units {
			for port := byte(1); port <= 3; port++ {
				x := c.eth(uint32(u)*10+uint32(port), fmt.Sprintf("%d/%d", u, port), upNow, -60)
				x.Mac = []byte{0, 0, 0x5e, 0, u, port}
				rows = append(rows, x)
			}
		}
		vlan := c.eth(900, "vlan30", upNow, -60)
		vlan.IfType, vlan.Mac = proto.Uint32(136), []byte{0, 0, 0x5e, 0, 0xff, 1}
		c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_INTERFACES, target, func(x *envelopev1.SnapshotChunk) {
			x.Header.SnmpEngine = &envelopev1.SnmpEngine{Id: []byte("\x80\x00\x7e\xd9\x04core"), Boots: 3, Seconds: uint32(60 * (m - started))}
			x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: &envelopev1.SnmpInterfacesRows{Interfaces: append(rows, vlan)}}
		}))
	}
	made := func(m float64, serials ...string) {
		t.Helper()
		var units []*envelopev1.PhysicalUnitRow
		for i, s := range serials {
			units = append(units, &envelopev1.PhysicalUnitRow{Index: uint32(i + 1), Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, SerialNumber: &s})
		}
		units = append(units, &envelopev1.PhysicalUnitRow{Index: 99, Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_MODULE, SerialNumber: proto.String("MODULE")})
		c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_SYSTEM, target, func(x *envelopev1.SnapshotChunk) {
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{SysName: proto.String("access-1"), Units: units}}
		}))
	}
	is := func(what string, want ...string) {
		t.Helper()
		at := func(col string) string {
			return fmt.Sprintf("coalesce("+minutes+"::text, '')", col, c.w.at(0).Format("2006-01-02T15:04:05Z07:00"))
		}
		c.w.want(t, what, `SELECT `+at("first_at")+` || ' to ' || `+at("last_at")+` AS a, array_to_string(serial_numbers, '+') AS b,
			(SELECT string_agg(DISTINCT substr(m::text, 13), ' ' ORDER BY substr(m::text, 13)) FROM unnest(port_macs) AS m) AS c, `+at("unclear_since")+` AS d
			FROM infrastructure_hardware ORDER BY first_at`, want...)
	}
	one, two, three := "01:01 01:02 01:03", "02:01 02:02 02:03", "03:01 03:02 03:03"

	interfaces(0, 1, 2)
	is("at first", "0.0 to 0.0  "+one+" "+two+" ")
	made(1, "SN1", "SN2")
	interfaces(15, 1, 2)
	is("once it has said its numbers", "0.0 to 15.0 SN1+SN2 "+one+" "+two+" ")
	c.w.want(t, "the engine", `SELECT encode(engine_id, 'hex') AS a, engine_boots AS b, `+fmt.Sprintf(minutes, "engine_started_at", c.w.at(0).Format("2006-01-02T15:04:05Z07:00"))+` AS c FROM infrastructure_hardware`, "80007ed904636f7265 3 -10.0")

	started = 25
	interfaces(30, 2)
	is("without its master", "0.0 to 30.0 SN1+SN2 "+two+" ")
	made(31, "SN2", "N/A")
	interfaces(45, 2)
	is("once it has said so", "0.0 to 45.0 SN2 "+two+" ")

	// It contradicts itself: the number is the same, and none of the ports.
	made(55, "SN2")
	interfaces(60, 1)
	is("it contradicts itself", "0.0 to 60.0 SN2 "+two+" 60.0")
	interfaces(75, 2)
	is("it doesn't any more", "0.0 to 75.0 SN2 "+two+" ")

	// An older reading that comes late says nothing about now.
	interfaces(50, 3)
	is("an old reading", "0.0 to 75.0 SN2 "+two+" ")

	// A new one comes, with the old one's configuration: its name, its address and its engine. What it says isn't the old one's.
	started = 80
	interfaces(90, 3)
	is("something else, maybe", "0.0 to 75.0 SN2 "+two+" ")
	interfaces(150, 3)
	is("another switch", "0.0 to 75.0 SN2 "+two+" ", "150.0 to 150.0  "+three+" ")
	c.w.want(t, "what it's marked as, and its serial numbers", `SELECT d.displaced_at IS NOT NULL AND d.other_at IS NOT NULL AS a, (SELECT string_agg(serial_number, '+' ORDER BY serial_number) FROM infrastructure_units WHERE class = 'chassis' AND serial_number <> '') AS b FROM infrastructure_devices d`, "true SN2")
}

// A first look has settled which chassis kept the history. The previous system table arrived
// after the previous interfaces, so it would normally be used with the next interfaces.
func TestIntegrationTheLastMemberDoesntSplitAgain(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.w.exec(t, `UPDATE infrastructure_devices SET by_network = true WHERE infrastructure_device_id = 'access-1'`)
	c.w.exec(t, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id, engine_boots, engine_started_at)
		VALUES ('acme', 'access-1', $1, $1, '{SN1,SN2,SN3}', '{00:00:5e:00:03:01}', $2, 3, $1)`, c.w.at(0), []byte(engineStart+"stack"))
	system := func(m float64, serials ...string) {
		t.Helper()
		c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_SYSTEM, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
			signedBy(x, "stack", 3, uint32(m*60))
			rows := &envelopev1.SnmpSystemRows{}
			for i, serial := range serials {
				rows.Units = append(rows.Units, &envelopev1.PhysicalUnitRow{Index: uint32(i + 1), Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, SerialNumber: &serial})
			}
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: rows}
		}))
	}
	interfaces := func(m float64, want string) {
		t.Helper()
		c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_INTERFACES, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
			signedBy(x, "stack", 3, uint32(m*60))
			x.Rows = portsOfUnit(3)
		}))
		c.w.want(t, "members after the interfaces", `SELECT array_to_string(serial_numbers, '+') AS a FROM infrastructure_hardware WHERE part_since IS NULL`, want)
	}
	interfaces(10, "SN1+SN2+SN3")
	system(11, "SN1", "SN2", "SN3")
	c.w.exec(t, `UPDATE infrastructure_hardware SET serial_numbers = '{SN3}', identity_at = $1`, c.w.at(20))
	interfaces(25, "SN3")
	system(26, "SN3")
	system(30, "SN3", "SN4")
	interfaces(35, "SN3+SN4")
}

// Some switches make up the MACs of all their ports. That says nothing about the hardware, and it contradicts nothing
// either, so it's no reason to doubt whom the login is for.
func TestIntegrationPortsThatSayNothing(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	target := &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "access-1"}}}
	for n := range 3 {
		c.w.one(t, c.i, c.w.run("east", c.w.at(float64(15*n)), envelopev1.Method_METHOD_SNMP_INTERFACES, target, func(x *envelopev1.SnapshotChunk) {
			x.Header.SnmpEngine = &envelopev1.SnmpEngine{Id: []byte("engine-1"), Boots: 3, Seconds: 600}
			r := c.eth(1, "1/1", upNow, -60)
			r.Mac = []byte{2, 0, 0x5e, 0, 1, 1}
			x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: &envelopev1.SnmpInterfacesRows{Interfaces: []*envelopev1.InterfaceRow{r}}}
		}))
		c.w.want(t, fmt.Sprintf("reading %d", n+1), `SELECT count(*) AS a, count(unclear_since) AS b FROM infrastructure_hardware`, "1 0")
	}
}

// Whoever signs is whom the login is for, as long as it's clear what's there. What was read under a config from before the
// address or the login changed doesn't count, and that a device has ever taken SNMPv3 isn't forgotten.
func TestIntegrationWhomALoginIsFor(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.w.exec(t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'access-1', 'x', 'v3', 'reader', 'sha256', 'aes128') ON CONFLICT DO NOTHING`)
	target := &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "access-1"}}}
	var bridge []byte
	read := func(m float64, version uint64, engine string, unit byte) {
		t.Helper()
		// Other hardware gets an entry of its own, unless somebody saves this one again until then. See setByHand in internal/api/infrastructure.go.
		c.w.exec(t, `UPDATE infrastructure_devices SET displaced_at = NULL, other_at = NULL`)
		env := c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_INTERFACES, target, func(x *envelopev1.SnapshotChunk) {
			if engine != "" {
				x.Header.SnmpEngine = &envelopev1.SnmpEngine{Id: []byte(engine), Boots: 3, Seconds: 600}
			}
			var rows []*envelopev1.InterfaceRow
			for port := byte(1); port <= 3; port++ {
				r := c.eth(uint32(port), fmt.Sprintf("1/%d", port), upNow, -60)
				r.Mac = []byte{0, 0, 0x5e, 0, unit, port}
				rows = append(rows, r)
			}
			x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: &envelopev1.SnmpInterfacesRows{Interfaces: rows, BaseMac: bridge}}
		})
		if env.ConfigVersion = nil; version > 0 {
			env.ConfigVersion = proto.Uint64(version)
		}
		c.w.one(t, c.i, env)
	}
	// other is something else that answers there from then on. It's marked after an hour, and what comes after that is from when somebody has saved it again.
	other := func(m float64, engine string, unit byte) {
		t.Helper()
		for _, after := range []float64{0, 60, 70} {
			read(m+after, 8, engine, unit)
		}
	}
	is := func(what, now, ever string) {
		t.Helper()
		c.w.want(t, what, `SELECT coalesce(convert_from(s.engine_id, 'UTF8'), 'nobody') AS a, coalesce((SELECT convert_from(h.engine_id, 'UTF8') FROM infrastructure_hardware h ORDER BY first_at DESC LIMIT 1), 'never') AS b
			FROM infrastructure_snmp s WHERE infrastructure_device_id = 'access-1'`, now+" "+ever)
	}
	read(0, 0, "engine-1", 1)
	is("an eye that doesn't name its config", "engine-1", "engine-1")
	c.w.exec(t, `UPDATE infrastructure_snmp SET engine_id = NULL, engine_after = 7`)
	read(15, 7, "engine-1", 1)
	is("read under the config from before", "nobody", "engine-1")
	read(30, 0, "engine-1", 1)
	is("nobody knows under which", "nobody", "engine-1")
	read(45, 8, "engine-2", 1)
	is("read under the new one", "engine-2", "engine-2")
	read(60, 8, "", 1)
	is("without a signature", "engine-2", "engine-2")
	read(75, 8, "engine-2", 1)
	is("signed again", "engine-2", "engine-2")
	read(90, 8, "engine-3", 1)
	is("it has made up another one", "engine-3", "engine-3")
	c.w.want(t, "the ones before, for good", `SELECT convert_from(engine_id, 'UTF8') AS a, round(extract(epoch FROM gone_at - '`+c.w.at(0).Format(time.RFC3339)+`') / 60) AS b FROM infrastructure_former_engines ORDER BY gone_at`, "engine-1 45", "engine-2 90")
	read(105, 8, "", 2)
	is("other hardware, over SNMPv2c", "engine-3", "never")
	other(120, "stranger", 3)
	is("other hardware, and it has signed", "engine-3", "stranger")
	read(205, 8, "stranger", 3)
	is("it's still there", "engine-3", "stranger")
	other(220, "engine-3", 1)
	is("the device is back", "engine-3", "engine-3")
	other(305, "stranger", 3)
	is("the other one is there again", "engine-3", "stranger")
	c.w.exec(t, `UPDATE infrastructure_snmp SET approved_macs = '{00:00:5e:00:03:02}'`)
	read(390, 8, "stranger", 3)
	is("somebody has said that it's the device now", "stranger", "stranger")
	// Its bridge has a MAC address of its own, which is no interface's, and that's the one that was approved.
	bridge = []byte{0, 0, 0x5e, 0, 5, 0x99}
	c.w.exec(t, `UPDATE infrastructure_snmp SET approved_macs = '{00:00:5e:00:05:99}'`)
	other(405, "engine-5", 5)
	is("one that's known by its bridge", "engine-5", "engine-5")
}

// A device that only says its name has signed as well. So its login is for that engine from then on, though nothing says what it's made of.
func TestIntegrationWhoSaysLittleIsPinnedToo(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.w.exec(t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol, engine_after) VALUES ('acme', 'access-1', 'x', 'v3', 'reader', 'sha256', 'aes128', 7) ON CONFLICT DO NOTHING`)
	c.w.exec(t, `UPDATE infrastructure_snmp SET version = 'v3', username = 'reader', auth_protocol = 'sha256', priv_protocol = 'aes128', engine_after = 7 WHERE infrastructure_device_id = 'access-1'`)
	read := func(m float64, version uint64, engine string) {
		t.Helper()
		env := c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_SYSTEM, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
			signedBy(x, engine, 3, 900)
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{SysName: proto.String("access-1")}}
		})
		env.ConfigVersion = proto.Uint64(version)
		c.w.one(t, c.i, env)
	}
	is := func(what, want string) {
		t.Helper()
		c.w.want(t, what, `SELECT coalesce(convert_from(substr(engine_id, 6), 'UTF8'), 'nobody') AS a FROM infrastructure_snmp WHERE infrastructure_device_id = 'access-1'`, want)
	}
	read(5, 7, "before")
	is("under the config from before", "nobody")
	read(20, 8, "core")
	is("it has signed", "core")
	read(35, 8, "other")
	is("another one, and nothing says that it's the same device", "core")
}

// Of the MAC addresses that a device lists in a signed reading, those are its own that an eye has seen at its address. Neither what somebody
// else shows there is, nor what it only lists.
func TestIntegrationWhichMACsAreItsOwn(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.w.exec(t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'access-1', 'x', 'v3', 'reader', 'sha256', 'aes128') ON CONFLICT DO NOTHING`)
	unit, bridge := byte(0x11), []byte(nil)
	read := func(m float64, engine string) {
		t.Helper()
		c.w.exec(t, `UPDATE infrastructure_devices SET displaced_at = NULL, other_at = NULL`) // somebody has saved it again
		c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_INTERFACES, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
			if engine != "" {
				signedBy(x, engine, 3, 900)
			}
			rows := portsOfUnit(unit)
			rows.SnmpInterfaces.BaseMac = bridge
			x.Rows = rows
		}))
	}
	own := func(what, want string) {
		t.Helper()
		c.w.want(t, what, `SELECT array_to_string(own_macs, ',') AS a FROM infrastructure_snmp WHERE infrastructure_device_id = 'access-1'`, want)
	}
	seen := func(mac, at string, m float64) {
		t.Helper()
		c.w.exec(t, `INSERT INTO interface_sightings (org_id, mac, address_space_id, ip, first_at, last_at) SELECT org_id, $1::text::macaddr, address_space_id, CASE WHEN $2 = '' THEN address ELSE $2::text::inet END, $3, $3 FROM infrastructure_devices WHERE infrastructure_device_id = 'access-1'
			ON CONFLICT DO NOTHING`, mac, at, c.w.at(m))
	}
	seen("00:00:5e:00:11:02", "", 1)
	seen("00:00:5e:00:11:03", "198.51.100.7", 1)
	seen("00:00:5e:00:66:01", "", 1)
	read(5, "")
	own("nobody has signed that", "")
	read(20, "core")
	own("seen there, and listed", "00:00:5e:00:11:02")
	c.w.exec(t, `DELETE FROM interface_sightings`)
	read(35, "core")
	own("it stays the device's, also if nobody has seen it for long", "00:00:5e:00:11:02")
	// Its bridge has an address of its own, which is no interface's. An eye has seen that at its address too.
	c.w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'bridge', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	c.w.exec(t, `UPDATE bindings SET closed_at = now(), close_reason = 'absent', relevant_until = now() WHERE closed_at IS NULL AND ip = (SELECT address FROM infrastructure_devices WHERE infrastructure_device_id = 'access-1')`)
	c.w.exec(t, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		SELECT org_id, 'bridge', address_space_id, address, '00:00:5e:00:11:99', 'bridge', 1, now(), now(), now(), '30 minutes' FROM infrastructure_devices WHERE infrastructure_device_id = 'access-1'`)
	bridge = []byte{0, 0, 0x5e, 0, 0x11, 0x99}
	read(42, "core")
	own("its bridge's", "00:00:5e:00:11:02,00:00:5e:00:11:99")
	// Other hardware has its address, and signs a list with a MAC address that's seen there.
	seen("00:00:5e:00:12:01", "", 43)
	unit, bridge = 0x12, nil
	read(44, "stranger")
	read(46, "stranger")
	own("other hardware", "00:00:5e:00:11:02,00:00:5e:00:11:99")
	unit = 0x11
	c.w.exec(t, `UPDATE infrastructure_snmp SET engine_after = 7, own_macs = '{}'`)
	seen("00:00:5e:00:11:01", "", 40)
	read(50, "core")
	own("under a config from before", "")
}

// An SNMP answer never learns or populates approved_macs; only password-confirmed saves and the
// upgrade backfill do.
func TestIntegrationFirstGoodAnswerDoesNotSetApprovedMAC(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.w.exec(t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version) VALUES ('acme', 'access-1', 'x', 'v2c') ON CONFLICT DO NOTHING`)
	c.w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'd1', 1, 'infrastructure', 'active', now(), false, now(), now(), now())`)
	c.w.exec(t, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		SELECT org_id, 'b1', address_space_id, address, '00:00:5e:00:53:01', 'd1', 1, now(), now(), now(), '30 minutes'
		FROM infrastructure_devices WHERE infrastructure_device_id = 'access-1'`)
	target := &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "access-1"}}}
	read := func(m float64, version uint64) {
		t.Helper()
		env := c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_SYSTEM, target, func(x *envelopev1.SnapshotChunk) {
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{SysName: proto.String("access-1")}}
		})
		if env.ConfigVersion = nil; version > 0 {
			env.ConfigVersion = proto.Uint64(version)
		}
		c.w.one(t, c.i, env)
	}
	wantMAC := func(what, want string) {
		t.Helper()
		c.w.want(t, what, `SELECT coalesce(nullif(array_to_string(approved_macs, ','), ''), 'none') AS a FROM infrastructure_snmp WHERE infrastructure_device_id = 'access-1'`, want)
	}
	// An answer from before engine_after doesn't set approved_mac.
	c.w.exec(t, `UPDATE infrastructure_snmp SET engine_after = 5 WHERE infrastructure_device_id = 'access-1'`)
	read(0, 5)
	wantMAC("old config version", "none")

	// An SNMP answer must NEVER learn or pin approved_mac (only password-confirmed saves and migration do).
	read(15, 6)
	wantMAC("SNMP answer must not learn approved_mac", "none")
}

// A switch comes back from a restart with new interface indexes. Its first report has
// only some ports. A delayed report still describes the switch before the restart.
func TestIntegrationOneSwitchAcrossARestart(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	read := func(m float64, boots, seconds uint32, n int) {
		t.Helper()
		c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_INTERFACES, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
			signedBy(x, "access", boots, seconds)
			ports := portsOfUnit(1)
			ports.SnmpInterfaces.Interfaces = ports.SnmpInterfaces.Interfaces[:n]
			for _, port := range ports.SnmpInterfaces.Interfaces {
				port.IfIndex += boots * 10
			}
			x.Rows = ports
		}))
	}
	system := func(m float64, boots, seconds uint32) {
		t.Helper()
		c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_SYSTEM, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
			signedBy(x, "access", boots, seconds)
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{Units: []*envelopev1.PhysicalUnitRow{
				{Index: boots, Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, SerialNumber: proto.String("SN1")},
			}}}
		}))
	}
	system(0, 3, 600)
	read(1, 3, 660, 3)
	read(16, 3, 1560, 3) // Without an address table it takes two readings to enter the inventory.
	const owner = `SELECT d.device_id AS a, h.first_at AS b FROM infrastructure_devices d JOIN infrastructure_hardware h USING (org_id, infrastructure_device_id)
		WHERE d.infrastructure_device_id = 'access-1' AND d.device_id IS NOT NULL`
	before := c.w.query(t, owner)
	if len(before) != 1 {
		t.Fatalf("expected one switch before the restart, got %v", before)
	}
	const hardware = `SELECT array_to_string(serial_numbers, '+') AS a, cardinality(port_macs) AS b, engine_boots AS c, unclear_since IS NULL AS d FROM infrastructure_hardware`
	c.w.want(t, "before the restart", hardware, "SN1 3 3 true")

	read(31, 4, 60, 1)
	read(29, 3, 2340, 3)
	c.w.want(t, "after the old report", hardware, "SN1 1 4 true")
	c.w.want(t, "same history after the old report", owner, before...)
	system(32, 4, 120)
	read(33, 4, 180, 3)
	c.w.want(t, "same hardware", hardware, "SN1 3 4 true")
	c.w.want(t, "same device and history", owner, before...)
	c.w.want(t, "only one switch", `SELECT status AS a FROM devices WHERE kind = 'infrastructure'`, "active")
	c.w.want(t, "chassis listed once", `SELECT serial_number AS a FROM infrastructure_units WHERE class = 'chassis'`, "SN1")
}
