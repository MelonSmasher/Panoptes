//go:build integration

package ingest

import (
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func gearTarget(id string) *envelopev1.Target {
	return &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: id}}}
}

// signedBy says which engine has signed a snapshot, and for how many seconds it had been running then.
func signedBy(x *envelopev1.SnapshotChunk, engine string, boots, seconds uint32) {
	x.Header.SnmpEngine = &envelopev1.SnmpEngine{Id: []byte(engineStart + engine), Boots: boots, Seconds: seconds}
}

func portsOfUnit(unit byte) *envelopev1.SnapshotChunk_SnmpInterfaces {
	rows := &envelopev1.SnmpInterfacesRows{}
	for port := byte(1); port <= 3; port++ {
		rows.Interfaces = append(rows.Interfaces, &envelopev1.InterfaceRow{
			IfIndex: uint32(port), IfName: proto.String(fmt.Sprintf("1/%d", port)), IfType: proto.Uint32(6), Mac: []byte{0, 0, 0x5e, 0, unit, port},
			OperStatus: envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP.Enum(),
		})
	}
	return &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: rows}
}

// What a first look finds is kept beside it. It makes no device, no sighting and no news, and what another eye says, or
// another engine has signed, doesn't count.
func TestIntegrationAFirstLookIsKeptBesideTheTry(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	for _, sql := range []string{
		`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id) VALUES ('acme', 'gear', 'lan', '192.0.2.0/24', 'hq')`,
		`INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l', 'Gear', 'x', 'v3', 'reader', 'sha256', 'aes128')`,
	} {
		w.exec(t, sql)
	}
	try := func(id, ip string) {
		w.exec(t, `INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at)
			VALUES ('acme', $1, 'gear', 'lan', $2, 'east', 'l', now(), $3, true, 'trying', now())`, id, ip, []byte("\x80\x00\x7e\xd9\x04core"))
	}
	try("one", "192.0.2.1")
	try("two", "192.0.2.2")
	try("three", "192.0.2.3")
	system := func(eye, id string, m float64, engine string, serials ...string) *envelopev1.Envelope {
		return w.run(eye, w.at(m), envelopev1.Method_METHOD_SNMP_SYSTEM, gearTarget(id), func(x *envelopev1.SnapshotChunk) {
			signedBy(x, engine, 3, uint32(480+60*m))
			rows := &envelopev1.SnmpSystemRows{SysName: proto.String("attic")}
			for n, s := range serials {
				rows.Units = append(rows.Units, &envelopev1.PhysicalUnitRow{Index: uint32(n + 1), Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, SerialNumber: &s})
			}
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: rows}
		})
	}
	failed := func(id string, m float64, code envelopev1.SnapshotErrorCode) *envelopev1.Envelope {
		return w.run("east", w.at(m), envelopev1.Method_METHOD_SNMP_SYSTEM, gearTarget(id), func(x *envelopev1.SnapshotChunk) {
			x.Header.Complete, x.Header.Errors = false, []*envelopev1.SnapshotError{{Code: code, Message: "no"}}
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{}}
		})
	}
	outbox := w.query(t, `SELECT count(*) AS a FROM outbox`)

	if got := w.deliver(t, i, system("west", "one", 0, "core"))[0].refused; reasonOf(got) != ReasonUnassigned {
		t.Errorf("another eye's first look: %v", got)
	}
	w.one(t, i, failed("one", 1, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT)) // it's tried again
	w.one(t, i, system("east", "one", 2, "core"))
	w.one(t, i, w.run("east", w.at(3), envelopev1.Method_METHOD_SNMP_INTERFACES, gearTarget("one"), func(x *envelopev1.SnapshotChunk) {
		signedBy(x, "core", 3, 660)
		x.Rows = portsOfUnit(7)
	}))
	w.one(t, i, system("east", "one", 4, "core", "SN1", "N/A"))
	w.one(t, i, w.run("east", w.at(5), envelopev1.Method_METHOD_SNMP_ADDRESSES, gearTarget("one"), func(x *envelopev1.SnapshotChunk) {
		signedBy(x, "core", 3, 780)
		x.Rows = &envelopev1.SnapshotChunk_SnmpAddresses{SnmpAddresses: &envelopev1.SnmpAddressesRows{Addresses: []*envelopev1.InterfaceAddressRow{{Ip: addr("192.0.2.1")}, {Ip: addr("127.0.0.1")}}}}
	}))
	w.want(t, "what the first look has found", `SELECT state AS a, system_name AS b, array_to_string(serial_numbers, '+') AS c, cardinality(port_macs) AS d, array_to_string(own_addresses, '+') AS e, units_at > interfaces_at AS f, boots AS g
		FROM gear_tries WHERE try_id = 'one'`, "trying attic SN1 3 192.0.2.1 true 3")

	w.one(t, i, failed("two", 2, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH))
	w.one(t, i, system("east", "three", 2, "somebody else"))
	w.want(t, "how the others have ended", `SELECT try_id AS a, state AS b, ended_at IS NOT NULL AS c, answered_at IS NULL AS d FROM gear_tries WHERE try_id <> 'one' ORDER BY 1`, "three other true true", "two refused true true")
	if got := w.deliver(t, i, system("east", "two", 9, "core"))[0].refused; reasonOf(got) != ReasonUnassigned {
		t.Errorf("a first look that has ended: %v", got)
	}
	w.want(t, "devices", `SELECT count(*) AS a FROM devices`, "0")
	w.want(t, "polled devices", `SELECT count(*) AS a FROM infrastructure_state`, "0")
	w.want(t, "addresses", `SELECT count(*) AS a FROM bindings`, "0")
	w.want(t, "news", `SELECT count(*) AS a FROM outbox`, outbox...)
}

// Gear that's read because of a management network can turn out to be another device at each reading. What that says
// doesn't get into the history of the first one, whatever name and engine it has. By hand, everything is as it was.
func TestIntegrationAnotherDeviceGetsIntoNobodysHistory(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.w.exec(t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'access-1', 'x', 'v3', 'reader', 'sha256', 'aes128') ON CONFLICT DO NOTHING`)
	c.w.exec(t, `UPDATE infrastructure_devices SET by_network = true WHERE infrastructure_device_id = 'access-1'`)
	c.w.exec(t, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id, engine_boots, engine_started_at)
		VALUES ('acme', 'access-1', $1, $1, '{SN1}', '{00:00:5e:00:01:01,00:00:5e:00:01:02,00:00:5e:00:01:03}', $2, 3, $3)`, c.w.at(0), []byte("\x80\x00\x7e\xd9\x04core"), c.w.at(-10))
	target := gearTarget("access-1")
	read := func(m float64, engine string, boots, seconds uint32, unit byte) {
		t.Helper()
		c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_INTERFACES, target, func(x *envelopev1.SnapshotChunk) {
			signedBy(x, engine, boots, seconds)
			x.Rows = portsOfUnit(unit)
		}))
	}
	named := func(m float64, engine string, boots, seconds uint32, name string) {
		t.Helper()
		c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_SYSTEM, target, func(x *envelopev1.SnapshotChunk) {
			signedBy(x, engine, boots, seconds)
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{SysName: &name}}
		}))
	}
	is := func(what, name string, displaced bool) {
		t.Helper()
		c.w.want(t, what, `SELECT s.system_name AS a, d.displaced_at IS NOT NULL AS b FROM infrastructure_devices d JOIN infrastructure_state s USING (org_id, infrastructure_device_id) WHERE d.infrastructure_device_id = 'access-1'`, fmt.Sprintf("%s %t", name, displaced))
	}
	read(1, "core", 3, 11*60, 1)
	named(2, "core", 3, 12*60, "attic")
	is("it goes on", "attic", false)

	named(20, "core", 4, 60, "cellar") // started again, or another one with its configuration: nobody knows yet
	is("before its interfaces are read", "attic", false)
	read(21, "core", 4, 120, 1)
	named(22, "core", 4, 180, "attic 2")
	is("it was only a restart", "attic 2", false)

	named(40, "made up", 1, 60, "attic 3")
	read(41, "made up", 1, 120, 1)
	named(42, "made up", 1, 180, "attic 3")
	is("it has made up another engine", "attic 3", false)

	before := c.w.query(t, `SELECT count(*) AS a, max(last_at) AS b FROM infrastructure_hardware`)
	named(60, "made up", 2, 60, "cellar")
	read(61, "made up", 2, 120, 2) // another one's ports
	if got := c.w.deliver(t, c.i, c.w.run("east", c.w.at(62), envelopev1.Method_METHOD_SNMP_SYSTEM, target, func(x *envelopev1.SnapshotChunk) {
		signedBy(x, "made up", 2, 180)
		x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{SysName: proto.String("cellar")}}
	}))[0].refused; reasonOf(got) != ReasonUnassigned {
		t.Errorf("what it says after that: %v", got)
	}
	is("another device is there", "attic 3", true)
	c.w.want(t, "what it was made of", `SELECT count(*) AS a, max(last_at) AS b FROM infrastructure_hardware`, before...)
	c.w.want(t, "other hardware has signed, and which engine is there is known", `SELECT d.other_at IS NOT NULL AS a, convert_from(substr(a.engine_id, 6), 'UTF8') AS b, a.boots AS c, host(a.ip) = host(d.address) AS d
		FROM infrastructure_devices d JOIN engine_answers a ON a.org_id = d.org_id AND a.eye_id = 'east' WHERE d.infrastructure_device_id = 'access-1'`, "true made up 2 true")
}

// Results come in any order. What's older than what has last said who a device is changes nothing about that: neither which
// engine it has, nor whether it's there.
func TestIntegrationALateReadingDecidesNothing(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.w.exec(t, `UPDATE infrastructure_devices SET by_network = true WHERE infrastructure_device_id = 'access-1'`)
	c.w.exec(t, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, port_macs, engine_id, engine_boots, engine_started_at)
		VALUES ('acme', 'access-1', $1, $1, '{00:00:5e:00:01:01,00:00:5e:00:01:02,00:00:5e:00:01:03}', $2, 3, $1)`, c.w.at(0), []byte("\x80\x00\x7e\xd9\x04core"))
	read := func(m float64, engine string, boots, seconds uint32, unit byte) {
		t.Helper()
		c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_INTERFACES, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
			signedBy(x, engine, boots, seconds)
			x.Rows = portsOfUnit(unit)
		}))
	}
	is := func(what, want string) {
		t.Helper()
		c.w.want(t, what, `SELECT h.engine_boots AS a, d.displaced_at IS NULL AS b FROM infrastructure_devices d JOIN infrastructure_hardware h USING (org_id, infrastructure_device_id) WHERE d.infrastructure_device_id = 'access-1'`, want)
	}
	read(20, "core", 4, 60, 1)
	is("it has started again", "4 true")
	c.w.one(t, c.i, c.w.run("east", c.w.at(15), envelopev1.Method_METHOD_SNMP_SYSTEM, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
		signedBy(x, "core", 3, 15*60)
		x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{Units: []*envelopev1.PhysicalUnitRow{{Index: 1, Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, SerialNumber: proto.String("SN1")}}}}
	}))
	read(14, "core", 3, 14*60, 1)
	is("from before that", "4 true")
	read(16, "other", 7, 60, 2)
	is("another device was there then", "4 true")
	read(40, "other", 7, 25*60, 2)
	is("it's there now", "4 false")
}

// After a power cut, the first switch of a stack answers minutes before the others, and lists its own chassis. That's no part of
// a stack that has split.
func TestIntegrationAStackThatIsStartingHasntSplit(t *testing.T) {
	t.Parallel()
	for seconds, displaced := range map[uint32]string{180: "false", 900: "true"} {
		c := newClocked(t)
		c.w.exec(t, `UPDATE infrastructure_devices SET by_network = true WHERE infrastructure_device_id = 'access-1'`)
		c.w.exec(t, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id, engine_boots, engine_started_at)
			VALUES ('acme', 'access-1', $1, $1, '{SN1,SN2,SN3,SN4}', '{00:00:5e:00:11:01}', $2, 3, $1)`, c.w.at(0), []byte("\x80\x00\x7e\xd9\x04core"))
		c.w.one(t, c.i, c.w.run("east", c.w.at(60), envelopev1.Method_METHOD_SNMP_SYSTEM, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
			signedBy(x, "core", 4, seconds)
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{Units: []*envelopev1.PhysicalUnitRow{{Index: 1, Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, SerialNumber: proto.String("SN1")}}}}
		}))
		c.w.want(t, fmt.Sprintf("up for %d seconds", seconds), `SELECT displaced_at IS NOT NULL AS a FROM infrastructure_devices WHERE infrastructure_device_id = 'access-1'`, displaced)
	}
}

// The same goes for a first look.
func TestIntegrationAFirstLookGoesByTheNewest(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id) VALUES ('acme', 'gear', 'lan', '192.0.2.0/24', 'hq')`)
	w.exec(t, `INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l', 'Gear', 'x', 'v3', 'reader', 'sha256', 'aes128')`)
	w.exec(t, `INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at)
		VALUES ('acme', 'one', 'gear', 'lan', '192.0.2.1', 'east', 'l', now(), $1, true, 'trying', now())`, []byte("\x80\x00\x7e\xd9\x04core"))
	for _, x := range []struct {
		minute         float64
		boots, seconds uint32
		unit           byte
	}{{10, 4, 60, 1}, {8, 3, 600, 2}, {9.5, 4, 30, 3}} {
		w.one(t, i, w.run("east", w.at(x.minute), envelopev1.Method_METHOD_SNMP_INTERFACES, gearTarget("one"), func(c *envelopev1.SnapshotChunk) {
			signedBy(c, "core", x.boots, x.seconds)
			c.Rows = portsOfUnit(x.unit)
		}))
	}
	w.want(t, "the first look", `SELECT state AS a, substr(port_macs[1]::text, 13) AS b, boots AS c, answered_at = first_answered_at AS d FROM gear_tries`, "trying 01:01 4 true")
}

// An address is a device's own if it says so. Of gear in a management network, nobody has said that it's at its address.
func TestIntegrationGearSaysWhichAddressesAreItsOwn(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		byNetwork bool
		lists     []string
		want      string // whether it's its own address, and how many it has
	}{{true, []string{"192.0.2.200"}, "false 1"}, {true, nil, "true 1"}, {false, []string{"192.0.2.200"}, "true 2"}} {
		c := newClocked(t)
		c.w.exec(t, `UPDATE infrastructure_devices SET by_network = $1 WHERE infrastructure_device_id = 'access-1'`, test.byNetwork)
		// It has signed before, and goes on without a break. Nothing is taken from one that nobody knows.
		c.w.exec(t, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, engine_id, engine_boots, engine_started_at) SELECT 'acme', 'access-1', $1, $1, $2, 3, $1::timestamptz - interval '10 minutes'`,
			c.w.at(0), []byte("\x80\x00\x7e\xd9\x04core"))
		c.w.one(t, c.i, c.w.run("east", c.w.at(0), envelopev1.Method_METHOD_SNMP_ADDRESSES, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
			signedBy(x, "core", 3, 600)
			rows := &envelopev1.SnmpAddressesRows{}
			for _, ip := range test.lists {
				rows.Addresses = append(rows.Addresses, &envelopev1.InterfaceAddressRow{Ip: addr(ip), IfIndex: 1})
			}
			x.Rows = &envelopev1.SnapshotChunk_SnmpAddresses{SnmpAddresses: rows}
		}))
		c.w.want(t, fmt.Sprintf("%v", test), `SELECT EXISTS (SELECT 1 FROM infrastructure_addresses a JOIN infrastructure_devices d USING (org_id, infrastructure_device_id) WHERE d.infrastructure_device_id = 'access-1' AND a.ip = d.address) AS a,
			(SELECT count(*) FROM infrastructure_addresses WHERE infrastructure_device_id = 'access-1') AS b`, test.want)
	}
}

// A stack that has lost some of its switches goes on at its address without a break, as long as at least half is there.
func TestIntegrationHalfAStackGoesOn(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		left      int
		seconds   uint32
		displaced string
	}{{3, 600, "false"}, {2, 600, "false"}, {1, 600, "true"}, {1, 120, "starting"}} {
		left, seconds, displaced := x.left, x.seconds, x.displaced
		c := newClocked(t)
		c.w.exec(t, `UPDATE infrastructure_devices SET by_network = true WHERE infrastructure_device_id = 'access-1'`)
		c.w.exec(t, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id, engine_boots, engine_started_at)
			SELECT 'acme', 'access-1', $1, $1, '{SN1,SN2,SN3,SN4}', (SELECT array_agg(format('00:00:5e:00:%s:%s', to_char(u, 'FM00'), to_char(p, 'FM00'))::macaddr) FROM generate_series(1, 4) u, generate_series(1, 3) p), $2, 3, $1`,
			c.w.at(0), []byte("\x80\x00\x7e\xd9\x04core"))
		c.w.one(t, c.i, c.w.run("east", c.w.at(10), envelopev1.Method_METHOD_SNMP_INTERFACES, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
			signedBy(x, "core", 3+(600-seconds)/480, seconds)
			all := portsOfUnit(1)
			for u := 2; u <= left; u++ {
				for _, r := range portsOfUnit(byte(u)).SnmpInterfaces.GetInterfaces() {
					r.IfIndex, r.IfName = r.IfIndex+uint32(10*u), proto.String(fmt.Sprintf("%d/%d", u, r.IfIndex))
					all.SnmpInterfaces.Interfaces = append(all.SnmpInterfaces.Interfaces, r)
				}
			}
			x.Rows = all
		}))
		c.w.want(t, fmt.Sprintf("%d of 4 are left", left), `SELECT d.displaced_at IS NOT NULL AS a, EXISTS (SELECT 1 FROM infrastructure_interfaces) AS b FROM infrastructure_devices d WHERE infrastructure_device_id = 'access-1'`,
			map[string]string{"true": "true false", "false": "false true", "starting": "false false"}[displaced]) // nothing is taken from one that's starting
	}
}

// Two devices were restored from one configuration, and change places in the middle of a first look. What each has said
// isn't put together.
func TestIntegrationAFirstLookIsAtOneDevice(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id) VALUES ('acme', 'gear', 'lan', '192.0.2.0/24', 'hq')`)
	w.exec(t, `INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l', 'Gear', 'x', 'v3', 'reader', 'sha256', 'aes128')`)
	w.exec(t, `INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at)
		VALUES ('acme', 'one', 'gear', 'lan', '192.0.2.1', 'east', 'l', now(), $1, true, 'trying', now())`, []byte("\x80\x00\x7e\xd9\x04core"))
	for _, x := range []struct {
		minute         float64
		boots, seconds uint32
		unit           byte
	}{{0, 3, 600, 1}, {2, 3, 60, 2}} {
		w.one(t, i, w.run("east", w.at(x.minute), envelopev1.Method_METHOD_SNMP_INTERFACES, gearTarget("one"), func(c *envelopev1.SnapshotChunk) {
			signedBy(c, "core", x.boots, x.seconds)
			c.Rows = portsOfUnit(x.unit)
		}))
	}
	w.want(t, "the first look", `SELECT state AS a, substr(port_macs[1]::text, 13) AS b FROM gear_tries`, "other 01:01")
}

// Gear that hasn't said its serial number yet starts again, and says it before its interfaces are read. There's nothing to
// compare that with, so it isn't taken for another device.
func TestIntegrationASerialNumberBeforeThePorts(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.w.exec(t, `UPDATE infrastructure_devices SET by_network = true WHERE infrastructure_device_id = 'access-1'`)
	c.w.exec(t, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, port_macs, engine_id, engine_boots, engine_started_at)
		VALUES ('acme', 'access-1', $1, $1, '{00:00:5e:00:01:01,00:00:5e:00:01:02,00:00:5e:00:01:03}', $2, 3, $1)`, c.w.at(0), []byte("\x80\x00\x7e\xd9\x04core"))
	c.w.one(t, c.i, c.w.run("east", c.w.at(20), envelopev1.Method_METHOD_SNMP_SYSTEM, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
		signedBy(x, "core", 4, 60)
		x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{Units: []*envelopev1.PhysicalUnitRow{{Index: 1, Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, SerialNumber: proto.String("SN1")}}}}
	}))
	c.w.one(t, c.i, c.w.run("east", c.w.at(21), envelopev1.Method_METHOD_SNMP_INTERFACES, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
		signedBy(x, "core", 4, 120)
		x.Rows = portsOfUnit(1)
	}))
	c.w.want(t, "it's still there", `SELECT displaced_at IS NULL AS a FROM infrastructure_devices WHERE infrastructure_device_id = 'access-1'`, "true")
}

// A stack says one MAC address for all of its ports, which is its master's. That one fails, and it has another one. One of its
// serial numbers says that it's the same. If its interfaces come first, it isn't clear yet, and nobody takes it for another.
func TestIntegrationAStackHasAnotherMaster(t *testing.T) {
	t.Parallel()
	for _, order := range []string{"numbers first", "interfaces first"} {
		c := newClocked(t)
		c.w.exec(t, `UPDATE infrastructure_devices SET by_network = true WHERE infrastructure_device_id = 'access-1'`)
		c.w.exec(t, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id, engine_boots, engine_started_at)
			VALUES ('acme', 'access-1', $1, $1, '{SN1,SN2}', '{00:00:5e:00:11:01}', $2, 3, $1)`, c.w.at(0), []byte("\x80\x00\x7e\xd9\x04core"))
		numbers := func(m float64) {
			c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_SYSTEM, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
				signedBy(x, "core", 4, 900)
				x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{Units: []*envelopev1.PhysicalUnitRow{{Index: 1, Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, SerialNumber: proto.String("SN2")}}}}
			}))
		}
		interfaces := func(m float64) {
			c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_INTERFACES, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
				signedBy(x, "core", 4, 900)
				rows := portsOfUnit(0x12)
				for _, r := range rows.SnmpInterfaces.GetInterfaces() {
					r.Mac = []byte{0, 0, 0x5e, 0, 0x12, 1}
				}
				x.Rows = rows
			}))
		}
		want := "false false"
		if order == "numbers first" {
			numbers(20)
			interfaces(20)
		} else {
			interfaces(20)
			want = "true false" // it's looked at anew, and stays who it is
		}
		c.w.want(t, order, `SELECT displaced_at IS NOT NULL AS a, other_at IS NOT NULL AS b FROM infrastructure_devices WHERE infrastructure_device_id = 'access-1'`, want)
	}
}

// A switch has moved, and its eye doesn't know that yet. It reads whoever is at the old address now, as that switch, and after
// the first look at the new one. That says nothing about the switch.
func TestIntegrationAReadingFromBeforeAMove(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.w.exec(t, `UPDATE infrastructure_devices SET by_network = true, moved_after = 7 WHERE infrastructure_device_id = 'access-1'`)
	c.w.exec(t, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, identity_at, port_macs, engine_id, engine_boots, engine_started_at)
		VALUES ('acme', 'access-1', $1, $1, $1, '{00:00:5e:00:01:01,00:00:5e:00:01:02,00:00:5e:00:01:03}', $2, 3, $1)`, c.w.at(0), []byte("\x80\x00\x7e\xd9\x04core"))
	read := func(m float64, version uint64) error {
		env := c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_INTERFACES, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
			signedBy(x, "other", 7, 900)
			x.Rows = portsOfUnit(2)
		})
		env.ConfigVersion = proto.Uint64(version)
		return c.w.deliver(t, c.i, env)[0].refused
	}
	is := func(what, want string) {
		t.Helper()
		c.w.want(t, what, `SELECT displaced_at IS NOT NULL AS a, EXISTS (SELECT 1 FROM collection_coverage WHERE target = 'access-1') AS b FROM infrastructure_devices WHERE infrastructure_device_id = 'access-1'`, want)
	}
	if got := read(20, 7); reasonOf(got) != ReasonUnassigned {
		t.Errorf("under the config from before: %v", got)
	}
	is("from before the move", "false false")
	_ = read(40, 8)
	is("under the next config, it's really there", "true true")
}

// portsOfUnits are the ports of a stack of these switches.
func portsOfUnits(units ...byte) *envelopev1.SnapshotChunk_SnmpInterfaces {
	all := &envelopev1.SnmpInterfacesRows{}
	for i, unit := range units {
		for _, x := range portsOfUnit(unit).SnmpInterfaces.GetInterfaces() {
			x.IfIndex, x.IfName = uint32(100*i)+x.GetIfIndex(), proto.String(fmt.Sprintf("%d/%d", i+1, x.GetIfIndex())) //nolint:gosec // a few
			all.Interfaces = append(all.Interfaces, x)
		}
	}
	return &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: all}
}

// Hardware that somebody has deleted answers at a later reading of an entry. If the entry is about it, that's left alone from then on. If it only has
// the address of another switch now, or a part of it is in that one, or that one has the same configuration, the other one keeps its entry and its
// login, and nobody has to notice that it isn't read any more. access-1 has the ports 31 and the engine "core", and the deleted one has the ports 32
// and the serial number SD.
func TestIntegrationDeletedGearAnswersALaterReading(t *testing.T) {
	t.Parallel()
	const (
		own       = "{00:00:5e:00:31:01,00:00:5e:00:31:02,00:00:5e:00:31:03}"
		v2c       = `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, pressed_address_at, address_approved_at) VALUES ('acme', 'access-1', 'x', 'v2c', now(), now())`
		itsIs     = `UPDATE deleted_gear SET engine_ids = ARRAY['\x80007ed904'::bytea || '`
		sameStart = 3 // as often as access-1 had started
	)
	type table struct {
		engine string // "": over SNMPv2c
		boots  uint32
		units  []byte   // its ports, or
		serial []string // its serial numbers
		// want is whose entries the deletion has, its engines, how many ports, and its serial numbers, whether access-1 is looked for, and whether that's
		// because of other hardware, how many deletions it counts as itself, and how many ports it has.
		want string
	}
	for name, k := range map[string]struct {
		was, serials, prepare string // what was read of access-1 before
		tables                []table
	}{
		"at the address of another": {was: own, tables: []table{{engine: "another", boots: 4, units: []byte{0x32}, want: "gone-1|another|3|SD|true|true|0|3"}}},
		"at the address of another, and only its engine is known so far": {was: own, prepare: itsIs + `another'::bytea]`, tables: []table{
			{engine: "another", boots: 4, serial: []string{"SD"}, want: "gone-1|another|2|SD|false|false|0|3"},
			{engine: "another", boots: 4, units: []byte{0x32}, want: "gone-1|another|3|SD|true|true|0|3"},
		}},
		"it's the entry itself": {was: "{00:00:5e:00:32:01,00:00:5e:00:32:02,00:00:5e:00:32:03}", tables: []table{{engine: "another", boots: 4, units: []byte{0x32}, want: "access-1+gone-1|another|3|SD|false|false|1|3"}}},
		"a stack has it now": {was: own, serials: "{S1}", tables: []table{
			{engine: "core", boots: 4, units: []byte{0x31, 0x32}, want: "gone-1||0|SD|false|false|0|6"},
			{engine: "core", boots: 4, serial: []string{"S1", "SD"}, want: "gone-1||0||false|false|0|6"},
		}},
		"a stack has it now, as its master": {was: own, serials: "{S1}", prepare: itsIs + `another'::bytea]`, tables: []table{{engine: "another", boots: 9, units: []byte{0x31, 0x32}, want: "gone-1||0|SD|false|false|0|6"}}},
		"a replacement with its configuration": {was: own, serials: "{S1}", prepare: itsIs + `core'::bytea]`, tables: []table{
			{engine: "core", boots: sameStart, units: []byte{0x31}, want: "gone-1|core|2|SD|false|false|0|3"},
			{engine: "core", boots: sameStart, serial: []string{"S1"}, want: "gone-1|core|2|SD|false|false|0|3"},
		}},
		"over SNMPv2c, at the address of another": {was: own, prepare: v2c, tables: []table{{units: []byte{0x32}, want: "gone-1||3|SD|false|true|0|0"}}},
		"over SNMPv2c, at its first look":         {prepare: v2c, tables: []table{{units: []byte{0x32}, want: "access-1+gone-1||3|SD|false|false|0|0"}}},
		"over SNMPv2c, a stack has it now":        {was: own, serials: "{S1}", prepare: v2c, tables: []table{{units: []byte{0x31, 0x32}, want: "gone-1||0|SD|false|false|0|6"}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newClocked(t)
			c.w.exec(t, `UPDATE infrastructure_devices SET by_network = true WHERE infrastructure_device_id = 'access-1'`)
			if k.was != "" {
				c.w.exec(t, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, port_macs, serial_numbers, engine_id, engine_boots, engine_started_at)
					VALUES ('acme', 'access-1', $1, $1, $3::text::macaddr[], coalesce(nullif($4, ''), '{}')::text[], $2, 3, $1)`, c.w.at(0), []byte("\x80\x00\x7e\xd9\x04core"), k.was, k.serials)
			}
			c.w.exec(t, `INSERT INTO deleted_gear (org_id, deleted_gear_id, macs, engine_ids, serial_numbers, addresses, records, deleted_at, deleted_by)
				VALUES ('acme', 'gone', '{00:00:5e:00:32:01,00:00:5e:00:32:02}', '{}', '{SD}', '{}', '{gone-1}', now(), 'admin')`)
			if k.prepare != "" {
				c.w.exec(t, k.prepare)
			}
			read := func(m float64, x table) error {
				method, rows := envelopev1.Method_METHOD_SNMP_INTERFACES, any(nil)
				if x.units == nil {
					method = envelopev1.Method_METHOD_SNMP_SYSTEM
					var units []*envelopev1.PhysicalUnitRow
					for i, serial := range x.serial {
						units = append(units, &envelopev1.PhysicalUnitRow{Index: uint32(i + 1), Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, SerialNumber: proto.String(serial)}) //nolint:gosec // a few
					}
					rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{Units: units}}
				}
				return c.w.deliver(t, c.i, c.w.run("east", c.w.at(m), method, gearTarget("access-1"), func(to *envelopev1.SnapshotChunk) {
					switch {
					case x.engine != "" && x.boots == sameStart:
						signedBy(to, x.engine, x.boots, uint32(60*m))
					case x.engine != "":
						signedBy(to, x.engine, x.boots, uint32(60*(m-19)))
					}
					if system, ok := rows.(*envelopev1.SnapshotChunk_SnmpSystem); ok {
						to.Rows = system
					} else {
						to.Rows = portsOfUnits(x.units...)
					}
				}))[0].refused
			}
			is := func(what string, x table) {
				t.Helper()
				c.w.want(t, what, `SELECT concat_ws('|', array_to_string(g.records, '+'), (SELECT coalesce(string_agg(convert_from(substr(e, 6), 'UTF8'), '+'), '') FROM unnest(g.engine_ids) e), cardinality(g.macs), array_to_string(g.serial_numbers, '+'),
						(d.displaced_at IS NOT NULL)::text, (d.other_at IS NOT NULL)::text,
						(SELECT count(*) FROM gear_by_hardware('acme', ARRAY[h.engine_id], coalesce(h.port_macs, '{}'), coalesce(h.serial_numbers, '{}'))), coalesce(cardinality(h.port_macs), 0)) AS a
					FROM deleted_gear g, infrastructure_devices d LEFT JOIN LATERAL (SELECT * FROM infrastructure_hardware x WHERE x.org_id = 'acme' AND x.infrastructure_device_id = 'access-1' ORDER BY x.first_at DESC LIMIT 1) h ON true
					WHERE d.infrastructure_device_id = 'access-1'`, x.want)
			}
			m, last := 20.0, table{}
			for i, x := range k.tables {
				if err := read(m, x); err != nil {
					t.Fatalf("table %d: %v", i+1, err)
				}
				is(fmt.Sprintf("table %d", i+1), x)
				m, last = m+1, x
			}
			// This was read before the eye had another config. If access-1 is looked for by now, nobody is asked there as access-1 any more.
			var want Reason
			if strings.Contains(last.want, "|true|true|") {
				want = ReasonUnassigned
			}
			if err := read(m, last); (err != nil || want != "") && reasonOf(err) != want {
				t.Errorf("the last one once more: %v, want %q", err, want)
			}
			is("the last one once more", last)
		})
	}
}

// All of a deleted switch is in a stack now, and nothing else is known of the deletion. Then there's nothing left to look for, also after a restore.
func TestIntegrationAllOfADeletedSwitchIsInAStack(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.w.exec(t, `UPDATE infrastructure_devices SET by_network = true WHERE infrastructure_device_id = 'access-1'`)
	c.w.exec(t, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, port_macs, serial_numbers, engine_id, engine_boots, engine_started_at)
		VALUES ('acme', 'access-1', $1, $1, '{00:00:5e:00:31:01,00:00:5e:00:31:02,00:00:5e:00:31:03}', '{S1}', $2, 3, $1)`, c.w.at(0), []byte("\x80\x00\x7e\xd9\x04core"))
	c.w.exec(t, `INSERT INTO deleted_gear (org_id, deleted_gear_id, macs, engine_ids, addresses, deleted_at, deleted_by) VALUES ('acme', 'gone', '{00:00:5e:00:32:01,00:00:5e:00:32:02}', '{}', '{}', now(), 'admin')`)
	c.w.one(t, c.i, c.w.run("east", c.w.at(20), envelopev1.Method_METHOD_SNMP_INTERFACES, gearTarget("access-1"), func(x *envelopev1.SnapshotChunk) {
		signedBy(x, "core", 4, 60)
		x.Rows = portsOfUnits(0x31, 0x32)
	}))
	c.w.want(t, "the deletion is over", `SELECT (SELECT count(*) FROM deleted_gear) AS a, (SELECT string_agg(deleted_gear_id, ',') FROM gear_chosen_again) AS b`, "0 gone")
}

// An eye whose clock is days behind says that a login was refused before it was even tried. It's asked again after a day or a week from then, so what
// counts is that it can't have ended before it began.
func TestIntegrationATryDoesntEndBeforeItBegan(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id) VALUES ('acme', 'gear', 'lan', '192.0.2.0/24', 'hq')`)
	w.exec(t, `INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l', 'Gear', 'x', 'v3', 'reader', 'sha256', 'aes128')`)
	for n, days := range []float64{2, 6} {
		for what, engine := range map[string]string{"refused": "", "other": "somebody else"} {
			id := fmt.Sprintf("%s-%v", what, days)
			w.exec(t, `INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at)
				VALUES ('acme', $1, 'gear', 'lan', $2, 'east', 'l', now(), $3, true, 'trying', now())`, id, fmt.Sprintf("192.0.2.%d", 10*(n+1)+len(engine)), []byte("\x80\x00\x7e\xd9\x04core"))
			w.one(t, i, w.run("east", w.at(-days*24*60), envelopev1.Method_METHOD_SNMP_SYSTEM, gearTarget(id), func(x *envelopev1.SnapshotChunk) {
				if engine != "" {
					signedBy(x, engine, 3, 480)
				} else {
					x.Header.Complete, x.Header.Errors = false, []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, Message: "no"}}
				}
				x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{}}
			}))
		}
	}
	w.want(t, "how they have ended", `SELECT try_id AS a, state AS b, ended_at >= made_at AS c FROM gear_tries ORDER BY 1`, "other-2 other true", "other-6 other true", "refused-2 refused true", "refused-6 refused true")
}
