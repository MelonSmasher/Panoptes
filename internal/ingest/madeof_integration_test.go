//go:build integration

package ingest

import (
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Another switch at the same place is noticed at its first reading, and a stack that has lost its master isn't one.
func TestIntegrationWhatWasThereBefore(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	target := &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "access-1"}}}
	engine := &envelopev1.SnmpEngine{Id: []byte("\x80\x00\x7e\xd9\x04core"), Boots: 3, Seconds: 600}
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
			x.Header.SnmpEngine = engine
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
	c.w.want(t, "the engine", `SELECT encode(engine_id, 'hex') AS a, engine_boots AS b, `+fmt.Sprintf(minutes, "engine_started_at", c.w.at(0).Format("2006-01-02T15:04:05Z07:00"))+` AS c FROM infrastructure_hardware`, "80007ed904636f7265 3 5.0")

	interfaces(30, 2)
	is("without its master", "0.0 to 30.0 SN1+SN2 "+two+" ")
	made(31, "SN2", "N/A")
	interfaces(45, 2)
	is("once it has said so", "0.0 to 45.0 SN2 "+two+" ")

	// A new one comes, with the old one's configuration: its name, its address and its engine. It hasn't said its
	// serial number yet, and the old one's isn't taken for its own.
	interfaces(60, 3)
	is("another switch", "0.0 to 45.0 SN2 "+two+" ", "60.0 to 60.0  "+three+" ")
	made(61, "SN3")
	interfaces(75, 3)
	is("with its number", "0.0 to 45.0 SN2 "+two+" ", "60.0 to 75.0 SN3 "+three+" ")

	// It contradicts itself: the number is the same, and none of the ports.
	made(76, "SN3")
	interfaces(90, 1)
	is("it contradicts itself", "0.0 to 45.0 SN2 "+two+" ", "60.0 to 90.0 SN3 "+three+" 90.0")
	interfaces(105, 3)
	is("it doesn't any more", "0.0 to 45.0 SN2 "+two+" ", "60.0 to 105.0 SN3 "+three+" ")

	// An older reading that comes late says nothing about now.
	interfaces(50, 1)
	is("an old reading", "0.0 to 45.0 SN2 "+two+" ", "60.0 to 105.0 SN3 "+three+" ")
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
	read := func(m float64, version uint64, engine string, unit byte) {
		t.Helper()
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
			x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: &envelopev1.SnmpInterfacesRows{Interfaces: rows}}
		})
		if env.ConfigVersion = nil; version > 0 {
			env.ConfigVersion = proto.Uint64(version)
		}
		c.w.one(t, c.i, env)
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
	is("without a signature", "nobody", "engine-2")
	read(75, 8, "engine-2", 1)
	is("signed again", "engine-2", "engine-2")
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
