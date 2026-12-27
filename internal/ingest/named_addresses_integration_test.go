//go:build integration

package ingest

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// An EXOS switch can end its list of addresses after the first. The names of its interfaces have the others, and they're shown as
// its own. But nobody has seen it there, so whoever is there stays who they are, and nobody looks at the rest.
func TestIntegrationAddressesThatOnlyNamesSay(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1")
	at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
	reads := func(minute float64, method envelopev1.Method, fill func(*envelopev1.SnapshotChunk)) {
		t.Helper()
		w.one(t, i, w.run("east", at(minute), method, gearTarget("core-1"), fill))
	}
	says := func(minute float64, system string) {
		t.Helper()
		reads(minute, envelopev1.Method_METHOD_SNMP_SYSTEM, func(x *envelopev1.SnapshotChunk) {
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{SysName: proto.String("core-1"), SysDescr: &system, SysObjectId: proto.String("1.3.6.1.4.1.1916.2.999")}}
		})
	}
	const (
		mgmt, xlink, down = "Mgmt rtif(192.0.2.1/26)", "xlink rtif(192.0.2.130/29)", "lab rtif(192.0.2.193/27)"
		host              = "00:00:5e:00:53:77"
	)
	interfaces := func(minute float64, names ...string) {
		t.Helper()
		rows := &envelopev1.SnmpInterfacesRows{}
		for n, name := range names {
			state := envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP
			if name == down {
				state = envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_DOWN
			}
			rows.Interfaces = append(rows.Interfaces, &envelopev1.InterfaceRow{IfIndex: uint32(101 + n), IfName: &name, IfType: proto.Uint32(136), Mac: hw("02:00:5e:00:01:01"), OperStatus: &state}) //nolint:gosec // a few
		}
		reads(minute, envelopev1.Method_METHOD_SNMP_INTERFACES, func(x *envelopev1.SnapshotChunk) {
			x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: rows}
		})
	}
	addresses := func(minute float64, rows ...*envelopev1.InterfaceAddressRow) {
		t.Helper()
		reads(minute, envelopev1.Method_METHOD_SNMP_ADDRESSES, func(x *envelopev1.SnapshotChunk) {
			x.Rows = &envelopev1.SnapshotChunk_SnmpAddresses{SnmpAddresses: &envelopev1.SnmpAddressesRows{Addresses: rows}}
		})
	}
	row := func(ip string, index, length uint32) *envelopev1.InterfaceAddressRow {
		return &envelopev1.InterfaceAddressRow{Ip: addr(ip), IfIndex: index, PrefixLength: &length}
	}
	const (
		lists = `SELECT host(ip) AS a, if_index AS b, prefix_length AS c, how AS d FROM (SELECT ip, if_index, prefix_length, 'listed' AS how FROM infrastructure_addresses
			UNION ALL SELECT ip, if_index, prefix_length, 'by name' FROM infrastructure_named_addresses) x ORDER BY ip, how`
		holds = `SELECT host(ip) AS a FROM addresses WHERE router_device_id IS NOT NULL ORDER BY ip`
		whose = `SELECT host(b.ip) AS a, d.kind AS b FROM bindings b JOIN devices d USING (org_id, device_id) WHERE b.closed_at IS NULL ORDER BY b.ip`
	)
	w.one(t, i, w.arp(at(0), host, "192.0.2.130"))
	says(1, "ExtremeXOS (X000-24t) version 30.9.8.7")
	interfaces(2, mgmt, xlink, down)

	addresses(3, row("192.0.2.1", 101, 26))
	named := []string{"192.0.2.1 101 26 listed", "192.0.2.130 102 29 by name", "192.0.2.193 103 27 by name"}
	w.want(t, "what it has, by its list and its names", lists, named...)
	w.want(t, "what it holds", holds, "192.0.2.1")
	w.want(t, "who is where", whose, "192.0.2.1 infrastructure", "192.0.2.130 mac")

	// If the list has just as many, it says all there is. What it said once more stays with the names.
	addresses(63, row("192.0.2.1", 101, 26), row("192.0.2.130", 102, 29), row("192.0.2.199", 103, 27))
	w.want(t, "what it has with a whole list", lists, "192.0.2.1 101 26 listed", "192.0.2.130 102 29 listed", "192.0.2.199 103 27 listed")
	addresses(123, row("192.0.2.1", 101, 26))
	w.want(t, "what it has when the list is short again", lists, named...)

	// The address that it's read at is its own, wherever that's said.
	addresses(183, row("192.0.2.193", 103, 27))
	w.want(t, "what it has if the list leaves out where it answers", lists, "192.0.2.1 101 26 listed", "192.0.2.130 102 29 by name", "192.0.2.193 103 27 listed")

	// Once somebody has seen the switch itself there, it's the switch's.
	w.one(t, i, w.arp(at(200), "02:00:5e:00:01:01", "192.0.2.193"))
	addresses(203, row("192.0.2.1", 101, 26))
	w.want(t, "what it has once it was seen there", lists, named...)
	w.want(t, "what it holds once it was seen there", holds, "192.0.2.1", "192.0.2.193")

	// A VLAN that's gone takes its address along.
	interfaces(240, mgmt, down)
	addresses(243, row("192.0.2.1", 101, 26))
	w.want(t, "what it has without the VLAN", lists, "192.0.2.1 101 26 listed", "192.0.2.193 102 27 by name")

	// With virtual routers that somebody has told apart, a name doesn't say which one it's about.
	w.exec(t, `INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id) VALUES ('acme', 'core-1', 'VR-Lab', 'lan')`)
	addresses(303, row("192.0.2.1", 101, 26))
	w.want(t, "what it has with virtual routers", lists, "192.0.2.1 101 26 listed")
	w.exec(t, `DELETE FROM infrastructure_vrfs`)

	// Another maker's names are only names.
	says(361, "Example Switch 8, version 1.0")
	addresses(363, row("192.0.2.1", 101, 26))
	w.want(t, "what another switch has", lists, "192.0.2.1 101 26 listed")
}

// Whatever goes by the addresses that a switch has knows nothing of those that only names say: such an address can be left alone without the
// switch, what a person has allowed there stays, and no worker is sent there.
func TestIntegrationNamesOfInterfacesDecideNothing(t *testing.T) {
	t.Parallel()
	const mgmt, box, free = "192.0.2.1", "192.0.2.130", "192.0.2.193"
	for name, listed := range map[string]bool{"only names say them": false, "the list has them": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			clock := w.at(0)
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "core-1")
			w.one(t, i, w.arp(w.at(0), macA, box))
			device := w.query(t, `SELECT device_id AS a FROM bindings WHERE closed_at IS NULL`)[0]
			w.exec(t, `INSERT INTO single_approvals (org_id, device_id, generation, address_space_id, ip, port, eye_id, login_id, kind, v3) VALUES ('acme', $1, 'g', 'lan', $2::text::inet, 161, 'east', 'meter', 2, false)`, device, box)
			w.exec(t, `INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', $1::text::cidr)`, free+"/32")

			run := func(minute float64, method envelopev1.Method, fill func(*envelopev1.SnapshotChunk)) {
				t.Helper()
				clock = w.at(minute + 2)
				w.one(t, i, w.run("east", w.at(minute), method, gearTarget("core-1"), fill))
			}
			run(1, envelopev1.Method_METHOD_SNMP_SYSTEM, func(x *envelopev1.SnapshotChunk) {
				x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{
					SysName: proto.String("core-1"), SysDescr: proto.String("ExtremeXOS (X000-24t) version 30.9.8.7"), SysObjectId: proto.String("1.3.6.1.4.1.1916.2.999")}}
			})
			interfaces, addresses := &envelopev1.SnmpInterfacesRows{}, &envelopev1.SnmpAddressesRows{}
			for n, ip := range []string{mgmt, box, free} {
				index := uint32(101 + n) //nolint:gosec // three
				interfaces.Interfaces = append(interfaces.Interfaces, &envelopev1.InterfaceRow{IfIndex: index, IfName: proto.String("v" + ip + " rtif(" + ip + "/26)"), IfType: proto.Uint32(136),
					Mac: hw("02:00:5e:00:01:01"), OperStatus: envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP.Enum()})
				if n == 0 || listed {
					addresses.Addresses = append(addresses.Addresses, &envelopev1.InterfaceAddressRow{Ip: addr(ip), IfIndex: index, PrefixLength: proto.Uint32(26)})
				}
			}
			for _, minute := range []float64{2, 62} {
				run(minute, envelopev1.Method_METHOD_SNMP_INTERFACES, func(x *envelopev1.SnapshotChunk) {
					x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: interfaces}
				})
				run(minute+1, envelopev1.Method_METHOD_SNMP_ADDRESSES, func(x *envelopev1.SnapshotChunk) {
					x.Rows = &envelopev1.SnapshotChunk_SnmpAddresses{SnmpAddresses: addresses}
				})
			}
			// Only gear that's read because of its network is left alone for another of its addresses.
			w.exec(t, `UPDATE infrastructure_devices SET by_network = true`)
			w.exec(t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'core-1', 'x', 'v3', 'reader', 'sha256', 'aes128')`)
			facts, err := mayuse.Facts(t.Context(), w.pool, "acme", "east")
			if err != nil || len(facts) != 1 {
				t.Fatalf("what's known of the switch: %v, %v", facts, err)
			}
			if got := facts[0].ExcludedOther; got != listed {
				t.Errorf("whether the switch is left alone because of the other address is %v, want %v", got, listed)
			}
			names, approvals, where := "2", "1", []string{mgmt}
			if listed {
				names, approvals, where = "0", "0", []string{mgmt, free} // somebody else was seen at the third
			}
			w.want(t, "how many only names say", `SELECT count(*) AS a FROM infrastructure_named_addresses`, names)
			w.want(t, "what's allowed there", `SELECT count(*) AS a FROM single_approvals`, approvals)
			// Workers only go where something is bound.
			w.want(t, "where the switch is", `SELECT host(b.ip) AS a FROM bindings b JOIN infrastructure_devices i USING (org_id, device_id) WHERE b.closed_at IS NULL ORDER BY b.ip`, where...)
			if !listed {
				w.want(t, "who's at the address that nobody was seen at", atAddress(free))
			}
		})
	}
}
