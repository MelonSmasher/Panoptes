//go:build integration

package ingest

import (
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Working out how all switches are wired takes longer the more there are. So a reading that has nothing new about that doesn't do it. Here,
// a port is given another role behind its back, which only stays if nobody looks. There's a case for each table that the wiring reads.
func TestIntegrationWiredOnlyIfSomethingIsNew(t *testing.T) {
	t.Parallel()
	const role = `SELECT role AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'core-1' AND name = '0/1'`
	const addresses, system = envelopev1.Method_METHOD_SNMP_ADDRESSES, envelopev1.Method_METHOD_SNMP_SYSTEM
	forgets := func(sql string) func(*testing.T, *world, *lan) {
		return func(t *testing.T, w *world, _ *lan) { w.exec(t, sql+` WHERE infrastructure_device_id = 'access-1'`) }
	}
	core := func(x *envelopev1.SnapshotChunk) *envelopev1.LldpSystem {
		for _, n := range x.GetSnmpLldp().GetNeighbors() {
			if strings.Contains(n.GetSystem().GetSystemName(), "core-1") {
				return n.GetSystem()
			}
		}
		return nil
	}
	for name, c := range map[string]struct {
		change func(*testing.T, *world, *lan)              // before the reading
		says   func(*testing.T, *envelopev1.SnapshotChunk) // what it has that's different
		of     []envelopev1.Method
		wired  bool
	}{
		"the same neighbors": {of: []envelopev1.Method{lldp}},
		"a neighbor that asks for less power": {change: func(t *testing.T, w *world, _ *lan) {
			w.exec(t, `UPDATE infrastructure_neighbors SET med = '{"power": 6500}' WHERE infrastructure_device_id = 'access-1'`)
		}, says: func(_ *testing.T, x *envelopev1.SnapshotChunk) {
			core(x).Med = &envelopev1.LldpMed{PowerRequired: proto.Uint32(3800)}
		}, of: []envelopev1.Method{lldp}},
		"the same interfaces":     {of: []envelopev1.Method{interfaces}},
		"the same addresses":      {of: []envelopev1.Method{addresses}},
		"the same name":           {of: []envelopev1.Method{system}},
		"all but the hosts":       {of: []envelopev1.Method{system, interfaces, addresses, lldp}},
		"a table of its hosts":    {of: []envelopev1.Method{fdb}, wired: true},
		"another name":            {change: func(_ *testing.T, _ *world, n *lan) { n.boxes["access-1"].sysName = "renamed" }, of: []envelopev1.Method{system}, wired: true},
		"a port without a link":   {change: func(_ *testing.T, _ *world, n *lan) { n.boxes["access-1"].down = []int{3} }, of: []envelopev1.Method{interfaces}, wired: true},
		"one neighbor less":       {change: func(_ *testing.T, _ *world, n *lan) { n.cables = nil }, of: []envelopev1.Method{lldp}, wired: true},
		"one more port":           {change: func(_ *testing.T, _ *world, n *lan) { n.boxes["access-1"].ports = 9 }, of: []envelopev1.Method{interfaces}, wired: true},
		"its links count no more": {change: forgets(`UPDATE infrastructure_state SET interfaces_at = interfaces_at - interval '2 days'`), of: []envelopev1.Method{interfaces}, wired: true},
		// From here on, only the checksum sees it.
		"its place in the inventory": {change: forgets(`UPDATE infrastructure_devices SET device_id = NULL`), of: []envelopev1.Method{interfaces}, wired: true},
		"a port is called something else": {says: func(t *testing.T, x *envelopev1.SnapshotChunk) {
			x.GetSnmpInterfaces().Interfaces[2].IfDescr = proto.String("something else")
		}, of: []envelopev1.Method{interfaces}, wired: true},
		"since when a port has a link": {change: forgets(`DELETE FROM port_states`), of: []envelopev1.Method{interfaces}, wired: true},
		"what spanning tree does":      {change: forgets(`DELETE FROM stp_port_states`), of: []envelopev1.Method{interfaces}, wired: true},
		"an address of its own":        {change: forgets(`DELETE FROM infrastructure_addresses`), of: []envelopev1.Method{addresses}, wired: true},
		"a neighbor that's managed at another address": {says: func(t *testing.T, x *envelopev1.SnapshotChunk) {
			core(x).ManagementAddresses = []*envelopev1.LldpManagementAddress{{Ip: []byte{192, 0, 2, 99}}}
		}, of: []envelopev1.Method{lldp}, wired: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n, i := onADesk(t)
			read := func(minute float64, says func(*testing.T, *envelopev1.SnapshotChunk), of ...envelopev1.Method) {
				t.Helper()
				envs := only(n.read(t, w, w.at(minute), "access-1"), of...)
				for _, env := range envs {
					if x := env.GetSnapshot().GetSnmpInterfaces(); x != nil { // it always speaks spanning tree here
						x.StpBridgeMac, x.StpRootMac = []byte{2, 0, 0x5e, 0, 0, 1}, []byte{2, 0, 0x5e, 0, 0, 1}
						x.StpPorts = []*envelopev1.StpPortRow{{IfIndex: proto.Uint32(x.Interfaces[2].GetIfIndex()), State: envelopev1.StpPortState_STP_PORT_STATE_FORWARDING}}
					}
					if says != nil {
						says(t, env.GetSnapshot())
					}
				}
				for _, d := range w.deliver(t, i, envs...) {
					if d.refused != nil {
						t.Fatal(d.refused)
					}
				}
			}
			read(80, nil, system, interfaces, addresses, lldp)
			if c.change != nil {
				c.change(t, w, n)
			}
			w.exec(t, `UPDATE infrastructure_interfaces SET role = 'unknown', role_reason = 'waiting' WHERE infrastructure_device_id = 'core-1' AND name = '0/1'`)
			read(90, c.says, c.of...)
			want := "unknown"
			if c.wired {
				want = "edge"
			}
			w.want(t, "the port's role", role, want)
			if err := i.reviewSwitches(t.Context(), "acme", w.at(92)); err != nil {
				t.Fatal(err)
			}
			w.want(t, "after the review", role, "edge")
		})
	}
}

type sized struct {
	jetstream.Msg
	bytes int
}

func (m sized) Data() []byte { return make([]byte, m.bytes) }

func TestShareOut(t *testing.T) {
	t.Parallel()
	const tables, ports, half = envelopev1.Method_METHOD_SNMP_FDB, envelopev1.Method_METHOD_SNMP_INTERFACES, switchBytes / 2
	of := func(org, id string, bytes int, x *envelopev1.SnapshotChunk) *incoming {
		return &incoming{Msg: sized{bytes: bytes}, delivery: delivery{message: &message{origin: origin{org: org}, id: id, snapshot: x, received: time.Unix(1, 0)}}}
	}
	device := func(id string, method envelopev1.Method, vlan, chunks uint32) *envelopev1.SnapshotChunk {
		d := &envelopev1.DeviceTarget{InfrastructureDeviceId: id}
		if vlan > 0 {
			d.Context = &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_VlanId{VlanId: vlan}}
		}
		return &envelopev1.SnapshotChunk{ChunkCount: chunks, Header: &envelopev1.SnapshotHeader{Method: method, Target: &envelopev1.Target{Target: &envelopev1.Target_Device{Device: d}}}}
	}
	sweep := &envelopev1.SnapshotChunk{ChunkCount: 1, Header: &envelopev1.SnapshotHeader{}}
	for name, c := range map[string]struct {
		list []*incoming
		want string
	}{
		"each kind by itself": {[]*incoming{of("a", "1", 10, nil), of("a", "2", 10, device("x", tables, 0, 1)), of("b", "3", 10, device("x", tables, 0, 1)), of("a", "4", 10, sweep),
			of("a", "5", 10, device("y", tables, 0, 1)), of("a", "6", 10, device("y", ports, 0, 2)), of("a", "7", 10, nil), of("a", "8", 10, sweep)}, "1+7 4 6 8 2+5 3"},
		"up to a limit": {[]*incoming{of("a", "1", half, device("1", tables, 0, 1)), of("a", "2", half, device("2", tables, 0, 1)), of("a", "3", 1, device("3", tables, 0, 1)),
			of("a", "4", 2*switchBytes, device("4", tables, 0, 1)), of("a", "5", 5, device("5", tables, 0, 1))}, "1+2 3 4 5"},
		"no table twice": {[]*incoming{of("a", "1", 1, device("x", tables, 0, 1)), of("a", "2", 1, device("x", ports, 0, 1)), of("a", "3", 1, device("y", tables, 0, 1)), of("a", "4", 1, device("x", tables, 0, 1)),
			of("a", "5", 1, device("x", ports, 0, 1)), of("a", "6", 1, device("y", tables, 0, 1)), of("a", "7", 1, device("y", tables, 0, 1))}, "1+2+3 4+5+6 7"},
		"a table for each VLAN": {[]*incoming{of("a", "1", 1, device("x", tables, 1, 1)), of("a", "2", 1, device("x", tables, 30, 1)), of("a", "3", 1, device("x", tables, 1, 1))}, "1+2 3"},
	} {
		var got []string
		for _, group := range shareOut(c.list) {
			var ids []string
			for _, in := range group {
				ids = append(ids, in.id)
			}
			got = append(got, strings.Join(ids, "+"))
		}
		if is := strings.Join(got, " "); is != c.want {
			t.Errorf("%s: they go as %s, want %s", name, is, c.want)
		}
	}
}
