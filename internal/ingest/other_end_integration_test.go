//go:build integration

package ingest

import (
	"net"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A core isn't asked for its neighbors, because its version could crash over that. dist-1 hears it over EDP, and says on which of the core's
// ports it is. access-1 is behind dist-1, and so are its addresses on the core's port.
type oneSided struct {
	*world
	n     *lan
	i     *Ingest
	clock time.Time
	// says is the port of the core that dist-1 names, by its number.
	says uint32
	// few leaves only one address in the core's table, on the port to dist-1, and quiet has dist-1 forget that one for a moment.
	few, quiet bool
	// unasked says that nobody asks the core for its neighbors at all.
	unasked bool
}

const (
	coresPort = `SELECT role AS a, role_reason AS b, leads_to AS c FROM infrastructure_interfaces WHERE infrastructure_device_id = 'core-1' AND name = '0/5'`
	pc2Is     = `SELECT infrastructure_device_id || ':' || port AS a FROM locations WHERE mac = '` + pc2 + `'`
)

func newOneSided(t *testing.T) *oneSided {
	x := &oneSided{world: newWorld(t), n: newLAN(), says: 5}
	x.onOneDay(500)
	x.clock = x.at(0)
	x.i = x.ingest(t, Config{Now: func() time.Time { return x.clock }})
	names := []string{"core-1", "dist-1", "access-1"}
	for k, name := range names {
		x.n.add(name, k+1)
	}
	x.n.connect("core-1", 5, "dist-1", 8)
	x.n.connect("dist-1", 1, "access-1", 7)
	x.n.plug(printer, "core-1", 1, 30)
	x.n.plug(pc, "access-1", 1, 30)
	x.n.plug(macNo(1), "dist-1", 2, 30) // with others on the same port, the core's looks nearer if it has only one of them
	x.n.plug(macNo(2), "dist-1", 2, 30)
	x.n.registerAt(t, x.world, x.at(-5000), names...)
	return x
}

// reads has some switches read, one after the other. The core says nothing about its neighbors, and nobody hears it over LLDP.
func (x *oneSided) reads(t *testing.T, minute float64, names ...string) {
	t.Helper()
	x.clock = x.at(minute + 2)
	for _, name := range names {
		envs := x.n.read(t, x.world, x.at(minute), name)
		var core net.HardwareAddr
		for _, env := range envs {
			c := env.GetSnapshot()
			if l := c.GetSnmpLldp(); l != nil {
				l.Neighbors = slices.DeleteFunc(l.Neighbors, func(n *envelopev1.LldpNeighborRow) bool {
					if n.GetSystem().GetSystemName() == "core-1" {
						core = n.GetSystem().GetChassisId().GetValue()
						return true
					}
					return name == "core-1"
				})
			}
			if f := c.GetSnmpFdb(); f != nil {
				f.Entries = slices.DeleteFunc(f.Entries, func(e *envelopev1.FdbRow) bool {
					mac := macOf(e.Mac).String()
					return x.few && name == "core-1" && mac != pc2 && mac != printer || x.quiet && name == "dist-1" && mac == pc2
				})
			}
		}
		if x.unasked && name == "core-1" {
			envs = slices.DeleteFunc(envs, func(e *envelopev1.Envelope) bool { return e.GetSnapshot().GetSnmpLldp() != nil })
		}
		x.one(t, x.i, envs...)
		if core == nil || name != "dist-1" {
			continue
		}
		at := x.at(minute + 0.5)
		env := x.message("east", envelopev1.Kind_KIND_SNAPSHOT, at.Add(time.Second))
		row := &envelopev1.EdpNeighborRow{LocalIfIndex: 8, DeviceId: append([]byte{0, 0}, core...), Name: proto.String("core-1"), Slot: proto.Uint32(0), Port: proto.Uint32(x.says)}
		env.Payload = &envelopev1.Envelope_Snapshot{Snapshot: &envelopev1.SnapshotChunk{
			ChunkCount: 1, Rows: &envelopev1.SnapshotChunk_SnmpEdp{SnmpEdp: &envelopev1.SnmpEdpRows{Neighbors: []*envelopev1.EdpNeighborRow{row}}},
			Header: &envelopev1.SnapshotHeader{
				SnapshotId: "s" + env.GetMessageId(), Method: envelopev1.Method_METHOD_SNMP_EDP, Complete: true, StartedAt: timestamppb.New(at), CompletedAt: timestamppb.New(at.Add(time.Second)),
				Target: &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: name}}},
			},
		}}
		x.one(t, x.i, env)
	}
}

// The core's port leads to the one that's there, and not to whoever comes first behind it. It's right with the next table after an update, and
// nobody is told of anything then, whether the port led to a wrong switch or seemed to have computers on it.
func TestIntegrationWhatOnlyTheOtherEndSays(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		few    bool
		before string
		first  string // whose table comes first after the update
	}{
		"it led to a switch behind that one": {false, "uplink address access-1", "access-1"},
		"it seemed to have a computer on it": {true, "edge  -", "dist-1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newOneSided(t)
			x.few, x.says = tt.few, 77 // which is none of the core's, so nobody can tell yet
			x.reads(t, 5, "core-1", "dist-1", "access-1")
			x.reads(t, 20, "core-1", "dist-1", "access-1")
			x.n.plug(pc2, "dist-1", 2, 30)
			x.reads(t, 120, "core-1", "dist-1", "access-1")
			x.quiet = tt.few
			x.reads(t, 135, "core-1", "dist-1", "access-1")
			x.quiet = false
			x.want(t, "what dist-1 hears", `SELECT protocol AS a, remote_device_id AS b, remote_interface AS c FROM infrastructure_neighbors WHERE infrastructure_device_id = 'dist-1' AND port = '0/8' AND current`, "edp core-1 ")
			x.want(t, "the core's port before", coresPort, tt.before)
			if tt.few {
				x.want(t, "where the computer seems to be", pc2Is, "core-1:0/5")
			}

			// From here on, somebody can. It has been said for hours.
			x.says = 5
			x.exec(t, `UPDATE infrastructure_neighbors SET remote_port = '5', remote_interface = '0/5' WHERE protocol = 'edp'`)
			told := x.query(t, news)
			x.clock = x.at(142)
			x.one(t, x.i, only(x.n.read(t, x.world, x.at(140), tt.first), fdb)...)
			check := func(when string) {
				t.Helper()
				x.want(t, "the core's port "+when, coresPort, "uplink neighbor dist-1")
				x.want(t, "where the computer is "+when, pc2Is, "dist-1:0/2")
				x.want(t, "what people are told "+when, news, told...)
			}
			check("with the next table")
			for _, minute := range []float64{150, 165, 230, 290} {
				x.reads(t, minute, "core-1", "dist-1", "access-1")
			}
			check("hours later")
		})
	}
}

// dist-1 is taken away, and nobody reads it any more. The last that it has said would be true for good. access-1 is plugged into the core instead.
// Here, nobody even asks the core for its neighbors.
func TestIntegrationTheOtherEndIsGone(t *testing.T) {
	t.Parallel()
	x := newOneSided(t)
	x.unasked = true
	x.reads(t, 5, "core-1", "dist-1", "access-1")
	x.want(t, "the core's port at first", coresPort, "uplink neighbor dist-1")
	x.reads(t, 20, "core-1", "dist-1", "access-1")
	x.reads(t, 90, "core-1", "dist-1", "access-1")
	x.want(t, "the core's port", coresPort, "uplink neighbor dist-1")
	core := x.n.boxes["core-1"]
	x.n.cables = nil
	core.down = []int{5}
	x.reads(t, 100, "core-1", "access-1")
	x.want(t, "right after it's gone", coresPort, "uplink neighbor dist-1")
	x.n.connect("core-1", 5, "access-1", 7)
	core.down = nil
	for _, minute := range []float64{115, 130, 145, 175} {
		x.reads(t, minute, "core-1", "access-1")
	}
	x.want(t, "with another one there for an hour", coresPort, "uplink address access-1")
}
