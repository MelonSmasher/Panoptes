//go:build integration

package ingest

import (
	"net"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Extreme's switches speak LLDP and EDP. EDP only adds the ones that nobody hears over LLDP.
func TestIntegrationNeighborsOverEDP(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	index := func(port string) (i uint32) {
		t.Helper()
		if err := w.pool.QueryRow(t.Context(), `SELECT if_index FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = $1`, port).Scan(&i); err != nil {
			t.Fatal(err)
		}
		return i
	}
	var core net.HardwareAddr
	if err := w.pool.QueryRow(t.Context(), `SELECT mac FROM infrastructure_neighbors WHERE infrastructure_device_id = 'access-1' AND port = '0/7'`).Scan(&core); err != nil {
		t.Fatal(err)
	}
	reading := func(minutes float64, m envelopev1.Method, c *envelopev1.SnapshotChunk) *envelopev1.Envelope {
		at := w.at(minutes)
		env := w.message("east", envelopev1.Kind_KIND_SNAPSHOT, at.Add(time.Second))
		c.ChunkCount = 1
		c.Header = &envelopev1.SnapshotHeader{
			SnapshotId: "s" + env.GetMessageId(), Method: m, Complete: true, StartedAt: timestamppb.New(at), CompletedAt: timestamppb.New(at.Add(time.Second)),
			Target: &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "access-1"}}},
		}
		env.Payload = &envelopev1.Envelope_Snapshot{Snapshot: c}
		return env
	}
	edp := func(minutes float64) *envelopev1.Envelope {
		row := func(port string, mac net.HardwareAddr, name string, slot, number uint32) *envelopev1.EdpNeighborRow {
			return &envelopev1.EdpNeighborRow{LocalIfIndex: index(port), DeviceId: append([]byte{0, 0}, mac...), Name: proto.String(name), Version: proto.String("30.9.8.7"), Slot: &slot, Port: &number}
		}
		return reading(minutes, envelopev1.Method_METHOD_SNMP_EDP, &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpEdp{SnmpEdp: &envelopev1.SnmpEdpRows{
			Neighbors: []*envelopev1.EdpNeighborRow{row("0/7", core, "core-1", 0, 8), row("0/3", hw("02:00:5e:00:09:09"), "closet-9", 2, 39)},
		}}})
	}
	const neighbors = `SELECT port AS a, protocol AS b, system_name AS c, remote_port AS d, coalesce(remote_device_id, '-') AS e, CASE WHEN protocol = 'edp' THEN description ELSE '' END AS f FROM infrastructure_neighbors
		WHERE infrastructure_device_id = 'access-1' AND current ORDER BY 1`
	w.one(t, i, edp(1))
	w.want(t, "one over each", neighbors, "0/3 edp closet-9 2:39 - Version 30.9.8.7", "0/7 lldp core-1 0/8 core-1 ")

	// The interfaces are read again, and what was read over EDP with them.
	w.one(t, i, only(n.read(t, w, w.at(5), "access-1"), interfaces)...)
	w.want(t, "still", `SELECT count(*) AS a FROM infrastructure_neighbors WHERE infrastructure_device_id = 'access-1' AND current`, "2")

	// Now the other one only speaks EDP.
	w.one(t, i, reading(20, lldp, &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpLldp{SnmpLldp: &envelopev1.SnmpLldpRows{}}}), edp(21))
	w.want(t, "both over EDP", neighbors, "0/3 edp closet-9 2:39 - Version 30.9.8.7", "0/7 edp core-1 8 core-1 Version 30.9.8.7")
	w.want(t, "the port", `SELECT role AS a, role_reason AS b, leads_to AS c FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/7'`, "uplink neighbor core-1")

	// And over LLDP again.
	w.one(t, i, only(n.read(t, w, w.at(35), "access-1"), lldp)...)
	w.one(t, i, edp(36))
	w.want(t, "one over each again", `SELECT port AS a, protocol AS b FROM infrastructure_neighbors WHERE infrastructure_device_id = 'access-1' AND current ORDER BY 1`, "0/3 edp", "0/7 lldp")
}
