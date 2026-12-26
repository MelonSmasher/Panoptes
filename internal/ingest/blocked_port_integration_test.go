//go:build integration

package ingest

import (
	"testing"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A port has many devices, and loses its link. It comes back, and spanning tree blocks it for two hours. Nobody is seen there then, and
// that doesn't mean that they've left.
func TestIntegrationABlockedPort(t *testing.T) {
	t.Parallel()
	const port = `SELECT leads_on AS a, crowd AS b FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/3'`
	const loud = `SELECT count(*) AS a FROM events WHERE type IN ('device.new_on_port', 'switch.on_port') AND NOT baseline`
	for name, returns := range map[string]int{"everybody is still there": 10, "one computer is there now": 1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), newLAN()
			n.add("access-1", 1)
			for h := range 10 {
				n.plug(macNo(h), "access-1", 3, 30)
			}
			i := w.ingest(t, Config{Now: n.time})
			reads := func(minute float64, state envelopev1.StpPortState) {
				t.Helper()
				if len(w.query(t, `SELECT 1 AS a FROM infrastructure_devices WHERE infrastructure_device_id = 'access-1'`)) == 0 {
					n.registerAt(t, w, w.at(minute-1), "access-1")
				}
				envs := n.read(t, w, w.at(minute), "access-1")
				rows := only(envs, interfaces)[0].GetSnapshot().GetSnmpInterfaces()
				rows.StpBridgeMac, rows.StpRootMac = []byte{2, 0, 0x5e, 0, 0, 1}, []byte{2, 0, 0x5e, 0, 0, 1}
				for _, x := range rows.Interfaces {
					if x.GetIfName() == "0/3" {
						rows.StpPorts = []*envelopev1.StpPortRow{{IfIndex: proto.Uint32(x.IfIndex), State: state}}
					}
				}
				if len(rows.StpPorts) != 1 {
					t.Fatal("port 3 isn't in the list")
				}
				w.one(t, i, envs...)
			}
			const forwards, blocks = envelopev1.StpPortState_STP_PORT_STATE_FORWARDING, envelopev1.StpPortState_STP_PORT_STATE_BLOCKING
			reads(0, forwards)
			reads(60, forwards)
			w.want(t, "at first", port, "true yes")
			n.boxes["access-1"].down = []int{3}
			reads(70, forwards)
			n.boxes["access-1"].down = nil
			for h := range 10 {
				n.hosts[macNo(h)].quiet = true
			}
			for minute := 80.0; minute <= 200; minute += 10 {
				reads(minute, blocks)
			}
			w.want(t, "while it's blocked", port, "true yes")
			reads(210, forwards)
			for h := range returns {
				n.hosts[macNo(h)].quiet = false
			}
			for minute := 220.0; minute <= 260; minute += 10 {
				reads(minute, forwards)
			}
			w.want(t, "it has an hour from when it's let through", port, "true yes")
			for minute := 270.0; minute <= 300; minute += 10 {
				reads(minute, forwards)
			}
			if returns == 10 {
				w.want(t, "in the end", port, "true yes")
				w.want(t, "nobody has done anything", loud, "0")
			} else {
				w.want(t, "in the end", port, "false ")
			}
		})
	}
}
