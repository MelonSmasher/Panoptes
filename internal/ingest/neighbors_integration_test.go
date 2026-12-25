//go:build integration

package ingest

import (
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// The switch that an eye is plugged into announces itself, long before anyone polls it.
func TestIntegrationNeighborsOfAnEye(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	frame := func(minutes float64, name string, ttl uint32) *envelopev1.Envelope {
		return w.passive(w.at(minutes), envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP, "02:00:5e:02:00:03", "", func(p *envelopev1.PassiveEvent) {
			// The port below the VLANs isn't in any address space.
			p.Interface = &envelopev1.EyeInterface{Name: "eth0"}
			p.Event = &envelopev1.PassiveEvent_Lldp{Lldp: &envelopev1.LldpEvent{TtlSeconds: ttl, System: &envelopev1.LldpSystem{
				ChassisId:  &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS, Value: hw("02:00:5e:02:00:00")},
				PortId:     &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_INTERFACE_NAME, Value: []byte("0/3")},
				SystemName: proto.String(name),
				Capabilities: &envelopev1.LldpCapabilities{Enabled: []envelopev1.LldpCapability{
					envelopev1.LldpCapability_LLDP_CAPABILITY_ROUTER, envelopev1.LldpCapability_LLDP_CAPABILITY_BRIDGE,
				}},
				ManagementAddresses: []*envelopev1.LldpManagementAddress{{Ip: addr("192.0.2.2")}},
			}}}
		})
	}
	seen := `SELECT eye_id AS a, interface AS b, protocol AS c, neighbor AS d, remote_port AS e, system_name AS f, array_to_string(capabilities, ',') AS g, host(addresses[1]) AS h,
		extract(epoch FROM last_seen - first_seen)::int AS i FROM eye_neighbors`
	const row = "east eth0 lldp 02:00:5e:02:00:00 0/3 "
	w.deliver(t, i, frame(0, "", 120), frame(0.5, "access-1", 120), frame(1, "gone", 0))
	w.want(t, "the neighbor", seen, row+"access-1 bridge,router 192.0.2.2 30")
	w.deliver(t, i, frame(1, "access-1", 120))
	w.want(t, "the neighbor half a minute later", seen, row+"access-1 bridge,router 192.0.2.2 30")
	w.deliver(t, i, frame(2, "access-2", 120))
	w.want(t, "the neighbor with another name", seen, row+"access-2 bridge,router 192.0.2.2 120")
	w.deliver(t, i, frame(-1, "access-0", 120))
	w.want(t, "the neighbor after a late frame", seen, row+"access-2 bridge,router 192.0.2.2 180")
	w.deliver(t, i, frame(8, "access-2", 120))
	w.want(t, "the neighbor much later", seen, row+"access-2 bridge,router 192.0.2.2 540")

	for _, c := range []struct {
		days int
		want string
	}{{29, "1"}, {31, "0"}} {
		if err := i.tidySwitches(t.Context(), "acme", w.at(8).Add(time.Duration(c.days)*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		w.want(t, "the neighbors after a while", `SELECT count(*) AS a FROM eye_neighbors`, c.want)
	}
}

// Each of these frames is by another machine, if you ask it. The map and the suggestions read all of them.
func TestIntegrationOneDeviceIsFewNeighbors(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	frame := func(at time.Time, protocol envelopev1.PassiveProtocol, mac, name string) *envelopev1.Envelope {
		return w.passive(at, protocol, mac, "", func(p *envelopev1.PassiveEvent) {
			p.Interface = &envelopev1.EyeInterface{Name: "eth0"}
			if protocol == envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_CDP {
				p.Event = &envelopev1.PassiveEvent_Cdp{Cdp: &envelopev1.CdpEvent{TtlSeconds: 180, System: &envelopev1.CdpSystem{DeviceId: name, PortId: proto.String("1")}}}
				return
			}
			p.Event = &envelopev1.PassiveEvent_Lldp{Lldp: &envelopev1.LldpEvent{TtlSeconds: 120, System: &envelopev1.LldpSystem{
				ChassisId: &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_LOCAL, Value: []byte(name)},
				PortId:    &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_INTERFACE_NAME, Value: []byte("1")},
			}}}
		})
	}
	const lldp, cdp = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_CDP
	w.deliver(t, i, frame(w.at(0), lldp, macA, "core-1"), frame(w.at(0), cdp, macA, "core-1"))
	var early *envelopev1.Envelope
	for batch := range 3 {
		var envs []*envelopev1.Envelope
		for n := range 40 {
			at := w.at(1 + float64(batch)).Add(time.Duration(n) * time.Second)
			envs = append(envs, frame(at, lldp, macB, fmt.Sprintf("x%d-%d", batch, n)), frame(at, cdp, macB, fmt.Sprintf("x%d-%d", batch, n)))
		}
		early = envs[0]
		w.deliver(t, i, envs...)
	}
	const seen = `SELECT sender AS a, protocol AS b, neighbor AS c FROM eye_neighbors ORDER BY 1, 2, 3`
	want := []string{macA + " cdp core-1", macA + " lldp core-1"}
	for _, protocol := range []string{"cdp", "lldp"} {
		for n := range neighborsEach {
			want = append(want, fmt.Sprintf("%s %s x2-%d", macB, protocol, 40-neighborsEach+n))
		}
	}
	w.want(t, "the neighbors", seen, want...)
	w.deliver(t, i, early)
	w.want(t, "the neighbors after an early frame came again", seen, want...)

	// If the senders are made up as well, there's still an end to it.
	for n := range 3 {
		var envs []*envelopev1.Envelope
		for k := range 200 {
			envs = append(envs, frame(w.at(10+float64(n)), lldp, fmt.Sprintf("02:00:00:00:%02x:%02x", n, k), fmt.Sprintf("y%d-%d", n, k)))
		}
		w.deliver(t, i, envs...)
	}
	w.want(t, "how many there are", `SELECT count(*) AS a FROM eye_neighbors`, fmt.Sprint(neighborsOn))
}

// What a switch hears can be somebody new with each reading, too.
func TestIntegrationFewOldNeighborsOfAPort(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	w.exec(t, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, first_seen, last_seen, current)
		SELECT 'acme', 'access-1', '0/3', 'lldp', 'z' || n, '1', $1::timestamptz + n * interval '1 minute', $1::timestamptz + n * interval '1 minute', false FROM generate_series(1, 200) n`, w.at(-300))
	if err := i.tidySwitches(t.Context(), "acme", w.at(1)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "the neighbors", `SELECT port AS a, count(*) AS b, min(first_seen) FILTER (WHERE NOT current) = '`+w.at(-300+200-neighborsGone+1).Format(time.RFC3339)+`' AS c
		FROM infrastructure_neighbors WHERE infrastructure_device_id = 'access-1' GROUP BY 1 ORDER BY 1`, fmt.Sprintf("0/3 %d true", neighborsGone), "0/7 1 -")
}

// What's older than two days doesn't matter to where anyone is, if the switch has been read
// since.
func TestIntegrationTidySwitches(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(-60*60), "core-1", "access-1")...)
	n.hosts[pc].quiet = true
	n.cables = nil // the neighbors go quiet too
	w.one(t, i, n.read(t, w, w.at(-59*60), "core-1")...)
	w.one(t, i, n.read(t, w, w.at(0), "access-1")...)
	runs := `SELECT infrastructure_device_id AS a, count(*) AS b FROM forwarding_runs GROUP BY 1 ORDER BY 1`
	was := w.query(t, runs)
	if err := i.tidySwitches(t.Context(), "acme", w.at(1)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "the readings that are left", `SELECT infrastructure_device_id AS a, count(*) AS b FROM forwarding_polls GROUP BY 1 ORDER BY 1`, "access-1 1", "core-1 2")
	if is := w.query(t, runs); is[0] == was[0] || is[1] != was[1] {
		t.Errorf("the entries were %v, and are %v", was, is)
	}
	w.want(t, "where the host was last", `SELECT port AS a, current AS b FROM locations WHERE mac = '`+pc+`'`, "0/1 false")
	w.want(t, "the neighbors", `SELECT count(*) AS a FROM infrastructure_neighbors`, "2")
	if err := i.tidySwitches(t.Context(), "acme", w.at(0).Add(neighborsKept)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "the neighbors a month later", `SELECT count(*) AS a FROM infrastructure_neighbors`, "0")
}
