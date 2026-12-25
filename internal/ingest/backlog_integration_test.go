//go:build integration

package ingest

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// take delivers messages that the bus received at some other time than when they were made.
func (w *world) take(t testing.TB, i *Ingest, received time.Time, envs ...*envelopev1.Envelope) {
	t.Helper()
	var list []*delivery
	for _, env := range envs {
		m, err := open(subjectOf(env), received, encode(t, env))
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, &delivery{message: m})
	}
	if err := i.apply(t.Context(), "acme", list); err != nil {
		t.Fatal(err)
	}
}

// heard is what an eye finds in a few minutes: hosts in its kernel's neighbor table, given as
// "MAC IP", and one that's only ever overheard, over IPv6 and mDNS.
func (w *world) heard(at time.Time, neighbors []string, overheard string) []*envelopev1.Envelope {
	target := &envelopev1.Target{Target: &envelopev1.Target_Interface{Interface: &envelopev1.EyeInterface{Name: "vlan30", AddressSpaceId: proto.String("lan")}}}
	out := []*envelopev1.Envelope{w.run("east", at, envelopev1.Method_METHOD_NEIGHBOR_TABLE, target, func(c *envelopev1.SnapshotChunk) {
		rows := &envelopev1.NeighborTableRows{}
		for _, n := range neighbors {
			mac, ip, _ := strings.Cut(n, " ")
			rows.Rows = append(rows.Rows, &envelopev1.NeighborTableRow{Ip: addr(ip), Mac: hw(mac), State: envelopev1.NeighborState_NEIGHBOR_STATE_REACHABLE, ConfirmedAt: timestamppb.New(at)})
		}
		c.Rows = &envelopev1.SnapshotChunk_NeighborTable{NeighborTable: rows}
	})}
	if overheard != "" {
		out = append(out, w.passive(at, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NDP, overheard, "2001:db8::c", func(p *envelopev1.PassiveEvent) {
			p.Event = &envelopev1.PassiveEvent_Ndp{Ndp: &envelopev1.NdpEvent{Message: &envelopev1.NdpEvent_NeighborSolicitation{
				NeighborSolicitation: &envelopev1.NdpNeighborSolicitation{TargetIp: addr("2001:db8::1"), SourceLinkMac: hw(overheard)},
			}}}
		}), w.mdns(at.Add(time.Second), macA, "192.0.2.10", srv(631, 4500), txt("x"), host("192.0.2.10")))
	}
	return out
}

// An eye that was cut off for five hours sends what it has kept, the oldest first, and that takes
// an hour and a half. Nobody is gone only because the newer evidence is still on its way.
// Whoever really left meanwhile is found out in the end, and as of when they left.
func TestIntegrationSlowCatchUp(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.start = w.start.Add(-12 * time.Hour)
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	const cut, back, left, every = 60, 60 + 5*60, 60 + 90, 10
	made := func(m int) []*envelopev1.Envelope {
		neighbors := []string{macA + " 192.0.2.10"}
		if m <= left {
			neighbors = append(neighbors, macB+" 192.0.2.11")
		}
		return w.heard(w.at(float64(m)), neighbors, macC)
	}
	pass := func(m float64) {
		t.Helper()
		clock = w.at(m)
		for _, step := range []step{i.passTime, i.noticeQuiet, i.expireServices} {
			if err := step(t.Context(), "acme", clock); err != nil {
				t.Fatal(err)
			}
		}
	}
	const (
		bindings = `SELECT mac AS a, host(ip) AS b, count(*) AS c, bool_and(closed_at IS NULL) AS d FROM bindings WHERE mac <> '` + macB + `' GROUP BY 1, 2 ORDER BY 1`
		services = `SELECT count(*) AS a, (SELECT count(*) FROM passive_service_history) AS b FROM passive_services`
		silence  = `SELECT count(*) AS a FROM events WHERE type IN ('device.stale', 'device.returned') AND device_id NOT IN (SELECT device_id FROM device_macs WHERE mac = '` + macB + `')`
	)
	check := func(when string) {
		t.Helper()
		w.want(t, when+": who's there", bindings, macA+" 192.0.2.10 1 true", macC+" 2001:db8::c 1 true")
		w.want(t, when+": services, and those that are over", services, "1 0")
		w.want(t, when+": who went quiet or returned", silence, "0")
	}
	for m := 0; m < cut; m += every {
		w.deliver(t, i, made(m)...)
		pass(float64(m + 2))
	}
	pass(back) // hours without a word
	check("before it's back")

	// Its outbox was full at the end, and lost what came first. The marker for that is ahead of
	// everything that's left, though it's the last thing that was made.
	marker := w.message("east", envelopev1.Kind_KIND_GAP, w.at(back-1))
	marker.Payload = &envelopev1.Envelope_Gap{Gap: &envelopev1.GapMarker{
		Reason: envelopev1.GapReason_GAP_REASON_OUTBOX_SIZE, LostFrom: timestamppb.New(w.at(cut - 1)), LostTo: timestamppb.New(w.at(cut + 1)),
		Losses: []*envelopev1.GapLoss{{Source: &envelopev1.GapLoss_Method{Method: envelopev1.Method_METHOD_ARP_SWEEP}, Messages: 1}},
	}}
	kept := []*envelopev1.Envelope{marker}
	for m := cut; m < back; m += every {
		kept = append(kept, made(m)...)
	}
	// It goes on collecting while it sends.
	const takes = 90
	for m := back; m <= back+takes; m += every {
		kept = append(kept, made(m)...)
	}
	parts := takes / every
	for n := range parts {
		at := float64(back + (n+1)*every)
		clock = w.at(at)
		w.take(t, i, clock, kept[n*len(kept)/parts:(n+1)*len(kept)/parts]...)
		pass(at)
		check(fmt.Sprintf("after %d minutes", (n+1)*every))
		if t.Failed() {
			t.FailNow()
		}
	}
	w.want(t, "who left", `SELECT count(*) AS a, bool_and(close_reason = 'absent') AS b, bool_and(closed_at BETWEEN $$`+w.at(left+50).Format(time.RFC3339)+`$$ AND $$`+
		w.at(left+80).Format(time.RFC3339)+`$$) AS c FROM bindings WHERE mac = '`+macB+`'`, "1 true true")
}

// How far an eye's messages go is the eye's own word. Its clock can be wrong, or somebody can have
// taken it over. It gets to decide about what it alone has reported, and it could do that by
// staying silent as well.
func TestIntegrationEyeLiesAboutTheTime(t *testing.T) {
	t.Parallel()
	const open = `SELECT mac AS a FROM bindings WHERE closed_at IS NULL ORDER BY 1`
	for name, c := range map[string]struct {
		// made is when east says that it made the message that comes in at a minute.
		made func(m float64) float64
		// west says whether the other eye goes on, and until when it does.
		west float64
		want []string
	}{
		// macA has been seen by both eyes, and macB by east alone. Neither is there any more. One eye
		// that would have seen a host is enough.
		"it's right":                       {func(m float64) float64 { return m }, 200, nil},
		"the other one is out":             {func(m float64) float64 { return m }, 5, nil},
		"its messages are from the future": {func(m float64) float64 { return m + 10000 }, 5, nil},
		"its clock has stopped":            {func(float64) float64 { return 5 }, 200, []string{macB}},
		"nobody can be believed":           {func(float64) float64 { return 5 }, 5, []string{macA, macB}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
				('acme', 'office-too', 'hq', 'lan', 'west', 'attached', '192.0.2.0/24', 'eth1')`)
			clock := w.at(0)
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			for m := 0.0; m <= 200; m += 5 {
				clock = w.at(m)
				var east, west []string
				if m <= 5 {
					east, west = []string{macA + " 192.0.2.10", macB + " 192.0.2.11"}, []string{macA + " 192.0.2.10"}
				}
				env := w.heard(w.at(m), east, "")[0]
				env.CreatedAt = timestamppb.New(w.at(c.made(m)))
				w.take(t, i, clock, env)
				if m <= c.west {
					env := w.heard(w.at(m), west, "")[0]
					env.Producer.ProducerId = "west"
					env.GetSnapshot().GetHeader().GetTarget().GetInterface().Name = "eth1"
					w.take(t, i, clock, env)
				}
				if err := i.noticeQuiet(t.Context(), "acme", clock); err != nil {
					t.Fatal(err)
				}
				if m <= 60 {
					w.want(t, fmt.Sprintf("who's there after %v minutes", m), open, macA, macB)
				}
			}
			w.want(t, "who's there in the end", open, c.want...)
			w.want(t, "who had reported the first one", `SELECT DISTINCT s ->> 'reporter' AS a FROM bindings, jsonb_array_elements(sources) s WHERE mac = '`+macA+`' ORDER BY 1`, "east", "west")
			w.want(t, "watches that go beyond now", `SELECT count(*) AS a FROM eye_watches WHERE watched_until > $$`+clock.Format(time.RFC3339)+`$$`, "0")
		})
	}
}
