//go:build integration

package ingest

import (
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// chatter is the router's own ARP, every ten minutes. It shows that the eye is listening.
func (w *world) chatter(from, to float64) []*envelopev1.Envelope {
	var list []*envelopev1.Envelope
	for m := from; m < to; m += 10 {
		list = append(list, w.arp(w.at(m), macR, "192.0.2.1"))
	}
	return list
}

func (w *world) failed(env *envelopev1.Envelope, code envelopev1.SnapshotErrorCode) *envelopev1.Envelope {
	env.GetSnapshot().Header.Complete = false
	env.GetSnapshot().Header.Errors = []*envelopev1.SnapshotError{{Code: code, Message: "made up"}}
	return env
}

// has says how the bindings of an address stand: who, whether it's open, and when it ended, in
// minutes from the start.
func (w *world) has(t testing.TB, what, ip string, want ...string) {
	t.Helper()
	w.want(t, what, `SELECT coalesce(mac::text, 'no MAC') AS a, coalesce(close_reason, 'open') AS b,
		coalesce((extract(epoch FROM closed_at - '`+w.start.Format(time.RFC3339)+`') / 60)::int::text, '') AS c
		FROM bindings WHERE ip = '`+ip+`' ORDER BY opened_at`, want...)
}

func TestIntegrationTwoMissesCloseABinding(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const others = macR + " 192.0.2.1"
	for _, env := range []*envelopev1.Envelope{
		w.sweep(w.at(0), others, macA+" 192.0.2.10"),
		w.sweep(w.at(30), others),
		w.failed(w.sweep(w.at(60)), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERFACE), // no coverage, for anyone
	} {
		w.deliver(t, i, env)
	}
	w.has(t, "after one miss and a sweep that failed", "192.0.2.10", macA+" open ")
	w.deliver(t, i, w.sweep(w.at(90), others))
	w.has(t, "after the second miss", "192.0.2.10", macA+" absent 91")
	w.has(t, "someone who answered throughout", "192.0.2.1", macR+" open ")

	// The device is gone once nobody has heard from it for long enough, by eyes that listen.
	const status = `SELECT status AS a FROM devices JOIN device_macs m USING (device_id) WHERE m.mac = '` + macA + `'`
	w.want(t, "the device right after", status, "active")
	w.deliver(t, i, w.chatter(0, 300)...)
	if err := i.noticeQuiet(t.Context(), "acme", w.at(300)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "the device much later", status, "stale")
	w.want(t, "the events", eventLog, "device.new 2", "device.stale 1")

	// Someone else gets the address after the gap. Nothing of the first host's goes with it.
	w.deliver(t, i, w.sweep(w.at(400), others, macB+" 192.0.2.10"))
	w.has(t, "the address after it was given away", "192.0.2.10", macA+" absent 91", macB+" open ")
	w.want(t, "when each host was seen", `SELECT m.mac AS a, round(extract(epoch FROM first_seen - '`+w.start.Format(time.RFC3339)+`') / 60) AS b,
		round(extract(epoch FROM last_seen - '`+w.start.Format(time.RFC3339)+`') / 60) AS c FROM devices JOIN device_macs m USING (device_id) WHERE m.mac <> '`+macR+`' ORDER BY 1`,
		macA+" 0 0", macB+" 400 400")

	// The first host comes back, somewhere else.
	w.deliver(t, i, w.sweep(w.at(430), others, macB+" 192.0.2.10", macA+" 192.0.2.20"))
	w.want(t, "the device that's back", status, "active")
	w.want(t, "the events in the end", eventLog, "device.ip_changed 1", "device.new 3", "device.returned 1", "device.stale 1")
}

// How soon a device is stale can be set, and what the eyes heard in the meantime is noted often
// enough for it.
func TestIntegrationFreshness(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{Freshness: 5 * time.Minute})
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"))
	for m := 0.0; m < 12; m += 0.5 {
		w.deliver(t, i, w.arp(w.at(m), macR, "192.0.2.1"))
	}
	const status = `SELECT status AS a FROM devices JOIN device_macs m USING (device_id) WHERE m.mac = '` + macA + `'`
	for _, c := range []struct {
		at   float64
		want string
	}{{4, "active"}, {7, "stale"}} {
		if err := i.noticeQuiet(t.Context(), "acme", w.at(c.at)); err != nil {
			t.Fatal(err)
		}
		w.want(t, fmt.Sprintf("the device after %v minutes", c.at), status, c.want)
	}
}

// An eye that's down for hours sees nothing, and that says nothing about anyone.
func TestIntegrationEyeOutage(t *testing.T) {
	t.Parallel()
	w := newWorldBeside(t)
	i := w.ingest(t, Config{})
	quiet := func(minute float64) {
		t.Helper()
		if err := i.noticeQuiet(t.Context(), "acme", w.at(minute)); err != nil {
			t.Fatal(err)
		}
	}
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10"), w.arp(w.at(1), macB, "192.0.2.11"))
	quiet(400)
	w.has(t, "in the middle of the outage", "192.0.2.10", macA+" open ")
	w.has(t, "in the middle of the outage", "192.0.2.11", macB+" open ")

	w.deliver(t, i, w.sweep(w.at(500), macR+" 192.0.2.1")) // it's back, and this is a first miss
	quiet(502)
	w.has(t, "after one sweep", "192.0.2.10", macA+" open ")
	w.has(t, "after one sweep", "192.0.2.11", macB+" open ")
	w.deliver(t, i, w.chatter(503, 530)...)
	w.deliver(t, i, w.sweep(w.at(530), macR+" 192.0.2.1"))
	w.has(t, "after two sweeps", "192.0.2.10", macA+" absent 531")
	// The other one was only ever overheard, so it takes an hour of listening.
	quiet(540)
	w.has(t, "after 40 minutes of listening", "192.0.2.11", macB+" open ")
	w.deliver(t, i, w.chatter(540, 600)...)
	quiet(600)
	w.want(t, "after an hour and a half of listening", `SELECT close_reason AS a FROM bindings WHERE ip = '192.0.2.11'`, "absent")
}

func TestIntegrationGapsAreNotMisses(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	gap := w.message("east", envelopev1.Kind_KIND_GAP, w.at(55))
	gap.Payload = &envelopev1.Envelope_Gap{Gap: &envelopev1.GapMarker{
		Reason: envelopev1.GapReason_GAP_REASON_OUTBOX_AGE, LostFrom: timestamppb.New(w.at(40)), LostTo: timestamppb.New(w.at(50)),
		Losses: []*envelopev1.GapLoss{{Source: &envelopev1.GapLoss_Protocol{Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP}, Messages: 9}},
	}}
	for _, env := range []*envelopev1.Envelope{
		w.sweep(w.at(0), macA+" 192.0.2.10"), w.sweep(w.at(30)), gap, w.sweep(w.at(60)),
	} {
		w.deliver(t, i, env)
	}
	w.has(t, "two misses with a gap between them", "192.0.2.10", macA+" open ")
	w.deliver(t, i, w.sweep(w.at(90)))
	w.has(t, "two misses since the gap", "192.0.2.10", macA+" absent 91")
}

// A routed range whose path doesn't hold up has no coverage, and an address only misses a
// sweep that asks in the way it last answered.
func TestIntegrationIPSweepMisses(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const state = `SELECT host(ip) AS a, coalesce(close_reason, 'open') AS b FROM bindings ORDER BY ip`
	first := w.answers(w.at(0), "198.51.100.10", "198.51.100.11")
	tcp := first.GetSnapshot().GetIpSweep().Rows[1]
	port := uint32(443)
	tcp.Answer, tcp.TcpPort = envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_TCP_CONNECTED, &port
	w.deliver(t, i, first)
	if err := i.passTime(t.Context(), "acme", w.at(2)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "who's there", state, "198.51.100.10 open", "198.51.100.11 open")
	for n := range 3 {
		w.deliver(t, i, w.failed(w.answers(w.at(float64(30+30*n))), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_PATH))
	}
	w.want(t, "after sweeps whose path check failed", state, "198.51.100.10 open", "198.51.100.11 open")
	w.want(t, "the coverage", `SELECT last_ok AS a, last_error AS b FROM collection_coverage WHERE method = 'ip_sweep'`, "false path: made up")
	for n := range 2 {
		env := w.answers(w.at(float64(120 + 30*n)))
		env.GetSnapshot().Header.IpSweepRun.TcpPorts = []uint32{22} // it doesn't try 443 any more
		w.deliver(t, i, env)
	}
	w.want(t, "after two sweeps that found nobody", state, "198.51.100.10 absent", "198.51.100.11 open")
	for n := range 2 {
		w.deliver(t, i, w.answers(w.at(float64(180+30*n))))
	}
	w.want(t, "after two that asked in the same way", state, "198.51.100.10 absent", "198.51.100.11 absent")
}

func TestIntegrationWatches(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const watches = `SELECT method AS a, count(*) AS b, bool_or(NOT ended) AS c FROM eye_watches WHERE method IN ('arp', 'mdns') GROUP BY 1 ORDER BY 1`
	w.deliver(t, i, w.chatter(0, 60)...)
	w.want(t, "while it's heard from", watches, "arp 1 true", "mdns 1 true")
	w.exec(t, `INSERT INTO eye_collector_status (org_id, eye_id, collector, state, since, reported_at) VALUES ('acme', 'east', 'mdns', 'error', now(), now())`)
	w.deliver(t, i, w.chatter(60, 70)...)
	w.want(t, "when one collector fails", watches, "arp 1 true", "mdns 1 false")
	// Switched off on one interface, it still listens on the other.
	w.exec(t, `UPDATE eye_collector_status SET state = 'disabled', target = 'vlan31'`)
	w.exec(t, `INSERT INTO eye_collector_status (org_id, eye_id, collector, target, state, since, reported_at) VALUES ('acme', 'east', 'mdns', 'vlan30', 'ok', now(), now())`)
	w.deliver(t, i, w.chatter(70, 80)...)
	w.want(t, "when it works again", watches, "arp 1 true", "mdns 2 true")
	w.exec(t, `INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, guard_state) VALUES ('acme', 'east', now(), now(), 'stale')`)
	w.deliver(t, i, w.chatter(80, 90)...)
	w.want(t, "when the guard fails", watches, "arp 1 false", "mdns 2 false")
	w.exec(t, `UPDATE eye_heartbeats SET guard_state = 'ok'`)
	w.deliver(t, i, w.chatter(200, 210)...)
	w.want(t, "after a long silence", watches, "arp 2 true", "mdns 3 true")
	w.exec(t, `UPDATE eye_collector_status SET state = 'disabled'`)
	w.deliver(t, i, w.chatter(210, 220)...)
	w.want(t, "when one is switched off everywhere", watches, "arp 2 true", "mdns 3 false")
}

// A collector that fails for one of an eye's ranges still listens in the others.
func TestIntegrationOneRangeFails(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'cellar', 'hq', 'lan', 'east', 'attached', '203.0.113.0/24', 'vlan31'), ('acme', 'elsewhere', 'hq', 'lan', 'west', 'attached', '192.0.2.0/24', 'vlan30')`)
	const watches = `SELECT method AS a, nullif(range_id, '') AS b, address_space_id AS c, cidr AS d, count(*) AS e, bool_or(NOT ended) AS f
		FROM eye_watches WHERE method IN ('arp', 'arp_sweep') GROUP BY 1, 2, 3, 4 ORDER BY 1, 2 NULLS FIRST, 4`
	status := func(collector, target, state string) {
		t.Helper()
		w.exec(t, `INSERT INTO eye_collector_status (org_id, eye_id, collector, target, state, since, reported_at) VALUES ('acme', 'east', $1, $2, $3, now(), now())
			ON CONFLICT (org_id, eye_id, collector, target) DO UPDATE SET state = $3`, collector, target, state)
	}
	for _, target := range []string{"vlan30", "vlan31"} {
		status("arp", target, "ok")
	}
	status("arp_sweep", "office", "warning")
	status("arp_sweep", "cellar", "ok")
	// Three hosts that are only ever overheard, one of them where no range is.
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"), on("vlan31", w.arp(w.at(0), macB, "203.0.113.10")), w.arp(w.at(0), macC, "10.0.0.1"))
	w.deliver(t, i, w.chatter(1, 20)...)
	w.want(t, "while everything works", watches, "arp - - - 1 true", "arp_sweep - - - 1 true")

	status("arp", "vlan31", "error")
	status("arp_sweep", "cellar", "error")
	w.deliver(t, i, w.chatter(20, 100)...)
	w.want(t, "while one range fails", watches, "arp - - - 1 false", "arp office lan 192.0.2.0/24 1 true", "arp_sweep - - - 1 false", "arp_sweep office lan 192.0.2.0/24 1 true")
	if err := i.noticeQuiet(t.Context(), "acme", w.at(100)); err != nil {
		t.Fatal(err)
	}
	const state = `SELECT ip AS a, coalesce(close_reason, 'open') AS b FROM bindings WHERE mac <> '` + macR + `' ORDER BY ip`
	w.want(t, "who's gone, after more than an hour", state, "10.0.0.1 open", "192.0.2.10 absent", "203.0.113.10 open")

	w.exec(t, `UPDATE ranges SET cidr = '192.0.2.0/25' WHERE range_id = 'office'`)
	w.deliver(t, i, w.chatter(100, 110)...)
	w.want(t, "when the range is another one", watches, "arp - - - 1 false", "arp office lan 192.0.2.0/24 1 false", "arp office lan 192.0.2.0/25 1 true",
		"arp_sweep - - - 1 false", "arp_sweep office lan 192.0.2.0/24 1 false", "arp_sweep office lan 192.0.2.0/25 1 true")

	status("arp", "vlan31", "ok")
	status("arp_sweep", "", "error") // which is about all of them
	w.deliver(t, i, w.chatter(110, 230)...)
	w.want(t, "when it works again", watches, "arp - - - 2 true", "arp office lan 192.0.2.0/24 1 false", "arp office lan 192.0.2.0/25 1 false",
		"arp_sweep - - - 1 false", "arp_sweep office lan 192.0.2.0/24 1 false", "arp_sweep office lan 192.0.2.0/25 1 false")
	if err := i.noticeQuiet(t.Context(), "acme", w.at(230)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "who's gone in the end", state, "10.0.0.1 absent", "192.0.2.10 absent", "203.0.113.10 absent")
}
