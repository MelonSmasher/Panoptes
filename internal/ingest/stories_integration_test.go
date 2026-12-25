//go:build integration

package ingest

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/parsers/dhcp"
	"github.com/melonsmasher/panoptes/internal/relay"
	"github.com/melonsmasher/panoptes/internal/results"
)

const (
	discover = envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DISCOVER
	request  = envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST
	ack      = envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK
)

// handover is a morning on which one host leaves and another gets its address from DHCP.
func (w *world) handover() []*envelopev1.Envelope {
	named := func(name string) func(*envelopev1.DhcpEvent) {
		return func(d *envelopev1.DhcpEvent) {
			d.Hostname, d.VendorClass, d.ParameterRequestList = proto.String(name), proto.String("example 1.0"), []uint32{1, 3, 6, 15}
		}
	}
	gives := func(ip string) func(*envelopev1.DhcpEvent) {
		return func(d *envelopev1.DhcpEvent) { d.YourIp = addr(ip) }
	}
	return []*envelopev1.Envelope{
		w.dhcp(w.at(0), request, macA, named("alpha")),
		w.dhcp(w.at(0.1), ack, macA, gives("192.0.2.10")),
		w.sweep(w.at(5), macA+" 192.0.2.10", macC+" 192.0.2.12"),
		w.sweep(w.at(35), macA+" 192.0.2.10", macC+" 192.0.2.12"),
		w.sweep(w.at(65), macC+" 192.0.2.12"),
		w.dhcp(w.at(70), request, macB, named("beta")),
		w.dhcp(w.at(70.1), ack, macB, gives("192.0.2.10")),
		w.sweep(w.at(95), macB+" 192.0.2.10", macC+" 192.0.2.12"),
	}
}

const (
	holders10 = `SELECT mac AS a, coalesce(close_reason, 'open') AS b, generation AS c FROM bindings WHERE ip = '192.0.2.10' ORDER BY opened_at`
	eventLog  = `SELECT type AS a, count(*) AS b FROM events GROUP BY type ORDER BY type`
)

func TestIntegrationDHCPHandover(t *testing.T) {
	t.Parallel()
	w, b := newWorldBeside(t), newBus(t)
	b.start(t, w.pool, Config{})
	story := w.handover()
	for _, env := range story { // one after another, so that each is a batch of its own
		b.publish(t, env)
		b.settle(t)
	}
	w.want(t, "who had 192.0.2.10", holders10, macA+" taken 1", macB+" open 2")
	w.want(t, "the names", `SELECT m.mac AS a, n.name AS b FROM device_macs m JOIN device_names n USING (device_id) ORDER BY 1`, macA+" alpha", macB+" beta")
	w.want(t, "what the clients said", `SELECT mac AS a, vendor_class AS b, fingerprint AS c FROM dhcp_clients ORDER BY 1`,
		macA+" example 1.0 1,3,6,15", macB+" example 1.0 1,3,6,15")
	w.want(t, "the events", eventLog, "device.new 4") // three hosts, and the DHCP server
	w.want(t, "the runs", `SELECT method AS a, count(*) AS b, bool_and(complete) AS c, sum(rows) AS d FROM collection_runs GROUP BY method`, "arp_sweep 4 true 7")
	sameFacts(t, "Postgres and the engine's own store", w.inMemory(t, story), w.facts(t))
}

// Two processes can each get one of a snapshot's last two chunks at the same moment. Whoever comes
// second has to see both.
func TestIntegrationLastTwoChunksAtOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const snapshots = 8
	for n := range snapshots {
		var parts []*delivery
		for _, env := range w.chunks(w.sweep(w.at(float64(30*n)), macA+" 192.0.2.10", macB+" 192.0.2.11"), 2) {
			m, err := open(subjectOf(env), env.GetCreatedAt().AsTime(), encode(t, env))
			if err != nil {
				t.Fatal(err)
			}
			parts = append(parts, &delivery{message: m})
		}
		if len(parts) != 2 {
			t.Fatalf("the snapshot has %d chunks, want 2", len(parts))
		}
		var g errgroup.Group
		for _, part := range parts {
			g.Go(func() error { return i.apply(t.Context(), "acme", []*delivery{part}) })
		}
		if err := g.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	w.want(t, "the runs, and what's left of them", `SELECT (SELECT count(*) FROM collection_runs) AS a, (SELECT count(*) FROM snapshot_chunks) AS b`, fmt.Sprintf("%d 0", snapshots))
}

// The last chunk can also come twice at the same moment. Whoever comes second finds that it's done.
func TestIntegrationLastChunkTwiceAtOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const snapshots = 8
	for n := range snapshots {
		parts := w.chunks(w.sweep(w.at(float64(30*n)), macA+" 192.0.2.10", macB+" 192.0.2.11"), 2)
		w.deliver(t, i, parts[0])
		var g errgroup.Group
		for range 2 {
			m, err := open(subjectOf(parts[1]), parts[1].GetCreatedAt().AsTime(), encode(t, parts[1]))
			if err != nil {
				t.Fatal(err)
			}
			g.Go(func() error { return i.apply(t.Context(), "acme", []*delivery{{message: m}}) })
		}
		if err := g.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	w.want(t, "the runs, and what's left of them", `SELECT (SELECT count(*) FROM collection_runs) AS a, (SELECT count(*) FROM snapshot_chunks) AS b`, fmt.Sprintf("%d 0", snapshots))
}

// Delivering everything again, in any order, changes nothing but when the eye was last heard.
func TestIntegrationRedeliveryChangesNothing(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	story := w.handover()
	w.deliver(t, i, story...)
	dump := func() []string {
		var all []string
		for _, table := range []string{"devices", "device_macs", "device_days", "device_names", "bindings", "addresses", "address_answers", "sightings",
			"arp_sweeps", "events", "outbox", "dhcp_clients", "dhcp_servers", "collection_runs", "collection_coverage", "eye_reception"} {
			for _, row := range w.query(t, `SELECT to_jsonb(x)::text AS a FROM `+table+` x ORDER BY 1`) {
				all = append(all, table+" "+row)
			}
		}
		return all
	}
	before := dump()
	slices.Reverse(story)
	w.deliver(t, i, story...)
	for _, env := range story {
		w.deliver(t, i, env)
	}
	sameFacts(t, "after everything came again", before, dump())
}

// A process dies after its transaction committed, and before it acknowledged the messages.
func TestIntegrationCrashBeforeTheAcknowledgement(t *testing.T) {
	t.Parallel()
	w, b := newWorld(t), newBus(t)
	story := w.handover()
	b.publish(t, story...)

	c, err := b.js.Consumer(t.Context(), relay.StreamObservations, relay.ConsumerIngest)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := fetch(t.Context(), c)
	if err != nil || len(msgs) != len(story) {
		t.Fatalf("fetched %d messages and got %v, want %d", len(msgs), err, len(story))
	}
	doomed := w.ingest(t, Config{})
	var list []*delivery
	for _, msg := range msgs {
		in, err := doomed.open(msg)
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, &in.delivery)
	}
	if err := doomed.apply(t.Context(), "acme", list); err != nil {
		t.Fatal(err)
	}
	facts, events := w.facts(t), w.query(t, eventLog)
	for _, msg := range msgs { // what the server does by itself after a while
		if err := msg.Nak(); err != nil {
			t.Fatal(err)
		}
	}
	b.start(t, w.pool, Config{})
	b.settle(t)
	sameFacts(t, "after the messages came again", facts, w.facts(t))
	sameFacts(t, "the events", events, w.query(t, eventLog))
}

// Two processes share the work, down to the chunks of one snapshot.
func TestIntegrationTwoProcesses(t *testing.T) {
	t.Parallel()
	w, b := newWorld(t), newBus(t)
	one, _ := b.start(t, w.pool, Config{})
	two, _ := b.start(t, w.pool, Config{})
	eventually(t, "both read the stream", func() bool { return one.Ready(t.Context()) == nil && two.Ready(t.Context()) == nil })

	var whole, sent []*envelopev1.Envelope
	for n := range 6 {
		var pairs []string
		for h := range 20 {
			pairs = append(pairs, fmt.Sprintf("00:00:5e:00:53:%02x 192.0.2.%d", 0x20+h, 20+(h+n/3)%20)) // everyone moves up once
		}
		env := w.sweep(w.at(float64(30*n)), pairs...)
		whole = append(whole, env)
		sent = append(sent, w.chunks(env, 5)...)
		for h := range 5 {
			e := w.arp(w.at(float64(30*n)+10+float64(h)/10), fmt.Sprintf("00:00:5e:00:53:%02x", 0x40+h), fmt.Sprintf("192.0.2.%d", 100+h))
			whole, sent = append(whole, e), append(sent, e)
		}
	}
	b.publish(t, sent...)
	b.settle(t)
	w.want(t, "the runs that are whole", `SELECT count(*) AS a, sum(rows) AS b FROM collection_runs`, "6 120")
	w.want(t, "leftover chunks", `SELECT count(*) AS a FROM snapshot_chunks`, "0")
	w.want(t, "devices, and their events", `SELECT (SELECT count(*) FROM devices) AS a, (SELECT count(*) FROM events WHERE type = 'device.new') AS b`, "25 25")

	// When the messages arrived differs, so only what doesn't depend on that is the same: who
	// has each address, and when each host was seen.
	const holders = `SELECT host(ip) AS a, mac AS b, to_char(last_bound, 'HH24:MI:SS.US') AS c FROM bindings WHERE closed_at IS NULL ORDER BY ip`
	const hosts = `SELECT mac AS a, to_char(first_seen, 'HH24:MI:SS.US') AS b, to_char(last_seen, 'HH24:MI:SS.US') AS c
		FROM device_macs JOIN devices USING (device_id) ORDER BY mac`
	got := append(w.query(t, holders), w.query(t, hosts)...)
	alone := newWorld(t)
	alone.start = w.start
	i := alone.ingest(t, Config{})
	for _, env := range whole {
		alone.deliver(t, i, env)
	}
	sameFacts(t, "two processes and one", append(alone.query(t, holders), alone.query(t, hosts)...), got)
}

func TestIntegrationChunks(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	parts := w.chunks(w.sweep(w.at(0), macA+" 192.0.2.10", macB+" 192.0.2.11", macC+" 192.0.2.12"), 3)
	count := func(what, want string) {
		t.Helper()
		w.want(t, what, `SELECT (SELECT count(*) FROM devices) AS a, (SELECT count(*) FROM collection_runs) AS b,
			(SELECT count(*) FROM collection_coverage) AS c, (SELECT count(*) FROM snapshot_chunks) AS d`, want)
	}
	w.deliver(t, i, parts[2], parts[0], parts[0])
	count("two of three chunks", "0 0 0 2") // worth nothing, not even coverage
	w.deliver(t, i, parts[1])
	count("all of them", "3 1 1 0")
	w.deliver(t, i, parts[1])
	count("one that comes again", "3 1 1 0")

	// Chunks that disagree are never put together.
	odd := w.chunks(w.sweep(w.at(30), macA+" 192.0.2.20", macB+" 192.0.2.21"), 2)
	odd[1].GetSnapshot().Header.Complete = false
	if d := w.deliver(t, i, odd...); d[0].refused != nil || reasonOf(d[1].refused) != ReasonMalformed {
		t.Errorf("the chunks were refused with %v and %v, want only the last one to be", d[0].refused, d[1].refused)
	}
	// An eye that had to throw some chunks away says so, and nobody waits for them.
	lost := w.chunks(w.sweep(w.at(60), macA+" 192.0.2.30", macB+" 192.0.2.31"), 2)
	w.deliver(t, i, lost[0])
	gap := w.message("east", envelopev1.Kind_KIND_GAP, w.at(90))
	gap.Payload = &envelopev1.Envelope_Gap{Gap: &envelopev1.GapMarker{
		Reason: envelopev1.GapReason_GAP_REASON_OUTBOX_SIZE, LostFrom: timestamppb.New(w.at(60)), LostTo: timestamppb.New(w.at(61)),
		Losses:            []*envelopev1.GapLoss{{Source: &envelopev1.GapLoss_Method{Method: envelopev1.Method_METHOD_ARP_SWEEP}, Messages: 1}},
		BrokenSnapshotIds: []string{lost[0].GetSnapshot().GetHeader().GetSnapshotId()},
	}}
	w.deliver(t, i, gap)
	w.deliver(t, i, gap)
	w.want(t, "the gap", `SELECT eye_id AS a, reason AS b, losses AS c, lost_to - lost_from AS d FROM collection_gaps`,
		`east outbox_size [{"source": "arp_sweep", "messages": 1}] 00:01:00`)
	w.want(t, "chunks of the broken snapshot", `SELECT count(*) AS a FROM snapshot_chunks WHERE snapshot_id = '`+lost[0].GetSnapshot().GetHeader().GetSnapshotId()+`'`, "0")
}

// What an eye says about anything it wasn't told to look at doesn't count.
func TestIntegrationOutsideTheAssignment(t *testing.T) {
	t.Parallel()
	w, b := newWorld(t), newBus(t)
	i, _ := b.start(t, w.pool, Config{})
	bad := map[string]*envelopev1.Envelope{}
	add := func(what string, env *envelopev1.Envelope, change func(*envelopev1.Envelope)) {
		change(env)
		bad[what] = env
	}
	target := func(e *envelopev1.Envelope) *envelopev1.RangeTarget {
		return e.GetSnapshot().GetHeader().GetTarget().GetRange()
	}
	good := func() *envelopev1.Envelope { return w.sweep(w.at(0), macA+" 192.0.2.10") }
	add("another eye's range", good(), func(e *envelopev1.Envelope) { e.Producer.ProducerId = "west" })
	add("a range that doesn't exist", good(), func(e *envelopev1.Envelope) { target(e).RangeId = "attic" })
	add("another network", good(), func(e *envelopev1.Envelope) { target(e).Prefix.Length = 25 })
	add("another address space", good(), func(e *envelopev1.Envelope) { target(e).AddressSpaceId = "lab" })
	add("an ARP sweep of a routed range", good(), func(e *envelopev1.Envelope) {
		target(e).RangeId = "annex"
		target(e).Prefix.NetworkIp = addr("198.51.100.0")
	})
	add("an eye that doesn't exist", good(), func(e *envelopev1.Envelope) { e.Producer.ProducerId = "ghost" })
	add("an interface in a space the eye isn't in", w.arp(w.at(0), macA, "192.0.2.10"), func(e *envelopev1.Envelope) {
		e.GetPassive().Interface.AddressSpaceId = proto.String("lab")
	})
	add("a device to poll", good(), func(e *envelopev1.Envelope) {
		c := e.GetSnapshot()
		c.Header.Method, c.Header.Target = envelopev1.Method_METHOD_SNMP_NEIGHBORS, &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "sw1"}}}
		c.Rows = &envelopev1.SnapshotChunk_SnmpNeighbors{SnmpNeighbors: &envelopev1.SnmpNeighborsRows{}}
	})
	for _, env := range bad {
		b.publish(t, env)
	}
	newer := w.arp(w.at(0), macA, "192.0.2.10")
	newer.SchemaVersion = 2
	b.publish(t, newer, w.arp(w.at(1), macB, "192.0.2.11"))
	b.settle(t) // everything is dealt with, once
	w.want(t, "the devices", `SELECT mac AS a FROM device_macs`, macB)
	w.want(t, "the runs", `SELECT count(*) AS a FROM collection_runs`, "0")
	got := i.Counts()
	if got["message_unassigned"] != len(bad)-1 || got["message_unknown_eye"] != 1 || got["message_unknown_version"] != 1 {
		t.Errorf("the counters say %v, want %d unassigned, an unknown eye and an unknown version", got, len(bad)-1)
	}
}

// A message that breaks the work every time is given up, and the ones that came with it count.
func TestIntegrationOneBadMessageDoesNotHoldUpTheRest(t *testing.T) {
	t.Parallel()
	w, b := newWorld(t), newBus(t)
	i, _ := b.start(t, w.pool, Config{retry: 10 * time.Millisecond, Enrich: func(_ context.Context, _ pgx.Tx, _ identity.OrgID, r identity.EnrichRequest) error {
		if r.Targets[0].IP == netip.MustParseAddr("192.0.2.10") {
			return errors.New("something's wrong with this one")
		}
		return nil
	}})
	b.publish(t, w.arp(w.at(0), macA, "192.0.2.10"), w.arp(w.at(0), macB, "192.0.2.11"))
	b.settle(t)
	w.want(t, "the devices", `SELECT mac AS a FROM device_macs`, macB)
	if n := i.Counts()["message_failed"]; n != 1 {
		t.Errorf("%d messages were given up, want 1", n)
	}
	// Nothing is thrown away without a word.
	w.want(t, "what's put aside", `SELECT subject AS a, length(data) > 100 AS b FROM bus_set_aside`, "obs.acme.hq.east.passive true")
	w.want(t, "what people hear", `SELECT type AS a FROM events WHERE type LIKE 'bus.%'`, "bus.set_aside")
}

// What's found goes into the schedule of the results role, in the same transaction.
func TestIntegrationNewDevicesGetLookedAt(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{Enrich: func(ctx context.Context, tx pgx.Tx, org identity.OrgID, r identity.EnrichRequest) error {
		return results.Ask(ctx, tx, org, r.Device, r.Space, r.Reason)
	}})
	schedule := `SELECT host(b.ip) AS a, s.reason AS b, s.due_at <= clock_timestamp() + interval '2 seconds' AS c FROM enrichment_schedule s
		JOIN bindings b USING (org_id, device_id, address_space_id) WHERE b.closed_at IS NULL ORDER BY 1`
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"), w.arp(w.at(0), macB, "192.0.2.11"))
	w.want(t, "after two devices turned up", schedule, "192.0.2.10 new_device true", "192.0.2.11 new_device true")
	// Both have been looked at.
	w.exec(t, `UPDATE enrichment_schedule SET due_at = 'infinity', reason = 'scheduled', issued_at = clock_timestamp(), finished_at = clock_timestamp(), outcome = 'complete'`)
	w.deliver(t, i, w.arp(w.at(5), macA, "192.0.2.10"))
	w.want(t, "after seeing one of them again", `SELECT count(*) AS a FROM enrichment_schedule WHERE due_at < 'infinity'`, "0")
	w.deliver(t, i, w.arp(w.at(10), macB, "192.0.2.12"))
	w.want(t, "after the other one took another address", `SELECT reason AS a, count(*) AS b FROM enrichment_schedule WHERE due_at < 'infinity' GROUP BY 1`,
		"address_changed 1")
}

func TestIntegrationClockThatIsAhead(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	fast := w.arp(w.at(60), macA, "192.0.2.10")
	fast.CreatedAt = timestamppb.New(w.at(0)) // when the bus got it
	w.deliver(t, i, fast, w.arp(w.at(5), macB, "192.0.2.10"))
	// It's held to a minute after it arrived, so the host that was really there later wins.
	w.want(t, "who has the address", `SELECT mac AS a FROM bindings WHERE closed_at IS NULL`, macB)
	w.want(t, "the eye's clock", `SELECT eye_id AS a, clock_ahead AS b FROM eye_reception`, "east 01:00:00")

	run := w.sweep(w.at(120), macA+" 192.0.2.10")
	run.CreatedAt = timestamppb.New(w.at(100))
	w.deliver(t, i, run)
	w.want(t, "when the sweep finished", `SELECT s.finished_at = r.received_at + interval '1 minute' AS a, c.last_completed_at = s.finished_at AS b, r.clock_ahead AS c
		FROM arp_sweeps s JOIN collection_runs r USING (snapshot_id) JOIN collection_coverage c ON c.method = 'arp_sweep'`, "true true 00:21:00")
}

// An address that only answers, and the host behind it that turns up later.
func TestIntegrationRoutedRange(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.answers(w.at(0), "198.51.100.10", "198.51.100.11"))
	if err := i.passTime(t.Context(), "acme", time.Now()); err != nil {
		t.Fatal(err)
	}
	w.want(t, "the devices", `SELECT kind AS a, status AS b, count(*) AS c FROM devices GROUP BY 1, 2`, "provisional active 2")
	w.want(t, "the events", `SELECT type AS a, baseline AS b, count(*) AS c FROM events GROUP BY 1, 2`, "device.new true 2")
	w.want(t, "the triggers", `SELECT count(DISTINCT subject) AS a FROM outbox WHERE subject LIKE 'idx.%'`, "2")
	w.deliver(t, i, w.answers(w.at(30), "198.51.100.10"), w.answers(w.at(60), "198.51.100.10", "198.51.100.12"))
	if err := i.passTime(t.Context(), "acme", time.Now()); err != nil {
		t.Fatal(err)
	}
	// What's found after the first complete cycle is news. Two sweeps missed another one, and
	// there's no MAC that anyone could still hear from.
	w.want(t, "the events after another cycle", `SELECT type AS a, baseline AS b, count(*) AS c FROM events GROUP BY 1, 2 ORDER BY 1, 2`,
		"device.new false 1", "device.new true 2", "device.stale false 1")
}

func TestIntegrationBaseline(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	cut := w.sweep(w.at(0), macA+" 192.0.2.10")
	cut.GetSnapshot().Header.Complete = false
	cut.GetSnapshot().Header.Errors = []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED, Message: "stopped"}}
	w.deliver(t, i, cut)
	w.deliver(t, i, w.arp(w.at(10), macR, "192.0.2.1"))
	w.want(t, "the coverage", `SELECT method AS a, last_ok AS b, last_error AS c, first_ok_started_at IS NULL AS d FROM collection_coverage ORDER BY 1`,
		"arp_sweep false canceled: stopped true", "passive true  true")
	w.deliver(t, i, w.sweep(w.at(30), macA+" 192.0.2.10", macB+" 192.0.2.11"))
	w.deliver(t, i, w.arp(w.at(40), macC, "192.0.2.12"))
	w.deliver(t, i, w.sweep(w.at(60), "00:00:5e:00:53:44 192.0.2.44"))
	w.want(t, "which devices were there from the start", `SELECT m.mac AS a, e.baseline AS b FROM events e JOIN device_macs m USING (device_id) WHERE type = 'device.new' ORDER BY 1`,
		macR+" true", macA+" true", macB+" true", macC+" false", "00:00:5e:00:53:44 false")
	w.want(t, "the coverage in the end", `SELECT last_ok AS a, last_error AS b, (first_ok_started_at < last_ok_started_at) AS c FROM collection_coverage WHERE method = 'arp_sweep'`, "true  true")
}

func TestIntegrationProxyARP(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	many := []string{macA + " 192.0.2.10"}
	for n := range 20 {
		many = append(many, fmt.Sprintf("%s 192.0.2.%d", macR, 100+n))
	}
	w.deliver(t, i, w.sweep(w.at(0), many...))
	const flagged = `SELECT kind AS a, mac AS b, target AS c, addresses AS d FROM responders`
	w.want(t, "who answers for others", flagged, "proxy_arp "+macR+" office 20")
	const held = `SELECT mac AS a, host(ip) AS b FROM bindings WHERE closed_at IS NULL ORDER BY ip`
	w.want(t, "who has an address", held, macA+" 192.0.2.10")
	w.want(t, "the devices", `SELECT mac AS a FROM device_macs ORDER BY 1`, macR, macA) // it's a device itself
	// What it says about itself counts.
	w.deliver(t, i, w.arp(w.at(5), macR, "192.0.2.1"))
	w.want(t, "who has an address", held, macR+" 192.0.2.1", macA+" 192.0.2.10")
	// It stops, and from the next sweep on it's a host like any other.
	w.deliver(t, i, w.sweep(w.at(30), macR+" 192.0.2.1", macA+" 192.0.2.10"))
	w.want(t, "who answers for others by now", flagged)
	w.deliver(t, i, w.sweep(w.at(60), macR+" 192.0.2.2"))
	w.want(t, "who has an address in the end", held, macR+" 192.0.2.1", macR+" 192.0.2.2", macA+" 192.0.2.10")
}

func (w *world) mdns(at time.Time, srcMAC, srcIP string, records ...*envelopev1.MdnsRecord) *envelopev1.Envelope {
	return w.passive(at, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS, srcMAC, srcIP, func(p *envelopev1.PassiveEvent) {
		p.Event = &envelopev1.PassiveEvent_Mdns{Mdns: &envelopev1.MdnsEvent{Report: &envelopev1.MdnsEvent_Message{Message: &envelopev1.MdnsMessage{Response: true, Records: records}}}}
	})
}

const (
	answer   = envelopev1.MdnsSection_MDNS_SECTION_ANSWER
	instance = "Front\\ Desk._ipp._tcp.local."
)

func srv(port uint32, ttl uint32) *envelopev1.MdnsRecord {
	return &envelopev1.MdnsRecord{Name: instance, Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_SRV, Section: answer, TtlSeconds: ttl, CacheFlush: true,
		Data: &envelopev1.MdnsRecord_Srv{Srv: &envelopev1.MdnsSrv{Port: port, Target: "printer-1.local."}}}
}

func txt(value string) *envelopev1.MdnsRecord {
	return &envelopev1.MdnsRecord{Name: instance, Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_TXT, Section: answer, TtlSeconds: 4500, CacheFlush: true,
		Data: &envelopev1.MdnsRecord_Txt{Txt: &envelopev1.MdnsTxt{Entries: []*envelopev1.MdnsTxtEntry{{Key: "ty", Value: []byte(value)}}}}}
}

func host(ip string) *envelopev1.MdnsRecord {
	return &envelopev1.MdnsRecord{Name: "printer-1.local.", Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_A, Section: answer, TtlSeconds: 120, CacheFlush: true,
		Data: &envelopev1.MdnsRecord_Ip{Ip: addr(ip)}}
}

const (
	services = `SELECT m.mac AS a, protocol AS b, transport AS c, port AS d, replace(data, E'\n', '|') AS e FROM passive_services JOIN device_macs m USING (device_id) ORDER BY 1, 2, 3`
	ended    = `SELECT protocol AS a, port AS b, end_reason AS c FROM passive_service_history ORDER BY ended_at, port`
)

func TestIntegrationMDNSServices(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"), w.arp(w.at(0), macR, "192.0.2.1"))
	version := func() string {
		return w.query(t, `SELECT version AS a FROM devices JOIN device_macs m USING (device_id) WHERE mac = '`+macA+`'`)[0]
	}

	// The parts come one by one, and the service is there once it's known whose it is.
	w.deliver(t, i, w.mdns(w.at(1), macA, "192.0.2.10", txt("Example")))
	w.deliver(t, i, w.mdns(w.at(1.1), macA, "192.0.2.10", srv(631, 120)))
	w.want(t, "a service at an unknown address", services)
	w.deliver(t, i, w.mdns(w.at(1.2), macA, "192.0.2.10", host("192.0.2.10")))
	whole := macA + " mdns tcp 631 Front Desk|Service: _ipp._tcp|Host: printer-1.local|Port: 631|ty=Example"
	w.want(t, "the whole service", services, whole)
	w.want(t, "the host's name", `SELECT name AS a FROM device_names WHERE source = 'mdns'`, "printer-1.local")

	// A gateway repeats it. It's still the printer's, and says nothing about the gateway but
	// that it does this.
	before := version()
	w.deliver(t, i, w.mdns(w.at(2), macR, "192.0.2.1", srv(631, 120), txt("Example"), host("192.0.2.10")))
	w.want(t, "the service, repeated by a gateway", services, whole)
	w.want(t, "who repeats things", `SELECT kind AS a, mac AS b FROM responders`, "reflector "+macR)
	if after := version(); after != before {
		t.Errorf("the device went from version %s to %s, though nothing about it changed", before, after)
	}
	w.deliver(t, i, w.mdns(w.at(3), macA, "192.0.2.10", srv(631, 120), txt("Example 2"), host("192.0.2.10")))
	if after := version(); after == before {
		t.Error("the service changed, and its device has the same version")
	}

	// It moves to another port, and in the end it says goodbye.
	w.deliver(t, i, w.mdns(w.at(4), macA, "192.0.2.10", srv(8631, 120), txt("Example 2"), host("192.0.2.10")))
	w.want(t, "the old port", ended, "mdns 631 replaced")
	w.deliver(t, i, w.mdns(w.at(3.5), macA, "192.0.2.10", srv(8631, 0))) // an older goodbye, late
	w.want(t, "the services", `SELECT port AS a FROM passive_services`, "8631")
	last := w.mdns(w.at(4.5), macA, "192.0.2.10", srv(8631, 120), txt("Example 2"), host("192.0.2.10"))
	w.deliver(t, i, last)
	w.deliver(t, i, w.mdns(w.at(5), macA, "192.0.2.10", srv(8631, 0)))
	w.want(t, "what ended", ended, "mdns 631 replaced", "mdns 8631 goodbye")
	w.want(t, "the services that are left", services)
	// An announcement from before the goodbye comes again, after the records have been forgotten.
	w.exec(t, `DELETE FROM passive_records`)
	w.deliver(t, i, last)
	w.want(t, "the services after a redelivery", services)
}

// A device that leaves without a goodbye: the eye asks for its service, and nobody answers.
func TestIntegrationUnansweredService(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	silence := func(at time.Time, typ envelopev1.DnsRecordType) *envelopev1.Envelope {
		return w.passive(at, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS, "", "", func(p *envelopev1.PassiveEvent) {
			p.Event = &envelopev1.PassiveEvent_Mdns{Mdns: &envelopev1.MdnsEvent{Report: &envelopev1.MdnsEvent_Unanswered{Unanswered: &envelopev1.MdnsUnanswered{
				Name: instance, Type: typ, LastHeardAt: timestamppb.New(at.Add(-2 * time.Minute)), TtlSeconds: 120, QueriedAt: []*timestamppb.Timestamp{timestamppb.New(at)},
			}}}}
		})
	}
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"))
	w.deliver(t, i, w.mdns(w.at(1), macA, "192.0.2.10", srv(631, 120), txt("x"), host("192.0.2.10")))
	w.deliver(t, i, silence(w.at(3), envelopev1.DnsRecordType_DNS_RECORD_TYPE_TXT))
	w.want(t, "after silence about its attributes", ended)
	w.deliver(t, i, silence(w.at(4), envelopev1.DnsRecordType_DNS_RECORD_TYPE_SRV))
	w.want(t, "after silence about the service", ended, "mdns 631 unanswered")
}

func (w *world) ssdp(at time.Time, srcMAC, srcIP string, subtype envelopev1.SsdpNotifySubtype, usn, location string) *envelopev1.Envelope {
	return w.passive(at, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_SSDP, srcMAC, srcIP, func(p *envelopev1.PassiveEvent) {
		s := &envelopev1.SsdpEvent{Type: envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_NOTIFY, NotifySubtype: &subtype, NotificationType: proto.String("upnp:rootdevice"), Usn: &usn}
		if location != "" {
			s.Location, s.MaxAgeSeconds, s.Server = &location, proto.Uint32(1800), proto.String("Example/1.0")
		}
		p.Event = &envelopev1.PassiveEvent_Ssdp{Ssdp: s}
	})
}

func TestIntegrationSSDPServices(t *testing.T) {
	t.Parallel()
	w := newWorldBeside(t)
	i := w.ingest(t, Config{})
	const alive, byebye = envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_ALIVE, envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_BYEBYE
	const url = "http://192.0.2.10:8200/desc.xml"
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"), w.arp(w.at(0), macR, "192.0.2.1"))
	w.deliver(t, i, w.ssdp(w.at(1), macA, "192.0.2.10", alive, "uuid:1", url), w.ssdp(w.at(1), macA, "192.0.2.10", alive, "uuid:2", url),
		w.ssdp(w.at(1), macA, "192.0.2.10", alive, "uuid:3", url), w.ssdp(w.at(2), macR, "192.0.2.1", alive, "uuid:1", url))
	w.want(t, "one service for each announcement", `SELECT m.mac AS a, port AS b, transport AS c, instance AS d, fields ->> 'location' AS e FROM passive_services JOIN device_macs m USING (device_id) ORDER BY 4`,
		macA+" 1900 udp uuid:1 "+url, macA+" 1900 udp uuid:2 "+url, macA+" 1900 udp uuid:3 "+url)
	w.deliver(t, i, w.ssdp(w.at(3), macR, "192.0.2.1", byebye, "uuid:1", "")) // from the machine that repeats things
	w.want(t, "after a repeated byebye", ended)
	w.deliver(t, i, w.ssdp(w.at(4), macA, "192.0.2.10", byebye, "uuid:2", ""))
	w.want(t, "after its own", ended, "upnp 1900 goodbye")

	// Nothing more comes. The time that counts is while the eye was listening.
	left := func(now time.Time, want string) {
		t.Helper()
		if err := i.expireServices(t.Context(), "acme", now); err != nil {
			t.Fatal(err)
		}
		w.want(t, "services left at "+now.Sub(w.start).String(), `SELECT count(*) AS a FROM passive_services`, want)
	}
	left(w.at(60), "2") // the eye hasn't been heard since, so it may be down
	w.deliver(t, i, w.arp(w.at(40), macR, "192.0.2.1"))
	left(w.at(41), "2") // it's back, and they get their time again
	w.deliver(t, i, w.arp(w.at(50), macR, "192.0.2.1"), w.arp(w.at(60), macR, "192.0.2.1"), w.arp(w.at(70), macR, "192.0.2.1"))
	left(w.at(80), "2") // by the eye's own messages, it has listened for just as long as they last
	w.deliver(t, i, w.arp(w.at(75), macR, "192.0.2.1"))
	left(w.at(80), "0")
	w.want(t, "how they ended", `SELECT end_reason AS a, count(*) AS b FROM passive_service_history GROUP BY 1 ORDER BY 1`, "expired 2", "goodbye 1")
}

func TestIntegrationNetBIOS(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	name := func(at time.Time, name string, suffix uint32, group bool) *envelopev1.Envelope {
		return w.passive(at, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NETBIOS, macA, "192.0.2.10", func(p *envelopev1.PassiveEvent) {
			p.Event = &envelopev1.PassiveEvent_Netbios{Netbios: &envelopev1.NetbiosEvent{
				Type:  envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REGISTRATION,
				Names: []*envelopev1.NetbiosName{{Name: name, Suffix: suffix, Group: &group, Ip: addr("192.0.2.10")}},
			}}
		})
	}
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"))
	w.deliver(t, i, name(w.at(1), "DESK-12", 0, false))
	w.deliver(t, i, name(w.at(2), "WORKGROUP", 0, true))
	w.want(t, "both names in one service", services, macA+" netbios udp 137 DESK-12 WORKGROUP")
	w.want(t, "the device's name", `SELECT source AS a, name AS b FROM device_names`, "netbios DESK-12")
	w.want(t, "how long that lasts", `SELECT extract(epoch FROM expires_at - last_seen)::int / 3600 AS a FROM passive_services`, "24")
}

// A computer says its names again now and then, and nobody says when they're over. So they end once it has said nothing
// for long enough, although its eye was listening.
func TestIntegrationNetBIOSNamesEnd(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{NetBIOSFreshness: 30 * time.Minute})
	says := func(minute float64, typ envelopev1.NetbiosMessageType) {
		t.Helper()
		w.deliver(t, i, w.passive(w.at(minute), envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NETBIOS, macA, "192.0.2.10", func(p *envelopev1.PassiveEvent) {
			p.Event = &envelopev1.PassiveEvent_Netbios{Netbios: &envelopev1.NetbiosEvent{
				Type: typ, Names: []*envelopev1.NetbiosName{{Name: "DESK-12", Group: proto.Bool(false), Ip: addr("192.0.2.10")}},
			}}
		}))
	}
	// The eye hears the router all the time.
	listens := func(from, to int) {
		t.Helper()
		for minute := from; minute <= to; minute += 5 {
			w.deliver(t, i, w.arp(w.at(float64(minute)), macR, "192.0.2.1"))
		}
	}
	left := func(minute float64, want ...string) {
		t.Helper()
		if err := i.expireServices(t.Context(), "acme", w.at(minute)); err != nil {
			t.Fatal(err)
		}
		w.want(t, fmt.Sprintf("the names after %v minutes", minute), services, want...)
	}
	const named = macA + " netbios udp 137 DESK-12"
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"))
	says(1, envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REGISTRATION)
	listens(0, 20)
	says(20, envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REFRESH)
	listens(25, 45)
	left(45, named) // it has said them again
	listens(50, 55)
	left(50, named)
	left(55)
	w.want(t, "how they ended", ended, "netbios 137 expired")
	w.want(t, "the device's name stays", `SELECT source AS a, name AS b FROM device_names`, "netbios DESK-12")
	w.deliver(t, i, w.arp(w.at(59), macA, "192.0.2.10")) // it still has its address
	says(60, envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REGISTRATION)
	left(61, named) // and it's back
}

func TestIntegrationRogueDHCPServer(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{DHCPSightings: 3})
	from := func(at time.Time, server string) *envelopev1.Envelope {
		return w.dhcp(at, request, macA, func(d *envelopev1.DhcpEvent) { d.ServerIp = addr(server) })
	}
	const rogue = `SELECT count(*) AS a FROM events WHERE type = 'dhcp.rogue_server'`
	w.deliver(t, i, from(w.at(0), "192.0.2.1"))
	w.deliver(t, i, from(w.at(1), "192.0.2.2")) // while it's learning, everyone is welcome
	w.want(t, "what's known while it's learning", `SELECT learning AS a FROM dhcp_segments`, "true")
	w.deliver(t, i, from(w.at(2), "192.0.2.1"), from(w.at(3), "192.0.2.1"))
	w.want(t, "the allowlist", `SELECT server AS a, allowed AS b, times_seen AS c FROM dhcp_servers ORDER BY 1`, "192.0.2.1 true 3", "192.0.2.2 true 1")
	w.want(t, "alerts so far", rogue, "0")

	w.deliver(t, i, from(w.at(4), "192.0.2.66"), from(w.at(5), "192.0.2.66"), from(w.at(6), "192.0.2.2"))
	w.want(t, "alerts about a new server", rogue, "1") // and not one for each packet
	w.want(t, "the event", `SELECT device_id IS NULL AS a, baseline AS b FROM events WHERE type = 'dhcp.rogue_server'`, "true false")
	w.exec(t, `UPDATE dhcp_servers SET allowed = true WHERE server = '192.0.2.66'`)
	w.deliver(t, i, from(w.at(60*30), "192.0.2.66"))
	w.want(t, "alerts about a server that's been allowed since", rogue, "1")
	// An empty list never alerts.
	w.exec(t, `UPDATE dhcp_servers SET allowed = false`)
	w.deliver(t, i, from(w.at(60*31), "192.0.2.67"))
	w.want(t, "alerts with an empty allowlist", rogue, "1")
}

// A DHCPv6 server goes by its DUID, whoever passes its word on. What a client says about the server that it means
// counts, too.
func TestIntegrationRogueDHCPv6Server(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'six', 'hq', 'lan', 'east', 'attached', '2001:db8:30::/64', 'vlan30')`)
	i := w.ingest(t, Config{DHCPSightings: 2})
	const reply, renew = 7, 5
	from := func(minute float64, kind byte, mac string, duid ...byte) *envelopev1.Envelope {
		t.Helper()
		packet := []byte{kind, 0, 0, 7, 0, 1, 0, 5, 0, 3, 0, 1, 9} // the client's DUID
		if len(duid) > 0 {
			packet = append(append(packet, 0, 2, 0, byte(len(duid))), duid...)
		}
		event, malformed, err := dhcp.ParseV6(packet)
		if err != nil || len(malformed) > 0 {
			t.Fatalf("the packet: %v, %v", malformed, err)
		}
		return w.passive(w.at(minute), envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCPV6, mac, "fe80::1", func(p *envelopev1.PassiveEvent) {
			p.Event = &envelopev1.PassiveEvent_Dhcpv6{Dhcpv6: event}
		})
	}
	const (
		servers = `SELECT server AS a, allowed AS b FROM dhcp_servers ORDER BY 1`
		alerts  = `SELECT count(*) AS a FROM events WHERE type = 'dhcp.rogue_server'`
	)
	w.deliver(t, i, from(0, reply, macR, 0, 3, 0, 1, 0xaa), from(1, renew, macA, 0, 3, 0, 1, 0xaa))
	w.want(t, "what it has learned", servers, "00030001aa true")
	w.want(t, "alerts so far", alerts, "0")

	rogue := []byte{0, 2, 0, 0, 0xab, 0x11, 0xff}
	w.deliver(t, i, from(2, reply, macR, rogue...)) // from the same router as the other one's, which is a relay
	w.deliver(t, i, from(3, renew, macB, rogue...))
	w.want(t, "servers", servers, "00020000ab11ff false", "00030001aa true")
	w.want(t, "alerts, one for a server", alerts, "1")
	got := w.lastEvent(t, "dhcp.rogue_server")
	want := &eventsv1.DhcpRogueServer{EyeId: "east", Interface: "vlan30", RangeId: proto.String("six"), Server: &eventsv1.DhcpRogueServer_ServerDuid{ServerDuid: rogue}}
	if diff := cmp.Diff(want, got.GetDhcpRogueServer(), protocmp.Transform()); diff != "" || !got.GetOccurredAt().AsTime().Equal(w.at(2)) || got.GetBaseline() {
		t.Errorf("the event, at %v (-want +got):\n%s", got.GetOccurredAt().AsTime(), diff)
	}

	w.deliver(t, i, from(4, reply, macB)) // one that doesn't say who it is
	w.want(t, "nobody new", servers, "00020000ab11ff false", "00030001aa true")
	w.deliver(t, i, from(60*25, reply, macR, rogue...))
	w.want(t, "alerts when it's still there a day later", alerts, "2")
}

// People decide in the end who's on a segment's allowlist, and what they say stays, whatever else is heard.
func TestIntegrationDHCPAllowlistByHand(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{DHCPSightings: 3})
	heard := func(minute float64, server string) {
		t.Helper()
		w.deliver(t, i, w.dhcp(w.at(minute), request, macA, func(d *envelopev1.DhcpEvent) { d.ServerIp = addr(server) }))
	}
	const (
		learning = `SELECT learning AS a FROM dhcp_segments`
		alerts   = `SELECT count(*) AS a FROM events WHERE type = 'dhcp.rogue_server'`
		servers  = `SELECT server AS a, allowed AS b, times_seen AS c, first_seen IS NOT NULL AS d FROM dhcp_servers ORDER BY 1`
	)
	// Somebody takes one off the list while it's still learning.
	heard(0, "192.0.2.66")
	w.exec(t, `UPDATE dhcp_servers SET allowed = false`)
	for n := range 4 {
		heard(float64(1+n), "192.0.2.66")
	}
	w.want(t, "it doesn't get back by itself", servers, "192.0.2.66 false 5 true")
	w.want(t, "nor is it the one to go by", learning, "true")
	for n := range 3 {
		heard(float64(10+n), "192.0.2.1")
	}
	w.want(t, "whether it's learning, once there's another one", learning, "false")
	w.want(t, "alerts so far", alerts, "0")
	heard(20, "192.0.2.66")
	w.want(t, "alerts about the one that was taken off", alerts, "1")

	// And puts one there that nobody has heard yet.
	w.exec(t, `INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, times_seen) VALUES ('acme', 'east', 'vlan30', '192.0.2.2', true, 0)`)
	heard(30, "192.0.2.2")
	w.want(t, "alerts when it turns up", alerts, "1")
	w.want(t, "the servers", servers, "192.0.2.1 true 3 true", "192.0.2.2 true 1 true", "192.0.2.66 false 6 true")

	// Somebody adds the right one before any was heard. Then a wrong one that's quicker doesn't get on the list.
	w.exec(t, `INSERT INTO dhcp_segments (org_id, eye_id, interface, learning, learned_at) VALUES ('acme', 'east', 'vlan31', false, now())`)
	w.exec(t, `INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, times_seen) VALUES ('acme', 'east', 'vlan31', '198.51.100.1', true, 0)`)
	quick := w.dhcp(w.at(31), request, macA, func(d *envelopev1.DhcpEvent) { d.ServerIp = addr("198.51.100.66") })
	quick.GetPassive().Interface.Name = "vlan31"
	w.deliver(t, i, quick)
	w.want(t, "alerts about one that was quicker than the right one", alerts, "2")
	w.exec(t, `DELETE FROM dhcp_servers WHERE interface = 'vlan31'`)

	// One that isn't on the list can be made up, so it isn't remembered for ever, but it stays as long as a DHCP declaration can hold.
	// A rogue server last seen on day 10 must still be present on day 101 (91 days later, past the old 90-day cutoff).
	w.exec(t, `INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, times_seen) VALUES ('acme', 'east', 'vlan30', '192.0.2.3', true, 0)`)
	for _, c := range []struct {
		name  string
		after time.Duration
		want  []string
	}{
		{"day 101 after day 10", 91 * 24 * time.Hour, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.66"}},
		{"just before expiry", roguesKept - time.Hour, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.66"}},
		{"after expiry", roguesKept + time.Hour, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}},
	} {
		if err := i.tidy(t.Context(), "acme", w.at(20).Add(c.after)); err != nil {
			t.Fatal(err)
		}
		w.want(t, "the servers ("+c.name+")", `SELECT server AS a FROM dhcp_servers ORDER BY 1`, c.want...)
	}
}

// The record of what ARP sweeps cover follows the configuration.
func TestIntegrationARPCoverage(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	sync := func(minute float64) {
		t.Helper()
		if err := i.syncCoverage(t.Context(), "acme", w.at(minute)); err != nil {
			t.Fatal(err)
		}
	}
	record := func(what string, want ...string) {
		t.Helper()
		w.want(t, what, fmt.Sprintf(`SELECT range_id AS a, extract(epoch FROM covered_from - '%s')::int / 60 AS b,
			coalesce((extract(epoch FROM covered_until - '%[1]s')::int / 60)::text, 'now') AS c, skipped AS d FROM arp_coverage ORDER BY covered_from, range_id`,
			w.start.Format(time.RFC3339)), want...)
	}
	sync(0)
	sync(1)
	record("a range", "office 0 now []")
	w.exec(t, `INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '192.0.2.128/25'), ('acme', 'y', '203.0.113.0/24')`)
	sync(2)
	record("with an exclusion", "office 0 2 []", `office 2 now ["192.0.2.128/25"]`)
	run := w.sweep(w.at(3))
	run.GetSnapshot().Header.Target = rangeTarget("office", "192.0.2.0/24", "192.0.2.128/25", "192.0.2.5/32")
	w.deliver(t, i, run)
	sync(4)
	record("with the eye's own address", "office 0 2 []", `office 2 4 ["192.0.2.128/25"]`, `office 4 now ["192.0.2.5/32", "192.0.2.128/25"]`)
	w.exec(t, `DELETE FROM ranges WHERE range_id = 'office'`)
	sync(5)
	record("without the range", "office 0 2 []", `office 2 4 ["192.0.2.128/25"]`, `office 4 5 ["192.0.2.5/32", "192.0.2.128/25"]`)
}

// So does the record of how often that is.
func TestIntegrationARPCoverageFollowsSchedules(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const record = `SELECT range_id AS a, extract(epoch FROM sweep_interval)::int / 60 AS b, covered_until IS NULL AS c FROM arp_coverage ORDER BY covered_from`
	for minute, change := range []string{
		`UPDATE ranges SET sweep_every = '2 hours' WHERE range_id = 'office'`,
		`UPDATE ranges SET sweep_every = '3 hours' WHERE range_id = 'annex'`, // routed, so ARP has nothing to do with it
		`UPDATE ranges SET sweep_every = NULL WHERE range_id = 'office'`,
	} {
		w.exec(t, change)
		if err := i.syncCoverage(t.Context(), "acme", w.at(float64(minute))); err != nil {
			t.Fatal(err)
		}
		w.want(t, change, record, map[bool]string{true: "office 120 true", false: "office 120 false"}[minute < 2])
	}
}

// How long evidence is good for goes by how often its method runs in that place.
func TestIntegrationIntervals(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const intervals = `SELECT host(ip) AS a, extract(epoch FROM source_interval)::int / 60 AS b FROM bindings ORDER BY ip`
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10"))
	w.want(t, "by default", intervals, "192.0.2.10 30")
	w.exec(t, `UPDATE ranges SET sweep_every = '4 hours'`)
	w.deliver(t, i, w.sweep(w.at(30), macA+" 192.0.2.10", macB+" 192.0.2.11"))
	w.want(t, "every four hours", intervals, "192.0.2.10 240", "192.0.2.11 240")
	// A last run can still come in after its schedule has gone.
	w.exec(t, `UPDATE ranges SET sweep_every = NULL`)
	w.deliver(t, i, w.sweep(w.at(60), macC+" 192.0.2.12"))
	w.want(t, "never", intervals, "192.0.2.10 240", "192.0.2.11 240", "192.0.2.12 30")
}

// Two hosts on one address: one event, and one holder until it's over.
func TestIntegrationContestedAddress(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	if err := i.syncCoverage(t.Context(), "acme", w.at(-1)); err != nil {
		t.Fatal(err)
	}
	for n := range 6 {
		mac := macA
		if n%2 == 1 {
			mac = macB
		}
		w.deliver(t, i, w.sweep(w.at(float64(30*n)), mac+" 192.0.2.10"))
	}
	w.want(t, "who has it", `SELECT contested AS a, count(*) AS b FROM bindings WHERE closed_at IS NULL GROUP BY 1`, "true 1")
	w.want(t, "the alerts", `SELECT count(*) AS a FROM events WHERE type = 'device.ip_conflict'`, "1")
	for n := range 4 {
		w.deliver(t, i, w.sweep(w.at(float64(180+30*n)), macB+" 192.0.2.10"))
	}
	w.want(t, "who has it once only one is left", `SELECT mac AS a, contested AS b FROM bindings WHERE closed_at IS NULL`, macB+" false")
	w.want(t, "the alerts in the end", `SELECT count(*) AS a FROM events WHERE type = 'device.ip_conflict'`, "1")
}

// The clock's work goes on by itself, in one process at a time.
func TestIntegrationTimerRunsByItself(t *testing.T) {
	t.Parallel()
	w, b := newWorld(t), newBus(t)
	b.start(t, w.pool, Config{})
	b.start(t, w.pool, Config{})
	eventually(t, "the coverage is on record, and there are partitions", func() bool {
		return w.query(t, `SELECT (SELECT count(*) FROM arp_coverage) AS a, to_regclass('events_p' || to_char(now() AT TIME ZONE 'UTC', 'YYYYMM')) IS NOT NULL AS b`)[0] == "1 true"
	})
	// Nobody waits for a MAC in a routed range, so the claim is a device right away.
	b.publish(t, w.answers(w.at(0), "198.51.100.10"))
	eventually(t, "the claim is a device", func() bool { return w.query(t, `SELECT count(*) AS a FROM devices`)[0] == "1" })
}

func TestIntegrationExpiry(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const phone = "da:00:5e:00:53:01"
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"), w.arp(w.at(1), macC, "192.0.2.12"), w.arp(w.at(1), phone, "192.0.2.13"), w.arp(w.at(2), macB, "192.0.2.11"))
	w.exec(t, `UPDATE devices SET known = true WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = '`+macC+`')`)
	w.exec(t, `UPDATE device_macs SET by_hand = true WHERE mac = '`+macB+`'`)
	for _, c := range []struct {
		days int
		want []string
	}{{29, nil}, {31, []string{phone}}, {100, []string{macA, phone}}} { // the one that someone knows stays, and the one that they've merged
		if err := i.expireDevices(t.Context(), "acme", w.start.AddDate(0, 0, c.days)); err != nil {
			t.Fatal(err)
		}
		w.want(t, fmt.Sprintf("the retired after %d days", c.days), `SELECT mac AS a FROM device_macs JOIN devices USING (device_id) WHERE status = 'retired' ORDER BY 1`, c.want...)
	}
}

// An administrator says that the company gives out these MACs itself. The devices that have one stay for as long as any
// other, also those that nobody has seen since.
func TestIntegrationExpiryOfOwnMACs(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const ours, phone = "da:00:5e:00:53:01", "da:00:5e:00:54:01"
	w.deliver(t, i, w.arp(w.at(0), ours, "192.0.2.10"), w.arp(w.at(1), phone, "192.0.2.13"))
	w.exec(t, `INSERT INTO mac_conventions (org_id, prefix) VALUES ('acme', 'da:00:5e:00:53')`)
	for _, c := range []struct {
		days int
		want []string
	}{{31, []string{phone}}, {80, []string{phone}}, {100, []string{ours, phone}}} {
		if err := i.expireDevices(t.Context(), "acme", w.start.AddDate(0, 0, c.days)); err != nil {
			t.Fatal(err)
		}
		w.want(t, fmt.Sprintf("the retired after %d days", c.days), `SELECT mac AS a FROM device_macs JOIN devices USING (device_id) WHERE status = 'retired' ORDER BY 1`, c.want...)
	}
}

// Every day on which a device was seen is kept for a while, also what an eye had to say about a day
// that's long over.
func TestIntegrationDaysOfDevices(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const day = 24 * 60
	first := w.start.UTC().Truncate(24 * time.Hour)
	w.start = first.Add(time.Hour) // whenever this runs, ten minutes later is the same day
	ago := func(n int) string { return first.AddDate(0, 0, n).Format(time.DateOnly) }
	const days = `SELECT mac AS a, day::text AS b FROM device_days JOIN device_macs USING (org_id, device_id) ORDER BY 1, 2`
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"), w.arp(w.at(1), macB, "192.0.2.11"))
	w.deliver(t, i, w.arp(w.at(10), macA, "192.0.2.10"))
	w.deliver(t, i, w.arp(w.at(3*day), macA, "192.0.2.10"), w.arp(w.at(3*day), macB, "192.0.2.11"))
	w.want(t, "the days", days, macA+" "+ago(0), macA+" "+ago(3), macB+" "+ago(0), macB+" "+ago(3))
	w.deliver(t, i, w.arp(w.at(day), macB, "192.0.2.11"), w.arp(w.at(2*day), macB, "192.0.2.11"))
	w.want(t, "the days after older evidence", days, macA+" "+ago(0), macA+" "+ago(3), macB+" "+ago(0), macB+" "+ago(1), macB+" "+ago(2), macB+" "+ago(3))
	if err := i.tidy(t.Context(), "acme", w.at(1*day).Add(inventory.EvidenceKept)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "the days that are kept", days, macA+" "+ago(3), macB+" "+ago(1), macB+" "+ago(2), macB+" "+ago(3))

	// The older ones are kept in less space.
	const older = `SELECT mac AS a, days::text AS b FROM device_older_days JOIN device_macs USING (org_id, device_id) ORDER BY 1`
	list := func(days ...int) string {
		var out []string
		for _, n := range days {
			out = append(out, ago(n))
		}
		return "{" + strings.Join(out, ",") + "}"
	}
	tidy := func(n int, more time.Duration) {
		t.Helper()
		if err := i.tidy(t.Context(), "acme", w.start.AddDate(0, 0, n).Add(more)); err != nil {
			t.Fatal(err)
		}
	}
	w.want(t, "the older days", older, macA+" "+list(0), macB+" "+list(0))
	tidy(3, inventory.EvidenceKept)
	w.want(t, "the older days, two days later", older, macA+" "+list(0), macB+" "+list(0, 1, 2))
	tidy(3, inventory.EvidenceKept)
	w.deliver(t, i, w.arp(w.at(4*day), macB, "192.0.2.11"), w.arp(w.at(1*day), macA, "192.0.2.10"))
	tidy(1, inventory.DaysKept)
	w.want(t, "the older days, three months later", older, macA+" "+list(1, 3), macB+" "+list(1, 2, 3, 4))
	w.want(t, "the days, three months later", days)
	tidy(4, inventory.DaysKept)
	tidy(4, inventory.DaysKept)
	w.want(t, "the older days, three days after that", older, macB+" "+list(1, 2, 3, 4)) // nothing's new, so nobody has looked at them
	tidy(5, inventory.DaysKept)
	w.want(t, "the older days in the end", older)
}

// What an eye has lost is known for longer than anyone looks back, or else a device would seem to have
// been away.
func TestIntegrationGapsStay(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO collection_gaps (org_id, eye_id, message_id, reason, lost_from, lost_to, losses, received_at) VALUES ('acme', 'east', 'm', 'x', $1::timestamptz - interval '2 hours', $1, '[]', $1)`, w.start)
	for _, c := range []struct {
		after time.Duration
		want  []string
	}{{inventory.DaysKept, []string{"east"}}, {inventory.DaysKept + 6*24*time.Hour, []string{"east"}}, {inventory.MissedKept + time.Hour, nil}} {
		if err := i.tidy(t.Context(), "acme", w.start.Add(c.after)); err != nil {
			t.Fatal(err)
		}
		w.want(t, fmt.Sprintf("the gaps after %s", c.after), `SELECT eye_id AS a FROM collection_gaps`, c.want...)
	}
}

func TestIntegrationArchive(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	for _, env := range []*envelopev1.Envelope{
		w.arp(w.at(0), macA, "192.0.2.10"), w.arp(w.at(10), macB, "192.0.2.10"), w.arp(w.at(20), macC, "192.0.2.10"),
		w.arp(w.at(30), macA, "192.0.2.20"), w.arp(w.at(40), macC, "192.0.2.20"),
	} {
		w.deliver(t, i, env)
	}
	const (
		archived = `SELECT mac AS a, host(ip) AS b, close_reason AS c FROM binding_history ORDER BY opened_at`
		kept     = `SELECT mac AS a, host(ip) AS b, coalesce(close_reason, 'open') AS c FROM bindings ORDER BY opened_at`
	)
	if err := i.tidy(t.Context(), "acme", w.start.AddDate(0, 0, 10)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "the archive, while evidence could still come", archived)
	// B was the last to have .10 before C, and .20 is the last that A is known to have had.
	if err := i.tidy(t.Context(), "acme", w.start.AddDate(0, 0, 30)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "the archive", archived, macA+" 192.0.2.10 taken")
	w.want(t, "what's kept", kept, macB+" 192.0.2.10 taken", macC+" 192.0.2.10 open", macA+" 192.0.2.20 taken", macC+" 192.0.2.20 open")
}

// A host in the office says that it has the addresses of hosts in the annex, and of one on
// another VLAN. They all keep their devices.
func TestIntegrationClaimsFromElsewhere(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface)
		VALUES ('acme', 'servers', 'hq', 'lan', 'east', 'attached', '203.0.113.0/24', 'vlan40')`)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.answers(w.at(5), "198.51.100.20", "198.51.100.21"))
	w.deliver(t, i, w.answers(w.at(35), "198.51.100.20", "198.51.100.21"))
	w.deliver(t, i, w.run("east", w.at(36), envelopev1.Method_METHOD_ARP_SWEEP, rangeTarget("servers", "203.0.113.0/24"), func(c *envelopev1.SnapshotChunk) {
		c.Rows = &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: &envelopev1.ArpSweepRows{Rows: []*envelopev1.ArpSweepRow{
			{Ip: addr("203.0.113.5"), Mac: hw(macC), RepliedAt: timestamppb.New(w.at(36.1))},
		}}}
	}))
	const devices = `SELECT kind AS a, status AS b, count(*) AS c FROM devices GROUP BY 1, 2 ORDER BY 1, 2`
	const holders = `SELECT ip AS a, mac AS b FROM bindings WHERE closed_at IS NULL ORDER BY ip`
	before := w.query(t, holders)
	w.want(t, "the devices before", devices, "mac active 1", "provisional active 2")

	w.deliver(t, i,
		w.arp(w.at(40), macB, "198.51.100.20"), w.arp(w.at(40.1), macB, "198.51.100.21"), w.arp(w.at(40.2), macB, "203.0.113.5"),
		w.dhcp(w.at(40.3), request, macB, func(d *envelopev1.DhcpEvent) { d.ClientIp = addr("198.51.100.20") }))
	w.want(t, "the holders", holders, before...)
	w.want(t, "the devices", devices, "mac active 2", "provisional active 2") // the liar is one too
}

// Somebody says that a block of addresses is the cluster's. That counts from the next time that a device is seen,
// without a restart, and the search hears of it.
func TestIntegrationANewMACConvention(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.onOneDay(4)
	i := w.ingest(t, Config{})
	const pod, phone = "06:00:5e:00:53:01", "0a:00:5e:00:53:01"
	const devices = `SELECT m.mac AS a, d.randomized AS b, d.version AS c, d.device_id AS d FROM devices d JOIN device_macs m USING (device_id) ORDER BY 1`
	seen := func(minute float64) []string {
		w.deliver(t, i, w.sweep(w.at(minute), pod+" 192.0.2.10", phone+" 192.0.2.11"))
		return w.query(t, devices)
	}
	seen(0)
	before := seen(1)
	id := func(row string) string { return row[strings.LastIndex(row, " ")+1:] }
	if len(before) != 2 || !strings.HasPrefix(before[0], pod+" true ") || !strings.HasPrefix(before[1], phone+" true ") {
		t.Fatalf("at first there are %q", before)
	}
	w.exec(t, `INSERT INTO organizations (org_id, name) VALUES ('other', 'Other')`)
	w.exec(t, `INSERT INTO mac_conventions (org_id, prefix) VALUES ('acme', '06:00:5e'), ('other', '0a:00:5e')`)
	after := seen(2)
	if !strings.HasPrefix(after[0], pod+" false ") || id(after[0]) != id(before[0]) || after[0][len(pod+" false "):] == before[0][len(pod+" true "):] || after[1] != before[1] {
		t.Errorf("then there are %q, and it was %q", after, before)
	}
	w.exec(t, `DELETE FROM mac_conventions`)
	if again := seen(3); !strings.HasPrefix(again[0], pod+" true ") {
		t.Errorf("without it, there are %q", again)
	}
}
