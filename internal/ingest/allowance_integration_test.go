//go:build integration

package ingest

import (
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// posted is a message as the bus delivers it, any number of times.
type posted struct {
	jetstream.Msg
	subject  string
	data     []byte
	received time.Time
	seq      uint64
	tries    uint64
	fate     string
	headers  nats.Header
}

func (m *posted) Metadata() (*jetstream.MsgMetadata, error) {
	return &jetstream.MsgMetadata{Sequence: jetstream.SequencePair{Stream: m.seq}, NumDelivered: m.tries, Timestamp: m.received}, nil
}
func (m *posted) Subject() string                    { return m.subject }
func (m *posted) Headers() nats.Header               { return m.headers }
func (m *posted) Data() []byte                       { return m.data }
func (m *posted) InProgress() error                  { return nil }
func (m *posted) Ack() error                         { m.fate = "taken"; return nil }
func (m *posted) Nak() error                         { m.fate = "nak"; return nil }
func (m *posted) NakWithDelay(time.Duration) error   { m.fate = "nak"; return nil }
func (m *posted) TermWithReason(reason string) error { m.fate = reason; return nil }

// post has the bus receive an envelope at a time.
func (w *world) post(t testing.TB, env *envelopev1.Envelope, received time.Time) *posted {
	w.ids++
	return &posted{subject: subjectOf(env), data: encode(t, env), received: received, seq: uint64(w.ids)}
}

// bring delivers messages together, and returns what became of them.
func bring(t testing.TB, i *Ingest, list ...*posted) []string {
	t.Helper()
	var msgs []jetstream.Msg
	for _, m := range list {
		m.tries, m.fate = m.tries+1, ""
		msgs = append(msgs, m)
	}
	i.handle(t.Context(), msgs)
	var out []string
	for _, m := range list {
		out = append(out, m.fate)
	}
	return out
}

func from(eye string, env *envelopev1.Envelope) *envelopev1.Envelope {
	env.Producer.ProducerId = eye
	return env
}

// An eye that has used up its allowance is paused, for as long as it says in the database, and
// whoever else works on it. The others go on.
func TestIntegrationAnEyeThatSendsTooMuch(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cfg := Config{EyeBytes: 20 << 10, EyeBytesPerHour: 40 << 10}
	i := w.ingest(t, cfg)
	const over = string(ReasonPaused)
	// A run that failed says nothing, so it doesn't matter which of them count.
	run := func(eye string, minute float64) *posted {
		return w.post(t, from(eye, w.failed(w.sweep(w.at(minute)), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT)), w.at(minute))
	}
	want := func(what string, got []string, taken, dropped int) {
		t.Helper()
		n := map[string]int{}
		for _, fate := range got {
			n[fate]++
		}
		if n["taken"] != taken || n[over] != dropped || len(n) > 2 {
			t.Errorf("%s: %v, want %d taken and %d dropped", what, n, taken, dropped)
		}
	}
	var first []*posted
	for n := range 30 {
		first = append(first, run("east", float64(n)/100)) // each costs a bit more than 1 KB
	}
	fates := bring(t, i, first...)
	taken := slices.Index(fates, over)
	if taken < 14 || taken > 19 {
		t.Fatalf("%d messages were taken, want as many as fit into 20 KB: %v", taken, fates)
	}
	want("at once", fates, taken, 30-taken)
	want("another eye", bring(t, i, w.post(t, from("west", w.arp(w.at(0.5), macA, "192.0.2.10")), w.at(0.5))), 1, 0)

	// Once the accounts are split, a message on west's subject is west's even if it isn't a well-formed
	// envelope: the server can't write a reply there from another account, so west's junk is charged,
	// not waved through for free.
	junk := &posted{subject: "obs.acme.hq.west.passive", data: []byte("not an envelope"), received: w.at(2), seq: 9999}
	bring(t, i, junk)
	w.want(t, "junk on the eye's own subject is charged", `SELECT count(*) AS a FROM eye_charges WHERE eye_id = 'west' AND seq = 9999`, "1")
	want("west still has its allowance for real work", bring(t, i, w.post(t, from("west", w.arp(w.at(2.5), macA, "192.0.2.10")), w.at(2.5))), 1, 0)

	restarted := w.ingest(t, cfg)
	want("after a restart", bring(t, restarted, run("east", 5)), 0, 1)
	if again := bring(t, restarted, first...); !slices.Equal(again, fates) {
		t.Errorf("delivered again: %v, want %v", again, fates)
	}
	want("once the pause is over", bring(t, i, run("east", 16)), 1, 0)
	w.want(t, "the gap", `SELECT eye_id AS a, reason AS b, to_char(lost_from - '`+w.start.Format(time.RFC3339)+`', 'MI') AS c, to_char(lost_to - '`+w.start.Format(time.RFC3339)+`', 'MI') AS d FROM collection_gaps`, "east allowance 00 15")

	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, site_id, address_space_id, address, poller_eye_id) VALUES ('acme', 'sw1', 'Core', 'hq', 'lan', '192.0.2.250', 'east')`)
	w.exec(t, `UPDATE eye_allowances SET bytes = 0, filled_at = '`+w.at(40).Format(time.RFC3339)+`' WHERE eye_id = 'east'`)
	want("an eye that polls a switch, a minute later", bring(t, i, run("east", 41), run("east", 41.01), run("east", 41.02), run("east", 41.03)), 4, 0)

	w.exec(t, `UPDATE eye_allowances SET at_once = 1000000, per_hour = 1000000000 WHERE eye_id = 'east'`)
	var more []*posted
	for n := range 100 {
		more = append(more, run("east", 60+float64(n)/100))
	}
	want("with an allowance of its own", bring(t, i, more...), 100, 0)
}

// What a paused eye would have said may have been old already.
func TestIntegrationTheGapGoesBackToWhatWasLost(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{EyeBytes: 1, EyeBytesPerHour: 1})
	made := func(eye string, minute float64) *posted {
		return w.post(t, from(eye, w.arp(w.at(minute), macA, "192.0.2.10")), w.at(300))
	}
	want := func(what, eye string, hours float64) {
		t.Helper()
		w.want(t, what, `SELECT round(extract(epoch FROM '`+w.at(300).Format(time.RFC3339)+`' - lost_from) / 3600) AS a FROM collection_gaps WHERE eye_id = '`+eye+`'`, fmt.Sprint(hours))
	}
	bring(t, i, made("east", 240))
	want("one from an hour before", "east", 1)
	bring(t, i, made("east", 0), made("east", 180))
	want("with older ones", "east", 5)
	bring(t, i, made("east", -60*24*30))
	want("older than any outbox keeps", "east", outbox.DefaultMaxAge.Hours())

	marker := w.message("west", envelopev1.Kind_KIND_GAP, w.at(300))
	marker.Payload = &envelopev1.Envelope_Gap{Gap: &envelopev1.GapMarker{LostFrom: timestamppb.New(w.at(-3000)), LostTo: timestamppb.New(w.at(200))}}
	bring(t, i, w.post(t, marker, w.at(300)))
	want("a marker, which could be about any time", "west", outbox.DefaultMaxAge.Hours())
}

// Whatever comes again, and in whatever company, it makes no difference.
func TestIntegrationPropertyAllowance(t *testing.T) {
	t.Parallel()
	first := number(t, seedOffset, 1)
	for s := first; s < first+number(t, seedRounds, 3); s++ {
		t.Run(fmt.Sprintf("seed=%d", s), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(s, 0x616c6c6f))
			w := newWorld(t)
			cfg := Config{EyeBytes: 5<<10 + r.IntN(60<<10), EyeBytesPerHour: 1<<10 + r.IntN(60<<10)}
			i := w.ingest(t, cfg)
			var all []*posted
			for _, env := range w.anything(r, 150) {
				all = append(all, w.post(t, env, env.GetCreatedAt().AsTime().Add(time.Duration(r.IntN(1e9)))))
			}
			deliver := func(list []*posted) []string {
				var fates []string
				for len(list) > 0 {
					n := 1 + r.IntN(min(len(list), 12))
					if r.IntN(4) == 0 {
						i = w.ingest(t, cfg) // it was restarted
					}
					fates = append(fates, bring(t, i, list[:n]...)...)
					list = list[n:]
				}
				return fates
			}
			tables := append([]string{"eye_allowances", "eye_pauses", "eye_charges"}, everything...)
			fates := deliver(all)
			deliver(all)
			before := w.dump(t, tables)
			if again := deliver(all); !slices.Equal(again, fates) {
				t.Errorf("delivered again: %v\nwant %v", again, fates)
			}
			for range 3 {
				some := slices.Clone(all)
				r.Shuffle(len(some), func(a, b int) { some[a], some[b] = some[b], some[a] })
				deliver(some[:r.IntN(len(some)+1)])
			}
			sameFacts(t, "after delivering it again", before, w.dump(t, tables))

			// Nobody got more than the allowance.
			spent, from, to := map[pool]float64{}, all[0].received, all[0].received
			for n, m := range all {
				if from, to = earlier(from, m.received), later(to, m.received); fates[n] != string(ReasonPaused) {
					a, _ := waitingOf(m)
					spent[a.pool(a.eye == "east" && a.iface == "vlan30")] += a.cost()
				}
			}
			overheard := map[string]float64{} // by eye, on all of its interfaces
			for p, n := range spent {
				if p.overheard() {
					overheard[p.eye] += n
				}
				if most := float64(cfg.EyeBytes) + to.Sub(from).Hours()*float64(cfg.EyeBytesPerHour); n > most+1 {
					t.Errorf("%+v got %.0f bytes through, want at most %.0f", p, n, most)
				}
			}
			// Half of what comes in every hour is for the interfaces' own shares.
			for eye, n := range overheard {
				if most := float64(cfg.EyeBytes) + (2*to.Sub(from).Hours()+2)*float64(cfg.EyeBytesPerHour); n > most+1 {
					t.Errorf("%s overheard %.0f bytes on all interfaces, want at most %.0f", eye, n, most)
				}
			}
		})
	}
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// A paused eye's silence says nothing, but another eye's sweeps of the same network still do.
func TestIntegrationAPauseIsAboutOneEye(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'office-too', 'hq', 'lan', 'west', 'attached', '192.0.2.0/24', 'eth1')`)
	i := w.ingest(t, Config{})
	sweep := func(eye string, minute float64, pairs ...string) *posted {
		env := w.sweep(w.at(minute), pairs...)
		if eye == "west" {
			from(eye, env)
			target := env.GetSnapshot().Header.Target.GetRange()
			name := "eth1"
			target.RangeId, target.InterfaceName = "office-too", &name
		}
		return w.post(t, env, w.at(minute+1))
	}
	const router = macR + " 192.0.2.1"
	bring(t, i, sweep("east", 0, router, macA+" 192.0.2.10", macB+" 192.0.2.11"), sweep("west", 0, router, macA+" 192.0.2.10"))
	bring(t, i, sweep("east", 30, router, macA+" 192.0.2.10")) // one miss for macB
	w.exec(t, `UPDATE eye_allowances SET bytes = 0, per_hour = 1 WHERE eye_id = 'east'`)
	if fates := bring(t, i, sweep("east", 60, router, macB+" 192.0.2.11")); fates[0] != string(ReasonPaused) {
		t.Fatalf("the eye isn't paused: %v", fates)
	}
	w.exec(t, `UPDATE eye_allowances SET bytes = 1000000, per_hour = NULL WHERE eye_id = 'east'`)
	bring(t, i, sweep("east", 90, router))
	w.has(t, "one that answered in what was dropped", "192.0.2.11", macB+" open ")

	bring(t, i, sweep("west", 45, router))
	w.has(t, "one that another eye has missed once", "192.0.2.10", macA+" open ")
	bring(t, i, sweep("west", 70, router))
	w.has(t, "one that another eye has missed twice, while this one was paused", "192.0.2.10", macA+" absent 71")
}

// An eye can put anything into the lists of a run.
func TestIntegrationListsOfARun(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.run("east", w.at(0), envelopev1.Method_METHOD_ARP_REFRESH, rangeTarget("office", "192.0.2.0/24", "192.0.2.128/25", "192.0.2.128/25", "10.0.0.0/8"), func(c *envelopev1.SnapshotChunk) {
		rows := &envelopev1.ArpRefreshRows{}
		add := func(ip, mac string) {
			rows.Rows = append(rows.Rows, &envelopev1.ArpRefreshRow{Ip: addr(ip), Mac: hw(mac)})
		}
		for n := range 50 {
			add("192.0.2.10", someMAC(n))
			add("192.0.2.11", macB)
			add(fmt.Sprintf("10.0.0.%d", n), macA)
		}
		for range 200 {
			c.Header.Errors = append(c.Header.Errors, &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT})
		}
		c.Rows = &envelopev1.SnapshotChunk_ArpRefresh{ArpRefresh: rows}
	}))
	const lists = `SELECT jsonb_array_length(silent) AS a, skipped AS b, jsonb_array_length(errors) AS c, lists_dropped AS d FROM collection_runs`
	w.want(t, "what's kept", lists, "5 [\"192.0.2.128/25\"] 100 false")
	for _, days := range []int{7, 9} {
		if err := i.dropLists(t.Context(), "acme", w.at(0).Add(time.Duration(days)*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if days == 7 {
			w.want(t, "what's kept after a week", lists, "5 [\"192.0.2.128/25\"] 100 false")
		}
	}
	w.want(t, "what's kept later", lists, "0 [] 1 true")
}

// Without its lists, a run says nothing about who's there.
func TestIntegrationOldRunsAreLeftOut(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	env := w.sweep(w.at(30), macR+" 192.0.2.1")
	env.GetSnapshot().Header.Target.GetRange().Skipped = rangeTarget("office", "192.0.2.0/24", "192.0.2.10/32").GetRange().Skipped
	w.deliver(t, i, w.sweep(w.at(0), macR+" 192.0.2.1", macA+" 192.0.2.10"), env)
	if err := i.dropLists(t.Context(), "acme", w.at(0).Add(30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	w.deliver(t, i, w.sweep(w.at(60), macR+" 192.0.2.1"))
	w.has(t, "one that was skipped once and missed once", "192.0.2.10", macA+" open ")
	w.deliver(t, i, w.sweep(w.at(90), macR+" 192.0.2.1"))
	w.has(t, "after the second miss", "192.0.2.10", macA+" absent 91")

	// One that never had any still counts.
	w.deliver(t, i, w.sweep(w.at(100), macR+" 192.0.2.1", macB+" 192.0.2.11"), w.sweep(w.at(130), macR+" 192.0.2.1"))
	if err := i.dropLists(t.Context(), "acme", w.at(0).Add(30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "the runs without their lists", `SELECT count(*) AS a FROM collection_runs WHERE lists_dropped`, "1")
	w.deliver(t, i, w.sweep(w.at(160), macR+" 192.0.2.1"))
	w.has(t, "one that was missed in an old run without lists, and again", "192.0.2.11", macB+" absent 161")
}

func TestMadeAt(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC)
	env := &envelopev1.Envelope{MessageId: "m", CreatedAt: timestamppb.New(at), Kind: envelopev1.Kind_KIND_GAP}
	if got, ok := madeAt(encode(t, env)); !ok || !got.Equal(at) {
		t.Errorf("got %v, %t, want %v", got, ok, at)
	}
	for _, junk := range []string{"", "junk", "\x22\xff", "\x22\x02\x08\xff"} {
		if got, ok := madeAt([]byte(junk)); ok {
			t.Errorf("%q was made at %v", junk, got)
		}
	}
}

// An eye that was cut off until its outbox was full delivers all of it at once, and none of that is
// dropped. Everything is a 256th of its real size: the outbox, and what the eye may send at once.
func TestIntegrationAFullOutboxIsntPaused(t *testing.T) {
	t.Parallel()
	const part = 256
	w := newWorld(t)
	o, err := outbox.Open(filepath.Join(t.TempDir(), "outbox"), outbox.Options{Owner: "east", MaxBytes: outbox.DefaultMaxBytes / part})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = o.Close() }()
	// The costliest of all: see TestTheBurstTakesAFullOutbox.
	query := example(t, "passive/netbios_query.json")
	query.Producer = nil
	for o.Health().Dropped == 0 {
		var batch []*envelopev1.Envelope
		for range 1000 {
			env := proto.CloneOf(query)
			env.MessageId = db.NewID()
			batch = append(batch, env)
		}
		if err := o.Add(batch...); err != nil {
			t.Fatal(err)
		}
	}
	var backlog []*posted
	for {
		list, err := o.Next(1 << 20)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) == 0 {
			break
		}
		for _, m := range list {
			data, err := m.Envelope(w.message("east", m.Kind, w.at(0)).GetProducer())
			if err != nil {
				t.Fatal(err)
			}
			backlog = append(backlog, &posted{data: data, received: w.at(0), tries: 1, headers: nats.Header{nats.MsgIdHdr: {m.ID}}})
		}
		if err := o.Done(list...); err != nil {
			t.Fatal(err)
		}
	}
	// admitted is how many of them get in from an eye that may send this much at once.
	admitted := func(eye string, burst int) (n int) {
		i := w.ingest(t, Config{EyeBytes: burst / part, EyeBytesPerHour: 1})
		var msgs []jetstream.Msg
		for _, m := range backlog {
			w.ids++
			m.subject, m.seq = "obs.acme.hq."+eye+".passive", uint64(w.ids) //nolint:gosec // it counts up
			msgs = append(msgs, m)
		}
		for some := range slices.Chunk(msgs, 1000) {
			in, err := i.admit(t.Context(), some)
			if err != nil {
				t.Fatal(err)
			}
			n += len(in)
		}
		return n
	}
	if got := admitted("east", defaultAtOnce); got != len(backlog) {
		t.Errorf("an eye's full outbox has %d messages, and %d of them were let in", len(backlog), got)
	}
	// This would notice if it was too little.
	if got := admitted("west", defaultAtOnce/2); got == len(backlog) {
		t.Errorf("half of what an eye may send at once is enough for all %d messages as well", len(backlog))
	}
}

// The drop and its gap are one durable step, and both outlast a restart of ingest: a host that a
// run missed, with a dropped batch between the misses, stays open, because what was dropped might
// have been an answer.
func TestIntegrationADropAndItsGapSurviveARestart(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{EyeBytes: 20 << 10, EyeBytesPerHour: 1})
	const others = macR + " 192.0.2.1"
	// The host is there, then a sweep misses it.
	w.deliver(t, i, w.sweep(w.at(0), others, macA+" 192.0.2.10"))
	w.deliver(t, i, w.sweep(w.at(30), others))
	w.has(t, "after one miss", "192.0.2.10", macA+" open ")

	// The eye floods over its allowance around then, so a batch is dropped and a gap recorded.
	var flood []*posted
	for n := range 60 {
		flood = append(flood, w.post(t, w.failed(w.sweep(w.at(45+float64(n)/100)), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT), w.at(45)))
	}
	if !slices.Contains(bring(t, i, flood...), string(ReasonPaused)) {
		t.Fatal("the flood wasn't dropped, so there's no gap to test")
	}
	w.want(t, "a gap was recorded", `SELECT count(*) > 0 AS a FROM collection_gaps WHERE eye_id = 'east'`, "true")

	// Ingest restarts: the new one knows nothing in memory, only what's in the database.
	j := w.ingest(t, Config{EyeBytes: 20 << 10, EyeBytesPerHour: 1})
	w.deliver(t, j, w.sweep(w.at(60), others))
	w.has(t, "after a second miss with a gap between them, across a restart", "192.0.2.10", macA+" open ")

	// Without such a gap, two misses do close it. A clear stretch, then two misses.
	w.deliver(t, j, w.sweep(w.at(600), others, macA+" 192.0.2.10"))
	w.deliver(t, j, w.sweep(w.at(630), others))
	w.deliver(t, j, w.sweep(w.at(660), others))
	w.has(t, "two plain misses still close it", "192.0.2.10", macA+" absent 661")
}

// The freshness rule reaches its verdict the same way across a restart of ingest, because all it
// goes by is in the database.
func TestIntegrationFreshnessSurvivesARestart(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{Freshness: 5 * time.Minute})
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"))
	for m := 0.0; m < 6; m += 0.5 {
		w.deliver(t, i, w.arp(w.at(m), macR, "192.0.2.1"))
	}
	const status = `SELECT status AS a FROM devices JOIN device_macs m USING (device_id) WHERE m.mac = '` + macA + `'`
	if err := i.noticeQuiet(t.Context(), "acme", w.at(4)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "still fresh at four minutes", status, "active")

	j := w.ingest(t, Config{Freshness: 5 * time.Minute})
	for m := 6.0; m < 12; m += 0.5 {
		w.deliver(t, j, w.arp(w.at(m), macR, "192.0.2.1"))
	}
	if err := j.noticeQuiet(t.Context(), "acme", w.at(12)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "stale after the restart, once its eye has listened long enough", status, "stale")
}

// Any host can make an eye report a lot: up to 200 events a second on each interface. That mustn't
// cost the eye its sweeps, or what it overhears elsewhere, or have those sweeps prove less.
func TestIntegrationANoisyHostDoesntBlindTheEye(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface)
		VALUES ('acme', 'servers', 'hq', 'lan', 'east', 'attached', '203.0.113.0/24', 'vlan40')`)
	// Everything is a twentieth of what it really is, and it has been going on for a while.
	i := w.ingest(t, Config{EyeBytes: 15 << 20, EyeBytesPerHour: defaultPerHour / 20})
	const router = macR + " 192.0.2.1"
	bring(t, i, w.post(t, w.sweep(w.at(-1), router, macA+" 192.0.2.10"), w.at(0)))
	fates := map[string]map[string]int{"flood": {}, "invented": {}, "elsewhere": {}, "sweep": {}}
	flood := func(iface string, minute float64) *posted {
		// A minute of 200 events a second, as one that costs as much.
		event := w.post(t, on(iface, w.arp(w.at(minute), macB, "192.0.2.66")), w.at(minute))
		event.data = append(event.data, padding(200*60*1200/20)...)
		return event
	}
	for part := range 120 {
		minute := float64(part)
		fates["flood"][bring(t, i, flood("vlan30", minute))[0]]++
		fates["invented"][bring(t, i, flood(fmt.Sprintf("made-up-%d", part), minute))[0]]++
		if part%5 == 0 {
			fates["elsewhere"][bring(t, i, w.post(t, on("vlan40", w.arp(w.at(minute), macC, "203.0.113.5")), w.at(minute)))[0]]++
			fates["sweep"][bring(t, i, w.post(t, w.sweep(w.at(minute), router), w.at(minute+1)))[0]]++
		}
	}
	over := string(ReasonPaused)
	for what, want := range map[string]bool{"flood": true, "invented": true, "elsewhere": false, "sweep": false} {
		if got := fates[what][over] > 0; got != want || fates[what]["taken"] == 0 {
			t.Errorf("%s: %v, want some dropped: %t", what, fates[what], want)
		}
	}
	w.has(t, "a host that's gone meanwhile", "192.0.2.10", macA+" absent 6")
	w.want(t, "what the gaps are about", `SELECT DISTINCT overheard AS a FROM collection_gaps`, "true")
	var about []string
	for _, e := range overruns(t, w) {
		mac := identity.MAC(e.GetLoudestMac())
		where := e.GetInterface()
		if strings.HasPrefix(where, "made-up") {
			where = "one of those"
		}
		about = append(about, fmt.Sprintf("%v on %s from %s, early %t, a lot %t", e.GetKind(), where, mac, e.GetEarly(), e.GetLoudestPercent() > 90))
	}
	slices.Sort(about)
	if want := []string{
		"EYE_OVERRUN_KIND_OVERHEARD on one of those from " + macB + ", early false, a lot false",
		"EYE_OVERRUN_KIND_OVERHEARD on vlan30 from " + macB + ", early false, a lot true",
	}; !slices.Equal(about, want) {
		t.Errorf("people are told %q, want %q", about, want)
	}
	w.want(t, "the pools", `SELECT pool AS a FROM eye_allowances ORDER BY 1`, "", "all heard", "heard", "heard vlan30", "heard vlan40")
}

// Whoever has a stolen eye can flood on all of its interfaces at once. That doesn't get them more than
// about what one interface gets, however many there are. Two that flood don't silence the others, either.
func TestIntegrationAllInterfacesOfAnEyeTogether(t *testing.T) {
	t.Parallel()
	const interfaces, hours, atOnce, perHour = 20, 3, 1 << 20, 256 << 10
	flood := func(t *testing.T, loud int) (got float64, dropped int) { // from the quiet ones
		w := newWorld(t)
		for n := range interfaces {
			w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', $1, 'hq', 'lan', 'east', 'attached', $2, $3)`,
				fmt.Sprintf("r%d", n), fmt.Sprintf("10.0.%d.0/24", n), fmt.Sprintf("eth%d", n))
		}
		i := w.ingest(t, Config{EyeBytes: atOnce, EyeBytesPerHour: perHour})
		for minute := 0; minute < hours*60; minute += 10 {
			var list []*posted
			var msgs []jetstream.Msg
			for n := range interfaces {
				event := w.post(t, on(fmt.Sprintf("eth%d", n), w.arp(w.at(float64(minute)), macB, fmt.Sprintf("10.0.%d.7", n))), w.at(float64(minute)))
				if n < loud {
					event.data = append(event.data, padding(128<<10)...)
				}
				list, msgs = append(list, event), append(msgs, event)
			}
			if _, err := i.admit(t.Context(), msgs); err != nil {
				t.Fatal(err)
			}
			for n, m := range list {
				switch a, _ := waitingOf(m); {
				case m.fate == "" && n < loud:
					got += a.cost()
				case m.fate != "" && n >= loud:
					dropped++
				}
			}
		}
		return got, dropped
	}
	one, dropped := flood(t, 1)
	if dropped > 0 || one < atOnce {
		t.Errorf("a flood on one interface gets %.1f MB through, and %d messages from the quiet ones were dropped", one/1e6, dropped)
	}
	two, dropped := flood(t, 2)
	if dropped > 0 {
		t.Errorf("two interfaces are flooded, and %d messages from the quiet ones were dropped", dropped)
	}
	all, _ := flood(t, interfaces)
	t.Logf("through in %d hours: %.1f MB on one interface, %.1f MB on two, %.1f MB on all %d", hours, one/1e6, two/1e6, all/1e6, interfaces)
	if most := float64(atOnce + 2*(hours+1)*perHour); all > most {
		t.Errorf("a flood on all %d interfaces gets %.1f MB through, want at most %.1f", interfaces, all/1e6, most/1e6)
	}
}

// Several processes charge an eye at the same time, for interfaces in any order. None of them waits for
// what another one has locked while that one waits for it.
func TestIntegrationInterfacesAreLockedInOneOrder(t *testing.T) {
	t.Parallel()
	const interfaces, processes, batches = 6, 4, 40
	w := newWorld(t)
	for n := range interfaces {
		w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', $1, 'hq', 'lan', 'east', 'attached', $2, $3)`,
			fmt.Sprintf("r%d", n), fmt.Sprintf("10.0.%d.0/24", n), fmt.Sprintf("eth%d", n))
	}
	r := rand.New(rand.NewPCG(1, 0x6c6f636b))
	var work [processes][][]jetstream.Msg
	for p := range work {
		for range batches {
			var msgs []jetstream.Msg
			for range 3 {
				m := w.post(t, on(fmt.Sprintf("eth%d", r.IntN(interfaces)), w.arp(w.at(0), macB, "10.0.1.7")), w.at(0))
				m.tries = 1
				msgs = append(msgs, m)
			}
			work[p] = append(work[p], msgs)
		}
	}
	var all sync.WaitGroup
	for _, mine := range work {
		i := w.ingest(t, Config{})
		all.Go(func() {
			for _, msgs := range mine {
				if _, err := i.admit(t.Context(), msgs); err != nil {
					t.Error(err)
				}
			}
		})
	}
	all.Wait()
	w.want(t, "all of them are paid for", `SELECT count(*) AS a FROM eye_charges`, fmt.Sprint(processes*batches*3))
}

// overruns returns what people were told about eyes that send too much.
func overruns(t *testing.T, w *world) (list []*eventsv1.EyeOverrun) {
	t.Helper()
	rows, err := w.seen.Query(t.Context(), `SELECT event FROM events WHERE type = 'eye.overrun' ORDER BY occurred_at`)
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	if _, err := pgx.ForEachRow(rows, []any{&raw}, func() error {
		var ev eventsv1.Event
		list = append(list, &eventsv1.EyeOverrun{})
		err := proto.Unmarshal(raw, &ev)
		proto.Merge(list[len(list)-1], ev.GetEyeOverrun())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return list
}

// padding makes a message larger that it's appended to, and changes nothing else in it.
func padding(bytes int) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, 1000, protowire.BytesType), make([]byte, bytes))
}

// People hear of an eye that uses a lot for a day before it runs out, and once a day. A backlog that
// comes at once isn't that.
func TestIntegrationANoticeAheadOfTime(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	const perHour = 128 << 10
	i := w.ingest(t, Config{EyeBytes: 100 * perHour, EyeBytesPerHour: perHour})
	send := func(hour float64, bytes int) {
		t.Helper()
		env := w.failed(w.sweep(w.at(hour*60)), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT)
		m := w.post(t, env, w.at(hour*60))
		m.data = append(m.data, padding(bytes)...)
		if fate := bring(t, i, m); fate[0] != "taken" {
			t.Fatal(fate)
		}
	}
	want := func(what string, n int) {
		t.Helper()
		list := overruns(t, w)
		if len(list) != n {
			t.Errorf("%s: people were told %d times, want %d", what, len(list), n)
		}
		for _, e := range list {
			if !e.GetEarly() || e.GetKind() != eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_SENT || e.GetSiteId() != "hq" || e.GetEyeName() != "East" {
				t.Errorf("they were told %v", e)
			}
		}
	}
	send(-200, 30*perHour)
	want("a backlog", 0)
	for hour := range 40 {
		send(float64(hour-100), perHour/5)
	}
	want("a fifth of what it may", 0)
	for hour := range 14 {
		send(float64(hour-50), perHour/2)
	}
	want("half of it, for half a day", 1)
	for hour := range 24 {
		send(float64(hour-36), perHour/2)
	}
	want("and for another day", 2)
}

// That also goes for what an eye overhears on all of its interfaces together. Whoever spreads a flood over
// many of them stays far below what's a lot for one. If it's mostly one, people are told which.
func TestIntegrationANoticeForAllInterfaces(t *testing.T) {
	t.Parallel()
	const interfaces, perHour = 20, 1 << 20
	for name, tt := range map[string]struct {
		on   func(n int) float64 // the share of an interface's allowance that it uses
		want []string
	}{
		"an honest eye":             {func(int) float64 { return 0.01 }, nil},
		"a flood on all of them":    {func(int) float64 { return 0.04 }, []string{"on , all of them true"}},
		"most of it on one":         {func(n int) float64 { return []float64{0.5, 0.01}[min(n, 1)] }, []string{"on eth0, all of them false"}},
		"one, but not that much":    {func(n int) float64 { return []float64{0.2, 0.005}[min(n, 1)] }, nil},
		"some of it on each of two": {func(n int) float64 { return []float64{0.2, 0.2, 0}[min(n, 2)] }, []string{"on , all of them true"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			for n := range interfaces {
				w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', $1, 'hq', 'lan', 'east', 'attached', $2, $3)`,
					fmt.Sprintf("r%d", n), fmt.Sprintf("10.0.%d.0/24", n), fmt.Sprintf("eth%d", n))
			}
			i := w.ingest(t, Config{EyeBytes: 100 * perHour, EyeBytesPerHour: perHour})
			for hour := range 24 {
				at := w.at(float64(hour-24) * 60)
				var msgs []jetstream.Msg
				for n := range interfaces {
					bytes := int(tt.on(n)*perHour) - 1300 // what the rest of it costs
					if bytes < 0 {
						continue
					}
					m := w.post(t, on(fmt.Sprintf("eth%d", n), w.arp(at, macB, fmt.Sprintf("10.0.%d.7", n))), at)
					m.data = append(m.data, padding(bytes)...)
					msgs = append(msgs, m)
				}
				if in, err := i.admit(t.Context(), msgs); err != nil || len(in) != len(msgs) {
					t.Fatalf("%d of %d were let in, and the error is %v", len(in), len(msgs), err)
				}
			}
			var got []string
			for _, e := range overruns(t, w) {
				if !e.GetEarly() || e.GetKind() != eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_OVERHEARD {
					t.Errorf("people were told %v", e)
				}
				got = append(got, fmt.Sprintf("on %s, all of them %t", e.GetInterface(), e.GetAllInterfaces()))
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("people were told of floods %q, want %q", got, tt.want)
			}
		})
	}
}

// Charges go by the stream sequence: a redelivery by the bus isn't charged twice, but a message the
// eye sends again, with a new sequence, is. Content can't be the key, or an eye resends one big
// message endlessly for free.
func TestIntegrationChargesByTheStreamSequence(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{EyeBytes: 40 << 10, EyeBytesPerHour: 1})
	env := w.arp(w.at(0), macA, "192.0.2.10")
	data := encode(t, env)
	// A redelivery by the bus keeps the same sequence, after ingest stopped between admitting and
	// acknowledging: it isn't charged twice.
	for range 3 {
		m := &posted{subject: subjectOf(env), data: data, received: w.at(0), seq: 1}
		if bring(t, i, m)[0] != "taken" {
			t.Fatal("a redelivery wasn't taken")
		}
	}
	w.want(t, "a redelivery is charged once", `SELECT count(*) AS a FROM eye_charges`, "1")

	// A message the eye sends again has a new sequence and is charged again. So resending one big
	// message endlessly, each copy with a new sequence, can't be free.
	for n := range 3 {
		again := &posted{subject: subjectOf(env), data: data, received: w.at(float64(n+1) / 60), seq: uint64(2 + n)}
		bring(t, i, again)
	}
	w.want(t, "each resend with a new sequence is charged", `SELECT count(*) AS a FROM eye_charges`, "4")
}
