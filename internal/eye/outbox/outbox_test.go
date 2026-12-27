package outbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oklog/ulid/v2"
	bolt "go.etcd.io/bbolt"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

var t0 = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

// clock is a clock that only moves when it's told to.
type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

// box is an outbox in a test's own directory.
type box struct {
	*Outbox
	path string
	opts Options
	clk  *clock
}

func newBox(t testing.TB, opts Options) *box {
	t.Helper()
	b := &box{path: filepath.Join(t.TempDir(), "outbox.db"), opts: opts, clk: &clock{t0}}
	if b.opts.Owner == "" {
		b.opts.Owner = "acme/east"
	}
	b.opts.Now = b.clk.Now
	b.open(t)
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func (b *box) open(t testing.TB) {
	t.Helper()
	o, err := Open(b.path, b.opts)
	if err != nil {
		t.Fatal(err)
	}
	o.db.NoSync = true // a test doesn't outlive a power cut
	b.Outbox = o
}

func (b *box) reopen(t testing.TB) {
	t.Helper()
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	b.open(t)
}

func (b *box) add(t testing.TB, envelopes ...*envelopev1.Envelope) {
	t.Helper()
	if err := b.Add(envelopes...); err != nil {
		t.Fatal(err)
	}
}

func (b *box) next(t testing.TB) []Message {
	t.Helper()
	list, err := b.Next(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func (b *box) done(t testing.TB, m ...Message) {
	t.Helper()
	if err := b.Done(m...); err != nil {
		t.Fatal(err)
	}
}

// drain delivers everything, and returns it in order.
func (b *box) drain(t testing.TB) []*envelopev1.Envelope {
	t.Helper()
	var out []*envelopev1.Envelope
	for {
		list := b.next(t)
		if len(list) == 0 {
			return out
		}
		for _, m := range list {
			out = append(out, sent(t, m))
		}
		b.done(t, list...)
	}
}

func sent(t testing.TB, m Message) *envelopev1.Envelope {
	t.Helper()
	data, err := m.Envelope(&envelopev1.Producer{Type: envelopev1.ProducerType_PRODUCER_TYPE_EYE, OrgId: "acme", ProducerId: "east"})
	if err != nil {
		t.Fatal(err)
	}
	env := &envelopev1.Envelope{}
	if err := proto.Unmarshal(data, env); err != nil {
		t.Fatal(err)
	}
	if env.GetMessageId() != m.ID || env.GetKind() != m.Kind {
		t.Fatalf("the message %s of kind %v has the envelope %v", m.ID, m.Kind, env)
	}
	return env
}

func envelope(at time.Time) *envelopev1.Envelope {
	return &envelopev1.Envelope{
		SchemaVersion: envelopev1.SchemaVersion_SCHEMA_VERSION_1, MessageId: ulid.Make().String(), CreatedAt: timestamppb.New(at),
	}
}

// arp is an event that was heard at a time. Its encoding is about size bytes.
func arp(at time.Time, size int) *envelopev1.Envelope {
	env := envelope(at)
	env.Kind = envelopev1.Kind_KIND_PASSIVE
	env.Payload = &envelopev1.Envelope_Passive{Passive: &envelopev1.PassiveEvent{
		Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP, ObservedAt: timestamppb.New(at),
		Interface: &envelopev1.EyeInterface{Name: strings.Repeat("x", size)},
		Event:     &envelopev1.PassiveEvent_Arp{Arp: &envelopev1.ArpEvent{}},
	}}
	return env
}

// sweep is a snapshot in some chunks, of a run that took a second.
func sweep(at time.Time, chunks, size int) (id string, list []*envelopev1.Envelope) {
	id = ulid.Make().String()
	for i := range chunks {
		env := envelope(at)
		env.Kind = envelopev1.Kind_KIND_SNAPSHOT
		env.Payload = &envelopev1.Envelope_Snapshot{Snapshot: &envelopev1.SnapshotChunk{
			Header: &envelopev1.SnapshotHeader{
				SnapshotId: id, Method: envelopev1.Method_METHOD_ARP_SWEEP,
				StartedAt: timestamppb.New(at), CompletedAt: timestamppb.New(at.Add(time.Second)),
				Target: &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{RangeId: strings.Repeat("r", size)}}},
			},
			ChunkIndex: uint32(i), ChunkCount: uint32(chunks),
			Rows: &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: &envelopev1.ArpSweepRows{}},
		}}
		list = append(list, env)
	}
	return id, list
}

func ids(list []*envelopev1.Envelope) []string {
	var out []string
	for _, env := range list {
		out = append(out, env.GetMessageId())
	}
	return out
}

func lossText(g *envelopev1.GapMarker) string {
	var out []string
	for _, l := range g.GetLosses() {
		if l.GetMethod() != 0 {
			out = append(out, fmt.Sprintf("%v %d", l.GetMethod(), l.GetMessages()))
		} else {
			out = append(out, fmt.Sprintf("%v %d", l.GetProtocol(), l.GetMessages()))
		}
	}
	return strings.Join(out, ", ")
}

func TestMessagesStayUntilTheyAreDelivered(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	first, second := arp(t0, 10), arp(t0.Add(time.Second), 10)
	b.add(t, first)
	select {
	case <-b.Added():
	default:
		t.Error("nobody was told that something was added")
	}
	b.add(t, second)
	want := ids([]*envelopev1.Envelope{first, second})

	list := b.next(t)
	if len(list) != 2 || list[0].ID != want[0] || list[1].ID != want[1] {
		t.Fatalf("next: %v, want %v", list, want)
	}
	got := sent(t, list[0])
	if got.GetProducer().GetProducerId() != "east" {
		t.Errorf("it's from %v", got.GetProducer())
	}
	got.Producer = nil
	if !proto.Equal(got, first) {
		t.Errorf("got %v, want %v", got, first)
	}

	// Only the second one arrives. After a crash, the first is still there, with its ID.
	b.done(t, list[1])
	b.reopen(t)
	list = b.next(t)
	if len(list) != 1 || list[0].ID != want[0] || !list[0].Added.Equal(t0) {
		t.Fatalf("after a restart: %v", list)
	}
	b.done(t, list[0])
	b.done(t, list[0]) // the answer came twice
	if h := b.Health(); h.Messages != 0 || h.Bytes != 0 || !h.Oldest.IsZero() || h.Problem != nil {
		t.Errorf("an empty outbox says %+v", h)
	}
}

// writes is how often the file has been written.
func (b *box) writes(t testing.TB) (n int) {
	t.Helper()
	if err := b.db.View(func(tx *bolt.Tx) error { n = tx.ID(); return nil }); err != nil {
		t.Fatal(err)
	}
	return n
}

// Each write waits for the disk. So what was delivered is only deleted with the next one, and nobody gets to see it until then.
func TestDeliveriesShareAWrite(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	before := b.writes(t)
	for n := range 50 {
		b.add(t, arp(t0, 10))
		list := b.next(t)
		if len(list) != 1 {
			t.Fatalf("round %d: %d messages are sent, want the new one", n, len(list))
		}
		b.done(t, list...)
		if h := b.Health(); h.Messages != 0 || h.Bytes != 0 || !h.Oldest.IsZero() {
			t.Fatalf("round %d: everything has arrived, and it says %+v", n, h)
		}
	}
	if n := b.writes(t) - before; n != 50 {
		t.Errorf("50 messages that arrived took %d writes", n)
	}
	if err := b.Tidy(); err != nil {
		t.Fatal(err)
	}
	if held := b.held(t); len(held) != 0 {
		t.Errorf("%d messages that arrived are still in the file", len(held))
	}
	// If nothing comes after them, there are never more than this in the file.
	for range 2 * Window {
		b.add(t, arp(t0, 10))
	}
	before = b.writes(t)
	for range 8 {
		list, err := b.NextFew(1<<20, Window/4)
		if err != nil {
			t.Fatal(err)
		}
		b.done(t, list...)
		if n := len(b.held(t)) - b.Health().Messages; n >= Window {
			t.Errorf("%d messages that arrived are still in the file", n)
		}
	}
	if n := b.writes(t) - before; n != 2 {
		t.Errorf("%d deliveries took %d writes, want 2", 8, n)
	}
}

// After a crash, what was delivered since the last write comes again, under the same ID. After a stop, it doesn't.
func TestWhatWasDeliveredBeforeACrash(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	_, list := sweep(t0, 3, 10)
	b.add(t, list...)
	b.done(t, b.next(t)...)
	b.crash(t)
	var again []string
	for _, m := range b.next(t) {
		if m.Kind != envelopev1.Kind_KIND_GAP {
			again = append(again, m.ID)
		}
	}
	if !slices.Equal(again, ids(list)) {
		t.Errorf("after a crash, %v come again, want %v", again, ids(list))
	}
	b.drain(t)
	b.reopen(t)
	if left := b.next(t); len(left) != 0 {
		t.Errorf("after a stop, %d messages come again", len(left))
	}
	// An eye that stops says first that nothing more is to come, and delivers what it can after that.
	b.add(t, arp(t0, 10))
	if err := b.Finish(); err != nil {
		t.Fatal(err)
	}
	b.done(t, b.next(t)...)
	b.reopen(t)
	if left := b.next(t); len(left) != 0 {
		t.Errorf("%d messages come again that were delivered while it stopped", len(left))
	}
}

// readOnly has every write fail, as on a full disk, until the function that it returns is called. What's in the file can still be read.
func (b *box) readOnly(t testing.TB) (works func()) {
	t.Helper()
	swap := func(o *bolt.Options) {
		t.Helper()
		if err := b.db.Close(); err != nil {
			t.Fatal(err)
		}
		db, err := bolt.Open(b.path, 0o600, o)
		if err != nil {
			t.Fatal(err)
		}
		db.NoSync, b.db = true, db
	}
	swap(&bolt.Options{ReadOnly: true})
	return func() { swap(nil) }
}

// The disk is full while the outbox is delivered. What can't be deleted is sent again, and nothing that comes after it until there's room. Otherwise more
// and more would be remembered, and after a crash, nobody would know how much can have been sent.
func TestDeliveriesOnAFullDisk(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	for range 3 * Window {
		b.add(t, arp(t0, 10))
	}
	few, err := b.NextFew(1<<20, 10)
	if err != nil {
		t.Fatal(err)
	}
	b.done(t, few...)
	works := b.readOnly(t)
	var first []Message
	for n := range 5 {
		list := b.next(t)
		if first == nil {
			first = list
		}
		if len(list) != Window || list[0].ID != first[0].ID {
			t.Fatalf("round %d: %d are sent, and not from the same one on", n, len(list))
		}
		if err := b.Done(list...); err == nil {
			t.Fatal("it could be written on a full disk")
		}
		if h := b.Health(); h.Messages != 3*Window-10 {
			t.Errorf("round %d: %d messages wait, want %d", n, h.Messages, 3*Window-10)
		}
		b.done(t, few...) // that they've been delivered is known already
	}
	works()
	b.done(t, b.next(t)...)
	if held := len(b.held(t)); held != 2*Window-10 {
		t.Errorf("there's room again, and %d messages are in the file, want %d", held, 2*Window-10)
	}
}

// The clock jumps ahead by two hours while something is only in memory. After a crash, that's in the gap all the same.
func TestTheClockJumpsWhileSomethingWaits(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	var since time.Time
	b.Waiting(func() time.Time { return since })
	b.clk.now = t0.Add(10 * time.Minute)
	since = b.clk.now
	b.clk.now = b.clk.now.Add(2 * time.Hour)
	if err := b.Tidy(); err != nil {
		t.Fatal(err)
	}
	b.crash(t)
	b.want(t, "it was killed", "INTERRUPTED 540 to 7800")
	since = time.Time{}
	b.Waiting(func() time.Time { return since })
	b.clk.now = b.clk.now.Add(time.Hour)
	if err := b.Tidy(); err != nil {
		t.Fatal(err)
	}
	b.crash(t)
	b.want(t, "nothing waited", "INTERRUPTED 11340 to 11400")
}

// What was delivered and what was on its way can both be at the front after a crash. If a part of a snapshot is among that and the rest is dropped,
// the marker has to say that it's broken.
func TestAfterACrashAnythingAtTheFrontCanHaveBeenSent(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{MaxAge: time.Hour})
	for range 2*Window - 2 {
		b.add(t, arp(t0, 10))
	}
	id, parts := sweep(t0, 2, 10)
	b.add(t, parts...)
	first, err := b.NextFew(1<<20, Window-1)
	if err != nil {
		t.Fatal(err)
	}
	b.done(t, first...)
	if on := b.next(t); len(on) != Window || on[len(on)-1].ID != parts[0].GetMessageId() {
		t.Fatalf("%d are on their way, and the last one isn't the first part, so this shows nothing", len(on))
	}
	b.crash(t)
	b.clk.now = b.clk.now.Add(2 * time.Hour)
	for _, env := range b.drain(t) {
		if slices.Contains(env.GetGap().GetBrokenSnapshotIds(), id) {
			return
		}
	}
	t.Error("nobody is told that the snapshot is broken")
}

func TestAFullOutboxDropsTheOldestAndSaysSo(t *testing.T) {
	t.Parallel()
	version := uint64(7)
	b := newBox(t, Options{MaxBytes: 10_000, ConfigVersion: func() uint64 { return version }})
	var all []*envelopev1.Envelope
	for i := range 30 {
		all = append(all, arp(t0.Add(time.Duration(i)*time.Minute), 1000))
		b.add(t, all[i])
		if h := b.Health(); h.Bytes > 10_000 {
			t.Fatalf("it holds %d bytes", h.Bytes)
		}
	}
	h := b.Health()
	got := b.drain(t)
	gap := got[0].GetGap()
	if gap == nil {
		t.Fatalf("the first message is %v", got[0])
	}
	left := len(got) - 1
	if left < 7 || !slices.Equal(ids(got[1:]), ids(all[30-left:])) {
		t.Errorf("%d are left, and they aren't the newest", left)
	}
	if gap.GetReason() != envelopev1.GapReason_GAP_REASON_OUTBOX_SIZE || got[0].GetConfigVersion() != version ||
		!gap.GetLostFrom().AsTime().Equal(t0) || !gap.GetLostTo().AsTime().Equal(t0.Add(time.Duration(30-left-1)*time.Minute)) {
		t.Errorf("the marker says %v", got[0])
	}
	if want := fmt.Sprintf("PASSIVE_PROTOCOL_ARP %d", 30-left); lossText(gap) != want || h.Dropped != uint64(30-left) {
		t.Errorf("it lost %s, want %s; its health says %d", lossText(gap), want, h.Dropped)
	}
}

// Anybody on the network can make the eye hear a lot while the central services are away. That doesn't
// push out what it has found itself.
func TestOverheardEventsDoNotPushOutSnapshots(t *testing.T) {
	t.Parallel()
	const limit = 100_000
	b := newBox(t, Options{MaxBytes: limit, MaxAge: 1000 * time.Hour})
	var snapshots, events []*envelopev1.Envelope
	for i := range 1000 {
		at := t0.Add(time.Duration(i) * time.Minute)
		b.clk.now = at
		if i%40 == 0 {
			_, chunks := sweep(at, 2, 100)
			snapshots = append(snapshots, chunks...)
			b.add(t, chunks...)
		}
		if i == 500 {
			b.reopen(t)
		}
		events = append(events, arp(at, 1000))
		b.add(t, events[i])
		if h := b.Health(); h.Bytes > limit {
			t.Fatalf("it holds %d bytes", h.Bytes)
		}
	}
	dropped := b.Health().Dropped
	var gaps, kept, heard []*envelopev1.Envelope
	for i, env := range b.drain(t) {
		switch env.GetKind() {
		case envelopev1.Kind_KIND_GAP:
			gaps = append(gaps, env)
			if i > 2 && len(gaps) == 1 { // the first snapshot came before the first event
				t.Errorf("a marker is message %d", i)
			}
		case envelopev1.Kind_KIND_SNAPSHOT:
			kept = append(kept, env)
		default:
			heard = append(heard, env)
		}
	}
	if !slices.Equal(ids(kept), ids(snapshots)) {
		t.Errorf("%d of %d parts of snapshots are left", len(kept), len(snapshots))
	}
	if len(heard) < 30 || !slices.Equal(ids(heard), ids(events[len(events)-len(heard):])) {
		t.Errorf("%d events are left, and they aren't the newest", len(heard))
	}
	lost := len(events) - len(heard)
	// It starts over after a restart.
	if len(gaps) == 0 || len(gaps) > 2 || lossText(gaps[0].GetGap()) != fmt.Sprintf("PASSIVE_PROTOCOL_ARP %d", lost) && len(gaps) == 1 {
		t.Errorf("%d markers, and the first says %v", len(gaps), gaps[0])
	}
	if from := gaps[0].GetGap().GetLostFrom().AsTime(); !from.Equal(t0) {
		t.Errorf("the first marker is about a loss from %v on", from)
	}
	if dropped == 0 {
		t.Error("its health says that nothing was dropped")
	}

	// If it's mostly snapshots, their oldest go.
	b = newBox(t, Options{MaxBytes: limit})
	b.add(t, arp(t0, 1000))
	for i := range 200 {
		_, chunks := sweep(t0.Add(time.Duration(i)*time.Second), 1, 2000)
		b.add(t, chunks...)
	}
	if left := b.drain(t); len(left) < 40 || left[0].GetGap() == nil || !strings.Contains(lossText(left[0].GetGap()), "METHOD_ARP_SWEEP") {
		t.Errorf("%d messages are left, and the first is %v", len(left), left[0])
	}
}

func TestOldDataIsDroppedWithoutAnyoneAdding(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{MaxAge: time.Hour})
	b.add(t, arp(t0, 10))
	b.clk.now = t0.Add(50 * time.Minute)
	b.add(t, arp(b.clk.now, 10))
	b.clk.now = t0.Add(61 * time.Minute)
	if err := b.Tidy(); err != nil {
		t.Fatal(err)
	}
	got := b.drain(t)
	if len(got) != 2 || got[0].GetGap().GetReason() != envelopev1.GapReason_GAP_REASON_OUTBOX_AGE || got[1].GetPassive() == nil {
		t.Fatalf("got %v", got)
	}
	// Markers don't get too old.
	b.add(t, arp(b.clk.now, 10))
	b.clk.now = b.clk.now.Add(2 * time.Hour)
	if err := b.Tidy(); err != nil {
		t.Fatal(err)
	}
	b.clk.now = b.clk.now.Add(1000 * time.Hour)
	if err := b.Tidy(); err != nil {
		t.Fatal(err)
	}
	if got := b.drain(t); len(got) != 1 || got[0].GetGap() == nil {
		t.Errorf("after a long time: %v", got)
	}
}

func TestTheRestOfABrokenSnapshotGoesToo(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		// before is what happens before the outbox is full.
		before func(t *testing.T, b *box)
		broken bool
	}{
		"nothing was sent": {func(*testing.T, *box) {}, false},
		"a chunk has arrived": {func(t *testing.T, b *box) {
			b.done(t, b.next(t)[1])
		}, true},
		"it may have arrived": {func(t *testing.T, b *box) { b.next(t) }, true},
		"it may have arrived before a crash": {func(t *testing.T, b *box) {
			b.next(t)
			b.reopen(t)
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newBox(t, Options{MaxBytes: 10_000})
			id, chunks := sweep(t0, 3, 1000)
			b.add(t, chunks...)
			c.before(t, b)
			_, large := sweep(t0.Add(time.Hour), 1, 8000)
			b.add(t, large...)
			got := b.drain(t)
			if len(got) != 2 || got[0].GetGap() == nil || got[1].GetMessageId() != large[0].GetMessageId() {
				t.Fatalf("got %v", got)
			}
			gap := got[0].GetGap()
			if broken := slices.Contains(gap.GetBrokenSnapshotIds(), id); broken != c.broken {
				t.Errorf("the marker names it: %v, want %v", broken, c.broken)
			}
			if !gap.GetLostTo().AsTime().Equal(t0.Add(time.Second)) {
				t.Errorf("the loss ends at %v, and the run ended a second after its start", gap.GetLostTo().AsTime())
			}
		})
	}
}

func TestWhatNeverFitsBecomesAGap(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{MaxBytes: 10_000})
	_, chunks := sweep(t0, 5, 5000)
	b.add(t, chunks...)
	got := b.drain(t)
	if len(got) != 1 || lossText(got[0].GetGap()) != "METHOD_ARP_SWEEP 5" || len(got[0].GetGap().GetBrokenSnapshotIds()) > 0 {
		t.Errorf("got %v", got)
	}
}

// A marker that's being sent while more is lost is replaced, and its answer mustn't delete the
// new one.
func TestAMarkerThatIsReplacedWhileItIsSent(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{MaxBytes: 5000})
	for i := range 6 {
		b.add(t, arp(t0.Add(time.Duration(i)*time.Second), 1000))
	}
	old := b.next(t)
	if len(old) != 1 || old[0].Kind != envelopev1.Kind_KIND_GAP {
		t.Fatalf("a marker has to come by itself, and not as %v", old)
	}
	for i := range 6 {
		b.add(t, arp(t0.Add(time.Duration(10+i)*time.Second), 1000))
	}
	b.done(t, old...)
	got := b.drain(t)
	gap := got[0].GetGap()
	if gap == nil || got[0].GetMessageId() == old[0].ID {
		t.Fatalf("the marker is gone, or it has its old ID: %v", got[0])
	}
	if !gap.GetLostFrom().AsTime().Equal(t0) || gap.GetLostTo().AsTime().Before(t0.Add(10*time.Second)) {
		t.Errorf("it's from %v to %v", gap.GetLostFrom().AsTime(), gap.GetLostTo().AsTime())
	}
	for _, env := range got[1:] {
		if env.GetGap() != nil {
			t.Error("there are two markers")
		}
	}
}

func TestWhatWasLostBeforeItGotHere(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	b.add(t, arp(t0, 10))
	b.Lost(arp(t0.Add(time.Second), 10), arp(t0.Add(3*time.Second), 10))
	after := arp(t0.Add(4*time.Second), 10)
	b.add(t, after)
	got := b.drain(t)
	if len(got) != 3 || lossText(got[1].GetGap()) != "PASSIVE_PROTOCOL_ARP 2" || got[2].GetMessageId() != after.GetMessageId() {
		t.Fatalf("got %v", got)
	}
	if g := got[1].GetGap(); !g.GetLostFrom().AsTime().Equal(t0.Add(time.Second)) || !g.GetLostTo().AsTime().Equal(t0.Add(3*time.Second)) {
		t.Errorf("the marker says %v", g)
	}
	// It's said once.
	b.add(t, arp(t0, 10))
	if got := b.drain(t); len(got) != 1 {
		t.Errorf("got %v", got)
	}
}

func TestAMessageThatCannotBeEncodedOnlyLosesItself(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	bad, good := arp(t0, 10), arp(t0, 10)
	bad.GetPassive().Interface.Name = "\xff"
	if err := b.Add(bad, good); err == nil {
		t.Error("nobody is told")
	}
	if got := b.drain(t); len(got) != 2 || lossText(got[0].GetGap()) != "PASSIVE_PROTOCOL_ARP 1" || got[1].GetMessageId() != good.GetMessageId() {
		t.Errorf("got %v", got)
	}
}

func TestRejectedMessages(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	before := arp(t0, 10)
	id, chunks := sweep(t0.Add(time.Second), 3, 10)
	after := arp(t0.Add(time.Minute), 10)
	b.add(t, before)
	b.add(t, chunks...)
	b.add(t, after)
	if err := b.Reject(b.next(t)[2]); err != nil { // the chunk in the middle
		t.Fatal(err)
	}
	got := b.drain(t)
	if len(got) != 3 || got[0].GetMessageId() != before.GetMessageId() || got[2].GetMessageId() != after.GetMessageId() {
		t.Fatalf("got %v", got)
	}
	if g := got[1].GetGap(); lossText(g) != "METHOD_ARP_SWEEP 3" || !slices.Equal(g.GetBrokenSnapshotIds(), []string{id}) {
		t.Errorf("the marker says %v", g)
	}
	// A marker that nobody takes doesn't make another.
	b.Lost(arp(t0, 10))
	b.add(t)
	if err := b.Reject(b.next(t)[0]); err != nil {
		t.Fatal(err)
	}
	if h := b.Health(); h.Messages != 0 {
		t.Errorf("there are still %d messages", h.Messages)
	}
}

func TestNextKeepsToItsLimits(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	for range Window + 5 {
		b.add(t, arp(t0, 1000))
	}
	if got := len(b.next(t)); got != Window {
		t.Errorf("%d messages, want %d", got, Window)
	}
	for limit, want := range map[int]int{1: 1, 2500: 2, 5000: 4} {
		list, err := b.Next(limit)
		if err != nil || len(list) != want {
			t.Errorf("up to %d bytes: %d messages and the error %v, want %d", limit, len(list), err, want)
		}
	}
	for most, want := range map[int]int{0: 1, 1: 1, 7: 7, Window + 3: Window} {
		list, err := b.NextFew(10<<20, most)
		if err != nil || len(list) != want {
			t.Errorf("up to %d messages: %d and the error %v, want %d", most, len(list), err, want)
		}
	}
}

func TestAnotherEyesOutboxIsEmptied(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	b.add(t, arp(t0, 10))
	b.reopen(t)
	if h := b.Health(); h.Messages != 1 {
		t.Fatalf("%d messages after a restart", h.Messages)
	}
	b.opts.Owner = "acme/west"
	b.reopen(t)
	if got := b.drain(t); len(got) != 0 {
		t.Errorf("the new eye would send %v", got)
	}
}

func TestOneProcessAtATime(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	if _, err := Open(b.path, b.opts); err == nil || !strings.Contains(err.Error(), "another process") {
		t.Errorf("opening it twice: %v", err)
	}
	b.add(t, arp(t0, 10))
}

func TestDamagedFiles(t *testing.T) {
	t.Parallel()
	for name, damage := range map[string]func([]byte) []byte{
		"empty but for zeros": func(b []byte) []byte { return make([]byte, len(b)) },
		"garbage":             func([]byte) []byte { return []byte(strings.Repeat("not a database ", 10_000)) },
		"cut short":           func(b []byte) []byte { return b[:len(b)/8] },
		"overwritten pages": func(b []byte) []byte {
			page := os.Getpagesize()
			for i := 2 * page; i < len(b); i++ {
				b[i] = 0xa5
			}
			return b
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newBox(t, Options{MaxAge: time.Hour})
			for range 100 {
				b.add(t, arp(t0, 3000))
			}
			if err := b.Close(); err != nil {
				t.Fatal(err)
			}
			content, err := os.ReadFile(b.path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(b.path, damage(content), 0o600); err != nil {
				t.Fatal(err)
			}
			b.open(t)
			b.add(t, arp(t0, 10))
			got := b.drain(t)
			if len(got) != 2 || got[0].GetGap() == nil {
				t.Fatalf("got %v", got)
			}
			g := got[0].GetGap()
			if !g.GetLostFrom().AsTime().Equal(t0.Add(-time.Hour)) || !g.GetLostTo().AsTime().Equal(t0) || len(g.GetLosses()) == 0 {
				t.Errorf("the marker says %v", g)
			}
			// It could have been anything that an eye does.
			for _, m := range []envelopev1.Method{envelopev1.Method_METHOD_ARP_SWEEP, envelopev1.Method_METHOD_SNMP_SYSTEM, envelopev1.Method_METHOD_SNMP_NEIGHBORS} {
				if !slices.ContainsFunc(g.GetLosses(), func(l *envelopev1.GapLoss) bool { return l.GetMethod() == m }) {
					t.Errorf("the marker leaves out %v", m)
				}
			}
		})
	}
}

func TestADirectoryThatCannotBeWritten(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Open(filepath.Join(file, "outbox.db"), Options{Owner: "acme/east"})
	if err == nil {
		t.Fatal("it opened")
	}
	if damaged := (*damagedError)(nil); errors.As(err, &damaged) {
		t.Errorf("it took that for damage: %v", err)
	}
}

func TestExpiryBeforeFirstDeliveryAfterRestart(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	b.add(t, arp(t0, 1))
	b.clk.now = t0.Add(DefaultMaxAge + 24*time.Hour)
	b.reopen(t)
	if b.Health().Dropped != 1 {
		t.Error("expired data was still present at open")
	}
	if g := sent(t, b.next(t)[0]).GetGap(); g.GetReason() != envelopev1.GapReason_GAP_REASON_OUTBOX_AGE {
		t.Errorf("the first delivery after eight days should report expiry, got %v", g)
	}
}

func TestSmallerLimitAppliesOnReopen(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	b.add(t, arp(t0, 2000), arp(t0, 2000))
	b.opts.MaxBytes = 3000
	b.reopen(t)
	if h := b.Health(); h.Bytes > h.MaxBytes || h.Dropped != 1 {
		t.Fatalf("after lowering the limit: %+v", h)
	}
	if g := sent(t, b.next(t)[0]).GetGap(); g.GetReason() != envelopev1.GapReason_GAP_REASON_OUTBOX_SIZE {
		t.Errorf("missing size marker: %v", g)
	}
}

func TestReopenExpiresManyPagesAndKeepsFreshTail(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	_, chunks := sweep(t0, 120, 800)
	b.add(t, chunks...)
	b.clk.now = t0.Add(6 * 24 * time.Hour)
	fresh := arp(b.clk.now, 1)
	b.add(t, fresh)
	b.clk.now = t0.Add(8 * 24 * time.Hour)
	b.reopen(t)
	got := b.drain(t)
	if len(got) != 2 || got[0].GetGap() == nil || got[1].GetMessageId() != fresh.GetMessageId() || b.Health().Dropped != 120 {
		t.Errorf("after reopening: %d messages and %d lost", len(got), b.Health().Dropped)
	}
}
