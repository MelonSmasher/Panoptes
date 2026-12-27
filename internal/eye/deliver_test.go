package eye

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
)

func openBox(t *testing.T, o outbox.Options) *outbox.Outbox {
	t.Helper()
	o.Owner = "acme/east"
	box, err := outbox.Open(filepath.Join(t.TempDir(), "outbox.db"), o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = box.Close() })
	return box
}

func heardARP(name string) collect.Event {
	return collect.Event{ConfigVersion: 3, Event: &envelopev1.PassiveEvent{
		Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP, Interface: &envelopev1.EyeInterface{Name: name},
		ObservedAt: timestamppb.Now(), Event: &envelopev1.PassiveEvent_Arp{Arp: &envelopev1.ArpEvent{}},
	}}
}

// readAll returns everything that's in the outbox.
func readAll(t *testing.T, box *outbox.Outbox) []*envelopev1.Envelope {
	t.Helper()
	var out []*envelopev1.Envelope
	for {
		list, err := box.Next(1 << 20)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) == 0 {
			return out
		}
		for _, m := range list {
			data, err := m.Envelope(nil)
			if err != nil {
				t.Fatal(err)
			}
			env := &envelopev1.Envelope{}
			if err := proto.Unmarshal(data, env); err != nil {
				t.Fatal(err)
			}
			out = append(out, env)
		}
		if err := box.Done(list...); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTheRecorderKeepsEverything(t *testing.T) {
	t.Parallel()
	box := openBox(t, outbox.Options{})
	r := newRecorder(box, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(t.Context())
	var running sync.WaitGroup
	running.Go(func() { r.run(ctx) })
	for range 2500 {
		r.event(heardARP("vlan30"))
	}
	r.snapshot(4, arpSnapshot(30_000)) // too much for one message
	cancel()
	running.Wait()

	events, chunks := 0, 0
	for _, env := range readAll(t, box) {
		if env.GetMessageId() == "" || env.GetCreatedAt() == nil || env.GetSchemaVersion() != 1 {
			t.Fatalf("an envelope without a header: %v", env)
		}
		switch {
		case env.GetKind() == envelopev1.Kind_KIND_PASSIVE && env.GetConfigVersion() == 3:
			events++
		case env.GetKind() == envelopev1.Kind_KIND_SNAPSHOT && env.GetConfigVersion() == 4:
			chunks++
		default:
			t.Errorf("a %v under config %d", env.GetKind(), env.GetConfigVersion())
		}
	}
	if events != 2500 || chunks < 2 {
		t.Errorf("%d events and %d chunks", events, chunks)
	}
}

// writesOf counts how often a recorder writes.
func writesOf(r *recorder) *atomic.Int32 {
	n, put := new(atomic.Int32), r.put
	r.put = func(list ...*envelopev1.Envelope) error { n.Add(1); return put(list...) }
	return n
}

// However much is collected, the disk is written every few seconds. After a quiet moment, it's written at once.
func TestTheRecorderWritesSeldom(t *testing.T) {
	t.Parallel()
	box := openBox(t, outbox.Options{Now: time.Now})
	synctest.Test(t, func(t *testing.T) {
		r := newRecorder(box, slog.New(slog.DiscardHandler))
		writes := writesOf(r)
		ctx, cancel := context.WithCancel(t.Context())
		var running sync.WaitGroup
		running.Go(func() { r.run(ctx) })
		const seconds = 60
		for n := range seconds * 10 {
			r.event(heardARP("vlan30"))
			if n%3 == 0 {
				r.snapshot(4, arpSnapshot(10))
			}
			time.Sleep(100 * time.Millisecond)
		}
		if n, most := int(writes.Load()), seconds/int(writeEvery/time.Second)+1; n > most || n < most-2 {
			t.Errorf("the disk was written %d times in a minute, want %d at most", n, most)
		}
		time.Sleep(writeEvery + time.Second)
		writes.Store(0)
		time.Sleep(time.Hour)
		if n := writes.Load(); n != 0 {
			t.Errorf("nothing was collected, and the disk was written %d times", n)
		}
		r.snapshot(4, arpSnapshot(10))
		time.Sleep(gather + time.Millisecond)
		if n := writes.Load(); n != 1 {
			t.Errorf("nothing was written for a while, and then the disk was written %d times right away", n)
		}
		for range gatherMax {
			r.event(heardARP("vlan30"))
		}
		time.Sleep(time.Millisecond)
		if n := writes.Load(); n != 2 {
			t.Errorf("there are many events in memory, and the disk was written %d times, want 2", n)
		}
		cancel()
		running.Wait()
	})
}

// What an eye has found arrives in the order in which it found it. So at any moment, what's in the outbox is the beginning of all that, without a hole:
// if the power fails then, only the end is missing.
func TestTheRecorderKeepsTheOrder(t *testing.T) {
	t.Parallel()
	for seed := range uint64(12) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			box := openBox(t, outbox.Options{Now: time.Now})
			synctest.Test(t, func(t *testing.T) {
				rnd := rand.New(rand.NewPCG(seed, 1))
				r := newRecorder(box, slog.New(slog.DiscardHandler))
				r.most = 10_000
				ctx, cancel := context.WithCancel(t.Context())
				var running sync.WaitGroup
				running.Go(func() { r.run(ctx) })
				var arrived uint64 // the number of the last one, in place of the config's version
				look := func() {
					t.Helper()
					for _, env := range readAll(t, box) {
						if n := env.GetConfigVersion(); n != arrived && n != arrived+1 {
							t.Fatalf("number %d has arrived right after %d", n, arrived)
						} else {
							arrived = n
						}
					}
				}
				number := uint64(0)
				for range 150 {
					switch number++; rnd.IntN(12) {
					case 0:
						r.snapshot(number, arpSnapshot(r.most)) // more than is kept in memory
					case 1, 2, 3:
						r.snapshot(number, arpSnapshot(rnd.IntN(200)))
					default:
						e := heardARP("vlan30")
						e.ConfigVersion = number
						r.event(e)
					}
					if rnd.IntN(3) == 0 {
						time.Sleep(time.Duration(rnd.Int64N(int64(3 * time.Second))))
					}
					look()
				}
				cancel()
				running.Wait()
				if look(); arrived != number {
					t.Errorf("%d things were collected, and %d have arrived", number, arrived)
				}
			})
		})
	}
}

// A snapshot that comes right before the eye stops is written, and so is one from somebody who's late. Many large ones at the same time
// wait for the disk, and none of them forever.
func TestSnapshotsWhileTheRecorderStops(t *testing.T) {
	t.Parallel()
	box := openBox(t, outbox.Options{})
	r := newRecorder(box, slog.New(slog.DiscardHandler))
	r.most = 10_000
	ctx, cancel := context.WithCancel(t.Context())
	var running, large sync.WaitGroup
	running.Go(func() { r.run(ctx) })
	for n := range uint64(6) {
		large.Go(func() { r.snapshot(100+n, arpSnapshot(r.most)) })
	}
	large.Wait()
	r.snapshot(1, arpSnapshot(10))
	cancel()
	running.Wait()
	r.snapshot(2, arpSnapshot(10))
	got := map[uint64]bool{}
	look := func() {
		for _, env := range readAll(t, box) {
			got[env.GetConfigVersion()] = true
		}
	}
	if look(); !got[2] {
		t.Error("a snapshot that came after the end wasn't written")
	}
	r.running = true // and this one comes when run is about to end
	r.snapshot(3, arpSnapshot(10))
	if look(); got[3] {
		t.Error("the last one is written before run ends, so this shows nothing")
	}
	r.run(ctx)
	look()
	if !got[1] || !got[2] || !got[3] || len(got) != 9 {
		t.Errorf("there are %v, want 1, 2, 3 and 100 to 105", got)
	}
}

// Whoever waits with a large snapshot is let go if the disk is full. That's in a marker, and what comes after it arrives after it.
func TestTheRecorderOnAFullDisk(t *testing.T) {
	t.Parallel()
	box := openBox(t, outbox.Options{Now: time.Now})
	synctest.Test(t, func(t *testing.T) {
		r := newRecorder(box, slog.New(slog.DiscardHandler))
		r.most = 10_000
		full := true
		put := r.put
		r.put = func(list ...*envelopev1.Envelope) error {
			if full {
				box.Lost(list...) // as Add does if it can't write
				return errors.New("no space left")
			}
			return put(list...)
		}
		ctx, cancel := context.WithCancel(t.Context())
		var running sync.WaitGroup
		running.Go(func() { r.run(ctx) })
		synctest.Wait()
		r.event(heardARP("vlan30"))
		r.snapshot(4, arpSnapshot(r.most))
		r.writing.Lock()
		full = false
		r.writing.Unlock()
		r.snapshot(5, arpSnapshot(10))
		cancel()
		running.Wait()
		list := readAll(t, box)
		if len(list) != 2 || len(list[0].GetGap().GetLosses()) != 2 || list[1].GetConfigVersion() != 5 {
			t.Errorf("what arrives is %v", list)
		}
	})
}

// Whoever notes that something is done waits until what it has found is in the outbox. That doesn't take five seconds, and comes to an end also if
// it can't be written, or if nobody runs any more.
func TestWhoeverWaitsUntilItsStored(t *testing.T) {
	t.Parallel()
	box := openBox(t, outbox.Options{Now: time.Now})
	synctest.Test(t, func(t *testing.T) {
		r := newRecorder(box, slog.New(slog.DiscardHandler))
		ctx, cancel := context.WithCancel(t.Context())
		var running sync.WaitGroup
		running.Go(func() { r.run(ctx) })
		synctest.Wait()
		r.event(heardARP("vlan30"))
		time.Sleep(time.Second) // so the next write is only due in four seconds
		began := time.Now()
		r.snapshot(7, arpSnapshot(10))
		if n := box.Health().Messages; n != 1 {
			t.Fatalf("%d messages are in the outbox already, so this shows nothing", n)
		}
		for n := range 3 {
			r.stored(8, arpSnapshot(10))
			if got := box.Health().Messages; got != 3+n {
				t.Errorf("it's said to be stored, and %d messages are in the outbox, want %d", got, 3+n)
			}
		}
		if took := time.Since(began); took != 0 {
			t.Errorf("that took %v", took)
		}
		put := r.put
		r.put = func(...*envelopev1.Envelope) error { return errors.New("no space left") }
		r.stored(9, arpSnapshot(10))
		r.put = put
		cancel()
		running.Wait()
		if r.stored(10, arpSnapshot(10)); box.Health().Messages != 6 {
			t.Errorf("%d messages are in the outbox, want 6", box.Health().Messages)
		}
	})
}

// The outbox knows since when something is only in memory. If the clock jumps in between, back or ahead, that's the earliest time of all.
func TestSinceWhenSomethingWaits(t *testing.T) {
	t.Parallel()
	r := newRecorder(openBox(t, outbox.Options{}), slog.New(slog.DiscardHandler))
	clock := t0
	r.now = func() time.Time { return clock }
	hears := func(at time.Time) {
		clock = at
		r.event(heardARP("vlan30"))
	}
	is := func(what string, want time.Time) {
		t.Helper()
		if got := r.since(); !got.Equal(want) {
			t.Errorf("%s: something waits since %v, want %v", what, got, want)
		}
	}
	is("at first", time.Time{})
	hears(t0)
	hears(t0.Add(time.Second))
	is("two events", t0)
	hears(t0.Add(-time.Hour))
	hears(t0.Add(time.Hour))
	is("the clock was set back and ahead", t0.Add(-time.Hour))
	put := r.put
	r.put = func(list ...*envelopev1.Envelope) error {
		is("while it's written", t0.Add(-time.Hour))
		hears(t0.Add(2 * time.Hour))
		is("while it's written, and there's more", t0.Add(-time.Hour))
		return put(list...)
	}
	r.write()
	is("only the last one waits", t0.Add(2*time.Hour))
	r.put = put
	r.write()
	is("nothing waits", time.Time{})
}

func TestEventsThatThereIsNoRoomForLeaveAGap(t *testing.T) {
	t.Parallel()
	box := openBox(t, outbox.Options{})
	r := newRecorder(box, slog.New(slog.DiscardHandler))
	// Nobody takes them out.
	for range eventsWaiting + 7 {
		r.event(heardARP("vlan30"))
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r.run(ctx)
	list := readAll(t, box)
	if len(list) != eventsWaiting+1 {
		t.Fatalf("%d messages", len(list))
	}
	if gap := list[0].GetGap(); len(gap.GetLosses()) != 1 || gap.GetLosses()[0].GetMessages() != 7 {
		t.Errorf("the first message is %v", list[0])
	}
}

// post is a message bus with a stream for observations, and an eye on it.
type post struct {
	srv *natstest.Server
	nc  *nats.Conn
	box *outbox.Outbox
	*courier

	stream jetstream.Stream

	mu   sync.Mutex
	site string
}

func newPost(t *testing.T, maxMessage int32) *post {
	t.Helper()
	p := &post{srv: natstest.Start(t), box: openBox(t, outbox.Options{}), site: "hq"}
	js, err := jetstream.New(p.srv.Admin(t))
	if err != nil {
		t.Fatal(err)
	}
	p.stream, err = js.CreateStream(t.Context(), jetstream.StreamConfig{Name: "OBS", Subjects: []string{"obs.>"}, MaxMsgSize: maxMessage})
	if err != nil {
		t.Fatal(err)
	}
	p.nc = p.srv.Eye(t, "acme", "hq", "east")
	p.courier, err = newCourier(p.box, p.nc, func() bus.Eye {
		p.mu.Lock()
		defer p.mu.Unlock()
		return bus.Eye{OrgID: "acme", SiteID: p.site, EyeID: "east"}
	}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *post) add(t *testing.T, names ...string) {
	t.Helper()
	var list []*envelopev1.Envelope
	for _, name := range names {
		env := envelope(3)
		env.Kind, env.Payload = envelopev1.Kind_KIND_PASSIVE, &envelopev1.Envelope_Passive{Passive: heardARP(name).Event}
		list = append(list, env)
	}
	if err := p.box.Add(list...); err != nil {
		t.Fatal(err)
	}
}

// arrived returns the envelopes in the stream, in order. What the outbox has let go of is in
// there: that's what the bus has confirmed. A subscription could still be behind.
func (p *post) arrived(t *testing.T) []*envelopev1.Envelope {
	t.Helper()
	info, err := p.stream.Info(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var out []*envelopev1.Envelope
	for n := info.State.FirstSeq; n <= info.State.LastSeq; n++ {
		m, err := p.stream.GetMsg(t.Context(), n)
		if err != nil {
			t.Fatal(err)
		}
		env := &envelopev1.Envelope{}
		if err := proto.Unmarshal(m.Data, env); err != nil {
			t.Fatal(err)
		}
		if id := m.Header.Get(nats.MsgIdHdr); id != env.GetMessageId() {
			t.Errorf("the message %s has the ID %s", env.GetMessageId(), id)
		}
		if from := env.GetProducer(); !strings.HasPrefix(m.Subject, "obs.acme."+from.GetSiteId()+".east.") || from.GetProducerId() != "east" {
			t.Errorf("a message from %v is on %s", from, m.Subject)
		}
		out = append(out, env)
	}
	return out
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	// Under heavy CI load with -race, delivering and reading back a switch poll can take over 30s.
	for deadline := time.Now().Add(2 * time.Minute); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
	}
}

func (p *post) empty() bool { return p.box.Health().Messages == 0 }

func (p *post) start(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	running.Go(func() { p.run(ctx) })
	t.Cleanup(func() { cancel(); running.Wait() })
}

func TestTheCourierDelivers(t *testing.T) {
	t.Parallel()
	p := newPost(t, -1)
	p.start(t)
	p.add(t, "a", "b", "c")
	waitFor(t, "everything arrives", p.empty)
	p.add(t, strings.Split(strings.Repeat("d,", 500), ",")[:500]...)
	waitFor(t, "a lot arrives", p.empty)
	if n := len(p.arrived(t)); n != 503 {
		t.Errorf("%d messages arrived", n)
	}
	if err := p.health(); err != nil {
		t.Errorf("it has the problem %v", err)
	}
}

func TestTheCourierWaitsForTheBus(t *testing.T) {
	t.Parallel()
	p := newPost(t, -1)
	p.srv.Stop()
	p.start(t)
	p.add(t, "a", "b")
	time.Sleep(300 * time.Millisecond)
	if h := p.box.Health(); h.Messages != 2 {
		t.Errorf("%d messages are left without a bus", h.Messages)
	}
	p.srv.Restart(t)
	waitFor(t, "everything arrives", p.empty)
}

func TestAMessageThatNobodyTakesBecomesAGap(t *testing.T) {
	t.Parallel()
	p := newPost(t, 2000)
	p.add(t, "a", strings.Repeat("x", 3000), "b")
	p.start(t)
	waitFor(t, "the rest arrives", p.empty)
	var names []string
	gaps := 0
	for _, env := range p.arrived(t) {
		if env.GetGap() != nil {
			gaps++
		} else if name := env.GetPassive().GetInterface().GetName(); len(name) == 1 {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	if gaps != 1 || !slices.Equal(names, []string{"a", "b"}) {
		t.Errorf("%d gaps and %q arrived", gaps, names)
	}
}

// The stream refuses new messages while ingest is behind, instead of dropping old ones.
func TestAFullStreamOnlyDelaysMessages(t *testing.T) {
	t.Parallel()
	p := newPost(t, -1)
	js, err := jetstream.New(p.srv.Admin(t))
	if err != nil {
		t.Fatal(err)
	}
	full := jetstream.StreamConfig{Name: "OBS", Subjects: []string{"obs.>"}, MaxMsgSize: -1, MaxMsgs: 3, Discard: jetstream.DiscardNew}
	stream, err := js.UpdateStream(t.Context(), full)
	if err != nil {
		t.Fatal(err)
	}
	p.add(t, "a", "b", "c", "d", "e")
	p.start(t)
	waitFor(t, "it notices", func() bool { return p.health() != nil })
	if h := p.box.Health(); h.Messages != 2 || h.Dropped > 0 {
		t.Errorf("%d messages wait, and %d are lost", h.Messages, h.Dropped)
	}
	if err := stream.Purge(t.Context()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the rest arrives", p.empty)
	waitFor(t, "it's well again", func() bool { return p.health() == nil })
}

// limit makes the stream refuse more than n messages of one subject.
func (p *post) limit(t *testing.T, n int64) {
	t.Helper()
	js, err := jetstream.New(p.srv.Admin(t))
	if err != nil {
		t.Fatal(err)
	}
	p.stream, err = js.UpdateStream(t.Context(), jetstream.StreamConfig{
		Name: "OBS", Subjects: []string{"obs.>"}, MaxMsgSize: -1,
		Discard: jetstream.DiscardNew, DiscardNewPerSubject: true, MaxMsgsPerSubject: n,
	})
	if err != nil {
		t.Fatal(err)
	}
}

// take does what ingest does: it reads up to n messages, and makes room for others. It returns
// what they are: the kind, or the name of the interface for an event.
func (p *post) take(t *testing.T, n int) []string {
	t.Helper()
	info, err := p.stream.Info(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for seq := max(info.State.FirstSeq, 1); seq <= info.State.LastSeq && len(out) < n; seq++ { // it starts at 0 before there is any
		m, err := p.stream.GetMsg(t.Context(), seq)
		if errors.Is(err, jetstream.ErrMsgNotFound) {
			continue
		} else if err != nil {
			t.Fatal(err)
		}
		if err := p.stream.DeleteMsg(t.Context(), seq); err != nil {
			t.Fatal(err)
		}
		env := &envelopev1.Envelope{}
		if err := proto.Unmarshal(m.Data, env); err != nil {
			t.Fatal(err)
		}
		if env.GetKind() == envelopev1.Kind_KIND_PASSIVE {
			out = append(out, env.GetPassive().GetInterface().GetName())
		} else {
			out = append(out, enumName(env.GetKind(), "KIND_"))
		}
	}
	return out
}

func numbered(prefix string, n int) []string {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("%s%03d", prefix, i))
	}
	return out
}

// While ingest catches up, there's no room for more on the eye's subject. That's no problem,
// and nothing to wait ever longer for.
func TestAFullSubjectIsNoProblem(t *testing.T) {
	t.Parallel()
	p := newPost(t, -1)
	p.limit(t, 10)
	var sent atomic.Int64
	admin := p.srv.Admin(t)
	if _, err := admin.Subscribe("obs.>", func(*nats.Msg) { sent.Add(1) }); err != nil {
		t.Fatal(err)
	}
	if err := admin.Flush(); err != nil {
		t.Fatal(err)
	}
	names := numbered("m", 200)
	p.add(t, names...)
	began := time.Now()
	p.start(t)
	waitFor(t, "the subject is full", func() bool { return p.box.Health().Messages == 190 })
	waitFor(t, "it tries again a few times", func() bool { return sent.Load() >= outbox.Window+4 })
	// One batch, and then one message at a time.
	if n, most := sent.Load(), int64(outbox.Window+1+time.Since(began)/crowdedWait); n > most {
		t.Errorf("it has sent %d messages, and %d would have been enough", n, most)
	}
	if err := p.health(); err != nil {
		t.Errorf("it takes that for a problem: %v", err)
	}
	if h := p.box.Health(); h.Messages != 190 || h.Oldest.IsZero() || h.Dropped > 0 || h.Problem != nil {
		t.Errorf("the backlog doesn't show: %+v", h)
	}

	var got []string
	waitFor(t, "everything arrives", func() bool {
		if err := p.health(); err != nil {
			t.Fatalf("while it catches up, it has the problem %v", err)
		}
		got = append(got, p.take(t, 7)...)
		return len(got) >= len(names) && p.empty()
	})
	got = append(got, p.take(t, 10)...)
	slices.Sort(got)
	if !slices.Equal(got, names) {
		t.Errorf("%d messages arrived, and not each of the %d once: %q", len(got), len(names), got)
	}
}

func TestOnlyWhatWasRefusedIsSentAgain(t *testing.T) {
	t.Parallel()
	p := newPost(t, -1)
	p.limit(t, 40)
	names := numbered("m", 50)
	p.add(t, names...)

	// Most of them fit, so there's no reason to wait.
	if d := p.deliver(t.Context(), false); d.taken != 40 || d.refused != 10 || d.err != nil || d.crowded() {
		t.Errorf("the first delivery: %+v", d)
	}
	if d := p.deliver(t.Context(), false); d.taken != 0 || d.refused != 10 || d.err != nil || !d.crowded() {
		t.Errorf("the second one: %+v", d)
	}
	if d := p.deliver(t.Context(), true); d.taken != 0 || d.refused != 1 || !d.crowded() {
		t.Errorf("a probe without room: %+v", d)
	}
	got := p.take(t, 40)
	if d := p.deliver(t.Context(), true); d.taken != 1 || d.refused != 0 || d.crowded() {
		t.Errorf("a probe with room: %+v", d)
	}
	if d := p.deliver(t.Context(), false); d.taken != 9 || d.refused != 0 || d.crowded() {
		t.Errorf("the rest: %+v", d)
	}
	got = append(got, p.take(t, 100)...)
	slices.Sort(got)
	if !slices.Equal(got, names) {
		t.Errorf("%q arrived", got)
	}
}

// A marker has a subject of its own, which can be full too. Until the marker is through, it
// stays where it is, and so does everything behind it.
func TestAGapMarkerThatIsRefusedIsNotDelivered(t *testing.T) {
	t.Parallel()
	p := newPost(t, -1)
	p.limit(t, 3)
	js, err := jetstream.New(p.nc)
	if err != nil {
		t.Fatal(err)
	}
	other := envelope(3)
	other.Kind, other.Producer = envelopev1.Kind_KIND_GAP, p.who().Producer()
	data, err := proto.Marshal(other)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := js.Publish(t.Context(), natsauth.EyeSubject("obs.acme.hq.east.gap"), data); err != nil {
			t.Fatal(err)
		}
	}
	lost := envelope(3)
	lost.Kind, lost.Payload = envelopev1.Kind_KIND_PASSIVE, &envelopev1.Envelope_Passive{Passive: heardARP("lost").Event}
	p.add(t, numbered("before", 5)...)
	p.box.Lost(lost)
	p.add(t, numbered("later", 5)...)
	p.start(t)

	// The first three messages of the stream are the gaps that are in the way.
	taken := func(prefix string, list []string) (n int) {
		for _, name := range list {
			if strings.HasPrefix(name, prefix) {
				n++
			}
		}
		return n
	}
	waitFor(t, "some events are there", func() bool { return p.box.Health().Messages == 2+1+5 })
	info, err := p.stream.Info(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for seq := uint64(4); seq <= info.State.LastSeq; seq++ {
		if err := p.stream.DeleteMsg(t.Context(), seq); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "everything before the marker is there", func() bool { return p.box.Health().Messages == 1+5 })
	time.Sleep(3 * crowdedWait)
	if h := p.box.Health(); h.Messages != 1+5 {
		t.Errorf("%d messages are left while the marker waits, and not 6", h.Messages)
	}
	if err := p.health(); err != nil {
		t.Errorf("it takes that for a problem: %v", err)
	}
	var got []string
	waitFor(t, "everything arrives", func() bool {
		got = append(got, p.take(t, 100)...)
		return p.empty() && taken("later", got) == 5
	})
	marker, first := 0, len(got)
	for i, name := range got {
		if name == "gap" {
			marker = i // the last one is the eye's
		} else if strings.HasPrefix(name, "later") {
			first = min(first, i)
		}
	}
	if taken("gap", got) != 4 || marker > first {
		t.Errorf("they arrived as %q", got)
	}
}

func TestFlushWaitsForRoom(t *testing.T) {
	t.Parallel()
	p := newPost(t, -1)
	p.limit(t, 5)
	p.add(t, numbered("m", 12)...)
	ctx, cancel := context.WithCancel(t.Context())
	var flushing sync.WaitGroup
	flushing.Go(func() { p.flush(ctx) })
	got := 0
	waitFor(t, "it delivers everything", func() bool { got += len(p.take(t, 3)); return got == 12 })
	flushing.Wait()

	// But not forever.
	p.add(t, numbered("m", 12)...)
	flushing.Go(func() { p.flush(ctx) })
	waitFor(t, "the subject is full", func() bool { return p.box.Health().Messages == 7 })
	cancel()
	flushing.Wait()
	if p.empty() {
		t.Error("the rest is gone")
	}
}

// NATS tells a full subject from a full stream only in words.
func TestWhatCountsAsAFullSubject(t *testing.T) {
	t.Parallel()
	refusal := func(change func(*jetstream.StreamConfig)) error {
		t.Helper()
		p := newPost(t, -1)
		js, err := jetstream.New(p.srv.Admin(t))
		if err != nil {
			t.Fatal(err)
		}
		cfg := jetstream.StreamConfig{Name: "OBS", Subjects: []string{"obs.>"}, MaxMsgSize: -1, Discard: jetstream.DiscardNew}
		change(&cfg)
		if _, err := js.UpdateStream(t.Context(), cfg); err != nil {
			t.Fatal(err)
		}
		p.add(t, "a", "b")
		list, err := p.box.Next(loadBytes)
		if err != nil || len(list) != 2 {
			t.Fatalf("%d messages, and the error %v", len(list), err)
		}
		return errors.Join(p.send(t.Context(), p.who(), list[0]), p.send(t.Context(), p.who(), list[1]))
	}
	for name, c := range map[string]struct {
		change func(*jetstream.StreamConfig)
		full   bool
	}{
		"the subject":  {func(c *jetstream.StreamConfig) { c.MaxMsgsPerSubject, c.DiscardNewPerSubject = 1, true }, true},
		"the messages": {func(c *jetstream.StreamConfig) { c.MaxMsgs = 1 }, false},
		"the bytes":    {func(c *jetstream.StreamConfig) { c.MaxBytes = 1 }, false},
	} {
		if err := refusal(c.change); err == nil || subjectFull(err) != c.full {
			t.Errorf("%s: %v counts as a full subject: %v", name, err, subjectFull(err))
		}
	}
	for _, err := range []error{nil, nats.ErrPermissionViolation, nats.ErrConnectionClosed, context.DeadlineExceeded, jetstream.ErrNoStreamResponse} {
		if subjectFull(err) {
			t.Errorf("%v counts as a full subject", err)
		}
	}
}

// Nobody can say that a marker arrived ahead of the rest if they're sent together.
func TestNothingOvertakesAGapMarker(t *testing.T) {
	t.Parallel()
	p := newPost(t, -1)
	lost := envelope(3)
	lost.Kind, lost.Payload = envelopev1.Kind_KIND_PASSIVE, &envelopev1.Envelope_Passive{Passive: heardARP("lost").Event}
	p.add(t, "before")
	p.box.Lost(lost)
	p.add(t, "after", "after", "after")
	p.start(t)
	waitFor(t, "everything arrives", p.empty)
	var order []string
	for _, env := range p.arrived(t) {
		if env.GetGap() != nil {
			order = append(order, "gap")
		} else {
			order = append(order, env.GetPassive().GetInterface().GetName())
		}
	}
	if want := []string{"before", "gap", "after", "after", "after"}; !slices.Equal(order, want) {
		t.Errorf("they arrived as %q", order)
	}
}

// What was collected at the old site is sent from the new one, because that's the only place
// where the eye may publish.
func TestAnEyeThatMovesTakesItsOutboxAlong(t *testing.T) {
	t.Parallel()
	p := newPost(t, -1)
	p.add(t, "a")
	p.nc.Close()
	p.site = "lab"
	p.nc = p.srv.Eye(t, "acme", "lab", "east")
	var err error
	if p.courier, err = newCourier(p.box, p.nc, p.who, p.log); err != nil {
		t.Fatal(err)
	}
	p.start(t)
	waitFor(t, "it arrives", p.empty)
	if got := p.arrived(t); len(got) != 1 || got[0].GetProducer().GetSiteId() != "lab" {
		t.Errorf("got %v", got)
	}
}

func TestFlushGivesUpWithoutTheBus(t *testing.T) {
	t.Parallel()
	p := newPost(t, -1)
	p.add(t, "a", "b")
	p.flush(t.Context())
	if !p.empty() {
		t.Error("flushing left something behind")
	}
	p.srv.Stop()
	waitFor(t, "the connection is gone", func() bool { return !p.nc.IsConnected() })
	p.add(t, "c")
	p.flush(t.Context()) // returns
	if p.empty() {
		t.Error("the message is gone")
	}
}
