package eye

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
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
