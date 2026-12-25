package eye

import (
	"context"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
)

func overheard() collect.Event {
	return collect.Event{Event: &envelopev1.PassiveEvent{Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP, ObservedAt: timestamppb.Now()}}
}

// left is what's in an eye's outbox once it has ended.
func left(t *testing.T, dir string) (list []*envelopev1.Envelope) {
	t.Helper()
	box, err := outbox.Open(filepath.Join(dir, outboxFile), outbox.Options{Owner: "acme/east"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = box.Close() }()
	for {
		few, err := box.Next(1 << 20)
		if err != nil {
			t.Fatal(err)
		}
		if len(few) == 0 {
			return list
		}
		for _, m := range few {
			b, err := m.Envelope(nil)
			if err != nil {
				t.Fatal(err)
			}
			env := &envelopev1.Envelope{}
			if err := proto.Unmarshal(b, env); err != nil {
				t.Fatal(err)
			}
			list = append(list, env)
		}
		if err := box.Done(few...); err != nil {
			t.Fatal(err)
		}
	}
}

// An eye is stopped with every update. It has nothing to report then, and nothing that it heard is missing.
func TestAnEyeThatIsStoppedLeavesNoGap(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	dir := t.TempDir()
	const times, events = 3, 50
	for range times {
		id := &fakeIdentity{nc: srv.Eye(t, "acme", "hq", "east"), revoked: make(chan struct{}), urls: []string{srv.URL()}}
		s := newService(Options{StateDir: dir, GuardDir: t.TempDir(), Log: slog.New(slog.DiscardHandler)}, id)
		s.engine = &fakeEngine{start: time.Now()}
		ctx, cancel := context.WithCancel(t.Context())
		working := make(chan struct{})
		s.exits = sync.OnceValues(func() ([]*eyev1.DefaultGateway, error) { close(working); return nil, nil })
		ended := make(chan error, 1)
		go func() { ended <- s.run(ctx) }()
		<-working
		for range events {
			s.records.event(overheard())
		}
		cancel()
		select {
		case err := <-ended:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("it doesn't stop")
		}
	}
	kinds := map[envelopev1.Kind]int{}
	for _, env := range left(t, dir) {
		kinds[env.GetKind()]++
	}
	if kinds[envelopev1.Kind_KIND_GAP] != 0 || kinds[envelopev1.Kind_KIND_PASSIVE] != times*events {
		t.Errorf("the outbox has %v, want %d events", kinds, times*events)
	}
}

// What there was no room for is in a marker, also if it's the last thing that happens.
func TestWhatIsMissedAtTheVeryEnd(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	box, err := outbox.Open(filepath.Join(dir, outboxFile), outbox.Options{Owner: "acme/east"})
	if err != nil {
		t.Fatal(err)
	}
	r := newRecorder(box, slog.New(slog.DiscardHandler))
	r.events = make(chan *envelopev1.Envelope) // nobody takes anything
	r.event(overheard())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r.run(ctx)
	if err := box.Finish(); err != nil {
		t.Fatal(err)
	}
	if err := box.Close(); err != nil {
		t.Fatal(err)
	}
	list := left(t, dir)
	if len(list) != 1 || list[0].GetGap().GetReason() != envelopev1.GapReason_GAP_REASON_OUTBOX_SIZE || list[0].GetGap().GetLosses()[0].GetMessages() != 1 {
		t.Errorf("the outbox has %v", list)
	}
}

func TestStalledDiskBoundsMissedEvents(t *testing.T) {
	t.Parallel()
	box := openBox(t, outbox.Options{})
	r := newRecorder(box, slog.New(slog.DiscardHandler))
	r.events = make(chan *envelopev1.Envelope)
	const lost = 10000
	start := time.Now().UTC()
	for i := range lost {
		event := overheard()
		event.Event.ObservedAt = timestamppb.New(start.Add(-time.Duration(i) * time.Second))
		r.event(event)
	}
	if n := r.missed.Protocols(); n > 1 {
		t.Errorf("kept %d records of losses on one protocol", n)
	}
	r.add(nil)
	if h := box.Health(); h.Dropped != lost || h.Messages != 1 {
		t.Errorf("outbox after recovery: %+v", h)
	}
	g := readAll(t, box)[0].GetGap()
	if !g.GetLostFrom().AsTime().Equal(start.Add(-(lost-1)*time.Second)) || !g.GetLostTo().AsTime().Equal(start) ||
		len(g.GetLosses()) != 1 || g.GetLosses()[0].GetMessages() != lost {
		t.Errorf("loss count or time span changed: %v", g)
	}
}
