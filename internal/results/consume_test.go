package results

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/relay"
	"github.com/melonsmasher/panoptes/internal/roles/startup/startuptest"
)

func TestRefusalsAreForGood(t *testing.T) {
	t.Parallel()
	err := refuse("unassigned", "worker %s", "w1")
	if r, ok := errors.AsType[*refusal](err); !ok || r.reason != "unassigned" || err.Error() != "unassigned: worker w1" {
		t.Errorf("got %v", err)
	}
}

func TestDefaults(t *testing.T) {
	t.Parallel()
	c := Config{Every: time.Hour}.withDefaults()
	if c.Every != time.Hour || c.StartWithin != time.Hour || c.Now == nil || c.HistoryKept == 0 {
		t.Errorf("got %+v", c)
	}
}

// The bus comes up a moment later than whoever reads from it.
func TestNoBusIsNoWarningAtFirst(t *testing.T) {
	t.Parallel()
	nc := startuptest.NoBus(t)
	startuptest.QuietAtFirst(t, "can't read results; they wait in NATS", func(t *testing.T, log *slog.Logger) func(context.Context) {
		r, err := New(nil, nc, Config{}, log)
		if err != nil {
			t.Fatal(err)
		}
		return r.consume
	})
}

// What isn't a result is taken off the bus, and doesn't hold up what comes after it.
func TestGarbageIsDropped(t *testing.T) {
	t.Parallel()
	bus := natstest.Start(t)
	js, err := jetstream.New(bus.Service(t, permissions.Relay))
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.EnsureStreams(t.Context(), js, 1); err != nil {
		t.Fatal(err)
	}
	worker, err := jetstream.New(bus.Worker(t, "acme", "w1", []string{"lan"}))
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := worker.PublishMsg(t.Context(), &nats.Msg{Subject: natsauth.WorkerSubject("results.acme.lan.w1"), Data: []byte("hello")}); err != nil {
			t.Fatal(err)
		}
	}
	// There's no database, so if one of them got that far, it would crash.
	r, err := New(nil, bus.Service(t, permissions.Results), Config{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); r.consume(ctx) }()
	admin, err := jetstream.New(bus.Admin(t))
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		s, err := admin.Stream(t.Context(), relay.StreamResults)
		if err != nil {
			t.Fatal(err)
		}
		if s.CachedInfo().State.Msgs == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("they're still there")
		}
	}
	cancel()
	<-done
}

// Jobs are kept for as long as this says that results wait for them.
func TestUnread(t *testing.T) {
	t.Parallel()
	bus := natstest.Start(t)
	js, err := jetstream.New(bus.Service(t, permissions.Relay))
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.EnsureStreams(t.Context(), js, 1); err != nil {
		t.Fatal(err)
	}
	nc := bus.Service(t, permissions.Results)
	r, err := New(nil, nc, Config{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	want := func(what string, want bool) {
		t.Helper()
		// The bus counts what waits a moment after it has said that it has it.
		for until := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			got, err := r.unread(t.Context())
			if err == nil && got == want {
				return
			}
			if err != nil || time.Now().After(until) {
				t.Fatalf("%s: %v, %v; want %v", what, got, err, want)
			}
		}
	}
	want("nothing has come", false)
	worker, err := jetstream.New(bus.Worker(t, "acme", "w1", []string{"lan"}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := worker.PublishMsg(t.Context(), &nats.Msg{Subject: natsauth.WorkerSubject("results.acme.lan.w1"), Data: []byte("hello")}); err != nil {
		t.Fatal(err)
	}
	want("one waits", true)
	c, err := r.consumer(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	msg, err := next(t.Context(), c)
	if err != nil || msg == nil {
		t.Fatalf("reading it: %v, %v", msg, err)
	}
	want("somebody is working on it", true)
	if err := msg.DoubleAck(t.Context()); err != nil {
		t.Fatal(err)
	}
	want("it's dealt with", false)
	nc.Close()
	if _, err := r.unread(t.Context()); err == nil {
		t.Error("without a bus, it says that it knows")
	}
}
