package bus_test

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/relay"
	"github.com/melonsmasher/panoptes/internal/roles/startup/startuptest"
)

// listener hears heartbeats the way the api or the notifier does.
type listener struct {
	*natstest.Server

	mu    sync.Mutex
	heard map[string]int // how often each subject came
	bytes int
}

func listenAs(t *testing.T, role string, every time.Duration) *listener {
	t.Helper()
	l := &listener{heard: map[string]int{}}
	l.Server = listenWith(t, role, every, func(h bus.Heard) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.heard[h.Subject]++
		l.bytes += len(h.Data)
	})
	return l
}

// listenWith starts a server with all streams, and somebody who listens for heartbeats.
func listenWith(t *testing.T, role string, every time.Duration, hear func(bus.Heard)) *natstest.Server {
	t.Helper()
	l := natstest.Start(t)
	js, err := jetstream.New(l.Service(t, permissions.Relay))
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.EnsureStreams(t.Context(), js, 1); err != nil {
		t.Fatal(err)
	}
	nc, hearing := l.Service(t, role), make(chan bool, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		bus.Listen(ctx, nc, role, every, slog.New(slog.DiscardHandler), hear, func(ok bool) { hearing <- ok })
	}()
	if !<-hearing {
		t.Fatal("it can't hear anything")
	}
	t.Cleanup(func() {
		go func() { <-hearing }() // that it's over
		cancel()
		<-done
	})
	return l
}

func (l *listener) times(eye string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.heard["hb.acme."+eye]
}

func send(t *testing.T, nc *nats.Conn, eye string, data []byte) {
	t.Helper()
	if err := nc.Publish(natsauth.EyeSubject("hb.acme."+eye), data); err != nil {
		t.Fatal(err)
	}
}

// However much an eye sends, only its newest heartbeat goes out to a reader, once each time that it looks.
// Others are heard all the same.
func TestListeningAtAPace(t *testing.T) {
	t.Parallel()
	const every = 200 * time.Millisecond
	for role, size := range map[string]int{permissions.API: 10_000, permissions.Notifier: 0} {
		t.Run(role, func(t *testing.T) {
			t.Parallel()
			l := listenAs(t, role, every)
			east, west := l.Eye(t, "acme", "hq", "east"), l.Eye(t, "acme", "hq", "west")
			start, sent, next, others := time.Now(), 0, time.Now(), 0
			for time.Since(start) < 3*time.Second {
				send(t, east, "east", make([]byte, 10_000))
				sent++
				if time.Now().After(next) {
					// Counted from now: on a busy machine, two could otherwise go out in one look, and then only the newer one is heard.
					next = time.Now().Add(time.Second)
					send(t, west, "west", nil)
					if err := west.Flush(); err != nil {
						t.Fatal(err)
					}
					others++
				}
				if sent%100 == 0 {
					if err := east.Flush(); err != nil {
						t.Fatal(err)
					}
				}
			}
			looks := int(time.Since(start)/every) + 2
			if err := west.Flush(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(2 * every)
			t.Logf("of %d heartbeats, %d got through", sent, l.times("east"))
			// In one look, it can come up twice: that's how the reader notices that it's through.
			if got := l.times("east"); got == 0 || got > 2*looks || sent < 10*looks {
				t.Errorf("of %d heartbeats in %d looks, %d got through", sent, looks, got)
			}
			if got := l.times("west"); got != others {
				t.Errorf("of the other eye's %d, %d got through", others, got)
			}
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.bytes > 2*looks*size {
				t.Errorf("it was sent %d bytes", l.bytes)
			}
		})
	}
}

// The stream has room for so much. When it's full, only heartbeats go that everybody has read already.
func TestListeningToAFullStream(t *testing.T) {
	t.Parallel()
	const eyes, size = 40, 500_000
	l := listenAs(t, permissions.API, 200*time.Millisecond)
	js, err := jetstream.New(l.Admin(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, config := range relay.Streams(1) {
		if config.Name == relay.StreamHeartbeats {
			config.MaxBytes = 10_000_000 // which is half of what comes
			if _, err := js.UpdateStream(t.Context(), config); err != nil {
				t.Fatal(err)
			}
		}
	}
	for n := range eyes {
		name := fmt.Sprintf("eye%d", n)
		send(t, l.Eye(t, "acme", "hq", name), name, make([]byte, size))
		time.Sleep(50 * time.Millisecond)
	}
	deadline := time.Now().Add(20 * time.Second)
	for n := range eyes {
		for name := fmt.Sprintf("eye%d", n); l.times(name) != 1; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s was heard %d times", name, l.times(name))
			}
		}
	}
	stream, err := js.Stream(t.Context(), relay.StreamHeartbeats)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := stream.Info(t.Context()); err != nil || info.State.Msgs >= eyes {
		t.Errorf("the stream still has all of them, so this tests nothing: %v, %v", info, err)
	}
}

// While nobody listens, the stream keeps one heartbeat of each eye, however many come. So whoever comes back
// finds one of each, and the sequences say how many were replaced.
func TestListeningAfterAWhile(t *testing.T) {
	t.Parallel()
	const eyes, each = 10, 30
	srv := natstest.Start(t)
	js, err := jetstream.New(srv.Service(t, permissions.Relay))
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.EnsureStreams(t.Context(), js, 1); err != nil {
		t.Fatal(err)
	}
	for n := range eyes {
		name := fmt.Sprintf("eye%d", n)
		nc := srv.Eye(t, "acme", "hq", name)
		for i := range each {
			if err := nc.Publish(natsauth.EyeSubject("hb.acme."+name), []byte{byte(i)}); err != nil {
				t.Fatal(err)
			}
		}
		if err := nc.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var all []bus.Heard
	bus.Listen(ctx, srv.Service(t, permissions.API), permissions.API, 200*time.Millisecond, slog.New(slog.DiscardHandler), func(h bus.Heard) { all = append(all, h) }, nil)
	if len(all) != eyes {
		t.Fatalf("of %d heartbeats, %d were there, want the newest of each of %d eyes", eyes*each, len(all), eyes)
	}
	for _, h := range all {
		if h.Data[0] != each-1 {
			t.Errorf("%s had number %d, which isn't its newest", h.Subject, h.Data[0])
		}
	}
	if last := all[eyes-1]; last.Came != eyes*each || last.Read != eyes {
		t.Errorf("the last one says that %d came and %d were read, want %d and %d", last.Came, last.Read, eyes*each, eyes)
	}
}

// The bus comes up a moment later than whoever reads from it. What's wrong is only said once, and once more when it's time to warn about it.
func TestNoBusIsNoWarningAtFirst(t *testing.T) {
	t.Parallel()
	nc := startuptest.NoBus(t)
	if n := startuptest.QuietAtFirst(t, "can't hear the eyes; still trying", func(_ *testing.T, log *slog.Logger) func(context.Context) {
		return func(ctx context.Context) {
			bus.Listen(ctx, nc, permissions.API, time.Second, log, func(bus.Heard) {}, nil)
		}
	}); n != 2 {
		t.Errorf("it says so %d times, want 2", n)
	}
}
