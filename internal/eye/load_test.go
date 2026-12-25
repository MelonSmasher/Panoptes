package eye

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// On any line, as much is on its way as gets through in about loadTime, and never more than loadBytes.
func TestTheLoadFollowsTheLine(t *testing.T) {
	t.Parallel()
	for _, delay := range []time.Duration{time.Millisecond, 200 * time.Millisecond, time.Second} {
		l := load{bytes: firstLoad}
		// Bytes a second. It gets faster, and then far slower at once.
		for _, line := range []int{30_000, 125_000, 1_000_000, 100_000_000, 60_000, slowestLine, 2_000_000} {
			takes := func(bytes int) time.Duration {
				return delay + time.Duration(bytes)*time.Second/time.Duration(line)
			}
			for range 12 {
				l.went(l.bytes, takes(l.bytes))
			}
			took := takes(l.bytes)
			if took > loadTime+loadTime/10 || took < loadTime*8/10 && l.bytes < loadBytes || l.bytes > loadBytes {
				t.Errorf("with %d bytes a second and a delay of %v, %d bytes are on their way, which take %v", line, delay, l.bytes, took)
			}
		}
	}
}

func TestTheLoadLearnsOnlyFromWhatItSent(t *testing.T) {
	t.Parallel()
	l := load{bytes: 1 << 20}
	l.went(300, 200*time.Millisecond) // an event now and then
	if l.bytes != 1<<20 {
		t.Errorf("a small message makes it %d", l.bytes)
	}
	l.went(300, time.Minute)
	if l.bytes != 1<<19 {
		t.Errorf("one that takes very long makes it %d", l.bytes)
	}
	for range 40 {
		l.failed()
	}
	if l.bytes != leastLoad || !l.stuck {
		t.Errorf("after many failures it's %+v", l)
	}
}

// With a bus that takes messages and never says so, less and less is sent, and all of it arrives in the
// end.
func TestWhoeverDoesNotAnswerGetsLess(t *testing.T) {
	t.Parallel()
	p := newPost(t, -1)
	p.wait = 100 * time.Millisecond
	admin := p.srv.Admin(t)
	js, err := jetstream.New(admin)
	if err != nil {
		t.Fatal(err)
	}
	if err := js.DeleteStream(t.Context(), "OBS"); err != nil {
		t.Fatal(err)
	}
	silent, err := admin.Subscribe("obs.>", func(*nats.Msg) {})
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.Flush(); err != nil {
		t.Fatal(err)
	}
	p.add(t, numbered("m", 100)...)
	last := firstLoad
	for range 3 {
		if d := p.deliver(t.Context(), false); !errors.Is(d.err, errNoAnswer) || d.taken+d.refused > 0 {
			t.Fatalf("a delivery without an answer: %+v", d)
		}
		if p.load.bytes != last/2 {
			t.Errorf("%d bytes may be on their way, after %d", p.load.bytes, last)
		}
		last = p.load.bytes
	}
	if err := silent.Unsubscribe(); err != nil {
		t.Fatal(err)
	}
	if p.stream, err = js.CreateStream(t.Context(), jetstream.StreamConfig{Name: "OBS", Subjects: []string{"obs.>"}}); err != nil {
		t.Fatal(err)
	}
	p.wait = answerWait
	p.start(t)
	waitFor(t, "everything arrives", p.empty)
	if n := len(p.arrived(t)); n != 100 {
		t.Errorf("%d messages arrived", n)
	}
}

// valve is a connection that takes everything, and passes nothing on while it's shut.
type valve struct {
	net.Conn
	mu     sync.Mutex
	shut   bool
	behind []byte
}

func (v *valve) Write(b []byte) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.shut {
		v.behind = append(v.behind, b...)
		return len(b), nil
	}
	return v.Conn.Write(b)
}

func (v *valve) set(t *testing.T, shut bool) {
	t.Helper()
	v.mu.Lock()
	defer v.mu.Unlock()
	v.shut = shut
	if !shut {
		if _, err := v.Conn.Write(v.behind); err != nil {
			t.Error(err)
		}
		v.behind = nil
	}
}

func (v *valve) waiting() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.behind)
}

// valves makes the connections of a client, and keeps the latest.
type valves struct {
	mu     sync.Mutex
	latest *valve
}

func (d *valves) Dial(network, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).Dial(network, address)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.latest = &valve{Conn: conn}
	return d.latest, nil
}

// newValvePost is a post whose eye connects through a valve.
func newValvePost(t *testing.T) (*post, *valve) {
	t.Helper()
	p, d := newPost(t, -1), &valves{}
	p.nc = p.srv.Eye(t, "acme", "hq", "east", nats.ReconnectBufSize(-1), nats.SetCustomDialer(d))
	js, err := jetstream.New(p.nc)
	if err != nil {
		t.Fatal(err)
	}
	p.courier.nc, p.js = p.nc, js
	return p, d.latest
}

// What was sent before may still be on its way. Until it's through, nothing queues up behind it.
func TestNothingQueuesUpOnAStuckLine(t *testing.T) {
	t.Parallel()
	p, line := newValvePost(t)
	p.wait = 100 * time.Millisecond
	p.add(t, numbered("m", 50)...)
	line.set(t, true)
	if d := p.deliver(t.Context(), false); !errors.Is(d.err, errNoAnswer) {
		t.Fatalf("a delivery over a stuck line: %+v", d)
	}
	before := line.waiting()
	for range 3 {
		if d := p.deliver(t.Context(), false); d.err == nil {
			t.Fatalf("another delivery: %+v", d)
		}
	}
	if more := line.waiting() - before; more > 100 { // it asks whether the bus is there, and that's all
		t.Errorf("%d bytes more are on the line now, after %d", more, before)
	}
	line.set(t, false)
	p.wait = answerWait
	if d := p.deliver(t.Context(), false); d.err != nil || d.taken != 50 {
		t.Errorf("a delivery when the line is free again: %+v", d)
	}
	if n := len(p.arrived(t)); n != 50 {
		t.Errorf("%d messages arrived", n)
	}
}

// Answers don't outlive the connection, so there's no point in waiting for them.
func TestABrokenConnectionIsNoticedAtOnce(t *testing.T) {
	t.Parallel()
	p, line := newValvePost(t)
	p.add(t, numbered("m", 50)...)
	line.set(t, true)
	ctx, cancel := context.WithTimeout(t.Context(), answerWait-2*time.Second)
	defer cancel()
	time.AfterFunc(200*time.Millisecond, p.srv.Stop)
	if d := p.deliver(ctx, false); !errors.Is(d.err, errGone) {
		t.Errorf("a delivery when the bus goes away: %+v", d)
	}
}
