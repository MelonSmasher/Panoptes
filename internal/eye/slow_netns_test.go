//go:build integration && netns

package eye

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// slowLine makes loopback the line of a small site: what goes to that port gets so many Mbit/s, and
// every packet is on its way for half of the delay. Some packets get lost, in percent.
func slowLine(t *testing.T, port string, mbit float64, delay time.Duration, loss float64) {
	t.Helper()
	const packets = 100 // what a cheap router holds back before it drops
	run := func(args string) { netnstest.Run(t, "tc", strings.Fields(args)...) }
	// Real packets, and not the large ones that loopback passes on in one piece.
	netnstest.Run(t, "ip", strings.Fields("link set dev lo mtu 1500 gso_max_segs 1")...)
	way := fmt.Sprintf("delay %dms", delay.Milliseconds()/2)
	if loss > 0 {
		way += fmt.Sprintf(" loss %g%%", loss)
	}
	run("qdisc add dev lo root handle 1: prio bands 3 priomap" + strings.Repeat(" 1", 16))
	run(fmt.Sprintf("qdisc add dev lo parent 1:1 handle 10: netem rate %dkbit limit %d %s", int(mbit*1000), packets, way))
	run("qdisc add dev lo parent 1:2 handle 20: netem " + way)
	run("filter add dev lo parent 1: protocol ip u32 match ip dport " + port + " 0xffff flowid 1:1")
}

// onTheLine is how many bytes have gone up the line, with everything that TCP adds and repeats.
func onTheLine(t *testing.T) int64 {
	t.Helper()
	lines := strings.Split(netnstest.Run(t, "tc", "-s", "qdisc", "show", "dev", "lo"), "\n")
	for n, line := range lines {
		if strings.HasPrefix(line, "qdisc netem 10:") && n+1 < len(lines) {
			sent, err := strconv.ParseInt(strings.Fields(lines[n+1])[1], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return sent
		}
	}
	t.Fatalf("no line in %q", lines)
	return 0
}

// slowEye is an eye with a full outbox at the end of a slow line.
type slowEye struct {
	*courier
	stream jetstream.Stream
	before outbox.Health
	// slowest is the longest that a heartbeat took there and back, and lost how often the connection was.
	slowest, lost atomic.Int64
}

// newSlowEye starts to deliver so many bytes over a line as slowLine makes it.
func newSlowEye(t *testing.T, bytes int64, kind string, mbit float64, delay time.Duration, loss float64) *slowEye {
	t.Helper()
	netnstest.Run(t, "ip", "link", "set", "lo", "up")
	srv, box := natstest.Start(t), openBox(t, outbox.Options{MaxBytes: 1 << 30})
	js, err := jetstream.New(srv.Admin(t))
	if err != nil {
		t.Fatal(err)
	}
	e := &slowEye{}
	// As the relay makes it.
	e.stream, err = js.CreateStream(t.Context(), jetstream.StreamConfig{Name: "OBS", Subjects: []string{"obs.>"}, Duplicates: 250 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	fill(t, box, bytes, kind)
	e.before = box.Health()

	u, err := url.Parse(srv.URL())
	if err != nil {
		t.Fatal(err)
	}
	nc := srv.Eye(t, "acme", "hq", "east", nats.ReconnectBufSize(-1), nats.DisconnectErrHandler(func(*nats.Conn, error) { e.lost.Add(1) }))
	slowLine(t, u.Port(), mbit, delay, loss)
	e.courier, err = newCourier(box, nc, func() bus.Eye { return bus.Eye{OrgID: "acme", SiteID: "hq", EyeID: "east"} }, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })
	running.Go(func() { e.run(ctx) })
	running.Go(func() {
		for pause(ctx, time.Second, nil) {
			asked := time.Now()
			once, stop := context.WithTimeout(ctx, 10*time.Minute)
			_ = nc.FlushWithContext(once)
			stop()
			e.slowest.Store(max(e.slowest.Load(), int64(time.Since(asked))))
		}
	})
	return e
}

// stored is how many messages the bus has, with those that it has twice.
func (e *slowEye) stored(t *testing.T) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute) // the question takes the slow line too
	defer cancel()
	info, err := e.stream.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return int(info.State.Msgs) //nolint:gosec // a few thousand
}

// Behind a slow line, everything still arrives, and only once. All of this would take 15 seconds at
// best, which is longer than the bus gets for one answer.
func TestNetnsASlowLineIsEnough(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	e := newSlowEye(t, 1_800_000, "large", 1, 200*time.Millisecond, 0)
	for began := time.Now(); e.box.Health().Messages > 0; time.Sleep(50 * time.Millisecond) {
		if err := e.health(); err != nil {
			t.Fatalf("it has the problem %v", err)
		}
		if time.Since(began) > 90*time.Second {
			t.Fatalf("after %v, %d of %d messages are left", time.Since(began), e.box.Health().Messages, e.before.Messages)
		}
	}
	if n := e.stored(t); n != e.before.Messages {
		t.Errorf("the bus has %d messages, and there were %d", n, e.before.Messages)
	}
	// An eye that's catching up mustn't seem to be gone.
	if took := time.Duration(e.slowest.Load()); took == 0 || took > 20*time.Second {
		t.Errorf("a heartbeat took %v", took)
	}
}

// TestMeasureSlowLine measures how an eye's outbox drains over a slow line. No tier runs it: use
// `task eye-runtime:slow`. These choose what it measures:
//
//	PANOPTES_SLOW_MBIT   Mbit/s from the eye to the bus (default 1)
//	PANOPTES_SLOW_DELAY  there and back (default 200ms)
//	PANOPTES_SLOW_LOSS   percent of the packets (default 0)
//	PANOPTES_SLOW_MB     how much is in the outbox (default 6)
//	PANOPTES_SLOW_KIND   small (events) or large (chunks of snapshots; default small)
//	PANOPTES_SLOW_FOR    when to give up (default 5m)
func TestMeasureSlowLine(t *testing.T) {
	setting := func(name, otherwise string) string {
		if v := os.Getenv("PANOPTES_SLOW_" + name); v != "" {
			return v
		}
		return otherwise
	}
	number := func(name, otherwise string) float64 {
		n, err := strconv.ParseFloat(setting(name, otherwise), 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	length := func(name, otherwise string) time.Duration {
		d, err := time.ParseDuration(setting(name, otherwise))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if !netnstest.Enter(t) {
		return
	}
	mbit, delay, loss, kind := number("MBIT", "1"), length("DELAY", "200ms"), number("LOSS", "0"), setting("KIND", "small")
	e := newSlowEye(t, int64(number("MB", "6")*(1<<20)), kind, mbit, delay, loss)
	before, began := e.before, time.Now()
	for limit := length("FOR", "5m"); e.box.Health().Messages > 0 && time.Since(began) < limit; {
		time.Sleep(50 * time.Millisecond)
	}
	took, after, line := time.Since(began), e.box.Health(), onTheLine(t)
	messages, bytes := before.Messages-after.Messages, before.Bytes-after.Bytes
	t.Logf("%5g Mbit/s, %v, %g%% lost, %s: %5.1f of %.1f MB in %5.1f s (the line alone: %.1f s); %.2f bytes on the line for each delivered; stored %.2f times; a heartbeat took up to %.1f s; disconnected %d times",
		mbit, delay, loss, kind, float64(bytes)/1e6, float64(before.Bytes)/1e6, took.Seconds(), float64(before.Bytes)*8/1e6/mbit,
		float64(line)/float64(max(bytes, 1)), float64(e.stored(t))/float64(max(messages, 1)), time.Duration(e.slowest.Load()).Seconds(), e.lost.Load())
}
