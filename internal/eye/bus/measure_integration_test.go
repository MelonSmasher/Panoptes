//go:build integration

package bus_test

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// TestMeasureHeartbeats measures what a flood of heartbeats from one eye does to the others: how many of
// their heartbeats never reach the api, and how long their observations wait. No tier runs it. These
// choose what it measures:
//
//	PANOPTES_FLOOD_EYES     how many eyes flood (default 1)
//	PANOPTES_FLOOD_RATES    how many heartbeats a second each, separated by commas. 0 is none, and -1 as many
//	                        as it can. (default 0,1000,5000,10000,20000,49000,-1)
//	PANOPTES_FLOOD_SIZE     how large each is, in bytes (default 10)
//	PANOPTES_FLOOD_KIND     good, refused for a stream that they're not in, or repeated, with the same
//	                        message ID (default good). Nobody can count the last two.
//	PANOPTES_FLOOD_SECONDS  how long each rate goes on (default 30)
func TestMeasureHeartbeats(t *testing.T) {
	setting := func(name, otherwise string) string { return cmp.Or(os.Getenv("PANOPTES_FLOOD_"+name), otherwise) }
	number := func(text string) int {
		n, err := strconv.Atoi(text)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	from, size, lasts := number(setting("EYES", "1")), number(setting("SIZE", "10")), time.Duration(number(setting("SECONDS", "30")))*time.Second
	for rate := range strings.SplitSeq(setting("RATES", "0,1000,5000,10000,20000,49000,-1"), ",") {
		t.Run(rate, func(t *testing.T) { measureHeartbeats(t, from, number(rate), size, lasts) })
	}
}

func measureHeartbeats(t *testing.T, from, rate, size int, lasts time.Duration) {
	t.Helper()
	const eyes, every = 20, 2 * time.Second // the api looks once a second, so it can see each of them
	var mu sync.Mutex
	heard := map[string]bool{} // by contents, which are different each time
	l := listenWith(t, permissions.API, time.Second, func(h bus.Heard) {
		mu.Lock()
		defer mu.Unlock()
		if len(h.Data) < 100 {
			heard[string(h.Data)] = true
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), lasts)
	defer cancel()
	var running sync.WaitGroup

	// Ingest, which only takes everything off the stream.
	reader, err := jetstream.New(l.Service(t, permissions.Ingest))
	if err != nil {
		t.Fatal(err)
	}
	consumer, err := reader.Consumer(t.Context(), relay.StreamObservations, relay.ConsumerIngest)
	if err != nil {
		t.Fatal(err)
	}
	var arrived atomic.Int64
	taking, err := consumer.Consume(func(m jetstream.Msg) {
		if m.Ack() == nil {
			arrived.Add(1)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer taking.Stop()

	var sent atomic.Int64
	if rate != 0 {
		for n := range 2 * from { // as many connections as each can have
			name := fmt.Sprintf("thief%d", n/2)
			thief := l.Eye(t, "acme", "hq", name)
			running.Go(func() { flood(ctx, thief, name, rate/2, size, &sent) })
		}
	}
	var waits []time.Duration
	failed, beats := 0, make([]int, eyes)
	for n := range eyes {
		name := fmt.Sprintf("honest%d", n)
		nc := l.Eye(t, "acme", "hq", name)
		js, err := jetstream.New(nc)
		if err != nil {
			t.Fatal(err)
		}
		running.Go(func() {
			time.Sleep(every * time.Duration(n) / eyes)
			for ctx.Err() == nil {
				_ = nc.Publish(natsauth.EyeSubject("hb.acme."+name), fmt.Appendf(nil, "%s %d", name, beats[n]))
				_ = nc.Flush()
				beats[n]++
				select {
				case <-ctx.Done():
				case <-time.After(every):
				}
			}
		})
		running.Go(func() {
			for i := 0; ctx.Err() == nil; i++ {
				start := time.Now()
				once, stop := context.WithTimeout(t.Context(), 5*time.Second)
				_, err := js.Publish(once, natsauth.EyeSubject("obs.acme.hq."+name+".passive"), []byte("x"), jetstream.WithMsgID(fmt.Sprint(name, i)))
				stop()
				mu.Lock()
				if waits = append(waits, time.Since(start)); err != nil {
					failed++
				}
				mu.Unlock()
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
	running.Wait()
	time.Sleep(3 * time.Second) // for the last ones
	mu.Lock()
	defer mu.Unlock()
	all, lost, longest := 0, 0, 0
	for n, count := range beats {
		row := 0
		for i := range count {
			all++
			if heard[fmt.Sprintf("honest%d %d", n, i)] {
				row = 0
				continue
			}
			lost++
			row++
			longest = max(longest, row)
		}
	}
	slices.Sort(waits)
	load, _ := os.ReadFile("/proc/loadavg")
	t.Logf("%8.0f heartbeats a second of %d bytes from %d eyes: %d of %d honest ones lost, at most %d in a row; "+
		"observations: %d confirmed, %d failed, %d arrived, median wait %v, longest %v; load %s",
		float64(sent.Load())/lasts.Seconds(), size, from, lost, all, longest,
		len(waits)-failed, failed, arrived.Load(), waits[len(waits)/2].Round(100*time.Microsecond), waits[len(waits)-1].Round(time.Millisecond),
		strings.TrimSpace(string(load)))
}

// flood sends this many heartbeats a second, or as many as it can if that's less than 0.
func flood(ctx context.Context, nc *nats.Conn, name string, rate, size int, sent *atomic.Int64) {
	body := make([]byte, size)
	header := map[string]nats.Header{
		"refused": {jetstream.ExpectedStreamHeader: {"OBS"}}, "repeated": {jetstream.MsgIDHeader: {name}},
	}[os.Getenv("PANOPTES_FLOOD_KIND")]
	begin, mine := time.Now(), 0
	for ctx.Err() == nil {
		if ahead := time.Duration(float64(mine)/float64(max(rate, 1))*float64(time.Second)) - time.Since(begin); rate > 0 && ahead > time.Millisecond {
			_ = nc.Flush()
			time.Sleep(ahead)
		}
		if nc.PublishMsg(&nats.Msg{Subject: natsauth.EyeSubject("hb.acme." + name), Data: body, Header: header}) == nil {
			mine++
			sent.Add(1)
		}
	}
}
