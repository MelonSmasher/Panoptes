package eye

import (
	"context"
	"math/rand/v2"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
)

// The guard against floods in internal/natsauth/keeper relies on these two numbers (Limits.Eyes). It cuts off whoever sends ten times as many messages, or three times as many bytes. So don't change one without the
// other, and think of the eyes that are out there already.
func TestAnEyeKeepsItsPromise(t *testing.T) {
	t.Parallel()
	if MaxSent != 5000 {
		t.Errorf("an eye sends up to %d messages a second, and the central services count on 5000", MaxSent)
	}
	if MaxSentBytes != 20_000_000 {
		t.Errorf("an eye sends up to %d bytes a second, and the central services count on 20 MB", MaxSentBytes)
	}
	const stretch = 5 * time.Second
	for seed := range uint64(50) {
		synctest.Test(t, func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, 1))
			type batch struct {
				at      time.Time
				n, size int
			}
			var p pace
			var sent []batch
			for end := time.Now().Add(20 * time.Second); time.Now().Before(end); {
				if r.IntN(200) == 0 { // an outage, or nothing to send
					time.Sleep(time.Duration(r.Int64N(int64(3 * time.Second))))
				}
				if !p.wait(t.Context()) {
					t.Fatal("it doesn't wait")
				}
				n := outbox.Window
				if r.IntN(3) == 0 {
					n = 1 + r.IntN(outbox.Window)
				}
				size := n * []int{160, 4000, 250_000}[seed%3]
				if r.IntN(10) == 0 {
					size = r.IntN(loadBytes)
				}
				size = min(size, loadBytes)
				p.sending(n, size)
				sent = append(sent, batch{time.Now(), n, size + n*overhead})
				time.Sleep(time.Duration(r.Int64N(int64(20 * time.Millisecond)))) // until the bus has answered
			}
			total, bytes, first := 0, 0, 0
			for _, b := range sent {
				total, bytes = total+b.n, bytes+b.size
				for b.at.Sub(sent[first].at) > stretch {
					total, bytes = total-sent[first].n, bytes-sent[first].size
					first++
				}
				// Two heartbeats a second and some answers come on top.
				if most := MaxSent*5 - 100; total > most {
					t.Fatalf("seed %d: %d messages within 5 seconds, and at most %d are right", seed, total, most)
				}
				// The largest heartbeats are under a megabyte.
				if most := MaxSentBytes*5 - 5*maxHeartbeat; bytes > most {
					t.Fatalf("seed %d: %d bytes within 5 seconds, and at most %d are right", seed, bytes, most)
				}
			}
		})
	}
}

func TestThePaceDoesNotOutlastTheEye(t *testing.T) {
	t.Parallel()
	var p pace
	p.sending(1<<20, 0) // minutes' worth
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if p.wait(ctx) {
		t.Error("it says that more may be sent")
	}
}

// What's refused counts as much as what's taken.
func TestTheCourierKeepsThePace(t *testing.T) {
	t.Parallel()
	p := newPost(t, -1)
	p.limit(t, 40)
	names := numbered("m", 64)
	p.add(t, names...)
	began := time.Now()
	const rounds = 40
	for range rounds {
		if d := p.deliver(t.Context(), false); d.err != nil || d.taken+d.refused == 0 {
			t.Fatalf("a delivery: %+v", d)
		}
	}
	// 64 the first time, and then the 24 that there's no room for. The last ones don't wait.
	sent := int(p.nc.Stats().OutMsgs)
	if want := 64 + (rounds-1)*24; sent < want {
		t.Fatalf("it has sent %d messages, and not %d", sent, want)
	}
	if least := time.Duration((rounds-1)*24+64-24) * time.Second / observationPace; time.Since(began) < least {
		t.Errorf("%d messages took %v, and at that pace it's at least %v", sent, time.Since(began), least)
	}
}

func TestLargeMessagesTakeLonger(t *testing.T) {
	t.Parallel()
	p := newPost(t, -1)
	// Twelve megabytes, which is most of a second.
	var list []*envelopev1.Envelope
	for range 48 {
		env := envelope(3)
		env.Kind, env.Payload = envelopev1.Kind_KIND_PASSIVE, &envelopev1.Envelope_Passive{Passive: heardARP(strings.Repeat("x", maxChunk)).Event}
		list = append(list, env)
	}
	if err := p.box.Add(list...); err != nil {
		t.Fatal(err)
	}
	began, sent := time.Now(), 0
	for !p.empty() {
		if d := p.deliver(t.Context(), false); d.err != nil {
			t.Fatal(d.err)
		} else if !p.empty() {
			sent += d.taken * maxChunk // the last batch isn't waited for
		}
	}
	if least := time.Duration(sent) * time.Second / observationBytes; time.Since(began) < least {
		t.Errorf("%d bytes took %v, and at that pace it's at least %v", sent, time.Since(began), least)
	}
}
