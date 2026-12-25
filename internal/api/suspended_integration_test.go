//go:build integration

package api

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go/jetstream"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// The pages of an eye and of a worker say that they're shut out for flooding the bus, for as long as
// they are.
func TestIntegrationSuspended(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.clock.advance(time.Since(f.clock.now())) // the database goes by its own clock
	f.networks()
	b := f.as("acme-admin")
	eye := f.enrolled("acme", "east")
	quiet := func(h *eyev1.Heartbeat) { h.Collectors = nil }
	f.mustHear("acme", "east", beat(eye.applied(), quiet))
	now := f.clock.now()
	f.exec(`INSERT INTO workers (org_id, worker_id, name) VALUES ('acme', 'w1', 'Scanner')`)
	f.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey, enrolled_at) SELECT 'acme', 'w1', translate(nkey, 'A', 'B'), $1 FROM eye_keys WHERE eye_id = 'east' LIMIT 1`, now.Add(-time.Hour))
	f.exec(`SELECT suspend_from_bus(nkey, 60000, 7500000) FROM (SELECT nkey FROM eye_keys WHERE eye_id = 'east' AND revoked_at IS NULL UNION ALL SELECT nkey FROM worker_keys) k`)
	worker := func() *apiv1.Worker {
		t.Helper()
		return call(t, b.workers().ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers()[0]
	}
	if p := b.eye("east").GetProblems(); len(p) == 0 || !strings.HasPrefix(p[0], "It's shut out until 20") || !strings.Contains(p[0], " UTC, because it flooded the message bus more than once, with 60000 messages and 7 MB a second") {
		t.Errorf("the eye's page says %q", p)
	}
	if got := worker().GetSuspendedUntil(); got == nil || got.AsTime().Sub(now.Add(15*time.Minute)).Abs() > time.Minute {
		t.Errorf("the worker is shut out until %v, want 15 minutes after %v", got, now)
	}
	f.clock.advance(16 * time.Minute)
	for _, p := range b.eye("east").GetProblems() {
		if strings.Contains(p, "shut out") {
			t.Errorf("after that, the eye's page still says %q", p)
		}
	}
	if got := worker().GetSuspendedUntil(); got != nil {
		t.Errorf("after that, the worker is still shut out until %v", got)
	}
}

// The same for whoever logged in there under another name. It didn't send too much.
func TestIntegrationSuspendedForAnotherName(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App, withKey(t))
	f.clock.advance(time.Since(f.clock.now()))
	f.networks()
	b := f.as("acme-admin")
	eye := f.enrolled("acme", "east")
	f.mustHear("acme", "east", beat(eye.applied(), func(h *eyev1.Heartbeat) { h.Collectors = nil }))
	f.exec(`INSERT INTO workers (org_id, worker_id, name) VALUES ('acme', 'w1', 'Scanner')`)
	f.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey, enrolled_at) SELECT 'acme', 'w1', translate(nkey, 'A', 'B'), $1 FROM eye_keys WHERE eye_id = 'east' LIMIT 1`, f.clock.now().Add(-time.Hour))
	if _, err := d.Owner(t).Exec(t.Context(), `SELECT suspend_for_other_name(nkey) FROM (SELECT nkey FROM eye_keys WHERE eye_id = 'east' AND revoked_at IS NULL UNION ALL SELECT nkey FROM worker_keys) k`); err != nil {
		t.Fatal(err)
	}
	const why = " UTC, because it logged in to the message bus under another name than its own. An honest eye never does that, so somebody else may have its keys: " +
		"revoke it, unless you know who did it. Otherwise it's let in again after that."
	if p := b.eye("east").GetProblems(); len(p) == 0 || !strings.HasPrefix(p[0], "It's shut out until 20") || !strings.HasSuffix(p[0], why) {
		t.Errorf("the eye's page says %q", p)
	}
	w := call(t, b.workers().ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers()[0]
	if w.GetSuspendedUntil() == nil || !w.GetSuspendedForOtherName() {
		t.Errorf("the worker's page gets %v", w)
	}
}

// A worker from before workers had an account of their own still gets jobs, but what it finds gets lost. Its
// page says so.
func TestIntegrationAWorkerThatsTooOld(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	b := f.as("acme-admin")
	f.exec(`INSERT INTO workers (org_id, worker_id, name) VALUES ('acme', 'w1', 'Scanner')`)
	f.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey) VALUES ('acme', 'w1', $1)`, "U"+strings.Repeat("A", 55))
	for _, says := range []struct {
		names  any
		tooOld bool
	}{{nil, false}, {0, true}, {natsauth.Names, false}} {
		if says.names != nil {
			f.exec(`SELECT note_bus_names($1, $2)`, "U"+strings.Repeat("A", 55), says.names)
		}
		if got := call(t, b.workers().ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers()[0].GetTooOld(); got != says.tooOld {
			t.Errorf("if it says %v about its names, it's too old: %v", says.names, got)
		}
	}
}

// An eye from before eyes had an account of their own can't be heard any more. Its page says why.
func TestIntegrationAnEyeThatsTooOld(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	b := f.as("acme-admin")
	for name, old := range map[string]bool{"east": true, "west": false} {
		eye := f.enrolled("acme", name)
		f.mustHear("acme", name, beat(eye.applied(), func(h *eyev1.Heartbeat) {
			h.Collectors = nil
			if old {
				h.BusNames = 0
			}
		}))
	}
	f.clock.advance(time.Hour)
	for name, old := range map[string]bool{"east": true, "west": false} {
		e := b.eye(name)
		if says := strings.Contains(strings.Join(e.GetProblems(), " "), tooOld); says != old || e.GetState() != apiv1.EyeState_EYE_STATE_OFFLINE {
			t.Errorf("%s is %v, with the problems %q", name, e.GetState(), e.GetProblems())
		}
	}
}

// beats says to the api what the stream would.
type beats struct {
	h                *heartbeats
	came, read, look uint64
}

func (b *beats) newest(eye string) {
	b.came++
	b.read++
	b.h.hear(bus.Heard{Subject: "hb.acme." + eye, Came: b.came, Read: b.read, Look: b.look})
}

// next is a look in which these eyes have sent one each, at any time, and these others so many.
func (b *beats) next(floods map[string]int, ones ...string) {
	b.look++
	total := 0
	for _, n := range floods {
		total += n
	}
	at := map[int][]string{} // how many of the flood came before each
	for _, eye := range ones {
		n := rand.IntN(total + 1) //nolint:gosec // only a test
		at[n] = append(at[n], eye)
	}
	for n := range total + 1 {
		for _, eye := range at[n] {
			b.newest(eye)
		}
		if n < total-len(floods) {
			b.came++ // and is replaced
		}
	}
	for eye := range floods {
		b.newest(eye)
	}
}

// Only somebody who sends far more heartbeats than any honest eye is shut out, and only once.
func TestIntegrationTooManyHeartbeats(t *testing.T) {
	t.Parallel()
	// west has something new every 2 seconds, and north keeps crashing and starts again right away.
	honest := func(second int) []string {
		ones := []string{"north"}
		if second%2 == 0 {
			ones = append(ones, "west")
		}
		for n := range 50 {
			if second%30 == n%30 {
				ones = append(ones, fmt.Sprintf("other%d", n))
			}
		}
		return ones
	}
	for name, tt := range map[string]struct {
		floods func(second int) map[string]int
		// away is when the api was away for 10 minutes. Everybody went on sending.
		away map[int]bool
		want map[string]int // who's shut out, and how many heartbeats a second people are told
	}{
		"nobody floods":    {},
		"the api was away": {away: map[int]bool{1: true, 100: true, 130: true, 133: true}},
		"a flood":          {want: map[string]int{"east": 100}, floods: func(int) map[string]int { return map[string]int{"east": 100} }},
		"a small one":      {want: map[string]int{"east": 5}, floods: func(int) map[string]int { return map[string]int{"east": 5} }},
		"in bursts, with pauses": {want: map[string]int{"east": 50}, floods: func(second int) map[string]int {
			if second%2 == 0 {
				return map[string]int{"east": 100}
			}
			return nil
		}},
		"half a minute, and a pause": {want: map[string]int{"east": 3}, floods: func(second int) map[string]int {
			if second%60 >= 50 || second%60 < 15 { // across the end of each minute
				return map[string]int{"east": 10}
			}
			return nil
		}},
		"two at once": {want: map[string]int{"east": 10_000, "south": 10_000}, floods: func(int) map[string]int {
			return map[string]int{"east": 5000, "south": 5000} // nobody can tell which of them sent how many
		}},
		"not enough": {floods: func(second int) map[string]int { return map[string]int{"east": 3} }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, withKey(t))
			f.clock.advance(time.Since(f.clock.now())) // the database goes by its own clock
			f.networks()
			f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) SELECT 'acme', id, 'hq', id, 'lan' FROM unnest('{west,north,south}'::text[]) id`)
			for _, eye := range []string{"east", "west", "north", "south"} {
				f.enrolled("acme", eye)
			}
			b := &beats{h: newHeartbeats(f.srv)}
			for second := range 180 {
				if tt.away[second] {
					f.clock.advance(10 * time.Minute)
					b.came, b.look = b.came+50_000, 0 // of all eyes
				}
				var floods map[string]int
				if tt.floods != nil {
					floods = tt.floods(second)
				}
				b.next(floods, honest(second)...)
				f.clock.advance(time.Second)
				for _, flood := range b.h.floods() {
					if err := b.h.shutOut(t.Context(), flood); err != nil {
						t.Fatal(err)
					}
				}
			}
			got, times := shutOutForHeartbeats(t, f)
			if !maps.EqualFunc(got, tt.want, func(a, b int) bool { return a >= b*8/10 && a <= b*12/10+1 }) || times != len(tt.want) {
				t.Errorf("%d times, these were shut out: %v, want %v", times, got, tt.want)
			}
			for eye := range tt.want {
				says := strings.Join(f.as("acme-admin").eye(eye).GetProblems(), " ")
				if !strings.Contains(says, "because it flooded the message bus with ") || !strings.Contains(says, " heartbeats a second. An honest eye never sends that many, not even if it keeps crashing. ") {
					t.Errorf("the page of %s says %q", eye, says)
				}
			}
			f.clock.advance(2 * countFor)
			for range 2 { // the first of these sees to the last look from back then
				b.next(map[string]int{"last": 5})
				f.clock.advance(2 * countFor)
			}
			b.next(nil, "last")
			if len(b.h.suspects) > 1 {
				t.Errorf("it still remembers %d eyes, of which one isn't quiet", len(b.h.suspects))
			}
		})
	}
}

// shutOutForHeartbeats returns how many heartbeats a second each eye was shut out for, and how often anybody was.
func shutOutForHeartbeats(t *testing.T, f *fixture) (rates map[string]int, times int) {
	t.Helper()
	rows, err := f.pool.Query(t.Context(), `SELECT eye_id, messages_per_second FROM bus_suspensions WHERE heartbeats`)
	if err != nil {
		t.Fatal(err)
	}
	rates = map[string]int{}
	var eye string
	var rate int
	if _, err := pgx.ForEachRow(rows, []any{&eye, &rate}, func() error { rates[eye] = rate; times++; return nil }); err != nil {
		t.Fatal(err)
	}
	return rates, times
}

// The same from start to finish: real eyes on a real server, the api's own reader, and the database.
func TestIntegrationWhoFloodsWithHeartbeats(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		// each flooding eye sends this many, and then waits.
		floods map[string]struct {
			n     int
			pause time.Duration
		}
	}{
		"nobody": {},
		"all the time": {floods: map[string]struct {
			n     int
			pause time.Duration
		}{"east": {100, 100 * time.Millisecond}}},
		"in bursts": {floods: map[string]struct {
			n     int
			pause time.Duration
		}{"east": {1000, 2 * time.Second}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, withKey(t))
			f.networks()
			f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) SELECT 'acme', id, 'hq', id, 'lan' FROM unnest('{west,north}'::text[]) id`)
			for _, eye := range []string{"east", "west", "north"} {
				f.enrolled("acme", eye)
			}
			srv := natstest.Start(t)
			js, err := jetstream.New(srv.Service(t, permissions.Relay))
			if err != nil {
				t.Fatal(err)
			}
			if err := relay.EnsureStreams(t.Context(), js, 1); err != nil {
				t.Fatal(err)
			}
			api := srv.Service(t, permissions.API)
			ctx, cancel := context.WithCancel(t.Context())
			var running sync.WaitGroup
			defer running.Wait()
			defer cancel()
			running.Go(func() { // the time goes by as it really does
				for start, base := time.Now(), f.clock.now(); ctx.Err() == nil; time.Sleep(20 * time.Millisecond) {
					f.clock.advance(base.Add(time.Since(start)).Sub(f.clock.now()))
				}
			})
			f.clock.advance(time.Since(f.clock.now()))
			running.Go(func() { _ = newHeartbeats(f.srv).run(ctx, api) })
			send := func(eye string, n int, pause time.Duration) {
				nc := srv.Eye(t, "acme", "hq", eye)
				running.Go(func() {
					for ctx.Err() == nil {
						for range n {
							_ = nc.Publish(natsauth.EyeSubject("hb.acme."+eye), []byte("x"))
						}
						_ = nc.Flush()
						select {
						case <-ctx.Done():
						case <-time.After(pause):
						}
					}
				})
			}
			send("west", 1, 2*time.Second) // something keeps changing there
			send("north", 1, time.Second)  // keeps crashing
			for n := range 10 {
				send(fmt.Sprintf("other%d", n), 1, 3*time.Second)
			}
			for eye, flood := range tt.floods {
				send(eye, flood.n, flood.pause)
			}
			lasts := 45 * time.Second // which is long enough for either of them, twice
			for start := time.Now(); time.Since(start) < 3*time.Minute && time.Since(start) < lasts || time.Since(start) < 3*time.Minute && len(tt.floods) > 0; time.Sleep(200 * time.Millisecond) {
				if got, _ := shutOutForHeartbeats(t, f); len(tt.floods) > 0 && len(got) >= len(tt.floods) {
					t.Logf("%v were shut out after %v", got, time.Since(start).Round(time.Second))
					time.Sleep(15 * time.Second) // and nobody else, while it goes on: nothing cuts it off here
					break
				}
			}
			got, times := shutOutForHeartbeats(t, f)
			for eye := range tt.floods {
				if got[eye] < 200 || got[eye] > 1500 {
					t.Errorf("%s was shut out for %d heartbeats a second", eye, got[eye])
				}
			}
			if len(got) != len(tt.floods) || times != len(got) {
				t.Errorf("%d times, these were shut out: %v", times, got)
			}
		})
	}
}
