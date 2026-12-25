//go:build integration

package api

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// An eye that floods the bus with heartbeats, with small ones or with the largest there can be, holds up
// nobody but itself: the api keeps its connection, and others are still heard. An eye counts as offline
// once three of its heartbeats are missing, so that never happens.
//
// The guard in the role nats-auth lets anybody send a lot more: see Limits in internal/natsauth/keeper.
// TestMeasureHeartbeats in internal/eye/bus tries that. With the race detector on a busy machine, the server
// can't keep up with it, and then loses heartbeats at random.
func TestIntegrationHeartbeatFlood(t *testing.T) {
	t.Parallel()
	for name, size := range map[string]int{"small": 10, "large": 900 << 10} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, withKey(t))
			f.clock.advance(time.Since(f.clock.now()))
			f.networks()
			f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
			honest := f.enrolled("acme", "west")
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
			done := make(chan error, 1)
			go func() { done <- newHeartbeats(f.srv).run(ctx, api) }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Error(err)
				}
			}()

			var sent atomic.Int64
			stop := make(chan struct{})
			var flood sync.WaitGroup
			defer flood.Wait()
			defer close(stop)
			body := make([]byte, size)
			pause := 2 * time.Second / time.Duration(min(2000, 20_000_000/size)) // of each of the two
			for range 2 {                                                        // which is as many connections as it can have
				east := srv.Eye(t, "acme", "hq", "east")
				flood.Go(func() {
					begin, mine := time.Now(), 0
					for {
						if ahead := time.Duration(mine)*pause - time.Since(begin); ahead > time.Millisecond {
							time.Sleep(ahead)
						}
						mine++
						select {
						case <-stop:
							return
						default:
							if east.Publish(natsauth.EyeSubject("hb.acme.east"), body) == nil {
								sent.Add(1)
							}
						}
					}
				})
			}

			west := srv.Eye(t, "acme", "hq", "west")
			me := bus.Eye{OrgID: "acme", SiteID: "hq", EyeID: "west"}
			for n := range 20 {
				// What it says is new each time, so this sees whether that very heartbeat arrives.
				started := at(time.Duration(n) * time.Minute)
				data, err := me.Wrap(beat(honest.applied(), func(h *eyev1.Heartbeat) { h.Collectors, h.StartedAt = nil, started }), 1)
				if err != nil {
					t.Fatal(err)
				}
				heard := func() bool {
					var raw []byte
					h := &eyev1.Heartbeat{}
					return f.pool.QueryRow(t.Context(), `SELECT heartbeat FROM eye_heartbeats WHERE eye_id = 'west'`).Scan(&raw) == nil &&
						proto.Unmarshal(raw, h) == nil && proto.Equal(h.GetStartedAt(), started)
				}
				for tries := 1; !heard(); tries++ {
					if tries > 3 {
						t.Fatalf("three heartbeats of the honest eye in a row never arrived, after %d of the other one", sent.Load())
					}
					if err := west.Publish(natsauth.EyeSubject(bus.HeartbeatSubject("acme", "west")), data); err != nil {
						t.Fatal(err)
					}
					for since := time.Now(); !heard() && time.Since(since) < 10*time.Second; { // there are 30 between two of them
						time.Sleep(10 * time.Millisecond)
					}
				}
				f.clock.advance(time.Second)
			}
			if api.Stats().Reconnects > 0 || !api.IsConnected() {
				t.Error("the api lost its connection")
			}
			if sent.Load() == 0 {
				t.Error("there was no flood")
			}
		})
	}
}
