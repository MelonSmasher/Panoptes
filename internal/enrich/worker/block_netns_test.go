//go:build netns

package worker

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enrich/scan"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// How long a device still gets packets after a whole block was stopped, counted on its side of the cable. It drops most
// ports, so that connections are always on their way. Ten in a row take connections and say nothing, so that each of them is
// asked several things, for seconds. This is from when the worker knows: it asks the server every 20 seconds, which comes on top.
func TestNetnsPacketsAfterABlockWasStopped(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	near, far := netnstest.Current(t), netnstest.New(t)
	near.Run(t, "ip", "link", "set", "lo", "up")
	netnstest.Join(t, near, "eth0", far, "lan0")
	near.AddAddr(t, "eth0", "192.0.2.1/24")
	far.AddAddr(t, "lan0", "192.0.2.10/24")
	eventually(t, "the cable is up", func() bool { return strings.Contains(near.Run(t, "ip", "-o", "link", "show", "eth0"), "state UP") })
	far.Run(t, "nft", `add table ip count; add chain ip count in { type filter hook input priority 0; };
		add rule ip count in ip protocol tcp counter; add rule ip count in tcp dport != { 80, 46000-46009 } drop`)
	packets := func() string {
		t.Helper()
		_, rest, _ := strings.Cut(far.Run(t, "nft", "list", "table", "ip", "count"), "counter packets ")
		n, _, _ := strings.Cut(rest, " ")
		return n
	}
	for _, port := range []string{"80", "46000", "46001", "46002", "46003", "46004", "46005", "46006", "46007", "46008", "46009"} {
		var l net.Listener
		far.Do(t, func() {
			var err error
			if l, err = new(net.ListenConfig).Listen(t.Context(), "tcp", "192.0.2.10:"+port); err != nil {
				t.Fatal(err)
			}
		})
		defer func() { _ = l.Close() }()
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { _, _ = io.Copy(io.Discard, c); _ = c.Close() }()
			}
		}()
	}

	device := netip.MustParsePrefix("192.0.2.10/32")
	p := newPlant(t, "home")
	for name, tt := range map[string]struct {
		// stop stops the block, and returns when it holds.
		stop    func(r *runner, end context.CancelFunc) time.Time
		stale   bool
		stopped bool
		asking  bool // the block has got to the ports that are asked something
	}{
		"the switch is off": {stop: func(r *runner, _ context.CancelFunc) time.Time {
			r.limits.SetBlocks(dial.Moment()+25*time.Hour, map[string]dial.BlockStops{"home": {Off: true}})
			return time.Now()
		}, stopped: true},
		"the device or its range is off": {stop: func(r *runner, _ context.CancelFunc) time.Time {
			r.limits.SetBlocks(dial.Moment()+25*time.Hour, map[string]dial.BlockStops{"home": {Exclusions: []netip.Prefix{device}}})
			return time.Now()
		}, stopped: true},
		"excluded": {stop: func(r *runner, _ context.CancelFunc) time.Time {
			r.limits.Set(dial.Moment()+25*time.Hour, map[string][]netip.Prefix{"home": {device}})
			return time.Now()
		}},
		"cancelled": {stop: func(r *runner, _ context.CancelFunc) time.Time {
			r.cancel([]string{"1"})
			return time.Now()
		}},
		"the worker ends":         {stop: func(_ *runner, end context.CancelFunc) time.Time { end(); return time.Now() }},
		"no word from the server": {stale: true, stopped: true},
		"the switch is off, in the middle of questions": {stop: func(r *runner, _ context.CancelFunc) time.Time {
			r.limits.SetBlocks(dial.Moment()+25*time.Hour, map[string]dial.BlockStops{"home": {Off: true}})
			return time.Now()
		}, stopped: true, asking: true},
		"cancelled, in the middle of questions": {stop: func(r *runner, _ context.CancelFunc) time.Time {
			r.cancel([]string{"1"})
			return time.Now()
		}, asking: true},
		"no word from the server, in the middle of questions": {stale: true, stopped: true, asking: true},
	} {
		t.Run(name, func(t *testing.T) {
			a := &assignment{id: client.Identity{OrgID: "acme", WorkerID: "w1", AddressSpaceIDs: []string{"home"}, NATSURLs: []string{p.nats.URL()}}}
			r, err := newRunner(p.nats.Worker(t, "acme", "w1", []string{"home"}), a.get, Options{Log: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatal(err)
			}
			const runs = 5 * time.Second
			asOf := dial.Moment() + 24*time.Hour
			if tt.stale {
				asOf = dial.Moment() - dial.MaxAge + runs // the last word that it got was a while ago
			}
			stale := time.Now().Add(runs)
			r.limits.Set(asOf, map[string][]netip.Prefix{"home": nil})
			r.limits.SetBlocks(asOf, map[string]dial.BlockStops{"home": {}})

			j := job("1", "home", "192.0.2.10")
			j.Profile.TcpPorts = nil
			j.KnownPorts = []*enrichv1.KnownPort{{Transport: enrichv1.Transport_TRANSPORT_TCP, Port: 80}}
			j.Block = &enrichv1.Block{Number: 4, StartPort: 41000, EndPort: 45999, Rate: 50, Concurrency: 20, Only: true, TimeLimit: durationpb.New(time.Hour)}
			worker, end := context.WithCancel(t.Context())
			defer end()
			watched := 4 * time.Second // longer than a connection waits for its answer
			if tt.asking {
				j.Block.StartPort, j.Block.EndPort = 46000, 46009
				watched = 10 * time.Second // longer than a service gets for one
			}
			ctx, over := r.begin(worker, lane{space: "home"}, "1")
			defer over()
			var last *enrichv1.Result
			done := make(chan error, 1)
			go func() {
				done <- r.scanTargets(ctx, j, func(result *enrichv1.Result) error { last = result; return nil })
			}()
			before := packets()
			eventually(t, "the block is on its way", func() bool { return packets() != before })
			time.Sleep(runs / 2)
			quiet := packets()
			time.Sleep(runs / 5)
			if now := packets(); now == quiet && !tt.asking {
				t.Fatalf("the device got nothing in the last second before the stop, and %s packets before that", now)
			} else {
				t.Logf("%s packets, and %s a second later", quiet, now)
			}
			at := stale
			if !tt.stale {
				at = tt.stop(r, end)
			}
			count, changed := packets(), at
			for time.Since(at) < watched {
				if now := packets(); now != count {
					count, changed = now, time.Now()
				}
				time.Sleep(10 * time.Millisecond)
			}
			after := max(0, changed.Sub(at))
			t.Logf("MEASURED %s: the last packet %v after the stop", name, after.Round(10*time.Millisecond))
			if after > time.Second {
				t.Errorf("the device got packets for %v after the stop", after)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the block goes on")
			}
			if last.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT || last.GetBlockStopped() != tt.stopped || last.GetGivenBack() != (name == "the worker ends") {
				t.Errorf("it ended with %v", last)
			}
			if name == "cancelled" && !errors.Is(context.Cause(ctx), scan.ErrCancelled) {
				t.Errorf("it ended because of %v", context.Cause(ctx))
			}
		})
	}
}
