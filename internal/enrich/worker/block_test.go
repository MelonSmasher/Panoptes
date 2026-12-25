package worker

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enrich/scan"
)

// The scan takes the dialers of a block from the one that the worker gives it. All of them have to go by the block's stops.
func TestTheDialersOfABlockGoByItsStops(t *testing.T) {
	t.Parallel()
	p := newPlant(t, "home")
	r, _ := p.worker(t, "w1", "home")
	j := job("1", "home", "192.0.2.10")
	control := netip.MustParseAddr("192.0.2.250")
	j.Targets[0].Controls = []*enrichv1.Control{{Ip: control.AsSlice()}}
	j.Block = &enrichv1.Block{Number: 4, StartPort: 41000, EndPort: 41999, Rate: 12, Concurrency: 5, TimeLimit: durationpb.New(1)}
	d, err := r.gate.For(t.Context(), j)
	if err != nil {
		t.Fatal(err)
	}
	var first scan.Dialer = line{d, r}
	b := first.(scan.Blocks).ForBlock(j, nil)
	for off, want := range map[bool]bool{false: true, true: false} {
		r.limits.SetBlocks(dial.Moment(), map[string]dial.BlockStops{"home": {Off: off}})
		if err := b.Dialer.Check(netip.MustParseAddr("192.0.2.10")); (err == nil) != want {
			t.Errorf("blocks are off: %v, the device: %v", off, err)
		}
		if err := b.Controls.Dialer.Check(control); (err == nil) != want {
			t.Errorf("blocks are off: %v, a control: %v", off, err)
		}
		if err := first.Check(netip.MustParseAddr("192.0.2.10")); err != nil {
			t.Errorf("blocks are off: %v, and the ordinary scan gets %v", off, err)
		}
	}
	if b.Controls.Memory != &r.memory || b.Controls.WorkerID != "w1" {
		t.Error("a block doesn't know what the controls have said")
	}
}

// A block that may have hung a device mustn't come again because the worker stopped, or because its result or the bus's
// receipt got lost. So only the first delivery of a job has one. The usual scan is done again as always.
func TestABlockIsOnlyTriedOnce(t *testing.T) {
	t.Parallel()
	for name, only := range map[string]bool{"after a first phase": false, "by itself": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newPlant(t, "home")
			r, _ := p.worker(t, "w1", "home")
			var mu sync.Mutex
			var blocks []bool
			r.scan = func(ctx context.Context, j *enrichv1.Job, send func(*enrichv1.Result) error) error {
				mu.Lock()
				blocks = append(blocks, j.GetBlock() != nil)
				again := len(blocks) > 1
				mu.Unlock()
				if !again {
					return errors.New("the result got lost")
				}
				return done(ctx, j, send)
			}
			next := p.results(t)
			start(t, r)
			j := job("1", "home", "192.0.2.10")
			j.Block = &enrichv1.Block{Number: 4, StartPort: 41000, EndPort: 41999, Rate: 50, Concurrency: 20, Only: only, TimeLimit: durationpb.New(time.Hour)}
			p.issue(t, j)
			if !only {
				if got := next(); got.GetBlock() || got.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
					t.Errorf("the usual scan ended with %v", got)
				}
			}
			// The server waits for the block's end.
			if got := next(); !got.GetBlock() || got.GetBlockNumber() != 4 || got.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_REFUSED || got.GetDelivery() != 2 {
				t.Errorf("the block ended with %v", got)
			}
			eventually(t, "nothing is left", func() bool { return p.waiting(t) == 0 })
			mu.Lock()
			defer mu.Unlock()
			if want := []bool{true, false}[:map[bool]int{false: 2, true: 1}[only]]; !slices.Equal(blocks, want) {
				t.Errorf("the scans had a block: %v, want %v", blocks, want)
			}
		})
	}
}

// Finding out whether a device is near takes connections of its own, which know nothing of a block's stops.
func TestNobodyProvesAnythingAfterABlock(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("192.0.2.10")
	target := &enrichv1.TargetResult{Ip: ip.AsSlice(), Services: []*enrichv1.Service{{Port: 80}}}
	hung := &enrichv1.TargetResult{Ip: ip.AsSlice(), StoppedAnswering: true, Services: target.GetServices()}
	over, end := context.WithCancel(t.Context())
	end()
	for name, tt := range map[string]struct {
		ctx    context.Context
		result *enrichv1.Result
		err    error
		want   int
	}{
		"the usual scan":                  {t.Context(), &enrichv1.Result{Targets: []*enrichv1.TargetResult{target}}, nil, 1},
		"a block":                         {t.Context(), &enrichv1.Result{Block: true, Targets: []*enrichv1.TargetResult{target}}, nil, 0},
		"a device that stopped answering": {t.Context(), &enrichv1.Result{Targets: []*enrichv1.TargetResult{hung}}, nil, 0},
		"the job is over":                 {over, &enrichv1.Result{Targets: []*enrichv1.TargetResult{target}}, nil, 0},
		"it couldn't be sent":             {t.Context(), &enrichv1.Result{Targets: []*enrichv1.TargetResult{target}}, errors.New("no bus"), 0},
	} {
		sent, proved := 0, 0
		f := thenProve(tt.ctx, func(*enrichv1.Result) error { sent++; return tt.err }, func(_ context.Context, at netip.Addr, services []*enrichv1.Service) bool {
			if at != ip || len(services) != 1 {
				t.Errorf("%s: it's about %v, with %d services", name, at, len(services))
			}
			proved++
			return true
		})
		if err := f(tt.result); !errors.Is(err, tt.err) || sent != 1 || proved != tt.want {
			t.Errorf("%s: sent %d times, proved %d times, want %d: %v", name, sent, proved, tt.want, err)
		}
	}
}
