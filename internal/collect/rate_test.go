package collect

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// sentTo returns which host a frame is for, if it's for one.
func sentTo(frame []byte) (netip.Addr, bool) {
	if p, ok := parseARP(frame); ok {
		return p.targetIP, true
	}
	if _, dst, _, ok := parseUDP(frame); ok && !dst.Addr().IsMulticast() {
		return dst.Addr(), true
	}
	return netip.Addr{}, false
}

// Whatever runs at the same time, and whichever ranges overlap, all that goes to a range stays below its
// rate, and all that leaves on the interface below that one.
func TestPropertyEveryRateHoldsForEverythingTogether(t *testing.T) {
	prefixes := cidrs("192.0.2.0/26", "192.0.2.64/26", "192.0.2.0/24", "192.0.2.32/27")
	for seed := range seeds(t, 60) {
		rnd := randomFor(seed)
		cfg := attachedConfig("192.0.2.0/26")
		cfg.Interfaces[0].Rate, cfg.Interfaces[0].Listen = 1+rnd.IntN(300), allProtocols
		cfg.Ranges = nil
		for n := range 1 + rnd.IntN(len(prefixes)) {
			r := Range{
				ID: fmt.Sprintf("r%d", n+1), AddressSpaceID: testSpace, Prefix: prefixes[n], Interface: testLink,
				Resolvers: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")},
			}
			if rnd.IntN(3) > 0 {
				r.Rate = 1 + rnd.IntN(200)
			}
			cfg.Ranges = append(cfg.Ranges, r)
		}
		synctest.Test(t, func(t *testing.T) {
			w := &wire{}
			e := newTestEngine(t, w, cfg)
			defer e.Stop()
			var mu sync.Mutex
			var left []time.Time // everything, with the queries that take the host's own way out
			e.exchange = func(context.Context, string, netip.AddrPort, *dns.Msg) (*dns.Msg, error) {
				mu.Lock()
				defer mu.Unlock()
				left = append(left, time.Now())
				return nil, context.DeadlineExceeded
			}
			for n := range byte(200) {
				p := arpPair{netip.AddrFrom4([4]byte{192, 0, 2, n + 3}), mac(n + 3)}
				e.known.answered(testLink, p, time.Now())
				e.names.found(testLink, p.ip, p.mac, time.Now())
			}
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()
			var busy sync.WaitGroup
			again := func(do func()) {
				busy.Go(func() {
					for ctx.Err() == nil {
						do()
						time.Sleep(time.Millisecond)
					}
				})
			}
			for _, r := range cfg.Ranges {
				for _, m := range []envelopev1.Method{envelopev1.Method_METHOD_ARP_SWEEP, envelopev1.Method_METHOD_ARP_REFRESH, envelopev1.Method_METHOD_REVERSE_DNS} {
					again(func() { _, _ = e.Run(ctx, Job{Method: m, Range: r.ID}) })
				}
			}
			again(func() { _, _ = e.Run(ctx, Job{Method: envelopev1.Method_METHOD_IPV6_PROBE, Interface: testLink}) })
			again(func() { _ = e.Ask(ctx, testLink) })
			busy.Wait()

			w.mu.Lock()
			defer w.mu.Unlock()
			for _, f := range w.sent {
				left = append(left, f.at)
			}
			check := func(what string, at []time.Time, rate int) {
				slices.SortFunc(at, time.Time.Compare)
				if err := checkRate(at, rate, limiterBurst(rate), 0); err != nil {
					t.Errorf("seed %d: %s, at %d a second: %v", seed, what, rate, err)
				}
			}
			check("the interface", left, cfg.Interfaces[0].rate())
			for _, r := range cfg.Ranges {
				var there []time.Time
				for _, f := range w.sent {
					if to, ok := sentTo(f.frame); ok && r.Prefix.Contains(to) {
						there = append(there, f.at)
					}
				}
				if r.Rate > 0 {
					check("the range "+r.Prefix.String(), there, r.Rate)
				}
				if len(there) == 0 && enoughForAll(cfg, r) {
					t.Errorf("seed %d: nothing went to %v", seed, r.Prefix)
				}
			}
		})
		if t.Failed() {
			return
		}
	}
}

// enoughForAll says whether every rate that holds for a range allows two packets for each job that shares
// it, within the five seconds of the test above. With less than one for each, it's chance who gets any: at
// one packet a second for all of 192.0.2.0/24, that's six for twelve jobs.
func enoughForAll(cfg Config, r Range) bool {
	enough := func(rate, jobs int) bool { return limiterBurst(rate)+5*rate >= 2*jobs }
	const each = 3 // jobs of a range
	if !enough(cfg.Interfaces[0].rate(), each*len(cfg.Ranges)+2) {
		return false
	}
	for _, around := range cfg.Ranges {
		if around.Rate == 0 || !around.Prefix.Overlaps(r.Prefix) || around.Prefix.Bits() > r.Prefix.Bits() {
			continue
		}
		jobs := 0
		for _, other := range cfg.Ranges {
			if other.Prefix.Overlaps(around.Prefix) {
				jobs += each
			}
		}
		if !enough(around.Rate, jobs) {
			return false
		}
	}
	return true
}

// What a config doesn't change goes on at the same pace, and shares it with what starts later. A new config
// doesn't give anybody a fresh start.
func TestANewConfigKeepsThePace(t *testing.T) {
	const rate = 5
	for name, limit := range map[string]func(*Config){
		"of the range":     func(c *Config) { c.Ranges[0].Rate = rate },
		"of the interface": func(c *Config) { c.Interfaces[0].Rate = rate },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := attachedConfig("192.0.2.0/24")
				limit(&cfg)
				w := &wire{}
				e := newTestEngine(t, w, cfg)
				for n := range byte(2) { // so that checking them soon starts again
					e.known.answered(testLink, arpPair{netip.AddrFrom4([4]byte{192, 0, 2, n + 100}), mac(n + 100)}, time.Now())
				}
				ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
				defer stop()
				var busy sync.WaitGroup
				for _, job := range []Job{sweepJob, refreshJob} {
					busy.Go(func() {
						for ctx.Err() == nil {
							_, _ = e.Run(ctx, job)
							time.Sleep(time.Millisecond)
						}
					})
				}
				for range 30 {
					time.Sleep(300 * time.Millisecond)
					cfg.Version++
					if err := e.Apply(cfg); err != nil {
						t.Fatal(err)
					}
				}
				busy.Wait()
				if err := checkRate(w.sentAt(), rate, 1, 0); err != nil {
					t.Error(err)
				}
				if n := len(w.sentAt()); n < 9*rate {
					t.Errorf("only %d packets", n)
				}
			})
		})
	}
}
