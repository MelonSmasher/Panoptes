package collect

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// twoRanges is a config with the ranges r1 and r2, next to each other on one link.
func twoRanges() Config {
	cfg := attachedConfig("192.0.2.0/26")
	cfg.Ranges = append(cfg.Ranges, Range{ID: "r2", AddressSpaceID: testSpace, Prefix: cidr("192.0.2.64/26"), Interface: testLink})
	return cfg
}

var (
	sweep2Job = Job{Method: sweepJob.Method, Range: "r2"}
	probeJob  = Job{Method: envelopev1.Method_METHOD_IPV6_PROBE, Interface: testLink}
)

func TestANewConfigOnlyStopsWhatItChanges(t *testing.T) {
	all := []Job{sweepJob, sweep2Job, probeJob}
	for name, c := range map[string]struct {
		change func(*Config)
		stops  []Job
	}{
		"only the version": {func(*Config) {}, nil},
		"another range": {func(c *Config) {
			c.Ranges = append(c.Ranges, Range{ID: "r3", AddressSpaceID: testSpace, Prefix: cidr("192.0.2.128/26"), Interface: testLink})
		}, nil},
		"more to listen for":         {func(c *Config) { c.Interfaces[0].Listen = []envelopev1.PassiveProtocol{onARP} }, nil},
		"how long names are good":    {func(c *Config) { c.Ranges[0].NamesGoodFor, c.Interfaces[0].NamesGoodFor = time.Hour, time.Hour }, nil},
		"the default rate, spelled":  {func(c *Config) { c.Interfaces[0].Rate = DefaultInterfaceRate }, nil},
		"a range's addresses":        {func(c *Config) { c.Ranges[0].Prefix = cidr("192.0.2.0/27") }, []Job{sweepJob}},
		"a range's rate":             {func(c *Config) { c.Ranges[1].Rate = 10 }, []Job{sweep2Job}},
		"a range that's gone":        {func(c *Config) { c.Ranges = c.Ranges[:1] }, []Job{sweep2Job}},
		"the interface's rate":       {func(c *Config) { c.Interfaces[0].Rate = 50 }, all},
		"an exclusion in one range":  {func(c *Config) { c.Exclude = cidrs("192.0.2.70/32") }, []Job{sweep2Job, probeJob}},
		"a range's own exclusion":    {func(c *Config) { c.Ranges[0].Exclude = cidrs("192.0.2.70/32") }, []Job{sweep2Job, probeJob}},
		"a central service":          {func(c *Config) { c.CentralServices = cidrs("192.0.2.3/32") }, []Job{sweepJob, probeJob}},
		"an exclusion that has both": {func(c *Config) { c.Exclude = cidrs("192.0.2.0/24") }, all},
		"an exclusion elsewhere":     {func(c *Config) { c.Exclude = cidrs("198.51.100.0/24") }, []Job{probeJob}}, // an interface has no bounds
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newTestEngine(t, &wire{}, twoRanges())
				defer e.Stop()
				var mu sync.Mutex
				var stopped []Job
				var wg sync.WaitGroup
				for _, j := range all {
					wg.Go(func() {
						res, err := e.Run(t.Context(), j)
						if err != nil {
							t.Errorf("%v: %v", j, err)
							return
						}
						if res.ConfigVersion != 7 {
							t.Errorf("%v: it says that it ran under version %d", j, res.ConfigVersion)
						}
						if !res.Snapshot.Header.Complete {
							wantIncomplete(t, res.Snapshot, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED)
							mu.Lock()
							defer mu.Unlock()
							stopped = append(stopped, j)
						}
					})
				}
				time.Sleep(200 * time.Millisecond)
				cfg := twoRanges()
				cfg.Version = 8
				c.change(&cfg)
				if err := e.Apply(cfg); err != nil {
					t.Fatal(err)
				}
				h := e.Health()
				if h.ConfigVersion != 8 || len(h.Jobs) != len(all)-len(c.stops) {
					t.Errorf("right after it, the version is %d, and %d jobs are known", h.ConfigVersion, len(h.Jobs))
				}
				for _, j := range h.Jobs {
					if !j.Running {
						t.Errorf("%v isn't running any more", j.Job)
					}
				}
				for _, j := range all {
					if slices.Contains(c.stops, j) {
						continue // starting it again would work, and take a while
					}
					if _, err := e.Run(t.Context(), j); !errors.Is(err, ErrBusy) {
						t.Errorf("%v goes on, and starting it again gives %v", j, err)
					}
				}
				wg.Wait()
				compare := func(a, b Job) int { return strings.Compare(a.String(), b.String()) }
				slices.SortFunc(stopped, compare)
				want := slices.SortedFunc(slices.Values(c.stops), compare)
				if !slices.Equal(stopped, want) {
					t.Errorf("it stopped %v, want %v", stopped, want)
				}
			})
		})
	}
}

// Each method depends on something else.
func TestWhatEachMethodDependsOn(t *testing.T) {
	base := func() Config {
		cfg := twoRanges()
		cfg.Ranges = append(cfg.Ranges, Range{
			ID: "far", AddressSpaceID: testSpace, Prefix: cidr("198.18.1.0/24"), Anchor: ip("198.18.0.1"), TCPPorts: []uint16{22},
		})
		cfg.OwnedSpace = cidrs("198.18.0.0/15")
		return cfg
	}
	far := Job{Method: envelopev1.Method_METHOD_IP_SWEEP, Range: "far"}
	farNames := Job{Method: dnsJob.Method, Range: "far"}
	linkNames := Job{Method: dnsJob.Method, Interface: testLink}
	all := []Job{sweepJob, refreshJob, sweep2Job, probeJob, dnsJob, linkNames, far, farNames}
	for name, c := range map[string]struct {
		change  func(*Config)
		changes []Job
	}{
		"nothing": {func(c *Config) {
			c.Version++
			c.ConntrackShare = 0.1
			c.OwnedSpace = append(c.OwnedSpace, cidr("203.0.113.0/24"))
		}, nil},
		"the routed rate":        {func(c *Config) { c.RoutedRate = 5 }, []Job{far}},
		"the lookup rate":        {func(c *Config) { c.LookupRate = 5 }, []Job{dnsJob, linkNames, farNames}},
		"the ports":              {func(c *Config) { c.Ranges[2].TCPPorts = []uint16{22, 80} }, []Job{far}},
		"the anchor":             {func(c *Config) { c.Ranges[2].Anchor = ip("198.18.0.2") }, []Job{far}},
		"an excluded anchor":     {func(c *Config) { c.Exclude = cidrs("198.18.0.1/32") }, []Job{far, probeJob, linkNames}},
		"resolvers":              {func(c *Config) { c.Ranges[0].Resolvers = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")} }, []Job{dnsJob}},
		"names on the interface": {func(c *Config) { c.Interfaces[0].NamesGoodFor = time.Hour }, []Job{linkNames}},
		"another range":          {func(c *Config) { c.Ranges = c.Ranges[:2] }, []Job{linkNames, far, farNames}},
		"a range's rate":         {func(c *Config) { c.Ranges[0].Rate = 3 }, []Job{sweepJob, refreshJob}},
		"the address space": {func(c *Config) {
			c.Interfaces[0].AddressSpaceID, c.Ranges[0].AddressSpaceID, c.Ranges[1].AddressSpaceID = "as2", "as2", "as2"
		}, []Job{sweepJob, refreshJob, sweep2Job, probeJob, dnsJob, linkNames}},
	} {
		before, after := base(), base()
		c.change(&after)
		if err := after.Validate(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, j := range all {
			if same := before.sameFor(&after, j); same == slices.Contains(c.changes, j) {
				t.Errorf("%s: %v can go on: %v", name, j, same)
			}
		}
	}
}

func TestAListenerGoesOnUnderANewConfig(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := listenEngine(t, w, onARP)
		defer e.Stop()
		connection := func() *wireConn {
			w.mu.Lock()
			defer w.mu.Unlock()
			if len(w.conns) != 1 {
				t.Fatalf("there are %d connections", len(w.conns))
			}
			for c := range w.conns {
				return c
			}
			return nil
		}
		hear := func(last byte) uint64 {
			t.Helper()
			w.taken()
			w.hears(appendARP(nil, mac(last), broadcastMAC, arpPacket{op: arpRequest, senderMAC: mac(last), senderIP: ip("192.0.2.77"), targetIP: ip("192.0.2.78")}))
			got := w.taken()
			if len(got) != 1 {
				t.Fatalf("%d events", len(got))
			}
			return got[0].ConfigVersion
		}
		first := connection()
		if v := hear(1); v != 7 {
			t.Errorf("an event under version %d", v)
		}
		cfg := listenConfig(onARP)
		cfg.Version = 8
		cfg.Ranges[0].Rate = 5
		if err := e.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		if connection() != first {
			t.Error("it has stopped listening for a while")
		}
		if v := hear(2); v != 8 {
			t.Errorf("then an event under version %d", v)
		}
		if h := e.Health(); len(h.Listeners) != 1 || h.Listeners[0].Events != 2 {
			t.Errorf("its health starts over: %+v", h.Listeners)
		}

		// Something to exclude is news for the queries that a listener sends.
		cfg.Version, cfg.Exclude = 9, cidrs("192.0.2.9/32")
		if err := e.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if connection() == first {
			t.Error("the listener doesn't know of the exclusion")
		}
		cfg.Version, cfg.Interfaces = 10, []Interface{{Name: testLink, AddressSpaceID: testSpace}}
		if err := e.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		if len(w.conns) > 0 || len(e.Health().Listeners) > 0 {
			t.Error("it goes on listening where the config doesn't any more")
		}
	})
}

// Configs change at random moments, while everything runs. From when Apply returns, nothing is
// sent that the new config doesn't allow, and the rate holds across all of them.
func TestPropertyNothingIsSentAgainstTheConfigInForce(t *testing.T) {
	for seed := range seeds(t, 150) {
		synctest.Test(t, func(t *testing.T) {
			r := randomFor(seed)
			const rate = 40
			w := &wire{}
			someConfig := func(version uint64) Config {
				cfg := Config{Version: version, Interfaces: []Interface{{Name: testLink, AddressSpaceID: testSpace, Rate: rate}}}
				for i := range 1 + r.IntN(3) {
					cfg.Ranges = append(cfg.Ranges, Range{
						ID: fmt.Sprintf("r%d", i+1), AddressSpaceID: testSpace, Interface: testLink,
						Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(r.IntN(4) * 64)}), 26+r.IntN(2)),
						Rate:   []int{0, 0, 15}[r.IntN(3)],
					})
				}
				for range r.IntN(3) {
					cfg.Exclude = append(cfg.Exclude, netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(r.IntN(256))}), 28+r.IntN(5)).Masked())
				}
				return cfg
			}
			// Some of a config stays the same in the next one.
			next := func(old Config) Config {
				cfg := someConfig(old.Version + 1)
				if r.IntN(3) > 0 {
					cfg.Ranges = slices.Clone(old.Ranges)
					if r.IntN(2) == 0 {
						cfg.Ranges = cfg.Ranges[:1+r.IntN(len(cfg.Ranges))]
					}
				}
				if r.IntN(3) > 0 {
					cfg.Exclude = old.Exclude
				}
				return cfg
			}
			cfg := someConfig(1)
			e := newTestEngine(t, w, cfg)
			type period struct {
				from time.Time
				cfg  Config
			}
			periods := []period{{time.Now(), cfg}}
			end := make(chan struct{})
			var wg sync.WaitGroup
			for i := range 3 {
				job := Job{Method: sweepJob.Method, Range: fmt.Sprintf("r%d", i+1)}
				wg.Go(func() {
					for {
						select {
						case <-end:
							return
						default:
						}
						if _, err := e.Run(t.Context(), job); err != nil {
							time.Sleep(50 * time.Millisecond)
						}
					}
				})
			}
			for range 2 + r.IntN(8) {
				time.Sleep(time.Duration(r.IntN(3000))*time.Millisecond + time.Duration(r.IntN(1000))*time.Microsecond + 1)
				cfg = next(cfg)
				if err := e.Apply(cfg); err != nil {
					t.Fatalf("seed %d: %v", seed, err)
				}
				periods = append(periods, period{time.Now(), cfg})
			}
			time.Sleep(time.Second)
			close(end)
			e.Stop()
			wg.Wait()
			w.mu.Lock()
			sent := w.sent
			w.mu.Unlock()
			for _, s := range sent {
				p, ok := parseARP(s.frame)
				if !ok {
					t.Fatalf("seed %d: sent % x", seed, s.frame)
				}
				i := len(periods) - 1
				for periods[i].from.After(s.at) {
					i--
				}
				// What's sent in the same moment as the change can be from before it.
				allowed := func(c Config) bool {
					return !slices.ContainsFunc(c.Exclude, func(x netip.Prefix) bool { return x.Contains(p.targetIP) }) &&
						slices.ContainsFunc(c.Ranges, func(rng Range) bool { return rng.Prefix.Contains(p.targetIP) })
				}
				fine := allowed(periods[i].cfg) || i > 0 && periods[i].from.Equal(s.at) && allowed(periods[i-1].cfg)
				if !fine {
					t.Fatalf("seed %d: %v was asked for at %v, under version %d, which doesn't have it", seed, p.targetIP, s.at.Sub(periods[0].from), periods[i].cfg.Version)
				}
			}
			var at []time.Time
			for _, s := range sent {
				at = append(at, s.at)
			}
			if err := checkRate(at, rate, limiterBurst(rate), 0); err != nil {
				t.Errorf("seed %d: %v", seed, err)
			}
			if len(sent) == 0 {
				t.Errorf("seed %d: nothing was sent", seed)
			}
		})
		if t.Failed() {
			return
		}
	}
}
