package collect

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func TestRunNeedsSomethingToRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, err := New(Options{Guard: func() error { return nil }})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.Run(t.Context(), sweepJob); !errors.Is(err, ErrNotConfigured) {
			t.Errorf("without a config: %v", err)
		}
		if h := e.Health(); h.Configured {
			t.Errorf("without a config: %+v", h)
		}
		e = newTestEngine(t, &wire{}, attachedConfig("192.0.2.0/28"))
		for _, j := range []Job{{Method: sweepJob.Method, Range: "r2"}, {Range: "r1"}, {Method: envelopev1.Method_METHOD_SNMP_FDB, Range: "r1"}} {
			if _, err := e.Run(t.Context(), j); !errors.Is(err, ErrNotInConfig) {
				t.Errorf("%v: %v", j, err)
			}
		}
		e.Stop()
		if _, err := e.Run(t.Context(), sweepJob); !errors.Is(err, ErrNotConfigured) {
			t.Errorf("after Stop: %v", err)
		}
		e.Stop() // twice does no harm
	})
}

func TestNewNeedsAGuard(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Error("an engine without a guard was made")
	}
}

func TestOneRunOfAJobAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := attachedConfig("192.0.2.0/28")
		cfg.Ranges = append(cfg.Ranges, Range{ID: "r2", AddressSpaceID: testSpace, Prefix: cidr("192.0.2.0/28"), Interface: testLink})
		e := newTestEngine(t, &wire{}, cfg)
		var wg sync.WaitGroup
		wg.Go(func() { mustComplete(t, mustRun(t, e, sweepJob)) })
		synctest.Wait()
		if _, err := e.Run(t.Context(), sweepJob); !errors.Is(err, ErrBusy) {
			t.Errorf("a second run of the same job: %v", err)
		}
		if h := e.Health(); len(h.Jobs) != 1 || !h.Jobs[0].Running || !h.Jobs[0].Finished.IsZero() {
			t.Errorf("health during the run: %+v", h)
		}
		mustComplete(t, mustRun(t, e, refreshJob))
		mustComplete(t, mustRun(t, e, Job{Method: sweepJob.Method, Range: "r2"}))
		wg.Wait()
		mustComplete(t, mustRun(t, e, sweepJob))
	})
}

func TestGuardStopsCollection(t *testing.T) {
	const byGuard = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := newTestEngine(t, w, attachedConfig("192.0.2.0/24"))
		var mu sync.Mutex
		var broken error
		set := func(err error) { mu.Lock(); defer mu.Unlock(); broken = err }
		e.opts.Guard = func() error { mu.Lock(); defer mu.Unlock(); return broken }

		set(errors.New("the status file is stale"))
		s := mustRun(t, e, sweepJob)
		wantIncomplete(t, s, byGuard)
		if len(w.sent) > 0 || s.Rows != nil && len(s.GetArpSweep().GetRows()) > 0 {
			t.Errorf("%d frames were sent without a guard", len(w.sent))
		}
		if !strings.Contains(s.Header.Errors[0].Message, "the status file is stale") {
			t.Errorf("the error doesn't say why: %v", s.Header.Errors)
		}

		set(nil)
		start := time.Now()
		time.AfterFunc(1500*time.Millisecond, func() { set(errors.New("gone")) })
		wantIncomplete(t, mustRun(t, e, sweepJob), byGuard)
		if took := time.Since(start); took > 2500*time.Millisecond {
			t.Errorf("the run went on for %v after the guard failed", took-1500*time.Millisecond)
		}

		set(nil)
		mustComplete(t, mustRun(t, e, sweepJob))
	})
}

// Listening stops within a second after the guard has failed. Whoever asks a question in that second must not
// send it.
func TestNoQuestionsWithoutTheGuard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		cfg := attachedConfig("192.0.2.0/24")
		e := newTestEngine(t, w, cfg)
		defer e.Stop()
		var broken atomic.Bool
		e.opts.Guard = func() error {
			if broken.Load() {
				return errors.New("the table is gone")
			}
			return nil
		}
		cfg.Interfaces[0].Listen = allProtocols // only now, because listeners look at the guard all the time
		if err := e.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if h := e.Health().Listeners; len(h) != 1 || !h[0].Listening {
			t.Fatalf("it doesn't listen: %+v", h)
		}
		e.known.answered(testLink, arpPair{ip("192.0.2.9"), mac(9)}, time.Now())
		before := len(w.sentAt())
		broken.Store(true)
		if err := e.Ask(t.Context(), testLink); err == nil || !strings.Contains(err.Error(), "the table is gone") {
			t.Errorf("asking says %v", err)
		}
		if n := len(w.sentAt()) - before; n > 0 {
			t.Errorf("%d frames were sent without the guard", n)
		}
	})
}

func TestGuardFailsAtTheVeryEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := newTestEngine(t, w, attachedConfig("192.0.2.1/32"))
		e.opts.Guard = func() error {
			if len(w.sentAt()) > 0 {
				return errors.New("gone")
			}
			return nil
		}
		wantIncomplete(t, mustRun(t, e, sweepJob), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD)
	})
}

func TestADeadlineIsATimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEngine(t, &wire{}, attachedConfig("192.0.2.0/24"))
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		res, err := e.Run(ctx, sweepJob)
		if err != nil {
			t.Fatal(err)
		}
		wantIncomplete(t, res.Snapshot, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT)
	})
}

func TestNothingIsSentWithoutTheHostsOwnAddresses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := newTestEngine(t, w, attachedConfig("192.0.2.0/28"))
		e.host = func() (hostState, error) { return hostState{}, errors.New("netlink failed") }
		wantIncomplete(t, mustRun(t, e, sweepJob), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL)
		if len(w.sent) > 0 {
			t.Errorf("%d frames were sent", len(w.sent))
		}
	})
}

func TestABadConfigChangesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEngine(t, &wire{}, attachedConfig("192.0.2.0/28"))
		var wg sync.WaitGroup
		wg.Go(func() { mustComplete(t, mustRun(t, e, sweepJob)) })
		synctest.Wait()
		bad := attachedConfig("192.0.2.0/28")
		bad.Version = 8
		bad.Ranges[0].ID = ""
		if err := e.Apply(bad); err == nil {
			t.Error("a range without an ID was accepted")
		}
		wg.Wait()
		if v := e.Health().ConfigVersion; v != 7 {
			t.Errorf("config version %d is in force, want 7", v)
		}
	})
}

func TestHealthReportsEachJobsLastRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := newTestEngine(t, w, attachedConfig("192.0.2.0/28"))
		mustRun(t, e, refreshJob)
		start := time.Now()
		w.dropped = 1
		mustRun(t, e, sweepJob)
		h := e.Health()
		if !h.Configured || h.ConfigVersion != 7 || len(h.Jobs) != 2 {
			t.Fatalf("health %+v", h)
		}
		if j := h.Jobs[0]; j.Job != sweepJob || j.Running || j.Complete || len(j.Errors) != 1 ||
			!j.Started.Equal(start) || !j.Finished.Equal(time.Now()) {
			t.Errorf("the sweep: %+v", j)
		}
		if j := h.Jobs[1]; j.Job != refreshJob || !j.Complete || len(j.Errors) != 0 {
			t.Errorf("the refresh: %+v", j)
		}
	})
}

func TestConfigValidation(t *testing.T) {
	if err := new(Config).Validate(); err != nil {
		t.Errorf("an empty config: %v", err)
	}
	good := attachedConfig("192.0.2.0/24", "192.0.2.7/32")
	if err := good.Validate(); err != nil {
		t.Errorf("a good config: %v", err)
	}
	for want, change := range map[string]func(*Config){
		"interface has no name":        func(c *Config) { c.Interfaces[0].Name = "" },
		"is there twice":               func(c *Config) { c.Interfaces = append(c.Interfaces, c.Interfaces[0]) },
		"rate is negative":             func(c *Config) { c.Interfaces[0].Rate = -1 },
		`range "r1" is there twice`:    func(c *Config) { c.Ranges = append(c.Ranges, c.Ranges[0]) },
		"has no ID":                    func(c *Config) { c.Ranges[0].ID = "" },
		"has no address space":         func(c *Config) { c.Ranges[0].AddressSpaceID = "" },
		`range "r1": the rate`:         func(c *Config) { c.Ranges[0].Rate = -1 },
		`range "r1": names`:            func(c *Config) { c.Ranges[0].NamesGoodFor = -1 },
		`interface "vlan5": names`:     func(c *Config) { c.Interfaces[0].NamesGoodFor = -1 },
		"isn't a network address":      func(c *Config) { c.Ranges[0].Prefix = cidr("192.0.2.1/24") },
		"isn't in the config":          func(c *Config) { c.Ranges[0].Interface = "vlan6" },
		`and its interface "vlan5" in`: func(c *Config) { c.Ranges[0].AddressSpaceID = "as2" },
		"exclusion: ":                  func(c *Config) { c.Exclude = append(c.Exclude, cidr("192.0.2.1/32"), netip.Prefix{}) },
		"central service: ":            func(c *Config) { c.CentralServices = append(c.CentralServices, netip.Prefix{}) },
		`range "r1": exclusion: `:      func(c *Config) { c.Ranges[0].Exclude = append(c.Ranges[0].Exclude, netip.Prefix{}) },
	} {
		c := attachedConfig("192.0.2.0/24", "192.0.2.7/32")
		change(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want an error with %q", err, want)
		}
	}
}

func TestExclusions(t *testing.T) {
	cfg := attachedConfig("192.0.2.0/24", "192.0.2.7/32")
	cfg.Exclude = cidrs("192.0.2.64/28")
	cfg.CentralServices = cidrs("192.0.2.200/32")
	cfg.Ranges = append(cfg.Ranges,
		Range{ID: "r2", AddressSpaceID: testSpace, Prefix: cidr("192.0.2.0/25"), Interface: testLink, Exclude: cidrs("192.0.2.8/32")},
		Range{ID: "r3", AddressSpaceID: "as2", Prefix: cidr("192.0.2.0/24"), Interface: "vlan6", Exclude: cidrs("192.0.2.9/32")},
	)
	host := testHost()
	host.links = append(host.links,
		hostLink{name: "docker0", kind: "bridge", addrs: cidrs("192.0.2.129/28")},
		hostLink{name: "br-0123456789ab", kind: "bridge", addrs: cidrs("192.0.2.161/29")},
		hostLink{name: "br-lan", kind: "bridge", addrs: cidrs("192.0.2.177/28")}, // a network, not Docker's
	)
	got := cfg.excluded(testSpace, host).within(cidr("192.0.2.0/24"))
	want := cidrs("192.0.2.2/32", "192.0.2.7/32", "192.0.2.8/32", "192.0.2.64/28", "192.0.2.128/28", "192.0.2.160/29",
		"192.0.2.177/32", "192.0.2.200/32")
	if !slices.Equal(got, addrSet(want)) {
		t.Errorf("got %v, want %v", got, want)
	}
	all := cfg.excluded(testSpace, hostState{})
	for _, a := range []string{"127.0.0.1", "169.254.1.1", "224.0.0.251", "239.255.255.250", "255.255.255.255", "0.0.0.0", "::1", "::", "ff02::1"} {
		if !all.contains(ip(a)) {
			t.Errorf("%s isn't excluded", a)
		}
	}
	for _, a := range []string{"192.0.2.9", "10.0.0.1", "fe80::1", "2001:db8::1", "223.255.255.254"} {
		if all.contains(ip(a)) {
			t.Errorf("%s is excluded", a)
		}
	}
}

func TestRefreshAfterChangingAddressSpace(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		h := &arpHost{ip: ip("192.0.2.5"), mac: mac(5)}
		w.arpHosts(h)
		e := newTestEngine(t, w, attachedConfig("192.0.2.0/28"))
		defer e.Stop()
		mustComplete(t, mustRun(t, e, sweepJob))
		if !e.known.has(testLink, arpPair{h.ip, h.mac}) {
			t.Fatal("host never answered")
		}
		before := len(w.asked())
		next := attachedConfig("192.0.2.0/28")
		next.Version++
		next.Interfaces[0].AddressSpaceID, next.Ranges[0].AddressSpaceID = "as2", "as2"
		if err := e.Apply(next); err != nil {
			t.Fatal(err)
		}
		mustComplete(t, mustRun(t, e, refreshJob))
		if got := w.asked()[before:]; len(got) != 0 {
			t.Errorf("refresh asked for hosts from another address space: %v", got)
		}
		if got := e.names.macOf(testLink, h.ip); got == h.mac {
			t.Error("DNS still remembers the old host")
		}
	})
}

func TestPathCheckAfterChangingAddressSpace(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := newRoutedNet(nil)
		for i := range 12 {
			n.hosts[netip.AddrFrom4([4]byte{198, 18, 1, byte(i + 1)})] = &farHost{echo: true}
		}
		n.hosts[ip("198.18.0.1")] = &farHost{echo: true}
		e := routedEngine(t, n, routedConfig("198.18.1.0/24"))
		defer e.Stop()
		mustComplete(t, mustRun(t, e, ipSweepJob))
		clear(n.hosts)
		n.hosts[ip("198.18.0.1")] = &farHost{echo: true}
		next := routedConfig("198.18.1.0/24")
		next.Version++
		next.Ranges[0].AddressSpaceID = "as2"
		if err := e.Apply(next); err != nil {
			t.Fatal(err)
		}
		mustComplete(t, mustRun(t, e, ipSweepJob))
	})
}

func TestForgetOnlyTheRangeThatMoved(t *testing.T) {
	t.Parallel()
	e := newTestEngine(t, &wire{}, twoRanges())
	defer e.Stop()
	old, other := arpPair{ip("192.0.2.5"), mac(5)}, arpPair{ip("192.0.2.65"), mac(65)}
	for _, p := range []arpPair{old, other} {
		e.known.answered(testLink, p, time.Now())
		e.names.found(testLink, p.ip, p.mac, time.Now())
	}
	next := twoRanges()
	next.Version++
	next.Ranges[0].Prefix = cidr("192.0.2.128/26")
	if err := e.Apply(next); err != nil {
		t.Fatal(err)
	}
	if e.known.has(testLink, old) || e.names.macOf(testLink, old.ip) != (macAddr{}) {
		t.Error("the moved range was remembered")
	}
	if !e.known.has(testLink, other) || e.names.macOf(testLink, other.ip) != other.mac {
		t.Error("the unchanged range was forgotten")
	}
}

func TestReloadKeepsHostsUnderANewRangeID(t *testing.T) {
	t.Parallel()
	e := newTestEngine(t, &wire{}, attachedConfig("192.0.2.0/24"))
	defer e.Stop()
	p := arpPair{ip("192.0.2.5"), mac(5)}
	e.known.answered(testLink, p, time.Now())
	e.names.found(testLink, p.ip, p.mac, time.Now())
	e.Stop()
	e.Stop()
	cfg := attachedConfig("192.0.2.0/26")
	cfg.Ranges[0].ID = "new"
	if err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	if !e.known.has(testLink, p) || e.names.macOf(testLink, p.ip) != p.mac {
		t.Error("reload forgot a host still in range")
	}
	e.Stop()
	if err := e.Apply(attachedConfig("192.0.2.128/26")); err != nil {
		t.Fatal(err)
	}
	if e.known.has(testLink, p) || e.names.macOf(testLink, p.ip) == p.mac {
		t.Error("reload retained a host outside the new range")
	}
}

func TestReloadKeepsPathHistoryWhenRangeShrinks(t *testing.T) {
	t.Parallel()
	e := newTestEngine(t, &wire{}, routedConfig("198.18.1.0/24"))
	defer e.Stop()
	e.known.swept("r1", []netip.Addr{ip("198.18.1.7")}, false, time.Now())
	e.Stop()
	if err := e.Apply(routedConfig("198.18.1.0/25")); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.known.lastSweep("r1"); len(got) != 1 {
		t.Error("reload lost the path comparison")
	}
}
