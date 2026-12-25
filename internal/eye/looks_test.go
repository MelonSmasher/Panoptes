package eye

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/snmp"
)

// street asks as internal/snmp does, 50 addresses a second, and writes down when each question went out. Nobody answers,
// and like there, whoever was asked less than three seconds before the end isn't said to be silent.
type street struct {
	mu      sync.Mutex
	asked   []netip.Addr
	at      []time.Time
	reports []string // the ID or the look, whether it's complete, and how many addresses it names
}

func (s *street) ask(ctx context.Context, n snmp.Network, may func(netip.Addr) (int, bool), guard func() error) *envelopev1.SnapshotChunk {
	h := &envelopev1.SnapshotHeader{SnapshotId: n.ID + n.Look, Complete: true}
	look := &envelopev1.AddressesTarget{DiscoveryId: n.ID, LookId: n.Look}
	if n.Look != "" {
		h.Target = &envelopev1.Target{Target: &envelopev1.Target_Addresses{Addresses: look}}
	}
	all := slices.SortedFunc(slices.Values(n.Only), netip.Addr.Compare)
	if n.Look == "" {
		for ip := n.Prefix.Addr().Next(); n.Prefix.Contains(ip.Next()); ip = ip.Next() {
			all = append(all, ip)
		}
	}
	sent := map[string]time.Time{}
	defer func() {
		var settled [][]byte
		for _, b := range look.AskedIps {
			if time.Since(sent[string(b)]) >= 3*time.Second {
				settled = append(settled, b)
			} else {
				look.UnsettledIps = append(look.UnsettledIps, b)
			}
		}
		look.AskedIps = settled
	}()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for _, ip := range all {
		select {
		case <-tick.C:
		case <-ctx.Done():
			h.Complete = false
			return &envelopev1.SnapshotChunk{Header: h}
		}
		if _, ok := may(ip); !ok {
			if ctx.Err() != nil || guard() != nil {
				h.Complete = false
				return &envelopev1.SnapshotChunk{Header: h}
			}
			continue
		}
		s.mu.Lock()
		s.asked, s.at = append(s.asked, ip), append(s.at, time.Now())
		s.mu.Unlock()
		look.AskedIps, sent[string(ip.AsSlice())] = append(look.AskedIps, ip.AsSlice()), time.Now()
	}
	if n.AllSent != nil {
		n.AllSent()
	}
	select {
	case <-ctx.Done():
		h.Complete = false
	case <-time.After(3 * time.Second):
	}
	return &envelopev1.SnapshotChunk{Header: h}
}

func (s *street) keep(_ uint64, c *envelopev1.SnapshotChunk) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reports = append(s.reports, fmt.Sprintf("%s %v %d", c.GetHeader().GetSnapshotId(), c.GetHeader().GetComplete(), len(c.GetHeader().GetTarget().GetAddresses().GetAskedIps())))
}

func (s *street) asker(path string) *asker {
	journal := ""
	if path != "" {
		journal = path + ".lately"
	}
	return &asker{past: openAskLog(path), lately: openLately(journal, time.Now()), log: slog.New(slog.DiscardHandler), way: anyWay, guard: func() error { return nil }, ask: s.ask, keep: s.keep}
}

// times is how often an address was asked.
func (s *street) times(ip string) (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.asked {
		if a.String() == ip {
			n++
		}
	}
	return n
}

func (s *street) said(t *testing.T, what string, want ...string) {
	t.Helper()
	synctest.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Equal(s.reports, want) {
		t.Errorf("%s, it reports %q, want %q", what, s.reports, want)
	}
}

func inNetwork(prefix, look string, only ...string) asked {
	a := asked{Network: snmp.Network{ID: "gear", Space: "home", Prefix: netip.MustParsePrefix(prefix), Every: 24 * time.Hour, Look: look}}
	if look != "" {
		a.Every = forgetAsked
	}
	for _, ip := range only {
		a.Only = append(a.Only, netip.MustParseAddr(ip))
	}
	return a
}

// A look is planned beside the network that it's in, with the same exclusions and the same pace. It's about nobody
// outside of the network.
func TestPlansALook(t *testing.T) {
	t.Parallel()
	d := askIn("gear", "home", "192.0.2.0/24", 0)
	d.Look = &enrollv1.EngineLook{LookId: "one", Ips: [][]byte{{192, 0, 2, 7}, {198, 51, 100, 7}, {1, 2}, {192, 0, 2, 9}}}
	d.LeftAloneIps = [][]byte{{192, 0, 2, 33}, {1, 2}}
	p := mustPlan(t, &enrollv1.EyeConfig{
		Version: 4, RoutedPacketsPerSecond: 20, Ranges: []*enrollv1.Range{attached("office", "home", "192.0.2.0/24", "vlan30")},
		EngineDiscoveries: []*enrollv1.EngineDiscovery{d}, Exclusions: []*enrollv1.Exclusion{{Prefix: attached("", "", "192.0.2.9/32", "").GetPrefix()}},
	}, office())
	if len(p.asks) != 2 || p.asks[0].Look != "" || len(p.asks[0].Only) != 0 || p.asks[0].Every != askDaily {
		t.Fatalf("it plans %+v", p.asks)
	}
	l := p.asks[1]
	if !p.asks[0].leave(netip.MustParseAddr("192.0.2.33")) || !l.leave(netip.MustParseAddr("192.0.2.33")) || l.leave(netip.MustParseAddr("192.0.2.34")) {
		t.Error("it asks one that's to be left alone")
	}
	if l.Look != "one" || l.Every != forgetAsked || fmt.Sprint(l.Only) != "[192.0.2.7 192.0.2.9]" || l.Rate != 20 || !l.leave(netip.MustParseAddr("192.0.2.9")) || l.ID != "gear" || l.key() == p.asks[0].key() {
		t.Errorf("the look is %+v", l)
	}
	d.Look = &enrollv1.EngineLook{}
	if p = mustPlan(t, &enrollv1.EyeConfig{Version: 5, Ranges: []*enrollv1.Range{attached("office", "home", "192.0.2.0/24", "vlan30")}, EngineDiscoveries: []*enrollv1.EngineDiscovery{d}}, office()); len(p.asks) != 1 {
		t.Errorf("a look without an ID is planned: %+v", p.asks)
	}
}

// The daily run of a large network takes 20 minutes. A look doesn't wait for it, both together are no faster than one,
// and the run goes on where it was and gets to its end.
func TestALookGoesFirst(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := &street{}
		a := s.asker("")
		defer a.stop()
		run := inNetwork("10.0.0.0/20", "") // 4,094 addresses, 82 seconds
		a.apply(1, []asked{run})
		time.Sleep(askWithin + 10*time.Second)
		s.said(t, "in the middle of the run")
		var only []string
		for i := range 100 {
			only = append(only, fmt.Sprintf("10.0.15.%d", i+1))
		}
		a.apply(2, []asked{run, inNetwork("10.0.0.0/20", "new", only...)})
		time.Sleep(6 * time.Second)
		s.said(t, "a few seconds later", "gearnew true 100")
		time.Sleep(2 * time.Minute)
		s.said(t, "in the end", "gearnew true 100", "gear true 0")
		if len(s.asked) != 4094+100 || s.times("10.0.15.1") != 2 || s.times("10.0.0.1") != 1 {
			t.Errorf("it asked %d, one of the look %d times", len(s.asked), s.times("10.0.15.1"))
		}
		for i := 50; i < len(s.at); i++ {
			if took := s.at[i].Sub(s.at[i-50]); took < 980*time.Millisecond {
				t.Fatalf("it asked 50 addresses in %v", took)
			}
		}
	})
}

// An eye makes each look once, however many configs have it, and also if it restarts.
func TestMakesALookOnce(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), askedFile)
	synctest.Test(t, func(t *testing.T) {
		s := &street{}
		one, two := inNetwork("192.0.2.0/24", "one", "192.0.2.7"), inNetwork("192.0.2.0/24", "two", "192.0.2.7")
		a := s.asker(path)
		for v := range uint64(5) {
			a.apply(v+1, []asked{one})
			time.Sleep(time.Minute)
		}
		a.stop()
		for range 3 {
			a = s.asker(path)
			a.apply(6, []asked{one})
			time.Sleep(48 * time.Hour)
			a.stop()
		}
		s.said(t, "after all that", "gearone true 1")
		a = s.asker(path)
		defer a.stop()
		a.apply(7, []asked{two})
		time.Sleep(time.Minute)
		s.said(t, "once there's another look", "gearone true 1", "geartwo true 1")
		if n := len(a.past.runs); n != 1 {
			t.Errorf("it remembers %d looks in one network", n)
		}
	})
}

// Somebody excludes an address in the middle of a look. Nothing goes there from then on, the others are asked a little
// later, and nobody is asked twice.
func TestAnExclusionInTheMiddleOfALook(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := &street{}
		a := s.asker("")
		defer a.stop()
		var only []string
		for i := range 200 {
			only = append(only, fmt.Sprintf("192.0.2.%d", i+1))
		}
		look := inNetwork("192.0.2.0/24", "one", only...)
		a.apply(1, []asked{look})
		time.Sleep(2 * time.Second)
		look.exclude = []netip.Prefix{netip.MustParsePrefix("192.0.2.150/32")}
		a.apply(2, []asked{look})
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if s.times("192.0.2.150") != 0 {
			t.Error("it asked one that's excluded")
		}
		if len(s.asked) != 199 {
			t.Errorf("it asked %d times, want 199", len(s.asked))
		}
		if len(s.reports) != 2 || !strings.HasPrefix(s.reports[0], "gearone false") || !strings.HasPrefix(s.reports[1], "gearone true") {
			t.Errorf("it reports %q", s.reports)
		}
	})
}

// While the guard is gone, nobody is asked, neither by a look nor by a run that it has interrupted.
func TestALookNeedsTheGuard(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := &street{}
		var mu sync.Mutex
		var gone error
		a := s.asker("")
		a.guard = func() error { mu.Lock(); defer mu.Unlock(); return gone }
		defer a.stop()
		set := func(err error) { mu.Lock(); gone = err; mu.Unlock() }
		set(fmt.Errorf("gone"))
		a.apply(1, []asked{inNetwork("192.0.2.0/24", "one", "192.0.2.7")})
		time.Sleep(10 * time.Minute)
		s.said(t, "without the guard")
		set(nil)
		time.Sleep(soon + 5*time.Second)
		s.said(t, "once it's back", "gearone true 1")
	})
}

// The guard goes while a run makes way for a look, and is back at once. The run has left out an address then, so it says
// that it isn't complete.
func TestARunThatLosesTheGuardIsOver(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := &street{}
		a := s.asker("")
		defer a.stop()
		run := inNetwork("10.0.0.0/20", "")
		var mu sync.Mutex
		n := 0
		// Only the question right after the look is answered with no.
		a.guard = func() error {
			mu.Lock()
			defer mu.Unlock()
			if n++; n == 3 {
				return fmt.Errorf("gone for a moment")
			}
			return nil
		}
		a.apply(1, []asked{run})
		time.Sleep(askWithin + 5*time.Second)
		a.apply(2, []asked{run, inNetwork("10.0.0.0/20", "new", "10.0.15.1")})
		time.Sleep(5 * time.Second)
		s.said(t, "after the look, which still waits for its answers then", "gear false 0", "gearnew true 1")
	})
}

// Looks in many networks don't wait for each other's last answers, a few of them at a time. Together, they still ask no
// faster than one.
func TestLooksOverlap(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := &street{}
		a := s.asker("")
		defer a.stop()
		var all []asked
		for i := range 40 {
			look := inNetwork(fmt.Sprintf("10.0.%d.0/24", i), "one", fmt.Sprintf("10.0.%d.1", i), fmt.Sprintf("10.0.%d.2", i))
			look.ID = fmt.Sprint(i)
			all = append(all, look)
		}
		started := time.Now()
		a.apply(1, all)
		// 40 looks, 5 at once, 3 seconds each. One after the other, they'd take two minutes.
		for time.Since(started) < 30*time.Second {
			time.Sleep(time.Second)
		}
		synctest.Wait()
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.reports) != 40 || len(s.asked) != 80 {
			t.Errorf("after half a minute, %d looks are over, and %d addresses were asked", len(s.reports), len(s.asked))
		}
		for i := 1; i < len(s.at); i++ {
			if gap := s.at[i].Sub(s.at[i-1]); gap < 20*time.Millisecond {
				t.Fatalf("two addresses were asked within %v", gap)
			}
		}
	})
}

// An eye ends again and again in the middle, and starts again. Nobody is asked more than twice an hour for that, neither in a
// look nor in a run of a network, and each question is on the disk before it goes out.
func TestARestartingEyeDoesntRepeatItself(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), askedFile)
	synctest.Test(t, func(t *testing.T) {
		s := &street{}
		var only []string
		for i := range 200 {
			only = append(only, fmt.Sprintf("10.9.0.%d", i+1))
		}
		look := inNetwork("10.9.0.0/24", "one", only...)
		look.ID = "other"
		for begun := time.Now(); time.Since(begun) < 5*time.Hour; {
			a := s.asker(path)
			ask := a.ask
			a.ask = func(ctx context.Context, n snmp.Network, may func(netip.Addr) (int, bool), guard func() error) *envelopev1.SnapshotChunk {
				return ask(ctx, n, func(ip netip.Addr) (int, bool) {
					index, ok := may(ip)
					// The eye could end right here.
					if ok && !openLately(path+".lately", time.Now()).said(n.Space, ip) {
						t.Errorf("%v is about to be asked, and that isn't on the disk", ip)
					}
					return index, ok
				}, guard)
			}
			a.apply(1, []asked{inNetwork("10.0.0.0/20", ""), look})
			time.Sleep(20 * time.Second)
			// It's gone before it can note how that ended.
			noted, err := os.ReadFile(path)
			a.stop()
			if err == nil {
				err = os.WriteFile(path, noted, 0o600)
			}
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
		}
		if s.times("10.9.0.1") == 0 || s.times("10.0.0.1") == 0 {
			t.Error("it asks nobody at all")
		}
		last := map[netip.Addr][]time.Time{}
		for i, ip := range s.asked {
			all := append(last[ip], s.at[i])
			if n := len(all); n > askedAnHour && all[n-1].Sub(all[n-1-askedAnHour]) < latelyFor {
				t.Fatalf("%v was asked at %v", ip, all[n-1-askedAnHour:])
			}
			last[ip] = all
		}
	})
}

// said says that an address was noted at all.
func (l *lately) said(space string, ip netip.Addr) bool { return len(l.asked[latelyAt{space, ip}]) > 0 }

// What's half written, or old, doesn't count. If it can't write, nobody may be asked.
func TestWhomItHasAskedLately(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "lately")
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.9")
	l := openLately(path, now)
	for i := range 2 {
		if err := l.announce("home", []span{{a, a.Next()}}, now.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, `{"at":"2026-01-01T12:01:00Z","space":"home","spans":[["192.0.2.9","192.`...), 0o600); err != nil {
		t.Fatal(err)
	}
	l = openLately(path, now.Add(2*time.Minute))
	enough := func(space string, ip netip.Addr, after time.Duration) bool {
		is, really := l.enough(space, ip, now.Add(after))
		if really {
			t.Errorf("%v was announced before it started again, and it says that it was asked", ip)
		}
		return is
	}
	if at := 2 * time.Minute; !enough("home", a, at) || !enough("home", a.Next(), at) || enough("lab", a, at) || enough("home", b, at) {
		t.Errorf("after a restart, it knows %v", l.asked)
	}
	if err := l.announce("home", []span{{b, b}}, now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if enough("home", a, 62*time.Minute) {
		t.Error("it's still too often after an hour")
	}
	if l = openLately(path, now.Add(62*time.Minute)); len(l.notes) != 1 {
		t.Errorf("an hour later, it reads %v", l.notes)
	}
	if err := openLately(filepath.Join(dir, "none", "lately"), now).announce("home", []span{{a, a}}, now); err == nil {
		t.Error("it doesn't say that it can't write")
	}
}

// A run says that it hasn't asked everybody if there's no way to somebody. Who's excluded, and the host itself, don't count.
func TestWhetherARunAskedEverybody(t *testing.T) {
	t.Parallel()
	for what, test := range map[string]struct {
		err  error
		want bool
	}{"everybody": {nil, true}, "the host itself": {errNotOneHost, true}, "no way there": {fmt.Errorf("no route"), false}} {
		synctest.Test(t, func(t *testing.T) {
			var got *bool
			a := &asker{
				past: openAskLog(""), log: slog.New(slog.DiscardHandler), guard: func() error { return nil },
				way: func(ip netip.Addr, _ snmp.Ways) (int, error) {
					if ip == netip.MustParseAddr("192.0.2.5") {
						return 0, test.err
					}
					return 0, nil
				},
				ask: func(_ context.Context, n snmp.Network, may func(netip.Addr) (int, bool), _ func() error) *envelopev1.SnapshotChunk {
					for ip := n.Prefix.Addr().Next(); n.Prefix.Contains(ip); ip = ip.Next() {
						may(ip)
					}
					all := true
					return &envelopev1.SnapshotChunk{Header: &envelopev1.SnapshotHeader{Complete: true, Target: &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{AskedAll: &all}}}}}
				},
				keep: func(_ uint64, c *envelopev1.SnapshotChunk) { got = c.GetHeader().GetTarget().GetRange().AskedAll },
			}
			run := inNetwork("192.0.2.0/28", "")
			run.exclude = []netip.Prefix{netip.MustParsePrefix("192.0.2.3/32")}
			a.apply(1, []asked{run})
			time.Sleep(askWithin + time.Minute)
			a.stop()
			if got == nil || *got != test.want {
				t.Errorf("%s: it says %v", what, got)
			}
		})
	}
}

// A run gives way to a look right before it asks an address, and the look asks that one. It was asked before that too, so the
// run doesn't ask it a third time once it goes on.
func TestARunThatGaveWayLooksAgain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := &street{}
		a := s.asker("")
		defer a.stop()
		run := inNetwork("10.0.0.0/21", "")
		var only []string
		for ip := run.Prefix.Addr().Next(); run.Prefix.Contains(ip.Next()); ip = ip.Next() {
			a.lately.note("home", ip, time.Now()) // everybody was asked once, a moment ago
			only = append(only, ip.String())
		}
		a.apply(1, []asked{run})
		time.Sleep(askWithin + 5*time.Second)
		a.apply(2, []asked{run, inNetwork("10.0.0.0/21", "one", only...)})
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		times := map[netip.Addr]int{}
		for _, ip := range s.asked {
			if times[ip]++; times[ip] > askedAnHour-1 {
				t.Errorf("%v was asked %d times in an hour", ip, times[ip]+1)
			}
		}
		if len(s.asked) != len(only) {
			t.Errorf("%d were asked, want each of %d once more", len(s.asked), len(only))
		}
	})
}

// A look notes whom it asks a stretch at a time too. If the eye ends in the middle, the others don't count as asked.
func TestALookNotesAStretchAtATime(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), askedFile)
	synctest.Test(t, func(t *testing.T) {
		s := &street{}
		a := s.asker(path)
		defer a.stop()
		var only []string
		for i := range 500 {
			only = append(only, fmt.Sprintf("10.0.%d.%d", i/250, i%250+1))
		}
		slices.Reverse(only)
		a.apply(1, []asked{inNetwork("10.0.0.0/20", "one", only...)})
		for range 5 {
			time.Sleep(time.Second)
			synctest.Wait()
			noted := len(openLately(path+".lately", time.Now()).asked)
			s.mu.Lock()
			sent := len(s.asked)
			s.mu.Unlock()
			if sent == 0 || noted < sent || noted > sent+stretch {
				t.Errorf("%d were asked, and %d are noted", sent, noted)
			}
		}
	})
}

// A device that was asked twice in the hour before a run isn't asked by it, and that's no gap in it. If the eye only knows
// that it was about to ask, before it ended, that is one.
func TestARunCountsWhomLooksHaveAsked(t *testing.T) {
	t.Parallel()
	for what, really := range map[string]bool{"asked": true, "only announced": false} {
		synctest.Test(t, func(t *testing.T) {
			var got *bool
			a := (&street{}).asker("")
			ip := netip.MustParseAddr("192.0.2.5")
			for range askedAnHour {
				if really {
					a.lately.note("home", ip, time.Now())
				} else {
					at := latelyAt{"home", ip}
					a.lately.asked[at] = append(a.lately.asked[at], question{at: time.Now()})
				}
			}
			again := false
			a.ask = func(_ context.Context, n snmp.Network, may func(netip.Addr) (int, bool), _ func() error) *envelopev1.SnapshotChunk {
				for to := n.Prefix.Addr().Next(); n.Prefix.Contains(to); to = to.Next() {
					if _, ok := may(to); ok && to == ip {
						again = true
					}
				}
				all := true
				return &envelopev1.SnapshotChunk{Header: &envelopev1.SnapshotHeader{Complete: true, Target: &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{AskedAll: &all}}}}}
			}
			a.keep = func(_ uint64, c *envelopev1.SnapshotChunk) { got = c.GetHeader().GetTarget().GetRange().AskedAll }
			a.apply(1, []asked{inNetwork("192.0.2.0/28", "")})
			time.Sleep(askWithin + time.Minute)
			a.stop()
			if got == nil || *got != really || again {
				t.Errorf("%s: it says %v, and has asked again: %v", what, got, again)
			}
		})
	}
}
