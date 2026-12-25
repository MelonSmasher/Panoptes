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
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/snmp"
)

func askIn(id, space, prefix string, every time.Duration) *enrollv1.EngineDiscovery {
	d := &enrollv1.EngineDiscovery{DiscoveryId: id, SiteId: "hq", AddressSpaceId: space, Prefix: attached("", "", prefix, "").GetPrefix()}
	if every > 0 {
		d.Interval = durationpb.New(every)
	}
	return d
}

func anyWay(netip.Addr, snmp.Ways) (int, error) { return 0, nil }

// Only the networks that a config names are asked, and never what's excluded there.
func TestPlansWhomToAsk(t *testing.T) {
	t.Parallel()
	around := office()
	around.Central = []netip.Addr{netip.MustParseAddr("192.0.2.5")}
	home := "home"
	other := "other"
	exclude := func(space *string, prefix string) *enrollv1.Exclusion {
		return &enrollv1.Exclusion{AddressSpaceId: space, Prefix: attached("", "", prefix, "").GetPrefix()}
	}
	p := mustPlan(t, &enrollv1.EyeConfig{
		Version: 4, RoutedPacketsPerSecond: 20,
		Ranges: []*enrollv1.Range{attached("office", "home", "192.0.2.0/24", "vlan30"), attached("lab", "other", "10.1.5.0/24", "vlan40")},
		EngineDiscoveries: []*enrollv1.EngineDiscovery{
			askIn("gear", "home", "192.0.2.0/24", 0), askIn("lab", "home", "10.7.0.0/24", time.Hour), askIn("around another", "home", "10.1.0.0/16", 0),
			askIn("internet", "home", "203.0.113.0/24", 0), askIn("large", "home", "10.0.0.0/8", 0), askIn("", "home", "192.0.2.0/24", 0), askIn("nowhere", "", "192.0.2.0/24", 0),
		},
		Exclusions: []*enrollv1.Exclusion{exclude(&home, "192.0.2.64/26"), exclude(&other, "192.0.2.9/32"), exclude(nil, "192.0.2.8/32"), exclude(nil, "203.0.113.0/24")},
	}, around)
	var got []string
	for _, a := range p.asks {
		got = append(got, fmt.Sprintf("%s %s %v every %v without %v", a.ID, a.Space, a.Prefix, a.Every, a.exclude))
		if a.Rate != 20 {
			t.Errorf("%s is asked %d times a second, and the eye may only send 20", a.ID, a.Rate)
		}
	}
	want := []string{
		"gear home 192.0.2.0/24 every 24h0m0s without [192.0.2.64/26 192.0.2.8/32 192.0.2.5/32]",
		"lab home 10.7.0.0/24 every 1h0m0s without [192.0.2.5/32]",
		"around another home 10.1.0.0/16 every 24h0m0s without [10.1.5.0/24 192.0.2.5/32]", // those are other hosts, with exclusions of their own
	}
	if !slices.Equal(got, want) {
		t.Errorf("these are asked:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(p.problems) != 4 {
		t.Errorf("the problems are %v, want 4", p.problems)
	}
	if without := mustPlan(t, &enrollv1.EyeConfig{Version: 4, Ranges: []*enrollv1.Range{attached("office", "home", "192.0.2.0/24", "vlan30")}}, around); len(without.asks) != 0 {
		t.Errorf("without a word about it, the eye asks %v", without.asks)
	}
}

// What a device's login is for reaches whoever sends it.
func TestPlansWhoMayHaveALogin(t *testing.T) {
	t.Parallel()
	d := &enrollv1.InfrastructureDevice{
		InfrastructureDeviceId: "core", AddressSpaceId: "home", Ip: []byte{192, 0, 2, 2}, EngineId: []byte("\x80\x00\x7e\xd9\x04core"), OnlyMac: []byte{0, 0, 0x5e, 0, 0x53, 1},
		Profile: enrollv1.SnmpProfile_SNMP_PROFILE_AUTO, Credentials: &enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_Community{Community: &enrollv1.SnmpCommunity{Community: "x"}}},
	}
	p := mustPlan(t, &enrollv1.EyeConfig{Version: 1, InfrastructureDevices: []*enrollv1.InfrastructureDevice{d}}, office())
	if len(p.snmp.Devices) != 1 || string(p.snmp.Devices[0].EngineID) != string(d.GetEngineId()) || p.snmp.Devices[0].MAC.String() != "00:00:5e:00:53:01" {
		t.Fatalf("the device is planned as %+v, with the problems %v", p.snmp.Devices, p.problems)
	}
	d.EngineId, d.OnlyMac = nil, nil
	if p = mustPlan(t, &enrollv1.EyeConfig{Version: 1, InfrastructureDevices: []*enrollv1.InfrastructureDevice{d}}, office()); p.snmp.Devices[0].EngineID != nil || p.snmp.Devices[0].MAC != nil {
		t.Errorf("a device from an older server is planned as %+v", p.snmp.Devices[0])
	}
}

func TestAsksEachNetworkAtItsTimes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var ran []string
		guard := error(nil)
		started := time.Now()
		a := &asker{
			past: openAskLog(""), log: slog.New(slog.DiscardHandler), way: anyWay,
			guard: func() error { mu.Lock(); defer mu.Unlock(); return guard },
			ask: func(ctx context.Context, n snmp.Network, may func(netip.Addr) (int, bool), _ func() error) *envelopev1.SnapshotChunk {
				mu.Lock()
				ran = append(ran, fmt.Sprintf("%s@%d", n.ID, int(time.Since(started).Hours())))
				mu.Unlock()
				select {
				case <-ctx.Done():
				case <-time.After(5 * time.Second):
				}
				if _, ok := may(netip.MustParseAddr("192.0.2.1")); !ok {
					t.Error("it leaves out what isn't excluded")
				}
				return &envelopev1.SnapshotChunk{Header: &envelopev1.SnapshotHeader{SnapshotId: n.ID, Complete: ctx.Err() == nil}}
			},
			keep: func(version uint64, c *envelopev1.SnapshotChunk) {
				mu.Lock()
				defer mu.Unlock()
				ran = append(ran, fmt.Sprintf("%s v%d %v", c.GetHeader().GetSnapshotId(), version, c.GetHeader().GetComplete()))
			},
		}
		defer a.stop()
		is := func(what string, want ...string) {
			t.Helper()
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(ran, want) {
				t.Errorf("%s, it ran %q, want %q", what, ran, want)
			}
			ran = nil
		}
		network := func(id string, every time.Duration) asked {
			return asked{Network: snmp.Network{ID: id, Space: "home", Prefix: netip.MustParsePrefix("192.0.2.0/24"), Every: every}}
		}
		gear, lab := network("gear", 2*time.Hour), network("lab", 24*time.Hour)
		a.apply(1, []asked{gear, lab})
		time.Sleep(time.Minute)
		mu.Lock()
		slices.Sort(ran) // they start in any order
		mu.Unlock()
		is("at first", "gear v1 true", "gear@0", "lab v1 true", "lab@0")
		a.apply(2, []asked{gear, lab}) // nothing about them has changed
		time.Sleep(3 * time.Hour)
		is("later", "gear@2", "gear v2 true")
		// A new exclusion counts right away, and is no reason to ask everybody again.
		excluded := gear
		excluded.exclude = []netip.Prefix{netip.MustParsePrefix("192.0.2.8/32")}
		a.apply(3, []asked{excluded})
		time.Sleep(30 * time.Minute)
		is("after an exclusion")
		time.Sleep(time.Hour)
		is("when it's time again", "gear@4", "gear v3 true")
		mu.Lock()
		guard = errors.New("gone")
		mu.Unlock()
		time.Sleep(5 * time.Hour)
		is("without the guard")
		mu.Lock()
		guard = nil
		mu.Unlock()
		time.Sleep(2 * time.Minute)
		is("once it's back", "gear@9", "gear v3 true")
		a.apply(4, nil)
		time.Sleep(48 * time.Hour)
		is("once nobody wants it any more")
	})
}

// Whoever takes a network out of the config can count on it: when the config is in force, nothing is sent any more.
func TestStopsAsking(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		busy := false
		a := &asker{
			past: openAskLog(""), log: slog.New(slog.DiscardHandler), way: anyWay, guard: func() error { return nil }, keep: func(uint64, *envelopev1.SnapshotChunk) {},
			ask: func(ctx context.Context, _ snmp.Network, _ func(netip.Addr) (int, bool), _ func() error) *envelopev1.SnapshotChunk {
				mu.Lock()
				busy = true
				mu.Unlock()
				<-ctx.Done()
				time.Sleep(time.Second) // what's on its way
				mu.Lock()
				busy = false
				mu.Unlock()
				return &envelopev1.SnapshotChunk{Header: &envelopev1.SnapshotHeader{}}
			},
		}
		a.apply(1, []asked{{Network: snmp.Network{ID: "gear", Every: time.Hour}}})
		time.Sleep(askWithin)
		mu.Lock()
		if !busy {
			t.Error("it hasn't begun")
		}
		mu.Unlock()
		a.stop()
		mu.Lock()
		defer mu.Unlock()
		if busy {
			t.Error("it still asks")
		}
	})
}

// An eye that restarts all the time doesn't ask all the time, whether it was interrupted or not.
func TestARestartIsNoReasonToAsk(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		cut  bool
		want string
	}{
		"after whole runs": {false, "[0 24 48]"},
		// It waits a minute, then two, then four. In the end, that's as long as between whole runs.
		"interrupted each time": {true, "[0 1 3 7 15 31 63 127 255 511 1023 2047 3487]"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), askedFile)
			synctest.Test(t, func(t *testing.T) {
				first := time.Time{}
				var ran []int
				unit := time.Hour
				if test.cut {
					unit = time.Minute
				}
				started := make(chan struct{}, 1)
				for begun := time.Now(); time.Since(begun) < 60*time.Hour; {
					a := &asker{
						past: openAskLog(path), log: slog.New(slog.DiscardHandler), guard: func() error { return nil }, keep: func(uint64, *envelopev1.SnapshotChunk) {},
						ask: func(ctx context.Context, _ snmp.Network, _ func(netip.Addr) (int, bool), _ func() error) *envelopev1.SnapshotChunk {
							if first.IsZero() {
								first = time.Now()
							}
							ran = append(ran, int((time.Since(first)+unit/4)/unit))
							started <- struct{}{}
							if test.cut {
								<-ctx.Done()
							}
							return &envelopev1.SnapshotChunk{Header: &envelopev1.SnapshotHeader{Complete: !test.cut}}
						},
					}
					a.apply(1, []asked{{Network: snmp.Network{ID: "gear", Space: "home", Prefix: netip.MustParsePrefix("192.0.2.0/24"), Every: 24 * time.Hour}}})
					// It's gone the moment it has begun, or else after half a minute.
					select {
					case <-started:
					case <-time.After(askWithin + time.Millisecond):
					}
					a.stop()
				}
				if got := fmt.Sprint(ran); got != test.want {
					t.Errorf("it asked after %s, want %s", got, test.want)
				}
			})
		})
	}
}

// What it remembers is about one network, and what's wrong with it doesn't keep it from asking for good.
func TestWhenANetworkIsDue(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, askedFile)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	gear := asked{Network: snmp.Network{ID: "gear", Space: "home", Prefix: netip.MustParsePrefix("192.0.2.0/24"), Every: 24 * time.Hour}}
	l := openAskLog(path)
	if at := l.next(gear, now); !at.IsZero() {
		t.Errorf("one that was never asked is due at %v", at)
	}
	if err := errors.Join(l.begin(gear, now), l.end(gear, true, now.Add(5*time.Second))); err != nil {
		t.Fatal(err)
	}
	l = openAskLog(path)
	if at := l.next(gear, now); !at.Equal(now.Add(24 * time.Hour)) {
		t.Errorf("it's due at %v", at)
	}
	hourly, moved, elsewhere := gear, gear, gear
	hourly.Every = time.Hour
	moved.Prefix = netip.MustParsePrefix("198.51.100.0/24")
	elsewhere.Space = "lab"
	if at := l.next(hourly, now); !at.Equal(now.Add(time.Hour)) {
		t.Errorf("with a shorter interval, it's due at %v", at)
	}
	if !l.next(moved, now).IsZero() || !l.next(elsewhere, now).IsZero() {
		t.Error("another network waits for this one")
	}
	if at, year := l.next(gear, now.AddDate(-1, 0, 0)), now.AddDate(-1, 0, 0); !at.Equal(year.Add(24 * time.Hour)) {
		t.Errorf("once the clock has been put right, it's due at %v", at)
	}
	if err := l.begin(moved, now.Add(forgetAsked+time.Hour)); err != nil || len(l.runs) != 1 {
		t.Errorf("it remembers %v: %v", l.runs, err)
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if l = openAskLog(path); !l.next(gear, now).IsZero() {
		t.Error("it makes something of a broken file")
	}
	if err := openAskLog(filepath.Join(dir, "none", askedFile)).begin(gear, now); err == nil {
		t.Error("it doesn't say that it can't remember")
	}
}

// If the eye can't remember that it asks, it doesn't.
func TestDoesntAskWhatItCantRemember(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		a := &asker{
			past: openAskLog(filepath.Join(dir, "none", askedFile)), log: slog.New(slog.DiscardHandler), guard: func() error { return nil },
			ask: func(context.Context, snmp.Network, func(netip.Addr) (int, bool), func() error) *envelopev1.SnapshotChunk {
				t.Error("it asks")
				return nil
			},
			keep: func(uint64, *envelopev1.SnapshotChunk) {},
		}
		a.apply(1, []asked{{Network: snmp.Network{ID: "gear", Every: time.Hour}}})
		time.Sleep(3 * time.Hour)
		a.stop()
	})
}

// All networks of an eye have one pace, so only one is asked at a time.
func TestAsksOneNetworkAfterTheOther(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var now, most, ran atomic.Int32
		a := &asker{
			past: openAskLog(""), log: slog.New(slog.DiscardHandler), way: anyWay, guard: func() error { return nil }, keep: func(uint64, *envelopev1.SnapshotChunk) {},
			ask: func(ctx context.Context, _ snmp.Network, _ func(netip.Addr) (int, bool), _ func() error) *envelopev1.SnapshotChunk {
				most.Store(max(most.Load(), now.Add(1)))
				defer now.Add(-1)
				ran.Add(1)
				select {
				case <-ctx.Done():
				case <-time.After(20 * time.Minute):
				}
				return &envelopev1.SnapshotChunk{Header: &envelopev1.SnapshotHeader{Complete: ctx.Err() == nil}}
			},
		}
		defer a.stop()
		var all []asked
		for i := range 5 {
			all = append(all, asked{Network: snmp.Network{ID: fmt.Sprint(i), Space: "home", Prefix: netip.MustParsePrefix(fmt.Sprintf("10.%d.0.0/16", i)), Every: 24 * time.Hour}})
		}
		a.apply(1, all)
		time.Sleep(3 * time.Hour)
		if most.Load() != 1 || ran.Load() != 5 {
			t.Errorf("%d networks were asked, and %d at once", ran.Load(), most.Load())
		}
	})
}
