package snmp

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// caches is a bench whose devices only have their neighbor caches read often enough to matter here.
type caches struct {
	*bench
	unreached bool // whether the scanned networks have no anchor
}

func (b caches) applyScanned(devices []Device, scanned ...string) {
	b.t.Helper()
	cfg := Config{Version: 1, Devices: devices, Scanned: map[string][]netip.Prefix{}, Anchors: map[string][]netip.Addr{}}
	for _, d := range devices {
		if !b.unreached {
			cfg.Anchors[d.ID] = []netip.Addr{netip.MustParseAddr("192.0.2.1")} // the recorded router's own
		}
		for _, s := range scanned {
			cfg.Scanned[d.ID] = append(cfg.Scanned[d.ID], netip.MustParsePrefix(s))
		}
	}
	if err := b.Apply(cfg); err != nil {
		b.t.Fatal(err)
	}
}

// reads counts how often a device's neighbor cache was read while some time went by, and how many of those readings
// were sent.
func (b caches) reads(id string, during time.Duration) (read, sent int) {
	b.t.Helper()
	b.taken()
	last := time.Now()
	for end := last.Add(during); time.Now().Before(end); time.Sleep(time.Second) {
		for _, m := range b.health(id).Methods {
			if m.Method == neighbors && m.Started.After(last) {
				read, last = read+1, m.Started
			}
		}
	}
	for _, r := range b.taken() {
		if h := r.Snapshot.Header; h.Method == neighbors && h.Target.GetDevice().InfrastructureDeviceId == id {
			sent++
		}
	}
	return read, sent
}

func (b caches) want(what, id string, during time.Duration, read, sent int) {
	b.t.Helper()
	if r, s := b.reads(id, during); r != read || s != sent {
		b.t.Errorf("%s: read %d times and sent %d, want %d and %d", what, r, s, read, sent)
	}
}

// host puts a host into the router's cache.
func host(b caches, id, ip, mac string) {
	view := recorded(b.t, "router")[""]
	view.Row(ipNetToMediaTable.entry.String(), "30."+ip, snmptest.Columns{1: snmptest.Int(30), 2: snmptest.MAC(mac), 3: snmptest.IP(ip), 4: snmptest.Int(3)})
	b.agents[id].SetViews(map[string]*snmptest.View{"": view})
}

func TestRoutersCacheEveryMinute(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := caches{bench: newBench(t, 0)}
		explicit := b.add("explicit", "router")
		explicit.Intervals = map[envelopev1.Method]time.Duration{neighbors: 10 * time.Minute}
		b.applyScanned([]Device{b.add("router", "router"), b.add("switch", "access-switch"), explicit}, "192.0.2.0/24")
		time.Sleep(10*time.Minute + 30*time.Second)
		b.want("the same for half an hour", "router", 30*time.Minute, 30, 6)
		b.want("a switch that has no such table", "switch", 30*time.Minute, 1, 1)
		b.want("one with an interval of its own", "explicit", 30*time.Minute, 3, 3)
		if every := b.every("router"); every != time.Minute {
			t.Errorf("it's said to be read every %v", every)
		}

		host(b, "router", "192.0.2.77", "00:00:5e:00:53:77")
		time.Sleep(61 * time.Second)
		if !slices.ContainsFunc(b.sentCaches("router"), func(r Result) bool {
			return slices.ContainsFunc(r.Snapshot.GetSnmpNeighbors().Entries, func(e *envelopev1.RouterNeighborRow) bool {
				return netip.AddrFrom4([4]byte(e.Ip)).String() == "192.0.2.77"
			})
		}) {
			t.Error("a new host wasn't sent within a minute")
		}

		// Nobody who's gone is waited for after a sweep.
		for b.sentCaches("router") == nil { // the last one was just now, so it isn't time for another
			time.Sleep(time.Second)
		}
		b.AfterSweep(Sweep{VLAN: 30, Prefix: netip.MustParsePrefix("192.0.2.0/24")})
		time.Sleep(61 * time.Second)
		if n := len(b.sentCaches("router")); n != 1 {
			t.Errorf("after a sweep, %d were sent within a minute", n)
		}
	})
}

func (b caches) every(id string) time.Duration {
	for _, m := range b.health(id).Methods {
		if m.Method == neighbors {
			return m.Every
		}
	}
	return 0
}

func (b caches) sentCaches(id string) (out []Result) {
	for _, r := range b.taken() {
		if h := r.Snapshot.Header; h.Method == neighbors && h.Target.GetDevice().InfrastructureDeviceId == id {
			out = append(out, r)
		}
	}
	return out
}

// Only a router for a network that somebody scans is read every minute.
func TestRouterForNothingThatsScanned(t *testing.T) {
	t.Parallel()
	for _, scanned := range [][]string{nil, {"203.0.113.0/24"}} {
		synctest.Test(t, func(t *testing.T) {
			b := caches{bench: newBench(t, 0)}
			b.applyScanned([]Device{b.add("router", "router")}, scanned...)
			time.Sleep(10*time.Minute + 30*time.Second)
			b.want("as before", "router", 30*time.Minute, 6, 6)
		})
	}
}

// A router that takes its time is left alone for an hour, and then gets another chance.
func TestSlowRoutersCache(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := caches{bench: newBench(t, 0)}
		b.applyScanned([]Device{b.add("router", "router")}, "192.0.2.0/24")
		time.Sleep(10*time.Minute + 30*time.Second)
		b.agents["router"].SetFaults(snmptest.Slow(700 * time.Millisecond))
		time.Sleep(2 * time.Minute)
		b.agents["router"].SetFaults()
		read, _ := b.reads("router", 40*time.Minute)
		if read > 9 {
			t.Errorf("read %d times in the 40 minutes after a slow reading", read)
		}
		time.Sleep(25 * time.Minute)
		b.want("an hour later", "router", 30*time.Minute, 30, 6)
	})
}

// A lost packet makes the next reading wait, and not all of them for an hour.
func TestRoutersCacheAfterALostPacket(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := caches{bench: newBench(t, 0)}
		d := b.add("router", "router")
		d.Timeout = 100 * time.Millisecond
		b.applyScanned([]Device{d}, "192.0.2.0/24")
		time.Sleep(10*time.Minute + 30*time.Second)
		lost := false
		b.agents["router"].SetFaults(func(_ snmptest.Request, r *snmptest.Reply) {
			r.Silent, lost = r.Silent || !lost, true
		})
		b.want("the ten minutes with the loss", "router", 10*time.Minute, 6, 2)
	})
}

// Routers forget hosts and learn them again all the time. Only somebody new is worth sending a reading for.
func TestRouterForgetsAndLearnsAgain(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := caches{bench: newBench(t, 0)}
		d := b.add("router", "router")
		host(b, "router", "192.0.2.77", "00:00:5e:00:53:77")
		b.applyScanned([]Device{d}, "192.0.2.0/24")
		time.Sleep(10*time.Minute + 30*time.Second)
		b.taken()
		view := recorded(t, "router")
		for range 5 {
			b.agents["router"].SetViews(view) // without it
			time.Sleep(time.Minute)
			host(b, "router", "192.0.2.77", "00:00:5e:00:53:77")
			time.Sleep(time.Minute)
		}
		if n := len(b.sentCaches("router")); n != 2 {
			t.Errorf("%d readings were sent in ten minutes, want 2", n)
		}
		host(b, "router", "192.0.2.77", "00:00:5e:00:53:78") // another one has its address
		time.Sleep(time.Minute)
		if n := len(b.sentCaches("router")); n != 1 {
			t.Errorf("%d readings were sent in the minute of a new one, want 1", n)
		}
		b.agents["router"].SetViews(view)
		time.Sleep(2 * time.Hour)
		b.taken()
		host(b, "router", "192.0.2.77", "00:00:5e:00:53:77")
		time.Sleep(time.Minute)
		if !slices.ContainsFunc(b.sentCaches("router"), func(r Result) bool {
			return slices.ContainsFunc(r.Snapshot.GetSnmpNeighbors().Entries, func(e *envelopev1.RouterNeighborRow) bool { return string(e.Ip) == "\xc0\x00\x02\x4d" })
		}) {
			t.Error("somebody who's back after two hours wasn't sent within a minute")
		}
	})
}

// Access points and switches can have addresses in several networks, and know their gateway in each. That doesn't make
// them routers. Nor does it if one of them happens to be what a network is reached by.
func TestAccessPointIsNoRouter(t *testing.T) {
	t.Parallel()
	const second = "198.51.100.0/30" // the recorded device's other network
	for name, tt := range map[string]struct {
		hosts     map[string]int // how many its cache has, by the interface and the network's first octets
		unreached bool
		quick     bool
	}{
		"an access point, in two networks":              {hosts: map[string]int{"30.192.0.2": 2, "2.198.51.100": 1}, unreached: true},
		"an access point that a network is reached by":  {hosts: map[string]int{"30.192.0.2": 2, "2.198.51.100": 1}},
		"a switch in a large network":                   {hosts: map[string]int{"30.192.0.2": 40}, unreached: true},
		"a router with one network and a way out of it": {hosts: map[string]int{"30.192.0.2": 40, "2.198.51.100": 1}, quick: true},
		"a router with two networks":                    {hosts: map[string]int{"30.192.0.2": 3, "31.203.0.113": 3}, unreached: true, quick: true},
		"a router whose networks are nearly empty":      {hosts: map[string]int{"30.192.0.2": 2, "31.203.0.113": 2}, unreached: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := caches{bench: newBench(t, 0), unreached: tt.unreached}
				d := b.add("device", "router")
				view := recorded(t, "router")[""].Delete("1.3.6.1.2.1.4.22").Delete("1.3.6.1.2.1.4.35") // it begins with an empty cache
				view.Row("1.3.6.1.2.1.4.20.1", "203.0.113.1", snmptest.Columns{1: snmptest.IP("203.0.113.1"), 2: snmptest.Int(31), 3: snmptest.IP("255.255.255.0")})
				for at, n := range tt.hosts {
					index, net, _ := strings.Cut(at, ".")
					for k := range n {
						ip := fmt.Sprintf("%s.%d", net, 100+k)
						if net == "198.51.100" {
							ip = "198.51.100.1"
						}
						view.Row(ipNetToMediaTable.entry.String(), index+"."+ip, snmptest.Columns{2: snmptest.MAC(fmt.Sprintf("00:00:5e:00:53:%02x", k)), 3: snmptest.IP(ip), 4: snmptest.Int(3)})
					}
				}
				b.agents["device"].SetViews(map[string]*snmptest.View{"": view})
				b.applyScanned([]Device{d}, "192.0.2.0/24", "203.0.113.0/24", second)
				time.Sleep(20 * time.Minute)
				if want := map[bool]time.Duration{true: time.Minute, false: 5 * time.Minute}[tt.quick]; b.every("device") != want {
					t.Errorf("it's read every %v, want %v", b.every("device"), want)
				}
			})
		})
	}
}

// A large router is read every five minutes, and so is one that's never very slow, but usually takes its time. People
// can see why.
func TestLargeAndSlowRouters(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		entries int
		delay   time.Duration
		every   time.Duration
		note    string
	}{
		"up to the limit": {entries: 1000, every: time.Minute},
		"above it":        {entries: 1001, every: 5 * time.Minute, note: "has 1001 entries"},
		"a slow one":      {entries: 20, delay: 550 * time.Millisecond, every: 5 * time.Minute, note: "usually takes"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := caches{bench: newBench(t, 0)}
				d := b.add("router", "router")
				view := recorded(t, "router")[""].Delete("1.3.6.1.2.1.4.22").Delete("1.3.6.1.2.1.4.35")
				for k := range tt.entries {
					ip := fmt.Sprintf("192.0.2.%d", 2+k)
					if k >= 250 {
						ip = fmt.Sprintf("10.0.%d.%d", k/250, k%250)
					}
					view.Row(ipNetToMediaTable.entry.String(), "30."+ip, snmptest.Columns{2: snmptest.MAC(fmt.Sprintf("00:00:5e:00:%02x:%02x", k>>8, k&255)), 3: snmptest.IP(ip), 4: snmptest.Int(3)})
				}
				b.agents["router"].SetViews(map[string]*snmptest.View{"": view})
				b.agents["router"].SetFaults(snmptest.Slow(tt.delay))
				b.applyScanned([]Device{d}, "192.0.2.0/24")
				time.Sleep(60 * time.Minute)
				for _, m := range b.health("router").Methods {
					if m.Method == neighbors && (m.Every != tt.every || !strings.Contains(m.Note, tt.note) || (m.Note == "") != (tt.note == "")) {
						t.Errorf("it's read every %v, took %v, and it says %q", m.Every, m.Finished.Sub(m.Started), m.Note)
					}
				}
			})
		})
	}
}
