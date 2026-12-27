package home

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/identity"
)

func ip(last int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(last)}) }

// mac is that of a device by its number, and those of strangers begin at 200.
func mac(n int) identity.MAC { return identity.MAC{0, 0, 0x5e, 0, 0x53, byte(n)} }

func at(last, n int) collect.Neighbor { return collect.Neighbor{IP: ip(last), MAC: mac(n)} }

// computer is an eye's computer with its cables, each with who's at the other end.
type computer struct {
	mu      sync.Mutex
	links   map[string]*collect.Attachment
	there   map[string][]collect.Neighbor
	cache   map[netip.Addr]identity.MAC
	ways    map[netip.Addr]collect.Way
	asked   []string
	alone   int // questions that only one hears
	sweeps  int
	backs   int
	answers bool                     // whether a sweep is reported at once
	during  func()                   // happens while it asks the next time
	slow    map[string]time.Duration // how long a question takes where nobody answers, by interface
	through map[string]int           // how often each interface was asked
	refuses string                   // an interface that the guard doesn't cover
}

func newComputer() *computer {
	c := &computer{links: map[string]*collect.Attachment{}, there: map[string][]collect.Neighbor{}, cache: map[netip.Addr]identity.MAC{}, ways: map[netip.Addr]collect.Way{}, answers: true}
	c.plug("eth0", 1, at(1, 1), at(11, 11), at(12, 12), at(13, 13), at(14, 14), at(90, 90))
	return c
}

func (c *computer) plug(name string, index int, who ...collect.Neighbor) {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.links[name]
	if l == nil {
		l = &collect.Attachment{Name: name, Index: index, Ready: true, Outside: true, Addrs: []netip.Prefix{netip.PrefixFrom(ip(250), 24)}, Routers: []netip.Addr{ip(1)}}
		c.links[name] = l
	}
	l.Changes += 2
	c.there[name] = who
	clear(c.cache)
}

func (c *computer) change(do func()) { c.mu.Lock(); defer c.mu.Unlock(); do() }

func (c *computer) host() Host {
	return Host{
		Allows: func(name string) error {
			c.mu.Lock()
			defer c.mu.Unlock()
			if name == c.refuses {
				return errors.New("the guard doesn't cover it")
			}
			return nil
		},
		Attachments: func() (out []collect.Attachment, _ error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			for _, l := range c.links {
				out = append(out, *l)
			}
			return out, nil
		},
		Carrier: func(index int) (uint32, bool, error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			for _, l := range c.links {
				if l.Index == index {
					return l.Changes, l.Ready, nil
				}
			}
			return 0, false, errors.New("no such interface")
		},
		Ask: func(_ context.Context, name string, about []collect.Neighbor, _ func([]collect.Neighbor) bool) (out []collect.Neighbor, _ error) {
			c.mu.Lock()
			during, slow := c.during, c.slow[name]
			if len(c.there[name]) > 0 {
				slow = 0
			}
			c.during = nil
			if c.through == nil {
				c.through = map[string]int{}
			}
			c.through[name]++
			c.mu.Unlock()
			time.Sleep(slow)
			if during != nil {
				during()
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			for _, q := range about {
				c.asked = append(c.asked, q.IP.String())
				if !q.MAC.IsZero() {
					c.alone++
				}
				for _, n := range c.there[name] {
					if n.IP == q.IP && (q.MAC.IsZero() || q.MAC == n.MAC) && !slices.Contains(out, n) {
						out = append(out, n)
					}
				}
			}
			return out, nil
		},
		SendsTo: func(_ int, a netip.Addr) (identity.MAC, bool, error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			m, ok := c.cache[a]
			return m, ok, nil
		},
		WayTo: func(a netip.Addr) (collect.Way, error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if w, ok := c.ways[a]; ok {
				return w, nil
			}
			if netip.PrefixFrom(ip(0), 24).Contains(a) {
				return collect.Way{Interface: "eth0", Index: 1, Direct: true, Host: true}, nil
			}
			return collect.Way{Interface: "eth0", Index: 1, Router: ip(1), Host: true}, nil
		},
	}
}

// own is the network that the eye's config describes.
func own() Known {
	return Known{ID: "n1", Interface: "eth0", Gateways: []collect.Neighbor{at(1, 1)}, Members: []collect.Neighbor{at(11, 11), at(12, 12), at(13, 13), at(14, 14), at(15, 15)}}
}

func nobody(netip.Addr) bool { return false }

var far = netip.MustParseAddr("198.51.100.9")

type bench struct {
	*Keeper
	t *testing.T
	c *computer
}

func newBench(t *testing.T, c *computer, file string, networks ...Known) *bench {
	t.Helper()
	b := &bench{t: t, c: c}
	b.Keeper = New(Options{
		Host: c.host(), File: file, Owner: "acme/east", Log: slog.New(slog.DiscardHandler), Back: func() { c.change(func() { c.backs++ }) },
		Sweep: func(name string) {
			began := time.Now()
			c.mu.Lock()
			c.sweeps++
			all, answers := slices.Clone(c.there[name]), c.answers
			c.mu.Unlock()
			if answers {
				b.Heard(name, began, all)
			}
		},
	})
	b.set(networks, nil)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); b.Watch(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return b
}

// set gives it another config.
func (b *bench) set(networks []Known, over []string) {
	b.Set(Settings{Networks: networks, Over: over, Devices: []string{"sw", "far", "always-there", "new"}, Interfaces: []string{"eth0"}, Excluded: nobody})
}

// may says whether a login for one device may leave.
func (b *bench) may(what, device string, to netip.Addr, want bool) {
	b.t.Helper()
	if err := b.May(b.t.Context(), device, to); (err == nil) != want {
		b.t.Errorf("%s: for %s, it says %v, want a login to go out: %v", what, device, err, want)
	}
}

// goes says whether a login may leave, for a switch in the network and one behind the router.
func (b *bench) goes(what string, want bool) {
	b.t.Helper()
	b.may(what, "sw", ip(20), want)
	b.may(what, "far", far, want)
}

func (b *bench) is(what string, want State) {
	b.t.Helper()
	if all := b.Checks(); len(all) != 1 || all[0].State != want {
		b.t.Errorf("%s: it says %+v, want the state %d", what, all, want)
	}
}

// Whoever answers decides, from the first message on.
func TestWhoAnswers(t *testing.T) {
	t.Parallel()
	strangers := []collect.Neighbor{at(1, 201), at(11, 211), at(12, 212), at(13, 213), at(20, 220)}
	for name, tt := range map[string]struct {
		change func(c *computer, n *Known)
		goes   bool
		state  State // after ten minutes
	}{
		"at home":                  {func(*computer, *Known) {}, true, Own},
		"only the gateway answers": {func(c *computer, _ *Known) { c.there["eth0"] = []collect.Neighbor{at(1, 1)} }, true, Own},
		"the gateway is new, and three are there": {func(c *computer, _ *Known) {
			c.there["eth0"] = []collect.Neighbor{at(1, 201), at(11, 11), at(12, 12), at(14, 14)}
		}, true, Own},
		"the gateway is new, and two are there": {func(c *computer, _ *Known) { c.there["eth0"] = []collect.Neighbor{at(1, 201), at(11, 11), at(12, 12)} }, false, Another},
		"another network":                       {func(c *computer, _ *Known) { c.there["eth0"] = strangers }, false, Another},
		"nobody answers":                        {func(c *computer, _ *Known) { c.there["eth0"] = nil }, false, NotKnown},
		"the cable is out":                      {func(c *computer, _ *Known) { c.links["eth0"].Ready = false }, false, NotKnown},
		"the interface is gone": {func(c *computer, _ *Known) {
			c.links = map[string]*collect.Attachment{"ens3": {Name: "ens3", Index: 1, Ready: true}}
		}, false, NotKnown},
		"a gateway that proves nothing, at home": {func(_ *computer, n *Known) { n.Gateways = nil }, true, Own},
		"a gateway that proves nothing, abroad":  {func(c *computer, n *Known) { n.Gateways, c.there["eth0"] = nil, append(strangers, at(1, 1)) }, false, Another},
		"no gateway and too few members":         {func(c *computer, n *Known) { n.Gateways, n.Members, c.there["eth0"] = nil, n.Members[:2], strangers }, true, -1},
		"nobody knows yet who's there":           {func(_ *computer, n *Known) { n.UnknownYet = true }, false, NotKnown},
		"a new router gave everybody another address": {func(c *computer, _ *Known) {
			c.there["eth0"] = []collect.Neighbor{at(1, 201), at(111, 11), at(112, 12), at(113, 13)}
		}, false, Own},
		"one member at three addresses": {func(c *computer, _ *Known) {
			c.there["eth0"] = []collect.Neighbor{at(1, 201), at(11, 11), at(12, 11), at(13, 11)}
		}, false, Another},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c, n := newComputer(), own()
				tt.change(c, &n)
				b := newBench(t, c, "", n)
				b.goes("at once", tt.goes)
				time.Sleep(10 * time.Minute)
				if b.goes("after ten minutes", tt.goes || tt.state == Own); tt.state >= 0 {
					b.is("after ten minutes", tt.state)
				} else if all := b.Checks(); len(all) != 0 {
					t.Errorf("it says something about it: %v", all)
				}
			})
		})
	}
}

// The eye is carried away, and comes home. Nobody does anything.
func TestAwayAndHome(t *testing.T) {
	t.Parallel()
	home := []collect.Neighbor{at(1, 1), at(11, 11), at(12, 12), at(13, 13), at(20, 20)}
	strangers := []collect.Neighbor{at(1, 201), at(11, 211), at(20, 220)}
	for name, silently := range map[string]bool{"the cable is moved": false, "behind a switch, so its link stays up": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c := newComputer()
				b := newBench(t, c, "", own())
				move := func(to []collect.Neighbor) {
					if silently {
						c.change(func() { c.there["eth0"] = to })
						time.Sleep(fresh)
					} else {
						c.plug("eth0", 1, to...)
					}
				}
				b.goes("at home", true)
				for range 2 {
					move(strangers)
					b.goes("right after it was moved", false)
					time.Sleep(30 * time.Second)
					b.is("after half a minute", NotKnown)
					time.Sleep(time.Minute)
					b.is("after a minute and a half", Another)
					time.Sleep(10 * time.Hour)
					b.goes("after ten hours", false)
					move(home)
					time.Sleep(strangeAgain + time.Second)
					b.is("home again", Own)
					b.goes("home again", true)
				}
				synctest.Wait()
				c.change(func() {
					if c.backs < 2 {
						t.Errorf("nobody was told %d times that it's back", 2-c.backs)
					}
				})
			})
		})
	}
}

// Asking doesn't disturb anybody. In ten seconds, it's three members and the gateway, if that proves something, each alone, and one
// question that everybody hears, for whoever the router is.
func TestHowMuchItAsks(t *testing.T) {
	t.Parallel()
	for name, alone := range map[string]int{"a gateway that proves it": 4, "only members do": 3} {
		t.Run(name, func(t *testing.T) { t.Parallel(); synctest.Test(t, func(t *testing.T) { howMuch(t, alone) }) })
	}
}

func howMuch(t *testing.T, alone int) {
	c, n := newComputer(), own()
	if alone == 3 {
		n.Gateways = nil
	}
	b := newBench(t, c, "", n)
	b.goes("at home", true)
	c.change(func() { c.asked, c.alone = nil, 0 })
	for range 600 {
		b.goes("at home", true)
		time.Sleep(100 * time.Millisecond)
	}
	c.change(func() {
		if n := len(c.asked); n < 5*(alone+1) || n > 7*(alone+1) || c.alone != n/(alone+1)*alone {
			t.Errorf("in a minute of reading, it has asked %d times, and %d of them only one", n, c.alone)
		}
		c.asked = nil
	})
	time.Sleep(time.Hour)
	c.change(func() {
		if n := len(c.asked); n > 61*(alone+1) {
			t.Errorf("in an hour without reading, it has asked %d times", n)
		}
	})
}

// A login never goes out through a VPN that has the default route now, for a device that was read through the eye's own network. One that was
// always read through there still is.
func TestAWayThatNobodyKnows(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newComputer()
		file := filepath.Join(t.TempDir(), "networks.json")
		b := newBench(t, c, file, own())
		b.goes("at home", true)
		vpn := collect.Way{Interface: "tun0", Index: 7, Host: true}
		c.change(func() {
			c.links["tun0"] = &collect.Attachment{Name: "tun0", Index: 7, Ready: true}
			c.ways[far] = vpn
		})
		if err := b.May(t.Context(), "far", far); err == nil {
			t.Error("a login goes through the VPN")
		}
		if err := b.May(t.Context(), "always-there", far); err != nil {
			t.Errorf("a device that was always read through the VPN isn't any more: %v", err)
		}
		again := newBench(t, c, file, own())
		if err := again.May(t.Context(), "far", far); err == nil {
			t.Error("after a restart, a login goes through the VPN")
		}
		c.plug("eth0", 1, at(1, 201))
		if err := b.May(t.Context(), "always-there", far); err == nil {
			t.Error("while the eye is in another network, a login goes through the VPN")
		}
	})
}

// The kernel remembers a gateway for a while. If that isn't who answers now, a message would go to somebody else.
func TestWhereTheKernelSends(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newComputer()
		b := newBench(t, c, "", own())
		c.change(func() { c.cache[ip(1)] = mac(201) })
		if err := b.May(t.Context(), "far", far); err == nil || !strings.Contains(err.Error(), mac(201).String()) {
			t.Errorf("a login goes to whoever had the gateway's address: %v", err)
		}
		if err := b.May(t.Context(), "sw", ip(20)); err != nil {
			t.Errorf("one in the network itself doesn't go out: %v", err)
		}
		c.change(func() { c.cache[ip(1)] = mac(1) })
		b.goes("once it knows the right one", true)
	})
}

// A config that says nothing about the networks doesn't open anything, and neither does a restart. Only one that says that they're over does.
func TestAMissingNetworkStillCounts(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newComputer()
		file := filepath.Join(t.TempDir(), "networks.json")
		b := newBench(t, c, file, own())
		b.goes("at home", true)
		c.plug("eth0", 1, at(1, 201), at(20, 220))
		b.set(nil, nil)
		b.goes("abroad, with a config that says nothing", false)
		b = newBench(t, c, file)
		b.goes("after a restart", false)
		renamed := own()
		renamed.Interface = "eth1"
		b.set([]Known{renamed}, nil)
		b.goes("with another name for the interface", false)
		b.set(nil, []string{"n1"})
		b.goes("once it's over", true)
		if other := New(Options{Host: c.host(), File: file, Owner: "acme/west", Log: slog.New(slog.DiscardHandler)}); len(other.kept.Networks) != 0 {
			t.Error("another eye takes over its networks")
		}
	})
}

// Before there's a config, nobody knows who mustn't be asked. So nobody is, and nothing goes out.
func TestNobodyIsAskedWhoMustNotBe(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newComputer()
		file := filepath.Join(t.TempDir(), "networks.json")
		quiet := slog.New(slog.DiscardHandler)
		New(Options{Host: c.host(), File: file, Owner: "acme/east", Log: quiet}).Set(Settings{Networks: []Known{own()}, Excluded: nobody})
		k := New(Options{Host: c.host(), File: file, Owner: "acme/east", Log: quiet})
		if err := k.May(t.Context(), "sw", ip(20)); err == nil || len(c.asked) > 0 {
			t.Errorf("before there's a config, it says %v, and has asked %v", err, c.asked)
		}
		k.Set(Settings{Networks: []Known{own()}, Devices: []string{"sw"}, Excluded: func(a netip.Addr) bool { return a == ip(1) || a == ip(12) }})
		if err := k.May(t.Context(), "sw", ip(20)); err != nil {
			t.Errorf("with two that mustn't be asked, it says %v", err)
		}
		if len(c.asked) == 0 || slices.Contains(c.asked, fmt.Sprint(ip(1))) || slices.Contains(c.asked, fmt.Sprint(ip(12))) {
			t.Errorf("it has asked %v", c.asked)
		}
	})
}

// If others are in one of two networks, nothing goes out there. The other one goes on, because it proves that the eye is at home there.
func TestTwoNetworks(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newComputer()
		c.plug("eth1", 2, at(1, 101))
		c.change(func() { c.ways[far] = collect.Way{Interface: "eth1", Index: 2, Direct: true, Host: true} })
		second := Known{ID: "n2", Interface: "eth1", Gateways: []collect.Neighbor{at(1, 101)}}
		b := newBench(t, c, "", own(), second)
		b.goes("in both", true)
		c.plug("eth1", 2)
		if err := b.May(t.Context(), "sw", ip(20)); err != nil {
			t.Errorf("while the other one is silent: %v", err)
		}
		if err := b.May(t.Context(), "far", far); err == nil {
			t.Error("a login goes out where nobody answers")
		}
		c.plug("eth1", 2, at(1, 201))
		b.may("while the other one is strange", "sw", ip(20), true)
		b.may("where the strangers are", "far", far, false)
	})
}

// A config whose network has nothing in it any more that could tell it from others doesn't open anything either.
func TestAnEmptiedNetworkStillCounts(t *testing.T) {
	t.Parallel()
	virtual := collect.Neighbor{IP: ip(1), MAC: identity.MAC{0, 0, 0x5e, 0, 1, 1}}
	docker := collect.Neighbor{IP: ip(1), MAC: identity.MAC{2, 0x42, 0xac, 0x11, 0, 1}}
	for name, n := range map[string]Known{
		"empty":                     {ID: "n1", Interface: "eth0"},
		"two members":               {ID: "n1", Interface: "eth0", Members: own().Members[:2]},
		"a virtual router":          {ID: "n1", Interface: "eth0", Gateways: []collect.Neighbor{virtual}},
		"containers' own addresses": {ID: "n1", Interface: "eth0", Gateways: []collect.Neighbor{docker}, Members: []collect.Neighbor{docker, virtual, at(11, 11)}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c := newComputer()
				b := newBench(t, c, filepath.Join(t.TempDir(), "networks.json"), own())
				b.goes("at home", true)
				b.set([]Known{n}, nil)
				b.goes("still at home", true)
				c.plug("eth0", 1, virtual, docker, at(20, 220))
				b.goes("abroad", false)
			})
		})
	}
}

// A computer has another interface that nothing is known of, and its cable is out. That's when it was carried away, so nothing new goes out
// there. What was read there at home still is, until strangers are seen.
func TestAnotherInterfaceWhileTheCableIsOut(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newComputer()
		b := newBench(t, c, "", own())
		c.change(func() {
			c.links["wlan0"] = &collect.Attachment{Name: "wlan0", Index: 7, Ready: true}
			c.ways[far] = collect.Way{Interface: "wlan0", Index: 7, Host: true}
		})
		b.may("at home", "always-there", far, true)
		c.change(func() { c.links["eth0"].Ready = false; c.links["eth0"].Changes++ })
		b.may("without the cable", "new", far, false)
		b.may("without the cable", "", far, false)
		b.may("without the cable", "always-there", far, true)
		c.plug("eth0", 1, at(1, 201))
		c.change(func() { c.links["eth0"].Ready = true })
		b.may("among strangers", "always-there", far, false)
		c.change(func() { c.there["eth0"] = nil })
		time.Sleep(time.Minute)
		b.may("while the strangers are silent", "always-there", far, false)
	})
}

// A device is read through a VPN. While that's down, it's read another way, and then through the VPN again.
func TestAVPNThatWasDown(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newComputer()
		b := newBench(t, c, "", own())
		vpn := collect.Way{Interface: "tun0", Index: 7, Host: true}
		c.change(func() { c.links["tun0"] = &collect.Attachment{Name: "tun0", Index: 7, Ready: true}; c.ways[far] = vpn })
		b.may("through the VPN", "far", far, true)
		c.change(func() { delete(c.ways, far) })
		b.may("while it's down", "far", far, true)
		c.change(func() { c.ways[far] = vpn })
		b.may("once it's up again", "far", far, true)
	})
}

// A network has a second router, for a part of the others. It's no default route, so it's only known once something goes there.
func TestASecondRouter(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newComputer()
		b := newBench(t, c, "", own())
		c.change(func() {
			c.there["eth0"] = append(c.there["eth0"], at(2, 2))
			c.ways[far] = collect.Way{Interface: "eth0", Index: 1, Router: ip(2), Host: true}
			c.cache[ip(2)] = mac(2)
		})
		for range 100 {
			b.goes("with a second router", true)
			time.Sleep(time.Second)
		}
		c.change(func() { c.cache[ip(2)] = mac(202) })
		time.Sleep(time.Second)
		b.may("if somebody else has its address", "far", far, false)
		b.may("if somebody else has its address", "sw", ip(20), true)
	})
}

// Strangers don't learn who's at the eye's home: a question to one alone has the MAC address in it, and is only asked there.
func TestStrangersLearnNothing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newComputer()
		c.plug("eth0", 1, at(1, 201), at(20, 220))
		b := newBench(t, c, "", own())
		b.goes("abroad", false)
		time.Sleep(time.Hour)
		c.change(func() {
			if c.alone > 0 || len(c.asked) == 0 {
				t.Errorf("of %d questions, %d had a MAC address in them", len(c.asked), c.alone)
			}
		})
	})
}

// At home, small hitches don't cost anybody a reading.
func TestHitchesAtHome(t *testing.T) {
	t.Parallel()
	t.Run("a config comes while it asks", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			c := newComputer()
			b := newBench(t, c, "", own())
			b.goes("at home", true)
			more := own()
			more.Members = append(more.Members, at(16, 16))
			time.Sleep(fresh)
			c.change(func() { c.during = func() { b.set([]Known{more}, nil) } })
			b.goes("with a new config", true)
		})
	})
	t.Run("the gateway is silent for a while", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			c := newComputer()
			b := newBench(t, c, "", own())
			b.goes("at home", true)
			all := slices.Clone(c.there["eth0"])
			c.change(func() { c.there["eth0"] = all[1:]; c.cache[ip(1)] = mac(1) })
			time.Sleep(fresh)
			b.may("while the gateway is silent", "sw", ip(20), true)
			b.may("while the gateway is silent", "far", far, false)
			c.change(func() { c.backs, c.there["eth0"] = 0, all })
			time.Sleep(silentAgain + 2*time.Second)
			c.change(func() {
				if c.backs == 0 {
					t.Error("nobody was told that it answers again")
				}
			})
			b.goes("once it answers", true)
		})
	})
	t.Run("the gateway mustn't be asked", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			c := newComputer()
			c.cache[ip(1)] = mac(1)
			k := New(Options{Host: c.host(), Owner: "acme/east", Log: slog.New(slog.DiscardHandler)})
			k.Set(Settings{Networks: []Known{own()}, Devices: []string{"far"}, Excluded: func(a netip.Addr) bool { return a == ip(1) }})
			for range 30 {
				if err := k.May(t.Context(), "far", far); err != nil {
					t.Fatalf("behind it: %v", err)
				}
				time.Sleep(time.Second)
			}
		})
	})
}

// The eye's own virtual router isn't in its config, because it proves nothing. That doesn't make it a stranger. And while nobody knows yet
// who's in a network, that closes no other one.
func TestNoStrangers(t *testing.T) {
	t.Parallel()
	virtual := collect.Neighbor{IP: ip(1), MAC: identity.MAC{0, 0, 0x5e, 0, 1, 1}}
	for name, n := range map[string]Known{
		"only a virtual router answers": {ID: "n2", Interface: "eth1", Gateways: []collect.Neighbor{at(5, 5)}},
		"nobody knows yet who's there":  {ID: "n2", Interface: "eth1", UnknownYet: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c := newComputer()
				who := []collect.Neighbor{virtual}
				if n.UnknownYet {
					who = append(who, at(20, 220))
				}
				c.plug("eth1", 2, who...)
				c.change(func() { c.ways[far] = collect.Way{Interface: "eth1", Index: 2, Direct: true, Host: true} })
				b := newBench(t, c, "", own(), n)
				for range 3 {
					b.may("in the network that's known", "sw", ip(20), true)
					b.may("in the other one", "far", far, false)
					time.Sleep(10 * time.Minute)
				}
				if all := b.Checks(); all[1].State != NotKnown {
					t.Errorf("it says %+v", all[1])
				}
			})
		})
	}
	t.Run("the old one is there again", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			b := newBench(t, newComputer(), "", own(), Known{ID: "n2", Interface: "eth0", UnknownYet: true})
			b.goes("at home", true)
		})
	})
}

// While nobody answers, it asks everybody once a minute, and not each time.
func TestHowOftenEverybodyIsAsked(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newComputer()
		c.plug("eth0", 1)
		newBench(t, c, "", own())
		time.Sleep(time.Hour)
		c.change(func() {
			last, all := 0, 0 // the fifth member is only asked with everybody
			for _, a := range c.asked {
				if a == ip(15).String() {
					last++
				}
				all++
			}
			if last < 50 || last > 65 || all > 360*5+65*6 {
				t.Errorf("in an hour, it has asked everybody %d times, and %d questions in all", last, all)
			}
		})
	})
}

// The host gives the eye's interface another name, or somebody moves the cable. The network is found where it is now, and all goes on.
func TestAnInterfaceWithAnotherName(t *testing.T) {
	t.Parallel()
	home := func(c *computer) []collect.Neighbor { return slices.Clone(c.there["eth0"]) }
	for name, tt := range map[string]struct {
		change func(c *computer)
		is     string
	}{
		"it has another name": {func(c *computer) {
			all := home(c)
			delete(c.links, "eth0")
			delete(c.there, "eth0")
			c.links["ens3"] = &collect.Attachment{Name: "ens3", Index: 3, Ready: true, Outside: true, Addrs: []netip.Prefix{netip.PrefixFrom(ip(250), 24)}, Routers: []netip.Addr{ip(1)}}
			c.there["ens3"] = all
		}, "ens3"},
		"the cable is in another one": {func(c *computer) {
			all := home(c)
			c.links["eth0"].Ready = false
			c.links["eth0"].Changes++
			c.links["eth5"] = &collect.Attachment{Name: "eth5", Index: 5, Ready: true, Outside: true, Addrs: []netip.Prefix{netip.PrefixFrom(ip(250), 24)}, Routers: []netip.Addr{ip(1)}}
			c.there["eth5"] = all
		}, "eth5"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c := newComputer()
				file := filepath.Join(t.TempDir(), "networks.json")
				b := newBench(t, c, file, own())
				b.goes("at home", true)
				c.change(func() {
					tt.change(c)
					l := c.links[tt.is]
					c.ways[ip(20)] = collect.Way{Interface: l.Name, Index: l.Index, Direct: true, Host: true}
					c.ways[far] = collect.Way{Interface: l.Name, Index: l.Index, Router: ip(1), Host: true}
					c.backs = 0
				})
				b.goes("at once", false)
				time.Sleep(fullAgain + 3*time.Second)
				b.goes("a minute later", true)
				if all := b.Checks(); all[0].Interface != tt.is || all[0].State != Own {
					t.Errorf("it says %+v", all)
				}
				if c.change(func() {}); c.backs == 0 {
					t.Error("nobody was told that it goes on")
				}
				again := newBench(t, c, file, own()) // the config still has the old name
				again.goes("after a restart", true)
			})
		})
	}
}

// Two interfaces swap their names, as they can when a computer starts. Both look strange, and each is found on the other one.
func TestTwoThatSwapTheirNames(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newComputer()
		others := []collect.Neighbor{at(1, 101), at(30, 130)}
		c.plug("eth1", 2, others...)
		b := newBench(t, c, "", own(), Known{ID: "n2", Interface: "eth1", Gateways: []collect.Neighbor{at(1, 101)}})
		b.goes("at first", true)
		c.mu.Lock()
		all := c.there["eth0"]
		c.mu.Unlock()
		c.plug("eth0", 1, others...)
		c.plug("eth1", 2, all...)
		c.change(func() { c.ways[ip(20)] = collect.Way{Interface: "eth1", Index: 2, Direct: true, Host: true} })
		b.may("right after", "sw", ip(20), false)
		time.Sleep(fullAgain + 3*time.Second)
		b.may("once both are found", "sw", ip(20), true)
	})
}

// The disk is started in another computer, among strangers. Its interface has another name there, and nothing goes out, through whichever one.
func TestTheDiskInAnotherComputer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newComputer()
		file := filepath.Join(t.TempDir(), "networks.json")
		b := newBench(t, c, file, own())
		c.change(func() {
			c.links["eth1"] = &collect.Attachment{Name: "eth1", Index: 2, Ready: true, Outside: true}
			c.ways[far] = collect.Way{Interface: "eth1", Index: 2, Host: true}
		})
		b.may("at home, through one that nothing is known of", "always-there", far, true)
		c.change(func() {
			delete(c.links, "eth0")
			c.links["eth1"].Addrs = []netip.Prefix{netip.PrefixFrom(ip(250), 24)}
			c.there = map[string][]collect.Neighbor{"eth1": {at(1, 201), at(20, 220)}}
		})
		other := newBench(t, c, file, own())
		for range 5 {
			other.may("among strangers", "always-there", far, false)
			other.may("among strangers", "sw", far, false)
			time.Sleep(10 * time.Minute)
		}
	})
}

// A gateway that was replaced long ago is still in the config. Once it's clear where the eye is, nobody waits for it.
func TestAnOldGatewayIsNotAsked(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c, n := newComputer(), own()
		n.Gateways = append(n.Gateways, at(3, 3))
		b := newBench(t, c, "", n)
		b.goes("at home", true)
		c.change(func() { c.asked = nil })
		for range 60 {
			b.goes("at home", true)
			time.Sleep(time.Second)
		}
		c.change(func() {
			if slices.Contains(c.asked, ip(3).String()) || len(c.asked) == 0 {
				t.Errorf("it has asked %v", c.asked)
			}
		})
	})
}

// A laptop is carried away without its cable, and its Wi-Fi joins somebody else's network. What was read over Wi-Fi at home is sent nothing there.
func TestAnotherInterfaceInSomebodyElsesWiFi(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newComputer()
		file := filepath.Join(t.TempDir(), "networks.json")
		b := newBench(t, c, file, own())
		wifi := func(address, router string) {
			c.change(func() {
				l := c.links["wlan0"]
				l.Changes += 2
				l.Addrs = []netip.Prefix{netip.MustParsePrefix(address)}
				l.Routers = []netip.Addr{netip.MustParseAddr(router)}
			})
		}
		c.change(func() {
			c.links["wlan0"] = &collect.Attachment{Name: "wlan0", Index: 7, Ready: true}
			c.ways[far] = collect.Way{Interface: "wlan0", Index: 7, Host: true}
		})
		wifi("203.0.113.20/24", "203.0.113.1")
		b.may("at home", "always-there", far, true)
		c.change(func() { c.links["eth0"].Ready = false; c.links["eth0"].Changes++ })
		b.may("at home without the cable", "always-there", far, true)
		wifi("203.0.113.77/24", "203.0.113.1")
		b.may("with another address", "always-there", far, false)
		wifi("203.0.113.20/24", "203.0.113.254")
		b.may("with another router", "always-there", far, false)
		newBench(t, c, file, own()).may("after a restart there", "always-there", far, false)
		wifi("203.0.113.20/24", "203.0.113.1")
		b.may("back in the Wi-Fi at home", "always-there", far, true)

		wifi("203.0.113.30/24", "203.0.113.1")
		c.change(func() { c.links["eth0"].Ready = true; c.links["eth0"].Changes++ })
		time.Sleep(time.Minute)
		b.may("with the cable, and a new address", "always-there", far, true)
		c.change(func() { c.links["eth0"].Ready = false; c.links["eth0"].Changes++ })
		b.may("the new address without the cable", "always-there", far, true)
	})
}

// A server has 80 bridges for containers and virtual machines, and 20 VLANs. While one network is looked for, whoever reads through another
// one doesn't wait, and only a few interfaces are asked at once.
func TestTheSearchKeepsNobodyWaiting(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newComputer()
		c.plug("eth1", 2, at(1, 101))
		b := newBench(t, c, "", own(), Known{ID: "n2", Interface: "eth1", Gateways: []collect.Neighbor{at(1, 101)}})
		b.goes("at first", true)
		c.change(func() {
			c.slow = map[string]time.Duration{}
			for i := range 100 {
				name, outside := fmt.Sprintf("br-%d", i), false
				if i >= 80 {
					name, outside = fmt.Sprintf("vlan%d", i), true
				}
				c.links[name] = &collect.Attachment{Name: name, Index: 100 + i, Ready: true, Outside: outside, Addrs: []netip.Prefix{netip.PrefixFrom(ip(250), 24)}}
				c.slow[name] = 1200 * time.Millisecond
			}
			c.refuses = "vlan85"
			c.there["vlan99"] = c.there["eth0"]
			delete(c.links, "eth0")
			delete(c.there, "eth0")
			c.ways[far] = collect.Way{Interface: "eth1", Index: 2, Router: ip(1), Host: true}
			c.ways[ip(20)] = collect.Way{Interface: "vlan99", Index: 199, Direct: true, Host: true}
			c.through = nil
		})
		asked := func() (n int) {
			c.change(func() {
				for name, times := range c.through {
					if name != "eth0" && name != "eth1" {
						n += times
					}
				}
			})
			return n
		}
		var longest time.Duration
		wait := func(d time.Duration) {
			for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
				began := time.Now()
				b.may("through the other network", "far", far, true)
				longest = max(longest, time.Since(began))
			}
		}
		wait(30 * time.Second)
		if n := asked(); n != searched {
			t.Errorf("it asked through %d interfaces the first time, want %d", n, searched)
		}
		wait(3 * time.Minute)
		if longest > 100*time.Millisecond {
			t.Errorf("a reader has waited for %v", longest)
		}
		b.may("where it is now", "sw", ip(20), true)
		c.change(func() {
			for name := range c.through {
				if strings.HasPrefix(name, "br-") || name == c.refuses {
					t.Errorf("it asked through %s", name)
				}
			}
		})
	})
}

// The eye knows two networks, and one of them is silent. Whoever reads through the other one doesn't wait for the answers that don't come.
func TestASilentNetworkKeepsNobodyWaiting(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := newComputer()
		c.plug("eth1", 2, at(1, 101))
		b := newBench(t, c, "", own(), Known{ID: "n2", Interface: "eth1", Gateways: []collect.Neighbor{at(1, 101)}})
		vpn := netip.MustParseAddr("198.51.100.77")
		c.change(func() {
			c.ways[far] = collect.Way{Interface: "eth1", Index: 2, Router: ip(1), Host: true}
			c.links["tun0"] = &collect.Attachment{Name: "tun0", Index: 7, Ready: true}
			c.ways[vpn] = collect.Way{Interface: "tun0", Index: 7, Host: true}
		})
		b.may("at first", "always-there", vpn, true)
		b.may("at first", "sw", ip(20), true)
		b.may("at first", "far", far, true)
		c.change(func() {
			c.there["eth0"] = nil
			c.slow = map[string]time.Duration{"eth0": 1200 * time.Millisecond}
			c.through = nil
		})
		// waits reads again and again for three minutes, and returns each time that it took longer than it may.
		waits := func(what, device string, to netip.Addr) (long []time.Duration) {
			for end := time.Now().Add(3 * time.Minute); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
				began := time.Now()
				b.may(what, device, to, true)
				if took := time.Since(began); took > 100*time.Millisecond {
					long = append(long, took)
				}
			}
			return long
		}
		var other, through []time.Duration
		var readers sync.WaitGroup
		readers.Go(func() { other = waits("through the other network", "far", far) })
		readers.Go(func() { through = waits("through a VPN", "always-there", vpn) })
		readers.Wait()
		if len(other) > 0 {
			t.Errorf("whoever reads through the other network has waited for %v", other)
		}
		// Nothing is known of the VPN, so the eye has to find out once that nobody answers at home, and that no strangers do.
		if len(through) > 1 {
			t.Errorf("whoever reads through the VPN has waited for %v, want once at most", through)
		}
		c.change(func() {
			if c.through["eth0"] < 5 {
				t.Errorf("it asked through the silent one only %d times", c.through["eth0"])
			}
		})
		b.may("through the silent one", "sw", ip(20), false)
	})
}
