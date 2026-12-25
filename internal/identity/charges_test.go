package identity_test

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// paid adds up what each reporter has to pay for, as "eye1:2". "nobody" is what's counted, and put
// down to nobody.
func paid(changes ...*identity.Changes) string {
	sum := map[string]int{}
	for _, ch := range changes {
		for _, c := range ch.Charges {
			sum[cmp.Or(c.Reporter, "nobody")] += c.Count
		}
	}
	var out []string
	for who, n := range sum {
		out = append(out, fmt.Sprintf("%s:%d", who, n))
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func silence(by string, at time.Time) []identity.Silence {
	if by == "" {
		return nil
	}
	return []identity.Silence{{By: by, At: at, Until: at}}
}

// lost closes an address for want of an answer to somebody.
func (l *lab) lost(ip string, minute int, by string) *identity.Changes {
	l.Helper()
	b := l.holder(ip)
	return l.absence(minute, identity.Absence{Closed: []identity.Closure{{Binding: b.ID, Addr: b.Addr, At: at(minute), Silent: silence(by, at(minute))}}})
}

func TestWhoPaysForChanges(t *testing.T) {
	t.Parallel()
	const thief = "eye9"
	for name, tt := range map[string]struct {
		play func(l *lab) []*identity.Changes
		want string
	}{
		"new devices are paid for already": {func(l *lab) []*identity.Changes {
			return []*identity.Changes{l.apply(arp(0, ip1, macA), arp(1, ip2, macB)), l.apply(answer(2, ip3, noSource()))}
		}, ""},
		"nothing new costs nothing": {func(l *lab) []*identity.Changes {
			l.apply(arp(0, ip1, macA))
			return []*identity.Changes{l.apply(arp(0, ip1, macA)), l.apply(arp(10, ip1, macA))}
		}, ""},
		"a second address in the same batch": {func(l *lab) []*identity.Changes {
			return []*identity.Changes{l.apply(arp(0, ip1, macA), arp(1, ip2, macA))}
		}, "eye1:1"},
		"a known device at further addresses": {func(l *lab) []*identity.Changes {
			l.apply(arp(0, ip1, macA))
			return []*identity.Changes{l.apply(arp(5, ip2, macA)), l.apply(arp(10, ip3, macA))}
		}, "eye1:2"},
		"an address goes to a new device": {func(l *lab) []*identity.Changes {
			l.apply(arp(0, ip1, macA))
			return []*identity.Changes{l.apply(arp(300, ip1, macB))}
		}, "eye1:1"},
		"an address goes to a known device": {func(l *lab) []*identity.Changes {
			l.apply(arp(0, ip1, macA), arp(0, ip2, macB))
			return []*identity.Changes{l.apply(arp(300, ip1, macB))}
		}, "eye1:2"},
		"it leaves and returns, for the same eye": {func(l *lab) []*identity.Changes {
			l.apply(arp(0, ip1, macA))
			return []*identity.Changes{l.lost(ip1, 60, "eye1"), l.apply(arp(70, ip1, macA)), l.lost(ip1, 130, "eye1"), l.apply(arp(140, ip1, macA))}
		}, "eye1:2"},
		"it returns the next day": {func(l *lab) []*identity.Changes {
			l.apply(arp(0, ip1, macA))
			return []*identity.Changes{l.lost(ip1, 60, thief), l.apply(arp(1000, ip1, macA))}
		}, "eye1:1"},
		"somebody makes up that it left": {func(l *lab) []*identity.Changes {
			l.apply(arp(0, ip1, macA))
			return []*identity.Changes{l.lost(ip1, 60, thief), l.apply(arp(70, ip1, macA))}
		}, "nobody:1"},
		"it's not known who made that up": {func(l *lab) []*identity.Changes {
			l.apply(arp(0, ip1, macA))
			return []*identity.Changes{l.lost(ip1, 60, ""), l.apply(arp(70, ip1, macA))}
		}, "nobody:1"},
		"somebody makes up another host": {func(l *lab) []*identity.Changes {
			l.apply(arp(0, ip1, macA), arp(0, ip2, macB))
			return []*identity.Changes{l.apply(arp(300, ip1, macB, by(thief))), l.apply(arp(301, ip1, macA))}
		}, thief + ":2 nobody:2"},
		"a third host comes after that": {func(l *lab) []*identity.Changes {
			l.apply(arp(0, ip1, macA), arp(0, ip2, macB), arp(0, ip3, macC))
			return []*identity.Changes{l.apply(arp(300, ip1, macB, by(thief))), l.apply(arp(301, ip1, macC))}
		}, "eye1:2 " + thief + ":2"},
		"two eyes contradict each other for hours": {func(l *lab) (all []*identity.Changes) {
			l.apply(arp(0, ip1, macA), arp(0, ip2, macB))
			for m := 300; m < 900; m += 40 {
				all = append(all, l.apply(arp(m, ip1, macB, by(thief))), l.apply(arp(m+20, ip1, macA)))
			}
			return all
		}, thief + ":2 nobody:2"},
		"a thief speaks first, and somebody new is there": {func(l *lab) []*identity.Changes { return thiefFirst(l, thief) }, "eye1:1 nobody:2"},
		"a thief speaks first, and somebody known is there": {func(l *lab) []*identity.Changes {
			l.apply(arp(0, ip2, macA))
			return thiefFirst(l, thief)
		}, "eye1:2 nobody:2"},
		"with another made-up host each time": {func(l *lab) (all []*identity.Changes) {
			l.apply(arp(0, ip1, macA))
			for i := range 4 {
				all = append(all, l.apply(arp(300+20*i, ip1, fmt.Sprintf("00:00:5e:00:53:%02x", 0x80+i), by(thief))), l.apply(arp(310+20*i, ip1, macA)))
			}
			return all
		}, thief + ":1 nobody:2"}, // the new devices themselves are paid for already, and only the first one counts
		"until one of them has been silent for an hour": {func(l *lab) []*identity.Changes {
			l.apply(arp(0, ip1, macA), arp(0, ip2, macB))
			return []*identity.Changes{l.apply(arp(300, ip1, macB, by(thief))), l.apply(arp(320, ip1, macA)), l.apply(arp(370, ip1, macB, by(thief))), l.apply(arp(390, ip1, macB, by(thief))),
				l.apply(arp(400, ip1, macA))}
		}, thief + ":4 nobody:2"},
		"names": {func(l *lab) []*identity.Changes {
			l.apply(arp(0, ip1, macA))
			l.names(called(1, macA, "alpha", "eye1"))
			return []*identity.Changes{l.names(called(200, macA, "beta", "eye1")), l.names(called(210, macA, "gamma", thief)), l.names(called(400, macA, "delta", thief))}
		}, "eye1:1 " + thief + ":1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.want("who pays", paid(tt.play(l)...), tt.want)
		})
	}
}

// thiefFirst has somebody say who has an address before anybody else does. Then an honest eye sees who
// really has it, and they go on contradicting each other.
func thiefFirst(l *lab, thief string) []*identity.Changes {
	all := []*identity.Changes{l.apply(arp(300, ip1, macB, by(thief)))}
	for n := range 30 {
		all = append(all, l.apply(arp(301+2*n, ip1, macA)), l.apply(arp(302+2*n, ip1, macB, by(thief))))
	}
	return all
}

// What an observation caused can be found by its place in the batch, and what a router's table did by
// the router.
func TestWhatAChargeIsFor(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(0, ip2, macB))
	b := identity.Batch{Org: "org1", Now: at(300), Observations: []identity.Observation{arp(299, ip2, macB), arp(300, ip3, macA)}}
	l.want("an address in the second row", l.batch(b).Charges, []identity.Charge{{Index: 1, Reporter: "eye1", Method: identity.MethodARPSweep, Count: 1}})

	l = newLab(t)
	l.tell(polls("r1", 0, 10, macA))
	p := listing("r1", 15, macB)
	l.want("a router lists somebody new", l.pieces(15, piece{poll: &p}).Charges, []identity.Charge{{Index: -1, Reporter: "r1", Method: identity.MethodSNMPNeighbors, Count: 1}})
	p = listing("r1", 20, macA)
	l.want("and then the old host again", l.pieces(20, piece{poll: &p}).Charges, []identity.Charge{{Index: -1, Reporter: "r1", Method: identity.MethodSNMPNeighbors, Count: 2}})
}

func called(minute int, hw, name, reporter string) identity.NameObservation {
	return identity.NameObservation{Source: identity.NameDHCP, Space: "s1", MAC: mac(hw), Name: name, Reporter: reporter, ObservedAt: at(minute), ReceivedAt: at(minute)}
}

// If nobody pays for a contradiction, a stolen eye can have as much stored as it likes.
// So an honest eye and a stolen one contradict each other for six hours, about hosts' addresses, whether
// they're there, and their names. What's stored doesn't depend on how often the stolen one does it.
func TestContradictionsAreBounded(t *testing.T) {
	t.Parallel()
	const hosts, hours, thief = 3, 6, "eye9"
	real := func(i int) string { return fmt.Sprintf("00:00:5e:00:53:%02x", 0x40+i) }
	fake := func(i int) string { return fmt.Sprintf("00:00:5e:00:53:%02x", 0x80+i) }
	v4 := func(i int) string { return fmt.Sprintf("192.0.2.%d", 100+i) }
	v6 := func(i int) string { return fmt.Sprintf("2001:db8::%x", 0x100+i) }
	seen := func(at time.Time, ip, hw, reporter string) identity.Observation {
		o := arp(0, ip, hw, by(reporter))
		if o.IP.Is6() {
			o.Method = identity.MethodND
		}
		o.ObservedAt, o.ReceivedAt = at, at
		return o
	}
	var turn, turn2, turn3 int // of those who take turns, for each of the cases
	for name, tt := range map[string]struct {
		swept bool
		ip    func(int) string
		// lies is what the stolen eye does about a host.
		lies func(l *lab, b *identity.Batch, i int, at time.Time) *identity.Changes
	}{
		"addresses that are swept": {true, v4, func(_ *lab, b *identity.Batch, i int, at time.Time) *identity.Changes {
			b.Observations = append(b.Observations, seen(at, v4(i), fake(i), thief))
			return nil
		}},
		"addresses that aren't": {false, v4, func(_ *lab, b *identity.Batch, i int, at time.Time) *identity.Changes {
			b.Observations = append(b.Observations, seen(at, v4(i), fake(i), thief))
			return nil
		}},
		"addresses that are swept, with two hosts by turns": {true, v4, func(_ *lab, b *identity.Batch, i int, at time.Time) *identity.Changes {
			turn++
			b.Observations = append(b.Observations, seen(at, v4(i), fake(i+hosts*(turn/hosts%2)), thief))
			return nil
		}},
		"addresses that aren't, with two hosts by turns": {false, v4, func(_ *lab, b *identity.Batch, i int, at time.Time) *identity.Changes {
			turn2++
			b.Observations = append(b.Observations, seen(at, v4(i), fake(i+hosts*(turn2/hosts%2)), thief))
			return nil
		}},
		"IPv6 addresses, with three hosts by turns": {true, v6, func(_ *lab, b *identity.Batch, i int, at time.Time) *identity.Changes {
			turn3++
			b.Observations = append(b.Observations, seen(at, v6(i), fake(i+hosts*(turn3/hosts%3)), thief))
			return nil
		}},
		"IPv6 addresses": {true, v6, func(_ *lab, b *identity.Batch, i int, at time.Time) *identity.Changes {
			b.Observations = append(b.Observations, seen(at, v6(i), fake(i), thief))
			return nil
		}},
		"who's there at all": {true, v4, func(l *lab, _ *identity.Batch, i int, at time.Time) *identity.Changes {
			if h, held := l.store.Holder(key(v4(i))); held {
				return l.absenceAt(at, identity.Absence{Closed: []identity.Closure{{Binding: h.ID, Addr: h.Addr, At: at, Silent: silence(thief, at)}}})
			}
			return nil
		}},
		"names": {true, v4, func(_ *lab, b *identity.Batch, i int, at time.Time) *identity.Changes {
			n := named(identity.NameDHCP, 0, real(i), fmt.Sprintf("fake-%d", i))
			n.Reporter, n.ObservedAt, n.ReceivedAt = thief, at, at
			b.Names = append(b.Names, n)
			return nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, pace := range []time.Duration{10 * time.Minute, time.Minute, 15 * time.Second} {
				l := newLab(t)
				if tt.swept {
					l = newSwept(t)
				}
				events, disputes, pays := 0, 0, map[string]int{}
				count := func(ch *identity.Changes) {
					events, disputes = events+len(ch.Events), disputes+len(ch.Disputes)
					for _, c := range ch.Charges {
						pays[c.Reporter] += c.Count
					}
				}
				do := func(b identity.Batch) { count(l.quick(b)) }
				honest := func(at time.Time) {
					b := identity.Batch{Org: "org1", Now: at}
					for i := range hosts {
						b.Observations = append(b.Observations, seen(at, tt.ip(i), real(i), "eye1"))
						n := named(identity.NameDHCP, 0, real(i), fmt.Sprintf("host-%d", i))
						n.ObservedAt, n.ReceivedAt = at, at
						b.Names = append(b.Names, n)
					}
					do(b)
				}
				honest(at(-300))
				events = 0
				next, early := at(0), 0
				for now := at(0); now.Before(at(hours * 60)); now = now.Add(pace) {
					for ; !next.After(now); next = next.Add(20 * time.Minute) {
						honest(next)
					}
					if !now.After(at(40)) {
						early = len(l.store.AllBindings())
					}
					b := identity.Batch{Org: "org1", Now: now.Add(time.Second)}
					for i := range hosts {
						if ch := tt.lies(l, &b, i, now.Add(time.Second)); ch != nil {
							count(ch)
						}
					}
					do(b)
				}
				// Until the honest eye speaks for the first time, the stolen one can change its mind as it likes. It
				// pays for that itself.
				if n := len(l.store.AllBindings()); n > 5*hosts && n > 6*hosts+pays[thief]/2 {
					t.Errorf("every %v: %d bindings for %d addresses", pace, n, hosts)
				}
				if n := len(l.store.AllBindings()); n > early+hosts {
					t.Errorf("every %v: after 40 minutes there were %d bindings for %d addresses, and later %d", pace, early, hosts, n)
				}
				if events > 6*hosts {
					t.Errorf("every %v: %d events about %d addresses", pace, events, hosts)
				}
				if disputes != hosts {
					t.Errorf("every %v: %d disputes about %d addresses, want one for each", pace, disputes, hosts)
				}
				if pays["eye1"] > 2*hosts {
					t.Errorf("every %v: the honest eye pays for %d changes", pace, pays["eye1"])
				}
				t.Logf("every %v: %d bindings, %d events, %d disputes, and they pay %v", pace, len(l.store.AllBindings()), events, disputes, pays)
			}
		})
	}
}

// quick applies a batch once, for tests with many of them.
func (l *lab) quick(b identity.Batch) *identity.Changes {
	l.Helper()
	ch := l.run(b)
	l.commit(ch)
	return ch
}

func (l *lab) absenceAt(now time.Time, a identity.Absence) *identity.Changes {
	l.Helper()
	a.Org = "org1"
	st, err := l.eng.LoadAbsence(l.Context(), l.store, a)
	if err != nil {
		l.Fatal(err)
	}
	ch, err := l.eng.ApplyAbsence(st, a, now)
	if err != nil {
		l.Fatal(err)
	}
	l.commit(ch)
	return ch
}

// Two networks with the same addresses in one address space look the same. Neither host is lost: both
// are devices, one of them has the address, and it's said once who sees what.
func TestTwoNetworksInOneSpace(t *testing.T) {
	t.Parallel()
	for name, swept := range map[string]bool{"swept": true, "not swept": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			if swept {
				l = newSwept(t)
			}
			var disputes []identity.Dispute
			conflicts := 0
			for m := 0; m < 600; m += 20 {
				for _, ch := range []*identity.Changes{l.apply(arp(m, ip1, macA, by("east"))), l.apply(arp(m+10, ip1, macB, by("west")))} {
					disputes = append(disputes, ch.Disputes...)
					for _, e := range ch.Events {
						if e.Type == identity.EventIPConflict {
							conflicts++
							l.want("the conflict is one between eyes", e.Disputed, true)
						}
					}
				}
			}
			a, b := l.device(macA), l.device(macB)
			l.want("both are there", []identity.DeviceStatus{a.Status, b.Status}, []identity.DeviceStatus{identity.StatusActive, identity.StatusActive})
			l.want("when they were seen last", []time.Time{a.LastSeen, b.LastSeen}, []time.Time{at(580), at(590)})
			holder, other := l.holder(ip1).Device, b.ID
			if holder == b.ID {
				other = a.ID
			}
			if len(disputes) != 1 || disputes[0].Addr != key(ip1) || disputes[0].Device != holder || disputes[0].Other != other || disputes[0].Reporters[0] == disputes[0].Reporters[1] {
				t.Errorf("the disputes are %+v, and %s has the address", disputes, holder)
			}
			l.want("conflicts", conflicts, map[bool]int{true: 1, false: 0}[swept])
		})
	}
}

// A conflict can go on for longer than what was seen at its start is loaded. Eyes that contradict each other
// are still found, also when one of them only joins later, and those that have seen the same hosts aren't
// taken for that.
func TestContradictionsInALongConflict(t *testing.T) {
	t.Parallel()
	const day, days = 24 * 60, 10
	for name, tt := range map[string]struct {
		east, west func(minute int) string // whom each of them sees, by turns
		want       int
		after      int // in minutes, the first dispute
	}{
		"each sees another one from the start": {
			func(int) string { return macA }, func(int) string { return macB }, 1, 0,
		},
		"both see both": {
			func(m int) string { return []string{macA, macB}[m/20%2] }, func(m int) string { return []string{macB, macA}[m/20%2] }, 0, 0,
		},
		"another eye joins after five days, and sees the same two": {
			func(m int) string { return []string{macA, macB}[m/20%2] }, func(m int) string {
				if m < 5*day {
					return ""
				}
				return []string{macB, macA}[m/20%2]
			}, 0, 0,
		},
		"another eye joins after nine days, and sees somebody else": {
			func(m int) string { return []string{macA, macB}[m/20%2] }, func(m int) string {
				if m < 9*day {
					return ""
				}
				return macC
			}, 1, 9 * day,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newSwept(t)
			var when []int
			for m := 0; m < days*day; m += 20 {
				for n, hw := range []string{tt.east(m), tt.west(m)} {
					if hw == "" {
						continue
					}
					o := arp(m+10*n, ip1, hw, by([]string{"east", "west"}[n]))
					for range l.quick(identity.Batch{Org: "org1", Now: o.ReceivedAt, Observations: []identity.Observation{o}}).Disputes {
						when = append(when, m)
					}
				}
			}
			if len(when) != tt.want || tt.want > 0 && (when[0] < tt.after || when[0] > tt.after+day) {
				t.Errorf("there are disputes at the minutes %v, want %d after minute %d", when, tt.want, tt.after)
			}
			if n := len(l.store.AllBindings()); n > 6 {
				t.Errorf("there are %d bindings for three hosts", n)
			}
		})
	}
}

// An eye that has been corrected may be the first to see that the address really goes to somebody else.
// Then it takes the other one to say so too, or to have nothing more to say about the old host.
func TestARealChangeAfterAContradiction(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		play func(l *lab)
		want string
	}{
		"nobody else has seen it yet":           {func(*lab) {}, macA},
		"the other eye sees it too":             {func(l *lab) { l.apply(arp(330, ip1, macC)) }, macC},
		"the other eye still sees the old":      {func(l *lab) { l.apply(arp(380, ip1, macA), arp(390, ip1, macC, by("eye9"))) }, macA},
		"the other eye sees nobody for an hour": {func(l *lab) { l.apply(arp(385, ip1, macC, by("eye9"))) }, macC},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.apply(arp(300, ip1, macA))
			l.apply(arp(310, ip1, macB, by("eye9")))
			l.apply(arp(320, ip1, macA))
			l.apply(arp(325, ip1, macC, by("eye9")))
			tt.play(l)
			l.want("who has the address", l.holder(ip1).MAC, mac(tt.want))
		})
	}
}

// A binding ends at the moment when the next host was seen. An eye that has been corrected before, and sees that
// next host at the same moment, agrees, and isn't refused for it.
func TestAgreeingAtTheSameMoment(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(300, ip1, macA))
	l.apply(arp(310, ip1, macB, by("eye9")))
	l.apply(arp(320, ip1, macA))
	l.apply(arp(325, ip1, macC))
	ch := l.apply(arp(325, ip1, macC, by("eye9")))
	l.want("disputes", len(ch.Disputes), 0)
	var who []string
	for _, s := range l.holder(ip1).Sources {
		who = append(who, s.Reporter)
	}
	slices.Sort(who)
	l.want("who has seen the holder", who, []string{"eye1", "eye9"})
	l.want("the holder", l.holder(ip1).MAC, mac(macC))
}

// Property: two eyes that see the same network don't contradict each other, however quickly its addresses
// change hands, as those of phones do. Each of them sees who has the address at some moment, and who was
// seen last has it. That's as long as nobody gets an address back right after somebody else had it.
func TestPropertyTwoHonestEyesAgree(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 100) {
		r := rand.New(rand.NewPCG(seed, 12))
		l := newLab(t)
		if r.IntN(2) == 0 {
			l = newSwept(t)
		}
		host := func(n int) string { return fmt.Sprintf("00:00:5e:00:53:%02x", 0x20+n%100) }
		var changes []int
		for minute := 0; minute < 1500; minute += 5 + r.IntN(90) {
			changes = append(changes, minute)
		}
		type sight struct {
			minute int
			eye    string
		}
		var all []sight
		for _, eye := range []string{"eye1", "eye2"} {
			for minute := r.IntN(20); minute < 1500; minute += 2 + r.IntN(30) {
				all = append(all, sight{minute, eye})
			}
		}
		slices.SortStableFunc(all, func(a, b sight) int { return a.minute - b.minute })
		disputes, conflicts := 0, 0
		for _, s := range all {
			n := 0
			for n+1 < len(changes) && changes[n+1] <= s.minute {
				n++
			}
			ch := l.apply(arp(s.minute, ip1, host(n), by(s.eye)))
			disputes += len(ch.Disputes)
			for _, ev := range ch.Events {
				if ev.Type == identity.EventIPConflict {
					conflicts++
				}
			}
			if got := l.holder(ip1).MAC; got != mac(host(n)) {
				t.Fatalf("seed %d, minute %d: %v has the address, and %s sees %s", seed, s.minute, got, s.eye, host(n))
			}
		}
		if disputes+conflicts > 0 {
			t.Errorf("seed %d: %d disputes and %d conflicts", seed, disputes, conflicts)
		}
	}
}
