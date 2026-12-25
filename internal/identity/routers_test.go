package identity_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// pollEvery is how often a test's routers are polled.
const pollEvery = 5 * time.Minute

// listing is what a poll of a router's cache has for the test address: a MAC, or nothing.
func listing(router string, minute int, hw string) identity.CachePoll {
	p := identity.CachePoll{
		Table: identity.Table{Router: router}, StartedAt: at(minute), ReceivedAt: at(minute), Interval: pollEvery,
		// Something is always in there, so a table is never empty.
		Entries: []identity.CacheEntry{{Space: "s1", Site: "site1", IP: netip.MustParseAddr(ip3), MAC: mac(phone)}},
	}
	if hw != "" {
		p.Entries = append(p.Entries, identity.CacheEntry{Space: "s1", Site: "site1", IP: netip.MustParseAddr(ip1), MAC: mac(hw)})
	}
	return p
}

// piece is one thing that a story's evidence has.
type piece struct {
	poll *identity.CachePoll
	obs  *identity.Observation
}

func (l *lab) pieces(now int, list ...piece) *identity.Changes {
	l.Helper()
	b := identity.Batch{Org: "org1", Now: at(now)}
	for _, p := range list {
		if p.poll != nil {
			b.CachePolls = append(b.CachePolls, *p.poll)
		} else {
			b.Observations = append(b.Observations, *p.obs)
		}
	}
	return l.batch(b)
}

// polls has a router list a MAC, or nothing, at every poll from one minute to another.
func polls(router string, from, to int, hw string) (out []piece) {
	for m := from; m <= to; m += 5 {
		p := listing(router, m, hw)
		out = append(out, piece{poll: &p})
	}
	return out
}

func seen(o identity.Observation) []piece { return []piece{{obs: &o}} }

func (p piece) at() time.Time {
	if p.poll != nil {
		return p.poll.StartedAt
	}
	return p.obs.ObservedAt
}

// tell gives a lab some evidence as it happens, one piece at a time.
func (l *lab) tell(list ...[]piece) {
	l.Helper()
	all := slices.Concat(list...)
	slices.SortStableFunc(all, func(a, b piece) int { return a.at().Compare(b.at()) })
	for _, p := range all {
		l.pieces(int(p.at().Sub(t0).Minutes()), p)
	}
}

// has describes who has the test address.
func (l *lab) has() string {
	b, held := l.store.Holder(key(ip1))
	switch {
	case !held:
		return "nobody"
	case b.MAC.IsZero():
		return "a provisional device"
	}
	return b.MAC.String()
}

// inAnyOrder checks that some evidence leads to the same holder in whatever order it comes. It
// tries the right order, and a few others that PANOPTES_SEED_ROUNDS can add to.
func inAnyOrder(t *testing.T, want string, list ...[]piece) {
	t.Helper()
	all := slices.Concat(list...)
	slices.SortStableFunc(all, func(a, b piece) int { return a.at().Compare(b.at()) })
	for n := range seeds(t, 64) {
		l := newLab(t)
		order := slices.Clone(all)
		if n > 0 {
			r := rand.New(rand.NewPCG(n, 1))
			r.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		}
		for i, p := range order {
			l.pieces(5000+i, p)
		}
		if got := l.has(); got != want {
			var said []string
			for _, p := range order {
				said = append(said, fmt.Sprint(int(p.at().Sub(t0).Minutes())))
			}
			t.Fatalf("%s has the address, want %s, after evidence from minutes %s", got, want, strings.Join(said, " "))
		}
	}
}

// Rule: the polls that list a pair without a break are one listing. It has a floor, a first and
// a last poll, in whatever order the polls arrive.
func TestListings(t *testing.T) {
	t.Parallel()
	all := []identity.CachePoll{
		listing("r1", 0, ""), listing("r1", 5, macA), listing("r1", 10, macA), listing("r1", 15, macB), listing("r1", 20, ""),
		listing("r1", 25, macB), listing("r1", 30, macB), listing("r2", 12, macB),
	}
	show := func(l *lab) string {
		minute := func(t time.Time) string {
			if t.IsZero() {
				return "-"
			}
			return fmt.Sprint(int(t.Sub(t0).Minutes()))
		}
		var out []string
		for _, x := range l.store.AllListings(key(ip1)) {
			out = append(out, fmt.Sprintf("%s %s %s<%s..%s<%s", x.Table.Router, x.MAC.String()[15:], minute(x.Floor), minute(x.First), minute(x.Last), minute(x.End)))
		}
		return strings.Join(out, ", ")
	}
	for n := range uint64(50) {
		l := newLab(t)
		for _, i := range rand.New(rand.NewPCG(n, 2)).Perm(len(all)) {
			l.pieces(100, piece{poll: &all[i]})
		}
		l.want("listings", show(l), "r1 0a 0<5..10<15, r2 0b -<12..12<-, r1 0b 10<15..15<20, r1 0b 20<25..30<-")
	}
}

// A range can move to another site while a router goes on listing its hosts. The listing goes with it, and so do
// they, whatever order the polls come in.
func TestAListingMovesWithItsRange(t *testing.T) {
	t.Parallel()
	moved := func(minutes ...int) (out []piece) {
		for _, m := range minutes {
			p := listing("r1", m, macA)
			if m >= 15 {
				for i := range p.Entries {
					p.Entries[i].Site = "site2"
				}
			}
			out = append(out, piece{poll: &p})
		}
		return out
	}
	for _, order := range [][]int{{0, 5, 10, 15, 20}, {0, 5, 15, 20, 10}, {15, 20, 0, 5, 10}, {20, 15, 10, 5, 0}, {0, 20, 5, 15, 10}} {
		l := newLab(t)
		for i, p := range moved(order...) {
			l.pieces(60+i, p)
		}
		all := l.store.AllListings(key(ip1))
		if len(all) != 1 || all[0].Site != "site2" {
			t.Errorf("polls at %v: the listings are %+v, want one at site2", order, all)
		}
		if d, ok := l.store.Holder(key(ip1)); !ok {
			t.Errorf("polls at %v: nobody is there", order)
		} else if d, _ := l.store.Device(d.Device); d.Site != "site2" {
			t.Errorf("polls at %v: the device is at %q", order, d.Site)
		}
	}
}

// Rule: nobody has the address, so a listing opens it. It's observed, but not known to be alive.
func TestAListingOpensAnAddress(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.tell(polls("r1", 0, 0, ""), polls("r1", 5, 30, macA))
	b := l.holder(ip1)
	l.want("holder", b.MAC, mac(macA))
	l.want("opened, observed, alive", []time.Time{b.OpenedAt, b.LastObserved, b.LastConfirmedAlive}, []time.Time{at(5), at(30), {}})
	d := l.device(macA)
	l.want("device", []time.Time{d.FirstSeen, d.LastSeen, d.LastConfirmedAlive}, []time.Time{at(5), at(30), {}})
	l.want("who reported it", d.MACs[0].Presence[0].Sources, []identity.Source{
		{Method: identity.MethodSNMPNeighbors, Reporter: "r1", First: at(5), Last: at(30)},
	})
}

// Rule: an answer joins the holder if a router listed it around then, or both before and after,
// however long its polls failed in between.
func TestAnswersJoinAListedHolder(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.tell(polls("r1", 0, 0, ""), polls("r1", 5, 30, macA), seen(answer(33, ip1)), seen(answer(60, ip1)))
	l.want("alive", l.holder(ip1).LastConfirmedAlive, at(33))
	l.want("what waits", l.record(ip1), "60")
	l.tell(polls("r1", 120, 120, macA))
	l.want("alive, once the router can be polled again", l.holder(ip1).LastConfirmedAlive, at(60))
	l.want("devices", len(l.store.AllDevices()), 2) // with the phone
}

// The router can't be polled for hours, and then still has the same host. That host has been
// there all along, whatever answered meanwhile.
func TestAnOutageOfTheRouterMakesNoProvisionalDevice(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.tell(polls("r1", 0, 60, macA), seen(answer(90, ip1)), seen(answer(120, ip1)), seen(answer(150, ip1)))
	b := l.holder(ip1)
	p := listing("r1", 180, macA)
	l.batch(identity.Batch{Org: "org1", Now: at(180), CachePolls: []identity.CachePoll{p}, Chances: []identity.Chance{
		{Space: "s1", Prefix: prefix("192.0.2.0/24"), Since: at(151)},
	}})
	l.want("the same binding", []any{l.holder(ip1).ID, l.holder(ip1).Generation}, []any{b.ID, b.Generation})
	l.want("alive", l.holder(ip1).LastConfirmedAlive, at(150))
	l.want("devices", len(l.store.AllDevices()), 2)
}

// An answer from just before a listing is its host's too, once that turns out to have the
// address, however much later that is.
func TestAnAnswerFromJustBeforeAListing(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(answer(135, ip1, noSource()))
	first := listing("r1", 38, macA)
	o := answer(36, ip1, receivedAt(140))
	l.pieces(140, piece{poll: &first}, piece{obs: &o})
	l.want("while it's unknown whose it is", l.record(ip1), "36 135")
	l.tell(polls("r1", 262, 262, macA))
	l.want("holder", l.has(), macA)
	l.want("what waits", l.record(ip1), "")
	l.want("first seen", l.device(macA).FirstSeen, at(36))
}

// Rule: an answer that nobody can be told to have given waits until every router of the range
// has been polled, and then becomes a provisional device. When a router lists a MAC there, it's
// that one's.
func TestAnAnswerWaitsForTheRouters(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(answer(10, ip1))
	chance := func(minute int, hw string) *identity.Changes {
		return l.batch(identity.Batch{Org: "org1", Now: at(minute), CachePolls: []identity.CachePoll{listing("r1", minute, hw)}, Chances: []identity.Chance{
			{Space: "s1", Prefix: prefix("192.0.2.0/24"), Since: at(minute - 1)},
		}})
	}
	l.tell(polls("r1", 5, 5, "")) // from before the answer
	l.want("a pending claim", l.has(), "nobody")
	chance(12, "")
	l.want("after the poll", l.has(), "a provisional device")
	id := l.provisional(ip1).ID
	l.tell(polls("r1", 17, 17, macA))
	l.want("once it's listed", l.has(), macA)
	l.want("promoted in place", l.device(macA).ID, id)
}

// A tie that the lower MAC won for good. A host is rebuilt with another card
// between two polls.
func TestRebuiltWithAnotherCard(t *testing.T) {
	t.Parallel()
	for _, hosts := range [][2]string{{macA, macB}, {macB, macA}} {
		inAnyOrder(t, hosts[1], polls("r1", 1, 1, hosts[0]), polls("r1", 6, 40, hosts[1]))
		inAnyOrder(t, hosts[1], polls("r1", 0, 0, ""), polls("r1", 5, 5, hosts[0]), polls("r1", 10, 40, hosts[1]))
	}
}

// Another router learned the old host just before it was replaced, so its
// listing starts later than the new host's.
func TestTheOldHostIsListedLater(t *testing.T) {
	t.Parallel()
	inAnyOrder(t, macB,
		polls("r1", 0, 55, macA), polls("r1", 60, 120, macB),
		polls("r2", 47, 57, ""), polls("r2", 62, 122, macA)) // it learned A at 59
}

// Two routers that had different hosts from the very first poll. Neither can
// be told to be the newer, so the one listed first has the address, until its router forgets it.
func TestRoutersThatDisagreeFromTheStart(t *testing.T) {
	t.Parallel()
	inAnyOrder(t, macA, polls("r1", 0, 60, macA), polls("r2", 3, 63, macB))
	inAnyOrder(t, macB, polls("r1", 3, 63, macA), polls("r2", 0, 60, macB))
	// No sweep is needed for that, so it works for hosts that don't answer any.
	inAnyOrder(t, macA, polls("r1", 3, 83, macA), polls("r2", 0, 60, macB), polls("r2", 65, 80, ""))
}

// The first poll of a router arrives after the later ones, and shows that a
// pair wasn't there yet.
func TestALateFirstPoll(t *testing.T) {
	t.Parallel()
	inAnyOrder(t, macB, polls("r1", 0, 60, macA), polls("r2", 58, 58, ""), polls("r2", 63, 90, macB), polls("r1", 65, 90, ""))
	inAnyOrder(t, macB, polls("r1", 0, 50, macA), polls("r2", 55, 55, ""), polls("r2", 60, 90, macB))
}

// An ARP sighting between a listing's floor and its first poll led to another
// holder by the order of arrival.
func TestSeenBetweenFloorAndFirst(t *testing.T) {
	t.Parallel()
	heard := func(minute int, hw string) []piece { return seen(saw(identity.MethodARP, minute, ip1, hw)) }
	inAnyOrder(t, macB, polls("r1", 0, 0, ""), heard(3, macB), polls("r1", 5, 30, macA))
	// If the router learned the pair after that for sure, it's the newer one.
	inAnyOrder(t, macA, heard(3, macB), polls("r1", 4, 4, ""), polls("r1", 9, 30, macA))
	// And a host that's seen itself later has the address, whatever is still listed.
	inAnyOrder(t, macB, polls("r1", 0, 0, ""), polls("r1", 5, 60, macA), heard(33, macB))
}

// The other router keeps the old host for hours, or couldn't be polled when it changed.
func TestAStaleRouter(t *testing.T) {
	t.Parallel()
	inAnyOrder(t, macB, polls("r1", 0, 55, macA), polls("r1", 60, 120, macB), polls("r2", 2, 117, macA))
	inAnyOrder(t, macB,
		polls("r1", 0, 55, macA), polls("r1", 60, 120, macB),
		polls("r2", 2, 7, ""), polls("r2", 77, 117, macA)) // it learned A during its outage
}

// The router that delivers can't be polled while its host changes, and another
// one learned the old host just before that. The new host has to get its address once its
// router is back.
func TestAHostThatWasTurnedAwayGetsItsAddress(t *testing.T) {
	t.Parallel()
	inAnyOrder(t, macB,
		polls("r1", 0, 30, macA), polls("r1", 120, 180, macB),
		polls("r2", 2, 57, ""), polls("r2", 62, 162, macA))
}

// laptop is a lab where A had the address, and left. The absence rules closed it at 95, but the
// router remembers A.
func laptop(t *testing.T) *lab {
	t.Helper()
	l := newLab(t)
	l.tell(polls("r1", 0, 0, ""), polls("r1", 5, 95, macA), seen(answer(31, ip1)))
	l.closeAbsent(ip1, 95)
	l.goStale(l.device(macA).ID, 95)
	l.tell(polls("r1", 100, 150, macA))
	l.want("while the router remembers it", l.has(), "nobody")
	return l
}

// Rule: when somebody answers at an address that was found free, and the routers that list it
// before and after the answer agree on a host, it's that one again.
func TestALaptopWakesUp(t *testing.T) {
	t.Parallel()
	l := laptop(t)
	l.tell(seen(answer(151, ip1)))
	l.want("before the next poll", l.has(), "nobody")
	l.tell(polls("r1", 155, 155, macA))
	l.want("after it", l.has(), macA)
	l.want("the answer is its", l.holder(ip1).LastConfirmedAlive, at(151))
	l.want("status", l.device(macA).Status, identity.StatusActive)
	l.want("devices", len(l.store.AllDevices()), 2)
}

// A provisional device counted as having the address, so a laptop that woke up
// stayed without its MAC for good.
func TestALaptopWakesUpAsAProvisionalDevice(t *testing.T) {
	t.Parallel()
	l := laptop(t)
	l.apply(answer(151, ip1, noSource()))
	l.want("at first", l.has(), "a provisional device")
	l.tell(polls("r1", 155, 155, macA))
	l.want("after the next poll", l.has(), macA)
	l.want("claims", l.store.Address(key(ip1)).Provisional, identity.DeviceID(""))
}

// The laptop's address went to another host. The router that still remembers
// the laptop can be polled before or after the one that delivers.
func TestTheLaptopsAddressWentToAnotherHost(t *testing.T) {
	t.Parallel()
	for _, staleFirst := range []bool{true, false} {
		l := newLab(t)
		l.tell(polls("r1", 0, 0, ""), polls("r1", 5, 95, macA), polls("r2", 2, 92, macA), seen(answer(31, ip1)))
		l.closeAbsent(ip1, 95)
		l.tell(polls("r1", 100, 145, ""), polls("r2", 97, 147, macA))
		l.tell(seen(answer(151, ip1))) // that's B
		if staleFirst {
			l.tell(polls("r2", 152, 152, macA), polls("r1", 153, 153, macB))
		} else {
			l.tell(polls("r1", 152, 152, macB), polls("r2", 153, 153, macA))
		}
		l.want("holder", l.has(), macB)
		l.tell(polls("r1", 158, 200, macB), polls("r2", 158, 200, macA))
		l.want("holder later", l.has(), macB)
	}
}

// Routers that disagree about who answered leave the address without a MAC.
func TestDisagreementReopensNothing(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.tell(polls("r1", 0, 95, macA), polls("r2", 2, 97, macB), seen(answer(31, ip1)))
	l.want("at first", l.has(), macA)
	l.closeAbsent(ip1, 97)
	l.tell(polls("r1", 100, 150, macA), polls("r2", 102, 152, macB), seen(answer(121, ip1)))
	l.want("after an answer", l.has(), "nobody")
	l.tell(polls("r2", 157, 162, ""), polls("r1", 155, 180, macA), seen(answer(171, ip1)))
	l.want("once one of them forgot", l.has(), macA)
}

// hourly has a router list a host at the test address once an hour, and others at theirs.
func (l *lab) hourly(router string, from, to int, hw string, others ...string) {
	l.Helper()
	for m := from; m <= to; m += 60 {
		p := listing(router, m, hw)
		for i := 0; i < len(others); i += 2 {
			p.Entries = append(p.Entries, identity.CacheEntry{Space: "s1", Site: "north", IP: netip.MustParseAddr(others[i]), MAC: mac(others[i+1])})
		}
		l.pieces(m, piece{poll: &p})
	}
}

// elsewhere is an address that listing doesn't put anybody at.
const elsewhere = "192.0.2.4"

// Rule: a listing that goes on for a day after the address was found free shows that the host is
// there. It may just have stopped answering sweeps. But that only goes for a router that forgets
// the hosts that are gone. Broken in review: Linux doesn't.
func TestAListingThatLasts(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	for router, forgets := range map[string]bool{"forgets one after the other": true, "keeps everybody": false, "restarts": false} {
		l := newLab(t)
		others := []string{ip2, macB, elsewhere, macC}
		l.hourly("r1", 0, 60, macA, others...)
		for _, ip := range []string{ip1, ip2, elsewhere} {
			l.closeAbsent(ip, 60)
		}
		switch router {
		case "forgets one after the other":
			l.hourly("r1", 120, 120, macA, ip2, macB)
			others = nil
		case "restarts":
			others = nil
		}
		l.hourly("r1", 180, day, macA, others...)
		l.want("just before", l.has(), "nobody")
		l.hourly("r1", day+60, 3*day, macA, others...)
		if !forgets {
			l.want("a router that "+router+", after days", l.has(), "nobody")
			continue
		}
		l.want("after a day", l.has(), macA)
		l.want("since when", l.holder(ip1).OpenedAt, at(day+60))
		l.hourly("r1", 3*day+60, 3*day+120, "")
		l.want("once the router forgets it, silence counts again", l.holder(ip1).LastObserved, at(3*day))
	}
}

// Hosts that come and go on the segment without the router noticing. What it had
// listed long before, and dropped for whatever reason, doesn't show that it forgets.
func TestAListingFromLongBefore(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	l := newLab(t)
	l.hourly("r1", 0, 60, macA, ip2, macB, elsewhere, macC)
	l.hourly("r1", 120, 120, macA, ip2, macB)
	for m := 180; m <= 4*day; m += 60 {
		if m == 600 {
			l.closeAbsent(ip2, 550)
			l.closeAbsent(elsewhere, 550)
			l.apply(arp(m, ip2, macB), arp(m, elsewhere, macC)) // they're back, and nobody tells the router
		}
		if m == 900 {
			l.closeAbsent(ip1, 900)
			l.closeAbsent(ip2, 900)
			l.closeAbsent(elsewhere, 900)
			// They're all that's known of who left, from here on.
			for _, b := range l.store.AllBindings() {
				if b.Addr != key(ip1) && b.ClosedAt.Before(at(900)) {
					b.CloseReason = identity.CloseTaken
					l.store.PutBinding(b)
				}
			}
		}
		l.hourly("r1", m, m, macA)
	}
	l.want("who has the address", l.has(), "nobody")
}

// One router that forgets is enough, whatever the ones say that don't.
func TestAListingThatLastsElsewhere(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	l := newLab(t)
	for m := 0; m <= 2*day; m += 60 {
		if m <= 60 {
			l.hourly("r1", m, m, macA, ip2, macB, elsewhere, macC)
			l.hourly("r2", m, m, macC2, ip2, macB, elsewhere, macC)
			continue
		}
		if m == 120 {
			l.closeAbsent(ip1, 61)
			l.closeAbsent(ip2, 61)
			l.closeAbsent(elsewhere, 61)
		}
		if m == 120 {
			l.hourly("r1", m, m, macA, ip2, macB)
		} else {
			l.hourly("r1", m, m, macA)
		}
		l.hourly("r2", m, m, macC2, ip2, macB, elsewhere, macC)
	}
	l.want("the host that the router lists that forgets", l.has(), macA)
}

// Where an ARP sweep asks for the host itself, it has to answer. A router that
// goes on listing it doesn't bring it back.
func TestAListingWhereHostsAreAsked(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	for name, tt := range map[string]struct {
		from, until int // when the address was swept, in minutes; until 0: it still is
		back        int // when the host has its address back; 0: never
	}{
		"all the time":           {-60, 0, 0},
		"until a while ago":      {-60, 10 * 60, 34 * 60},
		"only since a few hours": {5 * 60, 0, 0},
		"only after a day":       {61 + day + 30, 0, 60 + day},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			c := identity.Coverage{Space: "s1", Prefix: prefix("192.0.2.0/24"), Interval: 30 * time.Minute, From: at(tt.from)}
			if tt.until != 0 {
				c.Until = at(tt.until)
			}
			l.store.PutCoverage(c)
			l.hourly("r1", 0, 60, macA, ip2, macB, elsewhere, macC)
			l.closeAbsent(ip1, 60)
			l.closeAbsent(ip2, 60)
			l.closeAbsent(elsewhere, 60)
			l.hourly("r1", 120, 120, macA, ip2, macB)
			l.hourly("r1", 180, 3*day, macA)
			if tt.back == 0 {
				l.want("holder", l.has(), "nobody")
				return
			}
			l.want("holder", l.has(), macA)
			l.want("since when", l.holder(ip1).OpenedAt, at(tt.back))
		})
	}
}

// One of two routers goes on listing a host that has left. Its address went to another one. When that one leaves as well,
// the first isn't back, however the second was noticed.
func TestAnotherRouterRemembersWhoHadItBefore(t *testing.T) {
	t.Parallel()
	for name, swept := range map[string]bool{"where hosts are asked": true, "where they aren't": false} {
		for how, eye := range map[string][]piece{"only by a router": nil, "by an eye, too": seen(arp(65, ip1, macB))} {
			t.Run(name+", "+how, func(t *testing.T) {
				t.Parallel()
				l := newLab(t)
				if swept {
					l.store.PutCoverage(identity.Coverage{Space: "s1", Prefix: prefix("192.0.2.0/24"), Interval: 30 * time.Minute, From: at(-60)})
				}
				l.tell(polls("r1", 0, 60, macA), polls("r2", 0, 400, macA), eye, polls("r1", 65, 200, macB), polls("r1", 205, 400, ""))
				l.want("who has it", l.has(), macB)
				l.closeAbsent(ip1, 401)
				l.tell(polls("r1", 405, 500, ""), polls("r2", 405, 500, macA))
				l.want("who has it after that", l.has(), "nobody")
			})
		}
	}
}

// Nobody was found at an address, and then a router lists another host there for one reading. A second router still has the
// old one, but hasn't been read since, so that's nobody's turn yet. If the reading with the new host came late, nobody had
// the address, and if the old one was at another address by then, it got this one back as well.
func TestARouterThatHasntBeenReadSinceGivesNothingBack(t *testing.T) {
	t.Parallel()
	one := func(router string, minute int, hw string) []piece { return polls(router, minute, minute, hw) }
	for name, moved := range map[string]bool{"it's gone": false, "it's elsewhere": true} {
		for how, order := range map[string][][]piece{
			"in order": {one("r1", 146, macB), one("r1", 151, "")},
			"late":     {one("r1", 151, ""), one("r1", 146, macB)},
			"at once":  {slices.Concat(one("r1", 146, macB), one("r1", 151, ""))},
		} {
			t.Run(name+", "+how, func(t *testing.T) {
				t.Parallel()
				l := newLab(t)
				l.tell(one("r1", 16, macA), one("r2", 53, macA))
				l.closeAbsent(ip1, 100)
				if moved {
					l.tell(seen(arp(120, ip2, macA)))
				} else {
					l.goStale(l.device(macA).ID, 101)
				}
				for _, p := range order {
					l.pieces(160, p...)
				}
				l.want("who has it", l.has(), macB)
				l.pieces(170, one("r2", 165, macA)...)
				l.want("who has it once the other router is read", l.has(), macA)
			})
		}
	}
}

// A host that nobody looked for any more wasn't found gone. So there's no reason to doubt what a router
// lists there that's polled for the first time, whether it's that host or another one.
func TestAnOldEntryWhereNobodyLooked(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		unwatched bool
		lists     string
		want      string
	}{
		"nobody looked for it":             {true, macA, macA},
		"nobody looked, but it's another":  {true, macB, macB},
		"it was looked for, and not found": {false, macA, "nobody"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t)
			l.apply(arp(0, ip1, macA))
			b := l.holder(ip1)
			l.absence(60, identity.Absence{Closed: []identity.Closure{{Binding: b.ID, Addr: b.Addr, At: at(60), Unwatched: tt.unwatched}}})
			l.tell(polls("r2", 100, 130, tt.lists))
			l.want("who has the address", l.has(), tt.want)
		})
	}
}

// A router that's polled for the first time may have learned what it lists long before the host was
// found gone. If the host is there, it answers, or the router goes on listing it.
func TestAnOldEntryOfANewRouter(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.tell(polls("r1", 0, 30, macA))
	l.closeAbsent(ip1, 60)
	l.tell(polls("r2", 100, 130, macA))
	l.want("by itself", l.has(), "nobody")
	l.tell(seen(answer(131, ip1)), polls("r2", 135, 140, macA))
	l.want("once somebody has answered", l.has(), macA)

	l = newLab(t)
	l.tell(polls("r1", 0, 30, macA))
	l.closeAbsent(ip1, 60)
	l.tell(polls("r2", 95, 95, ""), polls("r2", 100, 130, macA))
	l.want("if it learned that later", l.has(), macA)

	l = newLab(t)
	l.tell(polls("r1", 0, 30, macA), seen(answer(100, ip1)), polls("r1", 35, 40, ""))
	l.want("nobody was found gone", l.has(), macA)
}

// Rule: a listing never resets a miss, and never makes a binding harder to take.
func TestAListingIsNoSighting(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.tell(polls("r1", 5, 60, macA))
	b := l.holder(ip1)
	l.want("bound, observed, alive", []time.Time{b.LastBound, b.LastObserved, b.LastConfirmedAlive}, []time.Time{at(0), at(60), at(0)})
	l.apply(arp(30, ip1, macB, receivedAt(61)))
	l.want("holder", l.has(), macB)
}

// Rule: listings don't start, prolong or settle a contest.
func TestListingsLeaveContestsAlone(t *testing.T) {
	t.Parallel()
	l := contested(t)
	b := l.holder(ip1)
	l.tell(polls("r1", 65, 65, ""), polls("r1", 70, 120, macB))
	l.want("holder", l.holder(ip1).ID, b.ID)
	l.want("contests", l.contests(ip1), "[[31-, started at 61, vacant=false]]")

	l = newSwept(t)
	l.tell(polls("r1", 0, 10, macA), polls("r1", 15, 25, macB), polls("r1", 30, 40, macA))
	l.want("contests by listings alone", l.contests(ip1), "[]")
	l.want("unsettled where hosts can be asked", l.count(identity.EventIPConflict), 0)
}

// Rule: the MACs of one device count as one, and so do the forwarders of a gateway.
func TestListingsOfOneParty(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.tell(polls("r1", 0, 5, macA))
	l.apply(arp(6, ip2, macB))
	if _, err := l.merge(l.device(macB).ID, l.device(macA).ID, 7); err != nil {
		t.Fatal(err)
	}
	b := l.holder(ip1)
	l.tell(polls("r1", 10, 15, macB))
	l.want("binding", []any{l.holder(ip1).ID, l.holder(ip1).Generation}, []any{b.ID, b.Generation})

	const forwarder1, forwarder2 = "00:07:b4:00:0a:01", "00:07:b4:00:0a:02"
	l = newLab(t)
	l.tell(polls("r1", 0, 5, forwarder1), polls("r1", 10, 15, forwarder2), polls("r1", 20, 25, forwarder1))
	l.want("generation", l.holder(ip1).Generation, int64(1))
	l.want("devices", len(l.store.AllDevices()), 1) // the phone
}

func TestWhatIsNoListing(t *testing.T) {
	t.Parallel()
	l := newLab(t, func(c *identity.Config) { c.Horizon = 24 * time.Hour })
	l.store.AddInfrastructureMAC(mac(macC))
	l.tell(polls("r1", 0, 0, macC), polls("r1", 5, 5, "ff:ff:ff:ff:ff:ff"))
	l.want("a router's own MAC, and the broadcast MAC", l.has(), "nobody")
	l.want("listings", len(l.store.AllListings(key(ip1))), 0)

	old, never := listing("r1", 10, macA), listing("r1", 15, macA)
	never.StartedAt = time.Time{}
	ch := l.pieces(5000, piece{poll: &old}, piece{poll: &never})
	l.want("dropped", ch.DroppedPolls, []identity.Drop{{Index: 0, Reason: identity.DropTooOld}, {Index: 1, Reason: identity.DropNoTime}})
	l.want("anything else", ch.Empty(), true)

	// A router whose poller has a fast clock doesn't get to say what happens in the future.
	fast := listing("r2", 5200, macA)
	fast.ReceivedAt = at(5100)
	l.pieces(5100, piece{poll: &fast})
	l.want("clamped", l.store.AllListings(key(ip1))[0].First, at(5101))
}

// Polls need a loader that has the rows for them.
func TestPollsNeedARouterLoader(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	plain := struct{ identity.Loader }{l.store}
	b := identity.Batch{Org: "org1", Now: at(0), CachePolls: []identity.CachePoll{listing("r1", 0, macA)}}
	if _, err := l.eng.Load(context.Background(), plain, b); !errors.Is(err, identity.ErrNoRouterLoader) {
		t.Errorf("Load = %v, want ErrNoRouterLoader", err)
	}
	b.CachePolls = nil
	b.Observations = []identity.Observation{arp(0, ip1, macA)}
	if _, err := l.eng.Load(context.Background(), plain, b); err != nil {
		t.Errorf("without polls: %v", err)
	}
}

// ---------------------------------------------------------------- flapping

// flapping is a lab in which two hosts, with an address of their own each, take turns at ip1.
func flappingLab(t *testing.T) *lab {
	t.Helper()
	l := newLab(t)
	l.apply(saw(identity.MethodARP, 0, ip2, macA), saw(identity.MethodARP, 0, "192.0.2.9", macB))
	l.tell(polls("r1", 0, 0, ""), polls("r1", 5, 25, macA))
	return l
}

// Rule: an address that changes back within three windows is unsettled. device.ip_conflict is
// sent once. After that, its holder still follows what's listed, but quietly.
func TestAnAddressThatKeepsChangingHands(t *testing.T) {
	t.Parallel()
	l := flappingLab(t)
	l.events = nil
	l.tell(polls("r1", 30, 50, macB))
	l.want("the first change", types(l.events), "ip_changed")
	l.events = nil
	ch := l.pieces(55, polls("r1", 55, 55, macA)...)
	a, b := l.device(macA).ID, l.device(macB).ID
	l.want("changing back", ch.Events, []identity.Event{{
		Type: identity.EventIPConflict, Device: a, At: at(55), Space: "s1", IP: key(ip1).IP,
		Hosts: []identity.Host{{Device: a, MAC: mac(macA)}, {Device: b, MAC: mac(macB)}},
	}})
	l.want("jobs", ch.Enrich, []identity.EnrichRequest(nil))
	l.events = nil
	for m := 60; m < 600; m += 50 {
		l.tell(polls("r1", m, m+20, macB), polls("r1", m+25, m+45, macA))
	}
	l.want("from then on", types(l.events), "")
	l.want("holder", l.has(), macA)

	// A job for its other address leaves this one out.
	ch = l.apply(arp(610, "192.0.2.77", macA))
	for _, target := range ch.Enrich[0].Targets {
		if target.IP == key(ip1).IP {
			t.Error("a job targets an unsettled address")
		}
	}
}

// Rule: it's settled once one host has kept it for a day. What was held back is caught up on.
func TestAnUnsettledAddressSettles(t *testing.T) {
	t.Parallel()
	for name, last := range map[string]string{"the one announced last": macB, "the other one": macA} {
		l := flappingLab(t)
		l.tell(polls("r1", 30, 50, macB), polls("r1", 55, 75, macA))
		start := 80
		if last == macA {
			l.tell(polls("r1", 80, 100, macB))
			start = 105
		}
		for m := start; m <= start+24*60; m += 30 {
			p := listing("r1", m, last)
			l.pieces(m, piece{poll: &p})
			if m == start {
				l.events = nil
			}
		}
		b := l.holder(ip1)
		l.want(name, b.MAC, mac(last))
		want := ""
		if last == macA { // everyone was last told that it's B's
			want = "ip_changed"
		}
		l.want(name+": events", types(l.events), want)
		ch := l.apply(arp(start+24*60+1, "192.0.2.77", last))
		var targets []netip.Addr
		for _, x := range ch.Enrich[0].Targets {
			targets = append(targets, x.IP)
		}
		l.want(name+": a target again", slices.Contains(targets, key(ip1).IP), true)
	}
}

// The timer settles an address too, and so does nobody having it any more.
func TestTheTimerSettles(t *testing.T) {
	t.Parallel()
	l := flappingLab(t)
	l.tell(polls("r1", 30, 50, macB), polls("r1", 55, 75, macA))
	l.want("too soon", l.tick(55+24*60-1).Empty(), true)
	ch := l.tick(55 + 24*60)
	l.want("settled", ch.Settled, []identity.AddrKey{key(ip1)})
	l.want("job", len(ch.Enrich), 1)

	l = flappingLab(t)
	l.tell(polls("r1", 30, 50, macB), polls("r1", 55, 75, macA))
	l.closeAbsent(ip1, 80)
	ch = l.tick(85)
	l.want("nobody has it", ch.Settled, []identity.AddrKey{key(ip1)})
	l.want("events", types(ch.Events), "")
}

// Known limit: changes that are further apart look like ordinary ones.
func TestLimitSlowChangesAreNotFlapping(t *testing.T) {
	t.Parallel()
	l := flappingLab(t)
	l.tell(polls("r1", 30, 125, macB), polls("r1", 130, 225, macA))
	l.want("events", l.count(identity.EventIPConflict), 0)
}

// Rule: devices found in new coverage's first complete cycle are baseline. When a routed range
// is new, its first sweep finds the hosts, and only the next poll of the router says who they are.
func TestFirstSweepBehindARouterIsBaseline(t *testing.T) {
	t.Parallel()
	for _, first := range []bool{true, false} {
		l := newLab(t)
		l.tell(polls("r1", 0, 5, ""))
		opts := []option{func(o *identity.Observation) { o.Baseline = first }}
		l.apply(answer(7, ip1, opts...))
		l.tell(polls("r1", 10, 10, macA))
		l.want("the holder", l.has(), macA)
		var got []bool
		for _, e := range l.events {
			if e.Type == identity.EventNew && e.IP == key(ip1).IP {
				got = append(got, e.Baseline)
			}
		}
		l.want("whether the new device is baseline", got, []bool{first})
	}
}
