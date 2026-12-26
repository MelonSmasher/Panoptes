package absence

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Some routers say of each entry in their cache how sure they are of it. "Reachable" takes an answer from the host just
// before. Everything else says nothing: a printer that nobody prints on is "stale" for hours, and so is a laptop that has
// left. A host stays while a router reaches it now and then or an eye reads it directly over SNMP.
//
// This is only about those: nobody else has noticed the host for longer than that, and no switch has it on a port. Where an
// eye would find it, remembered.go decides, and that's sooner.

// StillThere is how long a host can go without being reached by any router that lists it. Only time counts in which those
// routers told whom they reach, without a break.
//
// It's a quiet printer's day: in what was recorded so far, no host that was there went without it for more than two hours, but all
// of those had a switch to speak for them. More of that can only make this shorter.
const StillThere = 24 * time.Hour

// atOnce is how many hosts can end in one round because nobody has reached them. After an update, there can be thousands, and all of a
// round is one transaction. The next round goes on.
const atOnce = 500

// Reach is what's known of a host listed by routers, including direct SNMP readings at this address.
type Reach struct {
	// Last is the latest time a router reached the host or an eye read it over SNMP. Zero if neither.
	Last time.Time
	// Forgotten is until when a router kept it that doesn't list it any more, or isn't read any more, and that couldn't say by then
	// that it didn't reach the host. Zero if there's none. The host may have been there until then, but nobody knows.
	Forgotten time.Time
	// Routers are all that list it. One that doesn't tell whom it reaches may be the only one that the host talks to.
	Routers []Telling
}

// Telling is since when a router has told whom it reaches, up to its newest reading, without a break. If it can't be read for
// a while, or leaves out what it knows of its entries, it starts over: who was reached in between, nobody knows.
type Telling struct {
	Router      string
	From, Until time.Time // From is zero if its newest reading left that out
	// Reached is when it had just reached anybody at all. If it hasn't since, it says nothing that it hasn't reached one.
	Reached time.Time
	// Shown is whether it has ever said anything else than "reachable" of an entry. Until then, its cache is a plain list: some
	// call every entry reachable for as long as they have it, whether or not the host is there.
	Shown bool
	// Pauses are how long it was between the last few readings, the newest at the end. A time in which it couldn't be read isn't
	// one of them: then the next one like it would pass for usual.
	Pauses []time.Duration
}

const (
	// maxPauses is how many of them are kept.
	maxPauses = 9
	// shortestUsual is the shortest time between two readings that counts as usual. If somebody new turns up, a router's cache
	// can come a few times in a row after a minute each, and after five minutes as soon as that's over.
	shortestUsual = 5 * time.Minute
	// rarest is how often a router has to be read for it to count that it hasn't reached somebody. "Reachable" only lasts for
	// half a minute, so with fewer readings, a quiet host that's there would hardly ever be seen like that.
	rarest = 20 * time.Minute
	// unread is how many times the usual pause it takes for a router not to have been read.
	unread = 3
)

// usual returns how long it is between two readings: what somebody has set, or what it has been lately if that's shorter.
func (t Telling) usual(set time.Duration) time.Duration {
	return max(min(set, t.lately(set)), shortestUsual)
}

// lately returns how long it really was between the last few readings, usually, or what's set if there haven't been any.
func (t Telling) lately(set time.Duration) time.Duration {
	if len(t.Pauses) == 0 {
		return set
	}
	return slices.Sorted(slices.Values(t.Pauses))[len(t.Pauses)/2]
}

// Said is what a reading says of how sure the router is of its entries.
type Said struct {
	// Told is whether it says so of any, or has none. Reached is whether it had just reached one, and Otherwise whether it calls one
	// something else than that.
	Told, Reached, Otherwise bool
}

// Read takes in a reading. every is how often there's to be one.
func (t Telling) Read(at time.Time, every time.Duration, said Said) Telling {
	first := t.Until.IsZero()
	t.Shown = t.Shown || said.Otherwise
	tells := said.Told && t.Shown
	if !first && !at.After(t.Until) {
		if !tells && at.After(t.From) && !t.From.IsZero() {
			t.From = t.Until // it came late, and nobody knows any more which reading was the first after it
		}
		return t
	}
	pause := at.Sub(t.Until)
	gap := first || pause > unread*t.usual(every)
	// Somebody can have set a longer interval. That's a break the first few times, until it's what's usual.
	if !gap || !first && pause <= min(every*3/2, rarest) {
		t.Pauses = append(slices.Clone(t.Pauses), pause)
		t.Pauses = t.Pauses[max(0, len(t.Pauses)-maxPauses):]
	}
	switch {
	case !tells || t.lately(every) > rarest:
		t.From = time.Time{}
	case gap || t.From.IsZero():
		t.From = at
	case said.Reached && !t.Reached.IsZero() && at.Sub(t.Reached) >= StillThere:
		t.From = at // it hadn't reached anybody at all for that long, so that says nothing of anybody
	}
	if t.Until = at; tells && said.Reached {
		t.Reached = at
	}
	return t
}

// ReachLoader is what a Loader implements too, if it knows whom routers reach. Without it, a host that only a router knows
// stays for as long as that lists it.
type ReachLoader interface {
	// Reached returns what's known about these bindings, all of them IPv4, from the routers that list the same MAC at the
	// address right now. It leaves out those that no router lists.
	Reached(ctx context.Context, org identity.OrgID, bindings []identity.Binding) (map[identity.BindingID]Reach, error)
}

// listedOnly reports whether nobody but a router has observed an IPv4 binding since a time.
func listedOnly(b identity.Binding, since time.Time) bool {
	return b.Open() && b.Device != "" && !b.MAC.IsZero() && b.Addr.IP.Is4() && byRouters(b).After(since) && !exceptRouters(b).After(since)
}

// deviceMAC is a MAC address of a device. Another device can have the same one in another address space.
type deviceMAC struct {
	device identity.DeviceID
	mac    identity.MAC
}

// loadReached looks up whom routers have reached, and when anybody else noticed those hosts last, wherever that was.
func (ev *evidence) loadReached(ctx context.Context, l Loader, b Batch, bindings []identity.Binding) error {
	from, ok := l.(ReachLoader)
	if !ok || b.StatesSince.IsZero() {
		return nil
	}
	var ask []identity.Binding
	var ids []identity.DeviceID
	for _, x := range bindings {
		if listedOnly(x, ev.now.Add(-StillThere)) {
			ask, ids = append(ask, x), append(ids, x.Device)
		}
	}
	if len(ask) == 0 {
		return nil
	}
	var err error
	if ev.reached, err = from.Reached(ctx, b.Org, ask); err != nil {
		return fmt.Errorf("absence: load whom routers reach: %w", err)
	}
	slices.Sort(ids)
	devices, err := l.Devices(ctx, b.Org, slices.Compact(ids), time.Time{})
	if err != nil {
		return fmt.Errorf("absence: load devices that only a router knows: %w", err)
	}
	ev.noticed = map[deviceMAC]time.Time{}
	for _, d := range devices {
		for _, m := range d.MACs {
			for _, p := range m.Presence { // a switch says where it is itself, and not in which VRF of a router the device is
				for _, s := range p.Sources {
					if k := (deviceMAC{d.ID, m.MAC}); s.Method != identity.MethodSNMPNeighbors {
						ev.noticed[k] = latest(ev.noticed[k], s.Last)
					}
				}
			}
		}
	}
	ev.statesSince = stamp(b.StatesSince)
	return nil
}

// unreached returns when a host that only routers list was over: none of them has reached it for StillThere, and each has
// told whom it reaches for all of that time.
func (r *Rules) unreached(b *identity.Binding, ev evidence) (ending, bool) {
	reach := ev.reached[b.ID]
	if len(reach.Routers) == 0 || ev.others[Speaker{b.Addr.Space, b.MAC}] {
		return ending{}, false
	}
	// A switch that has it on a port counts here. It may be a device that never talks to anybody through the router.
	sign := latest(latest(seenLast(*b), ev.noticed[deviceMAC{b.Device, b.MAC}]), reach.Last)
	// A host that left long before the update can still be forgotten after it. So that only moves the clock, and doesn't make it news.
	old := !sign.After(ev.statesSince)
	sign = latest(sign, reach.Forgotten)
	var end ending
	var at time.Time
	for _, t := range reach.Routers {
		since := latest(sign, t.From)
		over := since.Add(StillThere)
		if t.From.IsZero() || t.Until.Before(over) || !t.Reached.After(since) || t.Until.Add(r.freshness(b.Interval)).Before(ev.now) {
			return ending{}, false
		}
		at = latest(at, over)
		end.sooner(over, t.Until, t.Router)
	}
	// Nobody knows when it really was over if there has been no sign since that's written down.
	end.at, end.unreached, end.old, end.seen = at, true, old, sign
	return end, true
}
