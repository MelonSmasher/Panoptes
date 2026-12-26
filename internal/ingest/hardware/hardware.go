// Package hardware tells whether two readings are of the same switch, router or access point.
//
// It goes by what's screwed together, and not by what a device is called, where it answers, or which SNMPv3 engine
// it says it is: all of that goes along with a configuration, and some devices make up a new engine whenever they
// start. All of it is only what the device says of itself, so it never decides who gets a login.
package hardware

import (
	"net/netip"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Facts are what a device says it's made of.
type Facts struct {
	// Serials are the serial numbers of its chassis, one for each switch of a stack. Those of modules don't belong in
	// here, because they get moved, and neither do placeholders such as "N/A".
	Serials []string
	// Ports are the MACs of its physical ports. If they have none, it's the address of its bridge, or those of its other
	// interfaces.
	Ports []identity.MAC
}

// Verdict is what comes of a comparison.
type Verdict int

const (
	// Unclear means that there's too little to go by, or that it contradicts itself. Then nothing may be joined, and
	// nothing be taken apart.
	Unclear Verdict = iota
	// Same means that it's the same device, though a part of it may be new.
	Same
	// Another means that it's another device.
	Another
)

func (v Verdict) String() string { return []string{"unclear", "the same", "another"}[v] }

// Compare says whether what was read at one time and what's read at another is the same device. It's only for
// readings of which one came after the other: of two that answer now, a stack and the switch that has just left it
// have a chassis in common, and are two. See Together.
//
//	serial numbers     ports               verdict
//	two in common      whatever            the same
//	one in common      one in common       the same
//	one in common      none in common      unclear: some makers give all of a model the same number
//	one in common      not known of both   unclear, for the same reason
//	none in common     whatever            another, unless most of the ports are the same: then unclear
//	not known of both  most in common      the same
//	not known of both  none in common      another
//	anything else                          unclear
func Compare(was, is Facts) Verdict { return compare(was, is, false) }

// CompareHere is Compare for two readings at one address. What was there and has gone on is mostly the same, so one serial
// number in common is enough if the ports don't contradict that. They don't if there's only one MAC address for all of
// them: some stacks have that of their master, and get another one with another master. If those differ and one of the
// readings doesn't have the serial numbers yet, it's unclear until it does.
func CompareHere(was, is Facts) Verdict { return compare(was, is, true) }

func compare(was, is Facts, here bool) Verdict {
	single := here && (len(set(own(was.Ports))) == 1 || len(set(own(is.Ports))) == 1)
	ports, most := inCommon(own(was.Ports), own(is.Ports))
	portsKnown := len(own(was.Ports)) > 0 && len(own(is.Ports)) > 0
	if len(was.Serials) > 0 && len(is.Serials) > 0 {
		shared := map[string]bool{}
		for _, s := range was.Serials {
			if slices.Contains(is.Serials, s) {
				shared[s] = true
			}
		}
		switch {
		case len(shared) > 1, len(shared) == 1 && (ports > 0 || here && !portsKnown || single):
			return Same
		case len(shared) == 0 && !most:
			return Another
		}
		return Unclear
	}
	switch {
	case portsKnown && most:
		return Same
	case single && ports == 0 && len(was.Serials)+len(is.Serials) > 0:
		return Unclear
	case portsKnown && ports == 0:
		return Another
	}
	return Unclear
}

// TellsNothing reports whether there's no MAC among some that says anything about the hardware.
func TellsNothing(ports []identity.MAC) bool { return len(own(ports)) == 0 }

// own leaves out the MACs that say nothing about the hardware: none at all, and those that software makes up.
func own(macs []identity.MAC) []identity.MAC {
	return slices.DeleteFunc(slices.Clone(macs), func(m identity.MAC) bool { return m.IsZero() || m[0]&3 != 0 })
}

func set(l []identity.MAC) map[identity.MAC]bool {
	m := map[identity.MAC]bool{}
	for _, x := range l {
		m[x] = true
	}
	return m
}

// inCommon returns how many MACs two lists have in common, and whether that's more than half of the shorter one. A
// stack that has lost half of its switches still is the same, and so is one that has got twice as many.
func inCommon(a, b []identity.MAC) (n int, most bool) {
	x, y := set(a), set(b)
	for m := range x {
		if y[m] {
			n++
		}
	}
	return n, 2*n > min(len(x), len(y))
}

// Answer is what answers at one address now, over a session whose answers are signed.
type Answer struct {
	Facts
	At netip.Addr
	// Space is the address space that At is in.
	Space string
	// Own are the addresses that it lists as its own.
	Own []netip.Addr
	// Engine is its SNMPv3 engine's ID, Boots how often that has started, and Started when it last did, by the
	// clock of whoever has read it.
	Engine  string
	Boots   uint32
	Started time.Time
}

// startedTogether is how far apart the start of one engine can seem, from two readings: it counts whole seconds, and
// an answer can be on its way for a while.
const startedTogether = 5 * time.Second

// Together says whether what answers at two addresses at the same time is one device, and if so, whether both addresses
// are its own.
//
// If each lists the address of the other, both are, unless it's unclear whether the hardware is the same. Two devices that share a chassis, such as a fabric extender, don't.
//
// If one of them doesn't, it can still be a device with a management port in a routing table of its own. Then it's one
// if it's the same engine, started equally often and at the same moment, and the same hardware: after a power cut, two
// switches that were restored from one configuration start at the same moment too. But a host that passes on what it's
// asked to a real switch looks just like that. So an address that isn't listed is never the device's own by itself: it's
// a question to a person.
func Together(a, b Answer) (v Verdict, listed bool) {
	made := Compare(a.Facts, b.Facts)
	if made == Another {
		return Another, false
	}
	ab, ba := slices.Contains(a.Own, b.At), slices.Contains(b.Own, a.At)
	engine := Run{Engine: a.Engine, Boots: a.Boots, Started: a.Started}.Is(Run{Engine: b.Engine, Boots: b.Boots, Started: b.Started})
	switch {
	case ab && ba:
		return made, true // if the hardware contradicts itself, that they list each other doesn't settle it
	case engine && made == Same:
		return Same, false
	case ab || ba || engine:
		return Unclear, false
	}
	return Another, false
}

// Run is what an SNMP engine said at one address about the time since its last start: its ID, how often it has started, and when that was.
// Started is zero if it doesn't say, and At is when it was asked.
type Run struct {
	Engine      string
	Boots       uint32
	Started, At time.Time
}

// startedAlike is how far apart the start of one engine can seem in two looks that are days apart, by the clocks of two machines. Within that,
// they don't contradict each other.
const startedAlike = 5 * time.Minute

// Is says whether two answers are about the same time since the same start, so that one device has given both. A copy of the configuration or
// of the whole disk has the same ID, but it doesn't start at the same moment for the same time.
func (r Run) Is(o Run) bool {
	return r.Engine != "" && r.Engine == o.Engine && r.Boots == o.Boots && !r.Started.IsZero() && !o.Started.IsZero() && r.Started.Sub(o.Started).Abs() <= startedTogether
}

// IsNot says whether two devices must have given these answers: one of them was running all the time between the two looks, and the other look
// shows another engine, or another start. If there was a start in between, or it isn't known, nobody can tell.
func (r Run) IsNot(o Run) bool {
	if r.At.Before(o.At) {
		r, o = o, r
	}
	if r.Engine == "" || o.Engine == "" || r.Started.IsZero() || !r.Started.Add(startedAlike).Before(o.At) {
		return false
	}
	return r.Engine != o.Engine || !o.Started.IsZero() && (r.Boots != o.Boots || r.Started.Sub(o.Started).Abs() > startedAlike)
}

// OneSwitch reports whether what's read at two addresses is one switch, where nobody has signed anything: by its hardware, or because each
// lists the address of the other. Two VLANs are like that, and a management port. All that follows is that one of the addresses isn't asked.
func OneSwitch(a, b Answer) bool {
	v, listed := Together(a, b)
	return v == Same || listed && a.Space == b.Space || Compare(a.Facts, b.Facts) == Same
}
