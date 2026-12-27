// Package networks learns by whom an eye recognizes the networks that it's in, from the sweeps that it sends.
//
// Only sweeps count in which those answer who are known already. So nothing is learned from another network that the eye is carried to, however
// long it stays there.
package networks

import (
	"bytes"
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

const (
	// Enough is how many members have to answer if no gateway does. The eye goes by the same number.
	Enough = 3
	// MostMembers is how many an eye gets for one network.
	MostMembers = 32

	mostGateways = 4
	mostKnown    = 128
	day          = 24 * time.Hour
	week         = 7 * day
	// longestGap is how much time one sweep can add at most. Nobody knows where the eye was in a longer one.
	longestGap = 2 * time.Hour
	// settles is how long a further gateway has to be named before it proves anything. When an eye has just come home, its host can still name
	// the one from elsewhere for a moment, and somebody at home can have that address.
	settles = time.Hour
	// manyAddresses is from when on somebody answers for others, and isn't there himself.
	manyAddresses = 4
)

// Neighbor is an address, and who answers there.
type Neighbor struct {
	IP  netip.Addr   `json:"ip"`
	MAC identity.MAC `json:"mac"`
}

// Kind is what somebody is, as far as that says how likely they stay where they are.
type Kind int

// The later ones are better members.
const (
	// Unknown means that nobody has asked this time. Whoever is known already stays what they were.
	Unknown Kind = iota
	// Portable is a phone, a travel router, or whatever else goes along with somebody.
	Portable
	Other
	Fixed // a server, a printer, a camera, and whatever else stays where it is
	Gear
)

// Answer is one of a sweep's.
type Answer struct {
	Neighbor
	Kind Kind
	// Common means that the MAC address says nothing about where it is, because others have the same: a virtual router's, a hypervisor's, a
	// made-up one, or that of a virtual machine on the eye's own host.
	Common bool
}

// Sweep is a complete one of a range.
type Sweep struct {
	Started time.Time
	Answers []Answer
	// Gateways are the addresses to which the eye's host sends what's for elsewhere, as it has said just now.
	Gateways []netip.Addr
}

// Gateway is one that proves by its MAC address which network it is, once it's Sure.
type Gateway struct {
	Neighbor
	// First and Last are when it answered while it was named, by Mark.Counted.
	First time.Duration `json:"first"`
	Last  time.Duration `json:"last"`
	Sure  bool          `json:"sure"`
}

// Known is somebody who has answered, and can become a member.
type Known struct {
	Neighbor
	Kind Kind `json:"kind"`
	// First and Last are when they answered, by Mark.Counted.
	First time.Duration `json:"first"`
	Last  time.Duration `json:"last"`
	// Of is how many sweeps there were since the first, and Seen in how many of them they answered, for each quarter of the day in UTC. Nobody
	// knows when it's night where the eye is. But whoever is switched off then is missing in one of the quarters.
	Of   [4]int `json:"of"`
	Seen [4]int `json:"seen"`
}

// share is in how many of the sweeps they answered, and worst the same for the quarter of the day in which they answer least. doubt is a number
// of sweeps that they're taken to have missed, so that somebody who has only just come isn't better than who has been there for long.
func (k *Known) share(doubt int) (share, worst float64) {
	of, seen := 0, 0
	worst = 1
	for q := range k.Of {
		if k.Of[q] > 0 {
			worst = min(worst, float64(k.Seen[q])/float64(k.Of[q]+doubt))
		}
		of += k.Of[q]
		seen += k.Seen[q]
	}
	return float64(seen) / float64(max(of+doubt, 1)), worst
}

// Mark is what's known about one network of an eye. The zero one knows nothing.
type Mark struct {
	Gateways []Gateway
	Members  []Neighbor
	Known    []Known
	// Counted is a clock that only goes on from one sweep that counts to the next.
	Counted time.Duration
	// At is when the last one of those began.
	At time.Time
	// Chosen is when the members were chosen, by Counted.
	Chosen time.Duration
}

// Proves is whether an eye can tell by it where it is.
func (m *Mark) Proves() bool { return m.gateway() || len(m.Members) >= Enough }

func (m *Mark) gateway() bool {
	return slices.ContainsFunc(m.Gateways, func(g Gateway) bool { return g.Sure })
}

// Holds is whether a sweep comes from this network: a gateway has answered, or enough members have, at whatever address. As long as nothing
// proves the network, those count who have answered before.
func (m *Mark) Holds(s Sweep) bool {
	gateway, n := m.There(s)
	if gateway || m.Proves() {
		return gateway || n >= Enough
	}
	n = 0
	there := macsOf(s)
	for _, k := range m.Known {
		if there[k.MAC] {
			n++
		}
	}
	return n >= Enough
}

// Asks is whether the next sweep has to say what kinds of devices have answered: four times a day, since they're only for choosing members, which
// happens once a day. What answers at a gateway's address has to be known each time.
func (m *Mark) Asks(started time.Time) bool {
	const quarter = day / 4
	return !m.At.Truncate(quarter).Equal(started.Truncate(quarter))
}

// There says whether a known gateway has answered a sweep, and how many members have.
func (m *Mark) There(s Sweep) (gateway bool, members int) {
	there := macsOf(s)
	for _, o := range m.Members {
		if there[o.MAC] {
			members++
		}
	}
	return slices.ContainsFunc(m.Gateways, func(g Gateway) bool { return g.Sure && there[g.MAC] }), members
}

func macsOf(s Sweep) map[identity.MAC]bool {
	there := map[identity.MAC]bool{}
	for _, a := range s.Answers {
		there[a.MAC] = !a.Common
	}
	return there
}

// Learn takes in a sweep, and returns whether it counted, and whether what the eye should know has changed. Nothing is ever forgotten because of
// a sweep that doesn't count.
func (m *Mark) Learn(s Sweep) (counted, changed bool) {
	if !s.Started.After(m.At) {
		return false, false // it was on its way for long, and what came after it is known
	}
	if !m.Holds(s) {
		if m.Proves() {
			return false, false
		}
		*m = Mark{} // there's nothing that could be wrong, so it can begin anew
	}
	if !m.At.IsZero() {
		m.Counted += min(s.Started.Sub(m.At), longestGap)
	}
	m.At = s.Started
	changed = m.gateways(s)
	m.meet(s)
	return true, m.choose() || changed
}

// gateways notes which ones have answered. The first one counts at once if nothing else proves the network, and any other once it has been named
// for a while. One that isn't named any more is kept for a week.
func (m *Mark) gateways(s Sweep) (changed bool) {
	for _, a := range s.Answers {
		i := slices.IndexFunc(m.Gateways, func(g Gateway) bool { return g.MAC == a.MAC })
		named := slices.Contains(s.Gateways, a.IP) && !a.Common && a.Kind != Portable
		switch {
		case i < 0 && named:
			sure := !m.Proves()
			m.Gateways, changed = append(m.Gateways, Gateway{a.Neighbor, m.Counted, m.Counted, sure}), changed || sure
		case i < 0:
		case named:
			g := &m.Gateways[i]
			sure := g.Sure || m.Counted-g.First >= settles
			changed = changed || sure && (!g.Sure || g.IP != a.IP)
			g.IP, g.Last, g.Sure = a.IP, m.Counted, sure
		case len(s.Gateways) == 0 && m.Gateways[i].Sure:
			m.Gateways[i].Last = m.Counted // the eye hasn't said lately which ones it has
		}
	}
	n := len(m.Gateways)
	m.Gateways = slices.DeleteFunc(m.Gateways, func(g Gateway) bool { return m.Counted-g.Last > week || !g.Sure && g.Last != m.Counted })
	slices.SortStableFunc(m.Gateways, func(a, b Gateway) int {
		if a.Sure != b.Sure {
			if a.Sure {
				return -1
			}
			return 1
		}
		return cmp.Compare(b.Last, a.Last)
	})
	m.Gateways = m.Gateways[:min(len(m.Gateways), mostGateways)]
	return changed || len(m.Gateways) != n
}

// meet notes who has answered.
func (m *Mark) meet(s Sweep) {
	addresses := map[identity.MAC]int{}
	for _, a := range s.Answers {
		addresses[a.MAC]++
	}
	quarter := s.Started.UTC().Hour() / 6
	for i := range m.Known {
		m.Known[i].Of[quarter]++
	}
	done := map[identity.MAC]bool{}
	for _, a := range s.Answers {
		if done[a.MAC] {
			continue
		}
		done[a.MAC] = true
		i := slices.IndexFunc(m.Known, func(k Known) bool { return k.MAC == a.MAC })
		if a.Common || a.Kind == Portable || addresses[a.MAC] >= manyAddresses {
			if i >= 0 {
				m.Known = slices.Delete(m.Known, i, i+1)
			}
			continue
		}
		if i < 0 {
			k := Known{Neighbor: a.Neighbor, Kind: a.Kind, First: m.Counted, Last: m.Counted}
			k.Of[quarter], k.Seen[quarter] = 1, 1
			m.Known = append(m.Known, k)
			continue
		}
		k := &m.Known[i]
		k.IP, k.Last = a.IP, m.Counted
		if a.Kind != Unknown {
			k.Kind = a.Kind
		}
		k.Seen[quarter]++
	}
	m.Known = slices.DeleteFunc(m.Known, func(k Known) bool { return m.Counted-k.Last > week })
	if len(m.Known) > mostKnown {
		slices.SortFunc(m.Known, better)
		m.Known = m.Known[:mostKnown]
	}
}

// better sorts the ones first who are most likely to be there at any time.
func better(a, b Known) int {
	x, xWorst := a.share(4)
	y, yWorst := b.share(4)
	return cmp.Or(cmp.Compare(b.Kind, a.Kind), cmp.Compare(yWorst, xWorst), cmp.Compare(y, x), cmp.Compare(a.First, b.First), bytes.Compare(a.MAC[:], b.MAC[:]))
}

// choose picks the members, once a day at most, or at once if nothing proves the network, as after a deletion: whoever has been known for a day and answers in half of the sweeps. Those who are members already
// stay as long as that goes for them, so that the eye doesn't get another config each day.
func (m *Mark) choose() (changed bool) {
	if len(m.Members) > 0 && m.Proves() && m.Counted-m.Chosen < day {
		return false
	}
	var next []Known
	for _, k := range m.Known {
		if share, _ := k.share(0); k.Last-k.First >= day && share >= 0.5 {
			next = append(next, k)
		}
	}
	member := func(k Known) bool {
		return slices.ContainsFunc(m.Members, func(n Neighbor) bool { return n.MAC == k.MAC })
	}
	slices.SortFunc(next, func(a, b Known) int {
		if x, y := member(a), member(b); x != y {
			if x {
				return -1
			}
			return 1
		}
		return better(a, b)
	})
	next = next[:min(len(next), MostMembers)]
	if len(next) == 0 || len(next) < Enough && (len(m.Members) >= Enough || !m.gateway()) {
		return false // rather those who are gone than nobody, and without a gateway, fewer than that prove nothing
	}
	m.Chosen = m.Counted
	var all []Neighbor
	for _, k := range next {
		all = append(all, k.Neighbor)
	}
	slices.SortFunc(all, func(a, b Neighbor) int { return bytes.Compare(a.MAC[:], b.MAC[:]) })
	if slices.Equal(all, m.Members) {
		return false
	}
	m.Members = all
	return true
}
