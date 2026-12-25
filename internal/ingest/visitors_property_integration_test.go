//go:build integration

package ingest

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/results"
)

// Property: with whatever networks somebody marks as being for visitors, and takes the mark off again, and in whatever
// order it's heard of who was where:
//
//  1. Whoever was ever seen in an ordinary network is an ordinary device, isn't hidden, and was announced once.
//  2. Whoever has only been in marked networks is never announced or scanned, and is hidden a day after it was last seen.
//  3. Without any marks, everything is as if there had never been one, apart from who was announced.
//  4. If nothing happens, no table grows.
//
// What's true comes from a model that only knows where each host is, and what an eye or a switch can tell from what it sees.
func TestIntegrationPropertyVisitors(t *testing.T) {
	t.Parallel()
	first, rounds := number(t, seedOffset, 1), number(t, seedRounds, 6)
	for s := first; s < first+rounds; s++ {
		t.Run(fmt.Sprintf("seed=%d", s), func(t *testing.T) {
			t.Parallel()
			v := newVisits(t, s)
			v.play()
			t.Run("edit during batch", func(t *testing.T) { markDuringBatch(t, v.r.IntN(2) == 0) })
			// Isolate the order-sensitive ending from other hosts and clocks.
			t.Run("correction", func(t *testing.T) {
				switch v.r.IntN(4) {
				case 0:
					markDuringReview(t, v.r.IntN(2) == 0)
				case 1:
					lateCorrection(t, v.r.IntN(2) == 0, float64(v.r.IntN(3)-1))
				case 2:
					hiddenVisitorUndo(t, true, v.r.IntN(2) == 0)
				case 3:
					ipv6BesideVisitors(t, v.r.IntN(254)+1)
				}
			})
		})
	}
}

// premises is one network that hosts are in: a VLAN, with an interface of an eye.
type premises struct {
	name, eye, iface string
	vlan             int
	four, six        string // the prefixes. six is empty if nobody has configured its IPv6 network
	sixIs            string // what hosts use there all the same
}

// allPremises are all of them. The last two are on one interface.
var allPremises = []premises{
	{name: "office", eye: "east", iface: "vlan30", vlan: 30, four: "192.0.2.0/24", sixIs: "2001:db8:30::/64"},
	{name: "guests", eye: "east", iface: "vlan50", vlan: 50, four: "203.0.113.0/24", sixIs: "2001:db8:50::/64"},
	{name: "branch", eye: "west", iface: "vlan31", four: "198.18.0.0/24", sixIs: "2001:db8:31::/64"},
	{name: "floor", eye: "east", iface: "vlan70", vlan: 70, four: "10.70.1.0/24", sixIs: "2001:db8:70::/64"},
	{name: "lounge", eye: "east", iface: "vlan70", vlan: 70, four: "10.70.2.0/24", sixIs: "2001:db8:70::/64"},
}

// seenAs is one piece of evidence about a host, as far as it says where that was.
type seenAs struct {
	iface string // of the eye that saw it, or empty
	ip    netip.Addr
	vlan  int
	at    time.Time
	mac   string
	// asks says that it only asked for an address. That alone doesn't make a device: it waits for a day until something
	// else is seen of the host.
	asks bool
}

// visitorHost is a network card, and where it is.
type visitorHost struct {
	mac    string
	port   int
	silent bool      // it doesn't answer the eyes, where it is now
	in     *premises // nil: it's off
	four   string    // its address there
	been   map[string]bool
	*visitorDevice
}

// visitorDevice is what a host is taken for. Somebody can merge several.
type visitorDevice struct {
	hosts []*visitorHost
	seen  []seenAs // all that ingest has heard of it
	asked []seenAs // what waits
	news  int      // how often people should have been told of it
	// is what it should be. joined says that it was a visitor and has been seen somewhere else since: then it's one of ours for
	// good. untold is since when nothing has said where it is. People haven't heard of it yet then.
	is     kindOfPlace
	joined bool
	untold time.Time
	// known says that somebody has marked it as such, and kept that it means something to people: then it's never hidden.
	known, kept bool
	// ours says that it has been one of ours at some time.
	ours bool
}

// joining is a merge that somebody can undo.
type joining struct {
	n           int
	stays, goes *visitorDevice
	undo        [2]func(now time.Time)
}

// devices has one host of each device.
func (v *visits) devices() []*visitorHost {
	var out []*visitorHost
	for _, h := range v.hosts {
		if h.hosts[0] == h {
			out = append(out, h)
		}
	}
	return out
}

// markOf is a network that somebody has marked.
type markOf struct {
	id, cidr string
	vlans    []int
	scan     bool // visitors are scanned there
}

// corrected says that marks can be corrected: taken off, given other VLANs, or made after somebody was there.
const corrected = true

type visits struct {
	t        *testing.T
	r        *rand.Rand
	log      []string
	hosts    []*visitorHost
	marks    []markOf
	ever     int        // how many marks there have been
	joinings []*joining // that can still be undone
	merges   int
	changed  []markOf // since the timer last looked, or empty ones for those that are gone
	minute   float64
	cut      bool                   // west can't deliver
	back     float64                // since when it can again
	passed   float64                // until when the eyes have looked
	clock    time.Time              // what ingest takes for now
	late     []*envelopev1.Envelope // what it has seen meanwhile
	lateOf   map[*visitorHost][]seenAs
	n        *lan
	nets     []premises
	// both has the world, and next to it the same one in which nobody has ever marked anything.
	both [2]struct {
		w *world
		i *Ingest
	}
}

const thirtyDays = 30 * 24 * 60

func newVisits(t *testing.T, seed uint64) *visits {
	v := &visits{t: t, r: rand.New(rand.NewPCG(seed, 50)), lateOf: map[*visitorHost][]seenAs{}, n: newLAN(), nets: slices.Clone(allPremises)}
	for k := range v.nets {
		if v.r.IntN(2) == 0 {
			v.nets[k].six = v.nets[k].sixIs
		}
	}
	v.nets[4].six = v.nets[3].six
	v.n.add("access-1", 2)
	for k := range 7 {
		mac := fmt.Sprintf("00:00:5e:00:53:%02x", 0x40+k)
		h := &visitorHost{mac: mac, port: 1 + k, been: map[string]bool{}}
		h.visitorDevice = &visitorDevice{hosts: []*visitorHost{h}}
		v.hosts = append(v.hosts, h)
	}
	for k := range v.both {
		w := newWorld(t)
		w.start = w.start.Add(-25 * 24 * time.Hour)
		b := &v.both[k]
		b.w, b.i = w, w.ingest(t, Config{Now: func() time.Time { return v.clock }})
		w.exec(t, `UPDATE ranges SET sweep_every = '30 minutes' WHERE range_id = 'office'`)
		for _, s := range v.nets {
			if s.name != "office" {
				w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, sweep_every) VALUES ('acme', $1, 'hq', 'lan', $2, 'attached', $3::text::cidr, $4, '30 minutes')`, s.name, s.eye, s.four, s.iface)
			}
			if s.six != "" && s.name != "lounge" {
				w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', $1, 'hq', 'lan', $2, 'attached', $3::text::cidr, $4)`, s.name+"6", s.eye, s.six, s.iface)
			}
		}
		v.n.registerAt(t, w, w.at(-200), "access-1")
	}
	// The first cycle is no news, so it's over before anybody comes.
	for _, s := range v.nets {
		v.tell(-120, v.sweepOf(s, -120))
	}
	w := v.both[0].w
	west := on("vlan31", w.arp(w.at(-110), macWest, "198.18.0.1"))
	west.Producer.ProducerId = "west"
	v.tell(-110, on("vlan30", w.arp(w.at(-110), macR, "192.0.2.1")), west)
	v.tell(-100, v.n.read(t, v.both[0].w, v.both[0].w.at(-100), "access-1")...)
	return v
}

// sweepOf is a complete ARP sweep of a network, which whoever is there answers.
func (v *visits) sweepOf(s premises, minute float64) *envelopev1.Envelope {
	w := v.both[0].w
	target := rangeTarget(s.name, s.four)
	target.GetRange().InterfaceName = proto.String(s.iface)
	rows := &envelopev1.ArpSweepRows{}
	for _, h := range v.hosts {
		if h.in != nil && h.in.name == s.name && !h.silent {
			rows.Rows = append(rows.Rows, &envelopev1.ArpSweepRow{Ip: addr(h.four), Mac: hw(h.mac), RepliedAt: timestamppb.New(w.at(minute).Add(time.Second))})
		}
	}
	return w.run(s.eye, w.at(minute), envelopev1.Method_METHOD_ARP_SWEEP, target, func(c *envelopev1.SnapshotChunk) {
		c.Rows = &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: rows}
	})
}

// pass has time go by until a minute. The eyes hear their routers every ten minutes, and sweep once an hour.
func (v *visits) pass(until float64) {
	v.t.Helper()
	w := v.both[0].w
	for v.passed < until {
		from, to := v.passed, min(until, v.passed+180)
		v.passed, v.minute = to, to
		for _, eye := range []string{"east", "west"} {
			var envs []*envelopev1.Envelope
			seen := map[*visitorHost][]seenAs{}
			for m := from; m < to; m++ {
				if int(m)%10 == 0 {
					e := on("vlan30", w.arp(w.at(m), macR, "192.0.2.1"))
					if eye == "west" {
						e = on("vlan31", w.arp(w.at(m), macWest, "198.18.0.1"))
					}
					e.Producer.ProducerId = eye
					envs = append(envs, e)
				}
				if int(m)%60 != 0 {
					continue
				}
				for _, s := range v.nets {
					if s.eye != eye {
						continue
					}
					envs = append(envs, v.sweepOf(s, m))
					for _, h := range v.hosts {
						if h.in != nil && h.in.name == s.name && !h.silent {
							seen[h] = append(seen[h], seenAs{iface: s.iface, ip: netip.MustParseAddr(h.four), at: w.at(m).Add(time.Second)})
						}
					}
				}
			}
			v.from(eye, envs, seen)
		}
		v.settle()
	}
	v.minute = until
}

// macWest is the router that only west hears.
const macWest = "00:00:5e:00:53:3f"

// from delivers what an eye has seen, unless it's cut off.
func (v *visits) from(eye string, envs []*envelopev1.Envelope, seen map[*visitorHost][]seenAs) {
	v.t.Helper()
	if eye == "west" && v.cut {
		v.late = append(v.late, envs...)
		for h, s := range seen {
			v.lateOf[h] = append(v.lateOf[h], s...)
		}
		return
	}
	v.tell(v.minute, envs...)
	for _, h := range v.hosts {
		v.hears(h, seen[h]...)
	}
}

// tell has both worlds receive some messages.
func (v *visits) tell(minute float64, envs ...*envelopev1.Envelope) {
	v.t.Helper()
	v.clock = v.both[0].w.at(minute).Add(2 * time.Minute)
	for k := range v.both {
		b := &v.both[k]
		b.w.start = v.both[0].w.start
		b.w.arrive(v.t, b.i, b.w.at(minute).Add(2*time.Minute), clone(envs)...)
	}
}

func (v *visits) say(format string, args ...any) {
	v.log = append(v.log, fmt.Sprintf("%6.0f ", v.minute)+fmt.Sprintf(format, args...))
}

func (v *visits) fail(format string, args ...any) {
	v.t.Helper()
	v.t.Fatalf("%s\n%s", fmt.Sprintf(format, args...), strings.Join(v.log, "\n"))
}

func (v *visits) name(h *visitorHost) string { return string(rune('A' + slices.Index(v.hosts, h))) }

// ---------------------------------------------------------------- the model

type kindOfPlace int

const (
	nobodyKnows kindOfPlace = iota
	forVisitors
	ordinary
)

// marked reports whether all of a prefix is in a network that's marked.
func (v *visits) marked(prefix netip.Prefix) bool {
	return slices.ContainsFunc(v.marks, func(m markOf) bool {
		p := netip.MustParsePrefix(m.cidr)
		return p.Bits() <= prefix.Bits() && p.Contains(prefix.Addr())
	})
}

// onInterface says what kind of network an interface is in: that of the IPv4 networks there, if they're all of one kind.
func (v *visits) onInterface(iface string) kindOfPlace {
	kind := nobodyKnows
	for _, s := range v.nets {
		if s.iface != iface {
			continue
		}
		is := ordinary
		if v.marked(netip.MustParsePrefix(s.four)) {
			is = forVisitors
		}
		if kind != nobodyKnows && kind != is {
			return nobodyKnows
		}
		kind = is
	}
	return kind
}

// place says what somebody can tell from a sighting. An interface that only has ordinary networks is ordinary, whatever
// address somebody uses there. Otherwise it's the address that tells, and then the interface.
func (v *visits) place(s seenAs) kindOfPlace {
	if len(v.marks) == 0 {
		return ordinary
	}
	if s.iface == "" { // a switch
		all := true
		for _, m := range v.marks {
			if slices.Contains(m.vlans, s.vlan) {
				return forVisitors
			}
			all = all && len(m.vlans) > 0
		}
		if all {
			return ordinary
		}
		return nobodyKnows
	}
	there := v.onInterface(s.iface)
	if there == ordinary || !s.ip.IsValid() {
		return there
	}
	if v.marked(netip.PrefixFrom(s.ip, s.ip.BitLen())) {
		return forVisitors
	}
	for _, n := range v.nets {
		if netip.MustParsePrefix(n.four).Contains(s.ip) {
			return ordinary
		}
		if netip.MustParsePrefix(n.sixIs).Contains(s.ip) {
			return v.onInterface(n.iface)
		}
	}
	return there
}

// stored says what a host is by what's kept of it: the addresses that it had, and the VLANs that the switch had it in. That's
// all that there is to go by if somebody changes the marks later.
func (v *visits) stored(h *visitorHost) kindOfPlace {
	kind := nobodyKnows
	for _, s := range h.seen {
		if s.iface != "" {
			at := s
			at.iface = "" // it isn't kept which one it was
			kind = max(kind, v.addressIn(at.ip))
			continue
		}
		kind = max(kind, v.place(s))
	}
	return kind
}

// addressIn says what kind of network an address is in, whoever has seen it there.
func (v *visits) addressIn(ip netip.Addr) kindOfPlace {
	if !ip.IsValid() {
		return nobodyKnows
	}
	if len(v.marks) == 0 {
		return ordinary
	}
	for _, n := range v.nets {
		if four := netip.MustParsePrefix(n.four); four.Contains(ip) {
			if v.marked(four) {
				return forVisitors
			}
			return ordinary
		}
		if n.six != "" && netip.MustParsePrefix(n.six).Contains(ip) {
			return v.onInterface(n.iface)
		}
	}
	return nobodyKnows
}

// inChanged reports whether a host has been in a network that somebody has just marked, or given other VLANs. Only those are gone
// through again.
func (v *visits) inChanged(h *visitorHost) bool {
	return slices.ContainsFunc(v.changed, func(m markOf) bool {
		return m.id != "" && slices.ContainsFunc(h.seen, func(s seenAs) bool {
			if s.iface == "" {
				return slices.Contains(m.vlans, s.vlan)
			}
			if netip.MustParsePrefix(m.cidr).Contains(s.ip) {
				return true
			}
			return slices.ContainsFunc(v.nets, func(n premises) bool {
				return n.four == m.cidr && n.six != "" && s.ip.IsValid() && netip.MustParsePrefix(n.six).Contains(s.ip)
			})
		})
	})
}

// reviewed is what somebody's change of the marks makes of the hosts. Nobody hears of that.
func (v *visits) reviewed() {
	if len(v.changed) == 0 {
		return
	}
	defer func() { v.changed = nil }()
	for _, h := range v.devices() {
		_, _, visitor := v.device(h)
		switch by := v.stored(h); {
		case len(h.seen) == 0 || h.is == nobodyKnows && !h.untold.IsZero() && by != forVisitors:
		case h.is == forVisitors && (by == ordinary || len(v.marks) == 0):
			h.is, h.ours = ordinary, true
		case h.is != forVisitors && !h.joined && by == forVisitors && v.inChanged(h):
			h.is, h.untold = forVisitors, time.Time{}
		case h.is == forVisitors && by == nobodyKnows && !visitor:
			h.is, h.ours = ordinary, true // correcting a mark never reopens the initial announcement hold
		}
	}
}

// onlyGuest reports whether a host has never been anywhere but in networks that are marked now.
func (v *visits) onlyGuest(h *visitorHost) bool {
	for _, h := range h.hosts {
		if len(h.been) == 0 {
			return false
		}
		for _, s := range v.nets {
			if h.been[s.name] && !v.marked(netip.MustParsePrefix(s.four)) {
				return false
			}
		}
	}
	return true
}

// hears notes what ingest has just been told of a host.
func (v *visits) hears(h *visitorHost, seen ...seenAs) {
	if len(h.seen) == 0 {
		now := v.both[0].w.at(v.minute)
		h.asked = slices.DeleteFunc(h.asked, func(s seenAs) bool { return now.Sub(s.at) > 24*time.Hour })
		seen, h.asked = slices.Concat(h.asked, seen), nil
		if len(seen) == 0 {
			return
		}
		if !slices.ContainsFunc(seen, func(s seenAs) bool { return !s.asks }) {
			// A second request five minutes later also confirms the client.
			slices.SortStableFunc(seen, func(a, b seenAs) int { return a.at.Compare(b.at) })
			if seen[len(seen)-1].at.Sub(seen[0].at) < 5*time.Minute {
				h.asked = seen
				return
			}
		}
	}
	for _, s := range seen {
		place, isNew := v.place(s), len(h.seen) == 0
		s.mac = h.mac
		h.seen = append(h.seen, s)
		switch {
		case place == nobodyKnows && isNew:
			h.untold = s.at
		case place == nobodyKnows || h.is == ordinary:
		case place == forVisitors:
			h.is, h.untold = forVisitors, time.Time{}
		default:
			if isNew || h.is == forVisitors && !h.known || !h.untold.IsZero() {
				h.news++
			}
			h.joined = h.joined || h.is == forVisitors
			h.is, h.untold, h.ours = ordinary, time.Time{}, true
		}
	}
}

// ---------------------------------------------------------------- what happens

func (v *visits) play() {
	if !corrected {
		for range 1 + v.r.IntN(3) {
			v.marking()
		}
	}
	v.settle()
	for range 30 {
		v.pass(v.minute + float64(20+v.r.IntN(60)))
		v.happens()
		v.settle()
		v.check()
	}
	v.stays()
	if corrected {
		v.withoutMarks()
	}
}

// settle does what the timer does.
func (v *visits) settle() {
	v.t.Helper()
	defer func() {
		v.reviewed()
		// People hear of one that nobody can place after a quarter of an hour. From then on it's a device like any other.
		for _, h := range v.devices() {
			if !h.untold.IsZero() && !v.both[0].w.at(v.minute+10-15).Before(h.untold) {
				h.is, h.untold, h.ours = ordinary, time.Time{}, true
				h.news++
			}
		}
	}()
	v.clock = v.both[0].w.at(v.minute + 10)
	for k := range v.both {
		b := v.both[k]
		if err := b.i.tick(v.t.Context(), b.w.at(v.minute+10), []step{b.i.syncCoverage, b.i.passTime, b.i.expireServices, b.i.reviewVisitors, b.i.tellUnsure, b.i.noticeQuiet, b.i.reviewSwitches, b.i.expireDevices, b.i.tidy, b.i.tidySwitches}); err != nil {
			v.fail("the timer of world %d: %v", k, err)
		}
	}
}

// overheard has an eye hear a host.
func (v *visits) overheard(h *visitorHost, what string, ip string, env *envelopev1.Envelope) {
	env.Producer.ProducerId = h.in.eye
	on(h.in.iface, env)
	s := seenAs{iface: h.in.iface, at: v.both[0].w.at(v.minute), asks: ip == ""}
	if ip != "" {
		s.ip = netip.MustParseAddr(ip)
	}
	v.say("%s %s in the %s, %s", v.name(h), what, h.in.name, ip)
	v.from(h.in.eye, []*envelopev1.Envelope{env}, map[*visitorHost][]seenAs{h: {s}})
}

func (v *visits) happens() {
	w, at := v.both[0].w, v.both[0].w.at(v.minute)
	h := v.hosts[v.r.IntN(len(v.hosts))]
	switch n := v.r.IntN(100); {
	case n < 22 || h.in == nil && n < 40: // it goes somewhere, and says who has the address that it got
		k := v.r.IntN(len(v.nets))
		if v.r.IntN(2) == 0 {
			k = 1 // mostly to the guests
		}
		s := &v.nets[k]
		h.in, h.four = s, netip.MustParsePrefix(s.four).Addr().Next().String()
		h.four = strings.TrimSuffix(h.four, "1") + fmt.Sprint(20+slices.Index(v.hosts, h))
		h.been[s.name], h.silent = true, v.r.IntN(4) == 0
		delete(v.n.hosts, h.mac)
		if s.vlan != 0 {
			v.n.plug(h.mac, "access-1", h.port, s.vlan)
		}
		if h.silent {
			v.say("%s goes to the %s, and is quiet there", v.name(h), s.name)
			return
		}
		v.overheard(h, "arrives", h.four, w.arp(at, h.mac, h.four))
	case n < 30 && h.in != nil:
		v.overheard(h, "uses its address", h.four, w.arp(at, h.mac, h.four))
	case n < 40 && h.in != nil: // with IPv6
		ip := strings.TrimSuffix(h.in.sixIs, "/64") + fmt.Sprintf("%x", 0x20+slices.Index(v.hosts, h))
		v.overheard(h, "uses IPv6", ip, w.nd(at, h.mac, ip))
	case n < 45 && h.in != nil: // before it has an address
		v.overheard(h, "asks for an address", "", w.dhcp(at, envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DISCOVER, h.mac, nil))
	case n < 50 && h.in != nil: // an address that nobody has configured
		v.overheard(h, "uses a strange address", "10.50.200.9", w.arp(at, h.mac, "10.50.200.9"))
	case n < 62: // somebody reads the switch
		v.say("the switch is read")
		v.tell(v.minute, v.n.read(v.t, w, at, "access-1")...)
		for _, h := range v.hosts {
			if h.in != nil && h.in.vlan != 0 {
				v.hears(h, seenAs{vlan: h.in.vlan, at: at})
			}
		}
	case n < 68 && h.in != nil: // it's gone
		v.say("%s leaves", v.name(h))
		delete(v.n.hosts, h.mac)
		h.in = nil
	case n < 78: // somebody marks a network, or takes a mark off
		if corrected {
			v.marking()
		}
	case n < 81:
		v.decides(h)
	case n < 86: // west is cut off, or back
		v.cut = !v.cut
		if v.cut {
			v.say("west is cut off")
			return
		}
		v.say("west is back, with %d messages", len(v.late))
		v.tell(v.minute, v.late...)
		for _, h := range v.hosts {
			v.hears(h, v.lateOf[h]...)
		}
		v.late, v.lateOf, v.back = nil, map[*visitorHost][]seenAs{}, v.minute
	default: // time passes
		hours := []float64{3, 15, 32}[v.r.IntN(3)]
		v.say("%v hours pass", hours)
		v.pass(v.minute + hours*60)
	}
}

// decides is what a person says about a host.
func (v *visits) decides(h *visitorHost) {
	if len(h.seen) == 0 {
		return
	}
	at := v.both[0].w.at(v.minute)
	switch v.r.IntN(5) {
	case 0:
		v.say("somebody marks %s as known", v.name(h))
		h.known, h.kept = true, true
		for _, b := range v.both {
			b.w.exec(v.t, `UPDATE devices SET known = true WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = $1::text::macaddr)`, h.mac)
		}
	case 1:
		v.say("somebody writes a note about %s", v.name(h))
		h.kept = true
		for _, b := range v.both {
			b.w.exec(v.t, `UPDATE devices SET notes = 'whose is this?' WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = $1::text::macaddr)`, h.mac)
		}
	case 2, 3: // it's the same as another one
		o := v.hosts[v.r.IntN(len(v.hosts))]
		if len(o.seen) == 0 || o.visitorDevice == h.visitorDevice {
			return
		}
		v.merges++
		m := &joining{n: v.merges, stays: h.visitorDevice, goes: o.visitorDevice}
		v.say("%s is merged into %s (%d)", v.name(o), v.name(h), m.n)
		for k, b := range v.both {
			var ids [2]identity.DeviceID
			for k, h := range []*visitorHost{h, o} {
				if err := b.w.pool.QueryRow(v.t.Context(), `SELECT device_id FROM device_macs WHERE mac = $1::text::macaddr`, h.mac).Scan((*string)(&ids[k])); err != nil {
					v.fail("%s isn't there: %v", v.name(h), err)
				}
			}
			m.undo[k] = b.w.mergesDevices(v.t, b.i, fmt.Sprint(m.n), ids[0], ids[1], at, m.n%2 == 1)
		}
		v.joinings = append(v.joinings, m)
		is, untold := ordinary, time.Time{}
		switch s, g := m.stays, m.goes; {
		case s.is != ordinary && g.is != ordinary && (s.is == forVisitors || g.is == forVisitors):
			is = forVisitors
		case s.is == nobodyKnows && g.is == nobodyKnows:
			is = nobodyKnows
			if !s.untold.IsZero() && !g.untold.IsZero() {
				untold = s.untold
				if g.untold.Before(untold) {
					untold = g.untold
				}
			}
		}
		s := m.stays
		s.is, s.untold, s.ours = is, untold, s.ours || m.goes.ours || is == ordinary
		s.joined, s.known, s.kept = s.joined || m.goes.joined, s.known || m.goes.known, true
		s.seen, s.hosts = slices.Concat(s.seen, m.goes.seen), slices.Concat(s.hosts, m.goes.hosts)
		for _, o := range m.goes.hosts {
			o.visitorDevice = s
		}
	default: // it isn't after all
		k := slices.IndexFunc(v.joinings, func(m *joining) bool {
			last := v.joinings[len(v.joinings)-1]
			return m == last || last.stays != m.stays && last.goes != m.stays && last.stays != m.goes && last.goes != m.goes && len(v.joinings) == 1
		})
		if k < 0 {
			return
		}
		m := v.joinings[k]
		v.joinings = slices.Delete(v.joinings, k, k+1)
		v.say("merge %d is undone", m.n)
		for _, undo := range m.undo {
			undo(at)
		}
		s, g := m.stays, m.goes
		theirs := func(x seenAs) bool {
			return slices.ContainsFunc(g.hosts, func(h *visitorHost) bool { return h.mac == x.mac })
		}
		g.seen, s.seen = slices.DeleteFunc(slices.Clone(s.seen), func(x seenAs) bool { return !theirs(x) }), slices.DeleteFunc(slices.Clone(s.seen), theirs)
		s.hosts = slices.DeleteFunc(slices.Clone(s.hosts), func(h *visitorHost) bool { return slices.Contains(g.hosts, h) })
		g.joined = s.joined
		g.is, g.untold, g.ours, g.kept = s.is, s.untold, g.ours || s.ours, true
		for _, h := range g.hosts {
			h.visitorDevice = g
		}
	}
}

// marking changes the marks. Whose VLANs somebody enters can be wrong, or nobody has entered any.
func (v *visits) marking() {
	w, at := v.both[0].w, v.both[0].w.at(v.minute)
	if corrected && len(v.marks) > 0 && v.r.IntN(3) > 0 {
		k := v.r.IntN(len(v.marks))
		m := &v.marks[k]
		if v.r.IntN(2) == 0 {
			v.say("the mark of %s is taken off", m.cidr)
			w.exec(v.t, `UPDATE visitor_networks SET removed_at = $2 WHERE visitor_network_id = $1`, m.id, at)
			v.marks, v.changed = slices.Delete(v.marks, k, k+1), append(v.changed, markOf{})
			return
		}
		m.vlans = v.vlansOf(m.cidr)
		v.changed = append(v.changed, *m)
		v.say("the VLANs of %s are %v now", m.cidr, m.vlans)
		w.exec(v.t, `UPDATE visitor_networks SET vlans = $2, reviewed_at = NULL WHERE visitor_network_id = $1`, m.id, m.vlans)
		return
	}
	s := v.nets[1]
	if v.r.IntN(3) == 0 {
		s = v.nets[v.r.IntN(len(v.nets))]
	}
	if slices.ContainsFunc(v.marks, func(m markOf) bool { return m.cidr == s.four }) {
		return
	}
	v.ever++
	m := markOf{fmt.Sprintf("v%d", v.ever), s.four, v.vlansOf(s.four), v.r.IntN(6) == 0}
	v.say("the %s, %s, is marked with the VLANs %v, scanned: %v", s.name, m.cidr, m.vlans, m.scan)
	w.exec(v.t, `INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, vlans, marked_at, scan) VALUES ('acme', $1, 'lan', $2::text::cidr, $3, $4, $5)`, m.id, m.cidr, m.vlans, at, m.scan)
	v.marks, v.changed = append(v.marks, m), append(v.changed, m)
}

func (v *visits) vlansOf(cidr string) []int {
	switch v.r.IntN(6) {
	case 0:
		return []int{}
	case 1:
		return []int{30} // a mistake, unless it's the office
	}
	for _, s := range v.nets {
		if s.four == cidr && s.vlan != 0 {
			return []int{s.vlan}
		}
	}
	return []int{99}
}

// ---------------------------------------------------------------- what has to hold

func (v *visits) device(h *visitorHost) (id, status string, visitor bool) {
	v.t.Helper()
	rows := v.both[0].w.query(v.t, `SELECT d.device_id AS a, d.status AS b, d.visitor_since IS NOT NULL AS c FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac = $1::text::macaddr`, h.mac)
	if len(rows) != 1 {
		return "", "", false
	}
	f := strings.Fields(rows[0])
	return f[0], f[1], f[2] == "true"
}

func (v *visits) check() {
	v.t.Helper()
	w := v.both[0].w
	now := w.at(v.minute + 10)
	for _, h := range v.devices() {
		id, status, visitor := v.device(h)
		if id == "" {
			if len(h.seen) > 0 {
				v.fail("%s was seen, and isn't there", v.name(h))
			}
			continue
		}
		told := w.query(v.t, `SELECT to_char(occurred_at, 'DD HH24:MI') AS a FROM events WHERE type = 'device.new' AND NOT baseline AND device_id = $1`, id)
		if len(h.seen) == 0 {
			v.fail("%s exists without model evidence: %v", v.name(h), w.query(v.t, `SELECT type AS a,baseline AS b FROM events WHERE device_id=$1`, id))
		}
		last := h.seen[0].at
		for _, s := range h.seen {
			if s.at.After(last) {
				last = s.at
			}
		}
		if h.is == ordinary {
			if visitor {
				v.fail("%s was seen in an ordinary network, and it's still a visitor", v.name(h))
			}
			if status == "retired" && now.Sub(last) < thirtyDays*time.Minute {
				v.fail("%s was seen in an ordinary network, last %v ago, and it's hidden", v.name(h), now.Sub(last))
			}
		}
		if h.is == forVisitors && !visitor {
			v.fail("%s has only been seen in networks for visitors, and it's an ordinary device", v.name(h))
		}
		if len(told) != h.news {
			v.fail("people were told %d times of %s, want %d: %v", len(told), v.name(h), h.news, told)
		}
		if !h.ours && !h.kept {
			if loud := w.query(v.t, `SELECT type AS a, to_char(occurred_at, 'DD HH24:MI') AS b FROM events WHERE NOT baseline AND device_id = $1 AND type = ANY ('{device.new,device.returned,device.stale,device.retired,device.ip_changed,device.hostname_changed,device.updated,device.moved,device.vlan_changed,device.new_on_port}')`, id); len(loud) > 0 {
				v.fail("%s is a visitor, or nobody knows, and people hear of it: %v", v.name(h), loud)
			}
		}
		if v.onlyGuest(h) && h.is == forVisitors && !h.kept {
			if visitor && status != "retired" && now.Sub(last) > 29*time.Hour && !v.cut && v.minute-v.back > 5*60 && !v.onSwitch(h) {
				v.fail("%s is a visitor that was last seen %v ago, and it's %s", v.name(h), now.Sub(last), status)
			}
			if err := v.scanned(id); err != "" && !slices.ContainsFunc(v.marks, func(m markOf) bool { return m.scan }) {
				v.fail("%s has only been in networks for visitors, and %s", v.name(h), err)
			}
		}
	}
}

// onSwitch reports whether the switch had a device when it was last read. For all that anybody knows, it's still there.
func (v *visits) onSwitch(h *visitorHost) bool {
	v.t.Helper()
	for _, h := range h.hosts {
		if len(v.both[0].w.query(v.t, `SELECT 1 AS a FROM locations WHERE mac = $1::text::macaddr AND current`, h.mac)) > 0 {
			return true
		}
	}
	return false
}

// scanned says so if a device would be scanned.
func (v *visits) scanned(id string) string {
	v.t.Helper()
	b := v.both[0]
	tx, err := b.w.pool.Begin(v.t.Context())
	if err != nil {
		v.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(v.t.Context())) }()
	scans, err := results.Scans(v.t.Context(), tx, "acme", identity.DeviceID(id), b.w.at(v.minute+10))
	if err != nil {
		v.t.Fatal(err)
	}
	for _, s := range scans {
		if s.State != results.Visiting && s.State != results.NoAddress && s.State != results.Unsettled {
			return fmt.Sprintf("it would be scanned: %+v", s)
		}
	}
	return ""
}

// stays checks that nothing grows if nothing happens.
func (v *visits) stays() {
	v.t.Helper()
	w := v.both[0].w
	count := func() map[string]string {
		out := map[string]string{}
		for _, table := range []string{"events", "location_history", "binding_history", "device_name_history", "locations", "bindings", "devices", "device_days", "device_aliases"} {
			out[table] = w.query(v.t, `SELECT count(*) AS a FROM `+table)[0]
		}
		return out
	}
	v.pass(v.minute + 50*60) // whatever was still to happen
	v.settle()
	before := count()
	for range 3 {
		v.minute += 2
		v.settle()
	}
	if after := count(); !maps.Equal(before, after) {
		v.fail("nothing has happened, and there's more:\n%v\n%v", before, after)
	}
}

// A delayed office reading reopens a hidden guest immediately (see
// TestAVisitorThatWasInTheOfficeIsntHidden). Without the mark, a stale
// device records the same reading as late until the next sweep. Compare
// the union only for that pair, with identical first and last evidence.
func (v *visits) lateOfficeBindings(rows []string) []string {
	joined := v.both[0].w.query(v.t, `SELECT host(b.ip) AS a,b.mac AS b,extract(epoch FROM b.opened_at) AS c,extract(epoch FROM b.last_observed) AS d
        FROM bindings b JOIN devices d USING(org_id,device_id)
        WHERE b.closed_at IS NULL AND b.opened_at=d.joined_at AND EXISTS
            (SELECT 1 FROM events e WHERE e.device_id=d.device_id AND e.org_id=d.org_id AND e.type='device.retired' AND e.baseline AND e.occurred_at>b.opened_at)`)
	for _, entry := range joined {
		f := strings.Fields(entry)
		pair := v.both[1].w.query(v.t, `SELECT to_char(l.opened_at,'DD HH24:MI') AS a,to_char(b.opened_at,'DD HH24:MI') AS b
            FROM bindings l JOIN bindings b USING(org_id,device_id,mac,ip,address_space_id)
            WHERE l.close_reason='late' AND b.closed_at IS NULL AND l.closed_at<b.opened_at
            AND host(l.ip)=$1 AND l.mac::text=$2 AND extract(epoch FROM l.opened_at)::text=$3 AND extract(epoch FROM b.last_observed)::text=$4
            AND EXISTS (SELECT 1 FROM events e WHERE e.org_id=l.org_id AND e.device_id=l.device_id AND e.type='device.stale' AND e.occurred_at BETWEEN l.closed_at AND b.opened_at)`, f[0], f[1], f[2], f[3])
		if len(pair) != 1 {
			continue
		}
		prefix := f[0] + " " + f[1]
		late, open := slices.Index(rows, prefix+" false "+pair[0][:8]), slices.Index(rows, prefix+" true "+pair[0][9:])
		if late >= 0 && open > late {
			rows[late] = prefix + " true " + pair[0][:8]
			rows = slices.Delete(rows, open, open+1)
		}
	}
	return rows
}

// withoutMarks takes all marks off, and compares with the world that never had any.
func (v *visits) withoutMarks() {
	v.t.Helper()
	w := v.both[0].w
	v.say("all marks are taken off")
	w.exec(v.t, `UPDATE visitor_networks SET removed_at = $1`, w.at(v.minute))
	v.marks = nil
	v.minute += 5
	v.settle()
	for what, sql := range map[string]string{
		"devices":   `SELECT m.mac AS a, d.kind AS b, d.status AS c, d.visitor_since IS NULL AS d, to_char(d.first_seen, 'DD HH24:MI') AS e, to_char(d.last_seen, 'DD HH24:MI') AS f FROM device_macs m JOIN devices d USING (org_id, device_id) ORDER BY 1`,
		"addresses": `SELECT host(ip) AS a, mac AS b, closed_at IS NULL AS c, to_char(opened_at, 'DD HH24:MI') AS d FROM bindings ORDER BY 1, 2, 4`,
		// The last port of one that was hidden is in the history.
		"ports": `SELECT DISTINCT mac AS a, vlan AS b, port AS c FROM (SELECT mac, vlan, port FROM locations UNION ALL SELECT mac, vlan, port FROM location_history) l ORDER BY 1, 2, 3`,
	} {
		is, never := w.query(v.t, sql), v.both[1].w.query(v.t, sql)
		if what == "addresses" && !slices.Equal(is, never) {
			never = v.lateOfficeBindings(never)
		}
		if what == "devices" && len(is) == len(never) {
			// Correcting a mark restores a hidden device as stale (TestIntegrationMarkWithAWrongVLAN).
			// A switch-only device that left has no address for absence checks, so the other
			// world can still call it active. Require the retirement and the departure.
			for k, row := range is {
				if row == never[k] || strings.Replace(row, " stale ", " active ", 1) != never[k] {
					continue
				}
				mac := strings.Fields(row)[0]
				for _, h := range v.hosts {
					if h.mac != mac || slices.ContainsFunc(h.seen, func(s seenAs) bool { return s.ip.IsValid() }) {
						continue
					}
					if len(w.query(v.t, `SELECT 1 FROM events e JOIN device_macs m USING (org_id, device_id)
						WHERE m.mac = $1::text::macaddr AND e.type = 'device.retired' AND e.baseline
						AND NOT EXISTS (SELECT 1 FROM locations l WHERE l.org_id = m.org_id AND l.mac = m.mac AND l.current)`, mac)) > 0 {
						is[k] = never[k]
					}
				}
			}
		}
		if !slices.Equal(is, never) {
			for k, b := range v.both {
				v.say("world %d:", k)
				for _, h := range v.hosts {
					if (what == "devices" || what == "addresses") && !slices.Equal(filter(is, h.mac), filter(never, h.mac)) {
						v.log = append(v.log, v.name(h)+": "+strings.Join(filter(b.w.query(v.t, sql), h.mac), ""))
						v.log = append(v.log, b.w.query(v.t, `SELECT host(ip) AS a, to_char(opened_at, 'DD HH24:MI') AS b, to_char(closed_at, 'DD HH24:MI') AS c, close_reason AS d FROM bindings b JOIN device_macs m USING (org_id, device_id) WHERE m.mac = $1::text::macaddr ORDER BY opened_at`, h.mac)...)
						v.log = append(v.log, b.w.query(v.t, `SELECT port AS a, vlan AS b, current AS c, to_char(last_seen, 'DD HH24:MI') AS d FROM locations WHERE mac = $1::text::macaddr`, h.mac)...)
						v.log = append(v.log, b.w.query(v.t, `SELECT type AS a, to_char(occurred_at, 'DD HH24:MI') AS b, baseline AS c FROM events JOIN device_macs m USING (org_id, device_id) WHERE m.mac = $1::text::macaddr ORDER BY occurred_at`, h.mac)...)
					}
				}
			}
			v.fail("without marks, the %s are\n  %s\nand if there had never been one\n  %s", what, strings.Join(is, "\n  "), strings.Join(never, "\n  "))
		}
	}
	// And people hear the same from then on.
	since := w.at(v.minute)
	v.minute += float64(9 + v.r.IntN(3)) // before, at or after the correction
	const hear = `SELECT type AS a, to_char(occurred_at, 'DD HH24:MI') AS b, (SELECT min(m.mac::text) FROM device_macs m WHERE m.device_id = e.device_id) AS c FROM events e WHERE NOT baseline AND occurred_at > $1 ORDER BY 3, 2, 1`
	v.say("the switch is read, and everybody is there again")
	for _, h := range v.hosts {
		h.silent = false
	}
	v.tell(v.minute, v.n.read(v.t, w, w.at(v.minute), "access-1")...)
	v.pass(v.minute + 130)
	is, never := w.query(v.t, hear, since), v.both[1].w.query(v.t, hear, since)
	if !slices.Equal(is, never) {
		v.fail("once the marks are gone, people hear\n  %s\nand if there had never been one\n  %s", strings.Join(is, "\n  "), strings.Join(never, "\n  "))
	}
}

func filter(lines []string, with string) (out []string) {
	for _, l := range lines {
		if strings.Contains(l, with) {
			out = append(out, l)
		}
	}
	return out
}
