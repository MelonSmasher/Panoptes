package identity

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// Poll says that a polled device answered over SNMP, and what that says about its place in
// the inventory. Its interfaces' MACs are the device's own, so what's known by one of them is part
// of it. But it's only the device that says so. One that somebody has broken into can list
// whatever it likes, and a host with virtual machines may list theirs. So it goes by what else is known of
// each MAC (see Poll.whose).
type Poll struct {
	Org OrgID
	// Device is its record, or "" if it has none yet.
	Device DeviceID
	// MACs are the ones on its interfaces, if they were read.
	MACs []MAC
	// Address is where it answered.
	Address AddrKey
	// Seen has what eyes have seen of those MACs, and of the ones that the device has already. One that isn't
	// in it hasn't been seen at any address.
	Seen map[MAC]Seen
	// Name is what the user calls the device, and SystemName what it calls itself.
	Name, SystemName string
	// New says that the device is new here: it has only just begun to answer, and somebody looks at what
	// comes of it. After that, only MACs are that nobody had seen before Since.
	New   bool
	Since time.Time
	// Interfaces and Addresses are when the last reading of each but one began, or zero. What was so before that
	// was still so at two readings.
	Interfaces, Addresses time.Time
	// Space and Site are where it is, and At is when it answered. That can't be in the future.
	Space    SpaceID
	Site     SiteID
	At       time.Time
	Reporter string
	// Baseline marks one from the first complete cycle of new coverage.
	Baseline bool

	// answering is what answers returns, for as long as a poll is worked in.
	answering MAC
}

// Seen is what eyes have seen of a MAC that a polled device lists, or has listed. Only what shows the MAC at
// an address counts: an eye has seen a packet with both. What any switch says doesn't, nor does a name, or an
// address that no host can have.
type Seen struct {
	// Answering is since when it's been seen at the address that the device is polled at. Zero: never.
	Answering time.Time
	// Anywhere says that it's been seen at some address, Listed at one that the device lists, or at one that it listed
	// back then, and AtInterface at one that it lists for just that interface.
	Anywhere, Listed, AtInterface bool
	// Strange is since when it's been seen at an address that the device doesn't list. It's zero if the device
	// doesn't list any of that kind, apart from the one that it's polled at: then its list says nothing.
	Strange time.Time
	// Left is when it was seen at an address for the first time after the device had stopped listing it. It's zero if
	// it hasn't been.
	Left time.Time
	// Elsewhere says that another switch has it on a port that doesn't lead to the device, or had it there last,
	// or that the device has it on one of its own ports.
	Elsewhere bool
	// Joined says that what had it has turned out to be the device (see Engine.Join), and that nobody has taken that back.
	Joined bool
	// Apart is when somebody has looked at both, and what answers with it wasn't what answers where the device is polled. It's zero if there's
	// no such look, or if it hasn't joined.
	Apart time.Time
}

// Whose is what's known about whom a MAC belongs to.
type Whose int

const (
	// NotKnown changes nothing: whoever has the MAC keeps it.
	NotKnown Whose = iota
	// TheDevices means that it's on an interface of the polled device.
	TheDevices
	// SomebodyElses means that the polled device only says so.
	SomebodyElses
)

func (w Whose) String() string {
	return []string{"not known", "the device's", "somebody else's"}[w]
}

// whose decides whom a MAC belongs to that a polled device lists, or has already. who is the device that has
// it. The same goes for a MAC that the device may get, for one that it may keep, and for one that it has to
// give back. The first row that fits counts:
//
//	 1  a user has decided                                                      as decided
//	 2  it's been seen where the device is polled                               the device's
//	 3  it has a name that isn't the device's                                   somebody else's
//	 4  it's kin to what answers where the device is polled                     the device's
//	12  what had it has turned out to be the device (see Engine.Join), and it
//	    hasn't been seen since the device stopped listing it. If it has, row 6
//	    counts for it, whatever addresses the device lists                      the device's
//	    Only that somebody has looked since, and they were two after all        somebody else's
//	 5  it's been seen at addresses, but never at one that the device lists     somebody else's, or not known if
//	                                                                            the device lists none of that kind
//	 6  the device has stopped listing it, and it's been seen since             somebody else's
//	 7  nobody has seen what answers. The device is new here, or the MAC is.
//	    And it's never been seen at an address. Or it has at one that the
//	    device lists for just that interface, and it has no name that only
//	    the device itself says is its own                                       the device's
//	 8  nobody has seen what answers                                            not known
//	 9  it has a name that only the device itself says is its own, or it's
//	    plugged in elsewhere                                                    not known
//	10  the device is new here, or the MAC is                                   the device's
//	11  anything else                                                           not known
//
// So where a device is plugged in never takes a MAC away from another: a firewall can have each of its legs on
// another port of a switch. Rows 3, 5, 6 and the end of 12 only count once two readings have begun after what they're about.
// Until then, it's not known: an address that has just been set up isn't in the device's list yet.
//
// docs/decisions/20261223-ingest-whose-a-mac-is.md has what an honest network pays for this, and what somebody
// gains who has broken into a switch.
func (p Poll) whose(st *State, m MAC, who *Device) (Whose, int) {
	seen, answers := p.Seen[m], p.answering
	settled := func(row int, since, reading time.Time) (Whose, int) {
		if !reading.After(since) {
			return NotKnown, row
		}
		return SomebodyElses, row
	}
	isNew := p.New || !who.FirstSeen.Before(p.Since)
	own := who.ID == p.Device
	switch {
	case !own && who.byHand():
		return SomebodyElses, 1
	case own && who.byHand(): // that's about all of its MACs: the one that answers isn't marked (see ApplyPoll)
		return TheDevices, 1
	case !seen.Answering.IsZero():
		return TheDevices, 2
	}
	copied, foreign, named := false, false, time.Time{}
	for _, n := range who.Names {
		switch {
		case n.Source == NameUser || n.Source == NameRDNS || n.MAC != m && (own || !n.MAC.IsZero()):
		case p.goesBy(st, n.Name):
			copied = copied || answers.IsZero() && !sameName(n.Name, p.Name)
		case sameName(n.Name, p.SystemName):
			copied = true
		default:
			foreign, named = true, earliest(named, n.First) // one that it's had for long is enough
		}
	}
	switch {
	case foreign:
		return settled(3, named, p.Interfaces)
	case kin(answers, m):
		return TheDevices, 4
	case own && seen.Joined && !seen.Apart.IsZero():
		return settled(12, seen.Apart, p.Interfaces)
	case own && seen.Joined && seen.Left.IsZero():
		return TheDevices, 12
	case own && seen.Joined: // that the device listed it was one of the reasons
		return settled(6, seen.Left, p.Interfaces)
	case seen.Anywhere && !seen.Listed && seen.Strange.IsZero():
		return NotKnown, 5
	case seen.Anywhere && !seen.Listed:
		return settled(5, seen.Strange, p.Addresses)
	case !seen.Left.IsZero():
		return settled(6, seen.Left, p.Interfaces)
	case answers.IsZero() && isNew && (!seen.Anywhere || seen.AtInterface && !copied):
		return TheDevices, 7
	case answers.IsZero():
		return NotKnown, 8
	case copied || seen.Elsewhere:
		return NotKnown, 9
	case isNew:
		return TheDevices, 10
	}
	return NotKnown, 11
}

// host decides whether a host is part of the polled device. It is if all of its MACs are the device's.
func (p Poll) host(st *State, o *Device) Whose {
	out := TheDevices
	for _, m := range o.MACs {
		w := NotKnown
		if slices.Contains(p.MACs, m.MAC) {
			w, _ = p.whose(st, m.MAC, o)
		}
		switch w {
		case SomebodyElses:
			return w
		case NotKnown:
			out = w
		}
	}
	return out
}

// answers returns the first MAC that was seen where the device is polled, of those that it lists or has
// listed, or zero. It mustn't change later, or the device could be led from one kin to the next.
func (p Poll) answers() MAC {
	var first MAC
	for m, s := range p.Seen {
		if !s.Answering.IsZero() && (first.IsZero() || cmp.Or(s.Answering.Compare(p.Seen[first].Answering), m.Compare(first)) < 0) {
			first = m
		}
	}
	return first
}

// Sure returns the MACs that are surely the device's, by what's been seen and by what they look like. A port
// where one of them is leads to the device.
func (p Poll) Sure() []MAC {
	var out []MAC
	answers := p.answers()
	for m, s := range p.Seen {
		if !s.Answering.IsZero() || kin(answers, m) {
			out = append(out, m)
		}
	}
	slices.SortFunc(out, MAC.Compare)
	return out
}

// goesBy reports whether a name is the polled device's: a user has given it that, or what answers has been
// heard with it. What the device calls itself is only its word.
func (p Poll) goesBy(st *State, name string) bool {
	if sameName(name, p.Name) {
		return true
	}
	answers := p.answering
	who := st.owner(answers, p.Space)
	if who == nil || answers.IsZero() {
		return sameName(name, p.SystemName)
	}
	return slices.ContainsFunc(who.Names, func(n Name) bool {
		return n.MAC == answers && n.Source != NameRDNS && n.Source != NameUser && sameName(n.Name, name)
	})
}

// ErrNotInfrastructure means that a device isn't one that's polled.
var ErrNotInfrastructure = errors.New("identity: the device isn't a polled one")

// A row-locking loader can look up all MAC owners in a stable order
// without taking device locks before their addresses are known.
type pollPlanner interface {
	PlanPollOwners(ctx context.Context, org OrgID, macs []MAC) ([]DeviceID, error)
}

// OwnerMACs lists the MACs whose owners LoadPoll needs. The MAC that
// answered may belong to an older reading of the interfaces.
func (p Poll) OwnerMACs() []MAC {
	macs := p.MACs
	if answers := p.answers(); !answers.IsZero() {
		macs = append(slices.Clone(macs), answers)
	}
	return macs
}

// LoadPoll reads what ApplyPoll needs.
func (e *Engine) LoadPoll(ctx context.Context, l Loader, p Poll) (*State, error) {
	var ids []DeviceID
	if p.Device != "" {
		ids = append(ids, p.Device)
	}
	macs := p.OwnerMACs()
	if plan, ok := l.(pollPlanner); ok && len(macs) > 0 {
		owners, err := plan.PlanPollOwners(ctx, p.Org, macs)
		if err != nil {
			return nil, err
		}
		st, err := e.LoadDevices(ctx, l, p.Org, append(ids, owners...)...)
		if err != nil {
			return nil, err
		}
		// A MAC may have moved while we waited. Even a new owner with
		// no bindings must be loaded, so restart with the new set.
		current, err := plan.PlanPollOwners(ctx, p.Org, macs)
		if err != nil {
			return nil, err
		}
		if !slices.Equal(owners, current) {
			return nil, ErrBindingsChanged
		}
		return st, nil
	}
	if len(macs) > 0 {
		owners, err := l.Devices(ctx, p.Org, macs, nil)
		if err != nil {
			return nil, fmt.Errorf("identity: load devices: %w", err)
		}
		for _, d := range owners {
			ids = append(ids, d.ID)
		}
	}
	return e.LoadDevices(ctx, l, p.Org, ids...)
}

// sameName compares names without their domains.
func sameName(a, b string) bool {
	short := func(s string) string { s, _, _ = strings.Cut(s, "."); return strings.ToLower(strings.TrimSpace(s)) }
	return short(a) == short(b)
}

// itself returns the device that a user has merged or split and that's the polled one, or nil.
func (p Poll) itself(st *State) *Device {
	answers := p.answering
	if d := st.owner(answers, p.Space); !answers.IsZero() && d != nil && d.byHand() && d.Kind != KindInfrastructure {
		return d
	}
	return nil
}

// ApplyPoll notes that a polled device is there, and returns its ID. The first time, the device
// that has one of its MACs becomes the polled one, or a new one is made. If several have its
// MACs, they're merged into one: they were its interfaces all along. A device that isn't known to be
// one of its interfaces stays what it is, with its MACs, and Changes.NotItsOwn lists it. So
// does another polled device, and one that a user has merged or split. That one can still become the polled
// one itself, if it's what answers. A MAC that turns out to be somebody else's becomes a device of its own
// again, unless it's the last one that the device has.
func (e *Engine) ApplyPoll(st *State, p Poll, now time.Time) (DeviceID, *Changes, error) {
	if p.Org != st.org {
		return "", nil, fmt.Errorf("identity: poll for organization %q, state for %q", p.Org, st.org)
	}
	if st.used {
		return "", nil, errors.New("identity: state already used")
	}
	r := e.start(st, now)
	p.answering = p.answers()
	s := sighting{space: p.Space, site: p.Site, method: MethodSNMPAddresses, reporter: p.Reporter, at: stamp(p.At), baseline: p.Baseline}

	var d *Device
	if p.Device != "" {
		if d = st.device(p.Device); d == nil {
			return "", nil, notLoaded("device", p.Device)
		}
	}
	if d == nil {
		if d = p.itself(st); d != nil {
			for i := range d.MACs {
				// It takes nobody's word that this one is its own. So it's an interface like any other (see
				// Loader.InfrastructureMACs).
				d.MACs[i].ByHand = d.MACs[i].ByHand && d.MACs[i].MAC != p.answering
			}
		}
	}
	var others []*Device
	for _, m := range p.MACs {
		o := st.owner(m, p.Space)
		switch {
		case o == nil || o == d || o.Kind == KindInfrastructure || slices.Contains(others, o):
			continue
		}
		if w := p.host(st, o); w == TheDevices {
			others = append(others, o)
		} else {
			r.out.NotItsOwn = append(r.out.NotItsOwn, Claimed{Host{Device: o.ID, MAC: m}, w == SomebodyElses})
		}
	}
	// What people know it as stays, and then what it's been known as for the longest.
	slices.SortFunc(others, func(a, b *Device) int {
		mine := func(d *Device) int {
			if d.kept() {
				return 0
			}
			return 1
		}
		return cmp.Or(cmp.Compare(mine(a), mine(b)), a.FirstSeen.Compare(b.FirstSeen), cmp.Compare(a.ID, b.ID))
	})
	if d == nil && len(others) > 0 {
		d, others = others[0], others[1:]
	}
	if d == nil {
		d = &Device{
			ID: DeviceID(e.cfg.NewID()), Org: p.Org, Kind: KindInfrastructure, Status: StatusActive, StatusAt: s.at, FirstSeen: s.at,
		}
		st.addDevice(d)
		r.emit(Event{Type: EventNew, At: s.at, Baseline: s.baseline, Space: s.space}, d)
	}
	d.Kind, d.Randomized, d.ClaimBroken = KindInfrastructure, false, false
	for _, o := range others {
		r.merge(o, d)
	}
	d.neverVisits()         // and so isn't what's split off from it
	taken := map[MAC]bool{} // also if a user has given it to a host in just one address space
	for k := range st.macs {
		taken[k.mac] = true
	}
	for _, m := range p.MACs {
		if !taken[m] {
			d.MACs, taken[m] = append(d.MACs, DeviceMAC{MAC: m}), true
		}
	}
	st.addDevice(d)
	if p.Device != "" && len(p.MACs) > 0 {
		for _, m := range slices.Clone(d.MACs) {
			if m.Space != "" || len(d.MACs) < 2 {
				continue
			}
			if w, _ := p.whose(st, m.MAC, d); w != SomebodyElses {
				continue
			}
			if _, err := r.splitOff(d, m.MAC, ""); err != nil {
				return "", nil, err
			}
		}
	}
	d.Conflicts = nil // a router has the same MAC in each of its networks
	r.touch(d, s)
	r.collect()
	return d.ID, &r.out, nil
}

// Release makes a device that isn't polled any more one like all the others, known by its MACs.
// One without any is retired. st comes from LoadDevices. No address record may call it its
// router any more.
func (e *Engine) Release(st *State, id DeviceID, now time.Time) (*Changes, error) {
	if st.used {
		return nil, errors.New("identity: state already used")
	}
	r := e.start(st, now)
	d := st.devices[id]
	switch {
	case d == nil:
		return nil, notLoaded("device", id)
	case d.Kind != KindInfrastructure:
		return nil, ErrNotInfrastructure
	}
	d.Kind = KindMAC
	d.Randomized = r.randomized(d)
	if len(d.MACs) == 0 {
		for _, b := range st.holds[d.ID] {
			if b.Open() {
				r.close(b, r.now, CloseRetired)
			}
		}
		if d.Status != StatusRetired {
			r.retire(d, r.now)
		}
	}
	r.collect()
	return &r.out, nil
}

// lists reports whether a MAC is one of those that the polled device lists whose own address it is.
func (st *State) lists(addr *Address, m MAC) bool {
	d := st.owner(m, addr.Key.Space)
	return d != nil && d == st.device(addr.Router) || slices.Contains(addr.Shared, m)
}

// otherGear reports whether a MAC at the address where a polled device is read is another polled device's. That one has
// got the address, or takes it. As long as nobody is known to have the address itself, that's any polled device. At the
// other addresses that a device lists, polled ones aren't against each other: two routers can share one of those, and
// both answer for it.
func (st *State) otherGear(addr *Address, m MAC) bool {
	if addr == nil || !addr.Polled || st.lists(addr, m) {
		return false
	}
	d := st.owner(m, addr.Key.Space)
	return d != nil && d.Kind == KindInfrastructure
}

// atHome reports whether what's seen at a polled device's own address is that device. What has one of
// the MACs that it lists is. Some devices don't list all of theirs, so any other one will do too, as
// long as it's the only one there, and the device still answers there (see stillAnswers). If the device is seen there with a MAC that it lists, or a virtual
// gateway that it's behind, or another MAC that already counts as the device, then this one is somebody
// else, and takes part in contests like any host.
//
// Until any of those has been seen there, others count as the device. That depends on the order, but not
// for long: after that, they're somebody else from their next sighting on (see intrude).
//
// Only IPv4 addresses have contests, and a log of who was seen.
func (st *State) atHome(addr *Address, s sighting) bool {
	k := addr.Key
	if st.lists(addr, s.mac) {
		return true
	}
	if d := st.owner(s.mac, k.Space); d != nil && d.Kind == KindInfrastructure {
		return !st.otherGear(addr, s.mac)
	}
	contest := addr.contestAt(s.at)
	open := st.openAt(k)
	router := idOf(st.device(addr.Router))
	if slices.ContainsFunc(st.at[k], func(b *Binding) bool {
		if !b.has(s.mac) || b.CloseReason != CloseContested || st.holder(b) == router {
			return false
		}
		if contest != nil && contest.includes(b.OpenedAt) {
			return true
		}
		// Moving older evidence off the router can extend this binding into
		// stillAnswers' window. Replaying the same sighting must not then
		// count it for the router too, or disturb a later router binding.
		return (open == nil || st.holder(open) != router || !open.has(s.mac)) &&
			b.LastBound.Equal(s.at) && b.accounts(s.method, s.reporter, s.at)
	}) {
		return false
	}
	mine := func(MAC) bool { return false }
	if open != nil && st.holder(open) == router && !open.has(s.mac) {
		mine = open.has
	}
	return !slices.ContainsFunc(st.seenAround(k, s.at), func(o Sighting) bool {
		_, gateway := ParseVirtualGateway(o.MAC)
		return o.MAC != s.mac && (gateway || st.lists(addr, o.MAC) || mine(o.MAC))
	}) && st.stillAnswers(addr, s)
}

// stillAnswers reports whether a polled device has answered at its own address since somebody else's MAC turned up
// there. If it has, the MAC is one that it doesn't list, and that was found before the device was. If it hasn't, the
// device may have been given another address, and somebody else this one. The same goes for an answer that's older than
// contests look back, however long the MAC has been there, if a reading has failed since. If none has, nobody has asked,
// because the eye is off or the login is held back, and silence says nothing.
//
// A MAC that nobody has counts as the device, unless it's a newcomer (see newcomer).
func (st *State) stillAnswers(addr *Address, s sighting) bool {
	k, window, since := addr.Key, 3*minContestWindow, s.at
	if w, _ := st.contestWindow(k, s.at); 3*w > window {
		window = 3 * w
	}
	d := st.owner(s.mac, k.Space)
	if d == nil {
		return !st.newcomer(addr, s)
	}
	for _, o := range st.seenAround(k, s.at) {
		if o.MAC == s.mac {
			since = earliest(since, o.At)
		}
	}
	// What the device answered while it was seen there itself, or shortly after, says nothing about the other one.
	var itself time.Time
	open := st.openAt(k)
	for _, b := range st.at[k] {
		if st.holder(b) == idOf(st.device(addr.Router)) && !b.has(s.mac) {
			itself = latest(itself, b.lastSeenByOthers())
		}
		// One that ended is about another time that it was there, and one that had other MACs too doesn't tell since
		// when this one has been. But if the device's own row has followed right after it, nothing else ended it than
		// this very question, and it has to get the same answer the next time.
		handed := b.CloseReason == CloseTaken && open != nil && st.holder(open) == idOf(st.device(addr.Router)) && b.ClosedAt.Equal(open.OpenedAt)
		if b.MAC != s.mac || len(b.Earlier) > 0 || !b.Open() && !handed && (b.CloseReason != CloseContested || b.LastBound.Before(s.at.Add(-window))) {
			continue
		}
		for _, src := range b.Sources {
			if src.Method.showsUse() && src.Method != MethodSNMPAddresses {
				since = earliest(since, latest(src.First, b.OpenedAt))
			}
		}
	}
	if !itself.IsZero() {
		since = latest(since, itself.Add(window))
	}
	return addr.Answered.After(since) && (!addr.Answered.Before(s.at.Add(-window)) || !addr.Failed.After(addr.Answered))
}

// cameThere returns when a sighting's MAC was first seen at its address. It's only known where loadNewcomers has looked.
func (st *State) cameThere(s sighting) (came time.Time, known bool) {
	first, known := st.firsts[Visit{s.key, s.mac}]
	came = earliest(first, s.at)
	for _, o := range st.sightings[s.key] {
		if o.MAC == s.mac {
			came = earliest(came, o.At)
		}
	}
	return came, known
}

// newcomer reports whether a MAC that nobody has is somebody else's at a polled device's own address, and not one that
// the device doesn't list. It can only be somebody's who came after the device answered last. One that was there before
// that counted as the device, and it answered. If a MAC has been there for as long as the log is sure to go back, nobody can
// tell. If somebody else had the address already when it was seen, the device has to have been silent for
// as long as contests look back. Otherwise the device had the address last. Then a reading has to have failed since the MAC
// came, it has to have been there for as long as contests look back, so that an answer in an eye's outbox had time to
// arrive, and nobody else may have been seen meanwhile.
//
// It can still be the device: a changed passphrase looks the same. Then the device gets its address back with its next
// answers, like from anybody else (see stillAnswers), and what's left is a device without an address, which goes stale. They
// aren't made one again by themselves unless the device lists the MAC (see ApplyPoll): nobody could take that back, and
// from here nobody can tell whether it was a printer.
func (st *State) newcomer(addr *Address, s sighting) bool {
	if addr == nil || addr.Router == "" || !s.key.IP.Is4() || st.lists(addr, s.mac) || addr.contestAt(s.at) != nil {
		return false
	}
	if _, gateway := ParseVirtualGateway(s.mac); gateway || st.owner(s.mac, addr.Key.Space) != nil {
		return false
	}
	window, _ := st.contestWindow(addr.Key, s.at)
	window *= 3
	came, known := st.cameThere(s)
	if !known || !addr.Answered.Before(came) || !came.After(s.at.Add(window-st.horizon)) {
		return false
	}
	if open := st.openAt(addr.Key); open != nil && !open.MAC.IsZero() && st.holder(open) != idOf(st.device(addr.Router)) && !open.OpenedAt.After(s.at) {
		return addr.Answered.Before(s.at.Add(-window))
	}
	return addr.Polled && addr.Failed.After(came) && !s.at.Before(came.Add(window)) &&
		!slices.ContainsFunc(st.seenAround(addr.Key, s.at), func(o Sighting) bool { return o.MAC != s.mac })
}

// stoodIn reports whether a MAC has counted as a polled device at that one's own address until now. If it's another device
// again, that isn't back: the polled one is silent.
func (st *State) stoodIn(s sighting) bool {
	addr, open := st.addrs[s.key], st.openAt(s.key)
	return addr != nil && addr.Router != "" && open != nil && st.holder(open) == idOf(st.device(addr.Router)) && open.has(s.mac)
}

// hasLeft reports whether a polled device is no longer at its own address when somebody else is seen there: for as
// long as contests look back, it hasn't answered a reading there, and nothing has been seen there that could be it.
// Its record can go on naming the address for weeks. Whoever has the address meanwhile has it like any other. If it
// turns out late that the device had been there after all, whoever has it by then keeps it until the device is seen
// there again.
func (st *State) hasLeft(addr *Address, dev *Device, s sighting) bool {
	if dev == nil || !s.key.IP.Is4() {
		return false
	}
	open := st.openAt(addr.Key)
	if open != nil && !open.MAC.IsZero() && st.holder(open) == dev.ID && !s.at.Before(open.OpenedAt) {
		return true
	}
	if addr.contestAt(s.at) != nil {
		return false
	}
	window, _ := st.contestWindow(addr.Key, s.at)
	from, router := s.at.Add(-3*window), idOf(st.device(addr.Router))
	// Who has counted as the device there is still taken for it as long as nobody has asked. Anybody else doesn't have to
	// wait for that: of a device without an eye, or whose login is held back, no reading ever fails.
	if !addr.Failed.After(addr.Answered) && slices.ContainsFunc(st.at[addr.Key], func(b *Binding) bool { return st.holder(b) == router && b.has(s.mac) }) {
		return false
	}
	return addr.Answered.Before(from) && !slices.ContainsFunc(st.seenAround(addr.Key, s.at), func(o Sighting) bool {
		_, gateway := ParseVirtualGateway(o.MAC)
		return !o.At.After(s.at) && o.MAC != s.mac && (gateway || st.lists(addr, o.MAC) || st.owner(o.MAC, addr.Key.Space) == nil ||
			open != nil && st.holder(open) == router && open.has(o.MAC))
	})
}

// sides returns which side each sighting in the log of an address is on (see who). At a polled device's own
// address, a MAC that has been counted as the device is on its side (see atHome). And if a virtual gateway
// is seen there around that time, the device isn't against it, so it's on the gateway's.
func (st *State) sides(k AddrKey) func(MAC, time.Time) DeviceID {
	addr := st.addrs[k]
	if addr == nil || addr.Router == "" && !addr.Polled {
		return func(m MAC, _ time.Time) DeviceID { return st.who(m, k.Space) }
	}
	if addr.Router == "" {
		return func(m MAC, at time.Time) DeviceID {
			if g := st.gatewayAt(k, at); !g.IsZero() && st.otherGear(addr, m) {
				return st.who(g, k.Space)
			}
			return st.who(m, k.Space)
		}
	}
	router := idOf(st.device(addr.Router))
	return func(m MAC, at time.Time) DeviceID {
		who := st.who(m, k.Space)
		if slices.Contains(addr.Shared, m) {
			who = router
		}
		// The first one there counts as the device until the device itself is seen (see atHome). Then it never was.
		if st.owner(m, k.Space) == nil && slices.ContainsFunc(st.at[k], func(b *Binding) bool { return b.has(m) && st.holder(b) == router }) && !st.listedAround(addr, at) {
			who = router
		}
		if g := st.gatewayAt(k, at); (who == router || st.otherGear(addr, m)) && !g.IsZero() {
			return st.who(g, k.Space)
		}
		return who
	}
}

// listedAround reports whether a MAC that a polled device lists was seen at its own address around a time.
func (st *State) listedAround(addr *Address, at time.Time) bool {
	return slices.ContainsFunc(st.seenAround(addr.Key, at), func(o Sighting) bool { return st.lists(addr, o.MAC) })
}

// seenAround returns who was seen at an address from three windows before a time to three after it.
func (st *State) seenAround(k AddrKey, at time.Time) []Sighting {
	window, _ := st.contestWindow(k, at)
	log := st.sightings[k]
	from := sort.Search(len(log), func(i int) bool { return !log[i].At.Before(at.Add(-3 * window)) })
	until := sort.Search(len(log), func(i int) bool { return log[i].At.After(at.Add(3 * window)) })
	return log[from:until]
}

// gatewayAt returns the MAC of a virtual gateway that was seen at an address around a time, or zero.
func (st *State) gatewayAt(k AddrKey, at time.Time) MAC {
	for _, s := range st.seenAround(k, at) {
		if _, ok := ParseVirtualGateway(s.MAC); ok {
			return s.MAC
		}
	}
	return MAC{}
}

// intrude files the sighting of somebody else at a polled device's own address. That one doesn't get the
// address, because the device has just been seen there too. If the device is seen again, it's a contest.
func (r *run) intrude(addr *Address, dev *Device, s sighting) {
	r.outOf(addr, dev, s)
	if _, covered := r.st.contestWindow(addr.Key, s.at); covered || addr.contestAt(s.at) != nil {
		if !r.st.known(s) {
			r.bindContested(addr, dev, s)
			r.news[addr.Key] = append(r.news[addr.Key], around(s))
		}
		return
	}
	// Where nobody sweeps, there are no contests. Then it's still noticed if two reporters say different
	// things.
	for _, b := range r.st.at[addr.Key] {
		if r.st.holder(b) != idOf(r.st.device(addr.Router)) {
			continue
		}
		if who := b.vouches(s.reporter, s.at); who != "" {
			r.dispute(b, dev.ID, who, s.reporter, s.at)
			return
		}
	}
}

// unmask makes others at a polled device's own address somebody else, if the device was seen there before they were,
// and that's only known now. If all of it had come in time, they'd have been that from then on (see atHome).
// Somebody who has a device of their own was somebody else before that, too.
func (r *run) unmask(addr *Address, s sighting) {
	k, router := addr.Key, idOf(r.st.device(addr.Router))
	if s.method == MethodSNMPAddresses || !r.st.lists(addr, s.mac) {
		return // what it says itself doesn't show that it's there
	}
	for _, o := range slices.Clone(r.st.seenAround(k, s.at)) {
		_, gateway := ParseVirtualGateway(o.MAC)
		if gateway || r.st.lists(addr, o.MAC) || !o.At.After(s.at) && r.st.owner(o.MAC, k.Space) == nil {
			continue
		}
		i := slices.IndexFunc(r.st.at[k], func(b *Binding) bool { return b.has(o.MAC) && r.st.holder(b) == router })
		if i < 0 {
			continue
		}
		b, late := r.st.at[k][i], s
		late.mac, late.at, late.window = o.MAC, o.At, b.Interval
		for _, src := range b.Sources {
			if src.Method.showsUse() && within(o.At, src.First, src.Last) {
				late.method, late.reporter = src.Method, src.Reporter
				break
			}
		}
		dev := r.st.owner(o.MAC, k.Space)
		if dev == nil {
			dev = r.newDevice(late)
		}
		r.touch(dev, late)
		r.intrude(addr, dev, late)
	}
}

// noteParted records that two devices shared a MAC without a device_macs move.
func (r *run) noteParted(a, b DeviceID) {
	if a == "" || b == "" || a == b {
		return
	}
	pair := [2]DeviceID{a, b}
	if a > b {
		pair = [2]DeviceID{b, a}
	}
	if !slices.Contains(r.out.Parted, pair) {
		r.out.Parted = append(r.out.Parted, pair)
	}
}

// outOf takes a sighting's MAC out of what a polled device's own address was bound to, after it turned out to be
// somebody else's. What was seen of it goes to that one, as far back as is always known, or since it came there if it's a
// newcomer.
func (r *run) outOf(addr *Address, dev *Device, seen sighting) {
	k, router, m, since := addr.Key, r.st.device(addr.Router), seen.mac, seen.at.Add(-2*seen.window)
	if came := r.came[dev.ID]; !came.IsZero() {
		since = earliest(since, came)
	}
	other := func(t time.Time) bool { // whether that's what was seen then
		found := false
		for _, s := range r.st.sightings[k] {
			if s.At.Equal(t) && s.MAC != m {
				return false
			}
			found = found || s.At.Equal(t)
		}
		return found
	}
	// Whoever has seen both of them keeps the row for the device. The log doesn't have who saw what, so it's only clear
	// if a single one was looking then.
	seenBy := func(b *Binding, t time.Time) (by Source, only bool) {
		n := 0
		for _, src := range b.Sources {
			if src.Method.showsUse() && src.Method != MethodSNMPAddresses && within(t, src.First, src.Last) {
				by, n = src, n+1
			}
		}
		return by, n == 1
	}
	var moved []sighting
	has := func(t time.Time) bool { // whether that one has it already, so that nothing changes if this comes again
		return slices.ContainsFunc(moved, func(s sighting) bool { return s.at.Equal(t) }) || slices.ContainsFunc(r.st.at[k], func(b *Binding) bool {
			return r.st.holder(b) == dev.ID && b.has(m) && slices.ContainsFunc(b.Sources, func(src Source) bool { return src.Method.showsUse() && within(t, src.First, src.Last) })
		})
	}
	for _, b := range r.st.at[k] {
		if router == nil || r.st.holder(b) != router.ID || !b.has(m) || !b.Open() && b.ClosedAt.Before(since) {
			continue
		}
		r.noteParted(router.ID, dev.ID)
		b.Earlier = slices.DeleteFunc(slices.Clone(b.Earlier), func(o MAC) bool { return o == m })
		b.Sources = slices.DeleteFunc(slices.Clone(b.Sources), func(src Source) bool {
			theirs := !src.First.Before(since) && other(src.First) && other(src.Last)
			for _, s := range r.st.sightings[k] {
				if theirs && s.MAC == m && within(s.At, src.First, src.Last) {
					moved = append(moved, sighting{key: k, mac: m, space: k.Space, at: s.At, method: src.Method, reporter: src.Reporter, window: b.Interval})
				}
			}
			return theirs
		})
		for _, s := range r.st.sightings[k] {
			if s.MAC != m || s.At.Before(since) || has(s.At) {
				continue
			}
			if src, only := seenBy(b, s.At); only {
				moved = append(moved, sighting{key: k, mac: m, space: k.Space, at: s.At, method: src.Method, reporter: src.Reporter, window: b.Interval})
			}
		}
		if b.MAC != m {
			continue
		}
		// The newest one that it lists, of those that were seen there meanwhile or shortly before, or else one that the binding had before
		// and that isn't anybody else's. Without any, it isn't known which one the device has there. One that it lists is
		// its own in any case, so it doesn't matter if that was seen before the binding began.
		b.MAC = MAC{}
		for _, s := range slices.Backward(r.st.sightings[k]) {
			if r.st.lists(addr, s.MAC) && !s.At.Before(earliest(b.OpenedAt, since)) && (b.Open() || !s.At.After(b.ClosedAt)) {
				b.MAC = s.MAC
				break
			}
		}
		for _, fits := range []func(MAC) bool{func(o MAC) bool { return r.st.lists(addr, o) }, func(o MAC) bool { return r.st.owner(o, k.Space) == nil }} {
			if i := slices.IndexFunc(b.Earlier, fits); b.MAC.IsZero() && i >= 0 {
				b.MAC = b.Earlier[i]
			}
		}
		b.Earlier = slices.DeleteFunc(b.Earlier, func(o MAC) bool { return o == b.MAC })
	}
	for _, s := range moved {
		r.touch(dev, s)
		r.bindContested(addr, dev, s)
	}
}
