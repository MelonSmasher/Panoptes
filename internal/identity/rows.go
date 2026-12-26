package identity

import (
	"cmp"
	"slices"
	"time"
)

type (
	// DeviceID identifies a device record.
	DeviceID string
	// BindingID identifies a binding row.
	BindingID string
)

// DeviceKind says what a device is identified by.
type DeviceKind string

const (
	// KindMAC devices are identified by one MAC address, or by several after a merge.
	KindMAC DeviceKind = "mac"
	// KindProvisional devices are known only by an address that answered, without a MAC. They
	// stand for the (address space, IP) claim.
	KindProvisional DeviceKind = "provisional"
	// KindInfrastructure devices are switches, routers and access points that are polled.
	// They have their own tables, and a device record linked to them.
	KindInfrastructure DeviceKind = "infrastructure"
)

// DeviceStatus is where a device is in its lifecycle.
type DeviceStatus string

const (
	StatusActive  DeviceStatus = "active"
	StatusStale   DeviceStatus = "stale"
	StatusRetired DeviceStatus = "retired"
	StatusMerged  DeviceStatus = "merged"
)

// Device is a device row.
type Device struct {
	ID  DeviceID
	Org OrgID
	// Version increases with every change the search index shows. Zero means the device
	// isn't stored yet.
	Version int64
	Kind    DeviceKind
	Status  DeviceStatus
	// StatusAt is the event time Status took effect. Evidence from before it can't undo it.
	StatusAt   time.Time
	MACs       []DeviceMAC
	Randomized bool
	// Site is where the newest evidence was found, and SiteAt when.
	Site   SiteID
	SiteAt time.Time

	FirstSeen          time.Time
	LastSeen           time.Time
	LastConfirmedAlive time.Time
	// IndexedLastSeen is LastSeen as of the last index trigger.
	IndexedLastSeen time.Time

	// Names holds the current name from each source, for each MAC, the best source first.
	Names []Name
	// Curated says that a user has tagged or annotated the device, or marked it as known.
	// The caller fills it in; the engine never changes it. A curated device never expires.
	Curated bool
	// Conflicts lists MACs seen in several address spaces at the same time, for example
	// because they were cloned. A split resolves one.
	Conflicts []Conflict

	// VisitorSince is when a visitor was first seen in a network for visitors. It's zero for all other devices.
	VisitorSince time.Time
	// Unplaced says that nobody could ever tell in what kind of network the device was seen. The first sighting
	// that does tell decides whether it's a visitor.
	Unplaced bool
	// Untold says that nobody has been told of the device yet, because it could be a visitor: it's unplaced, and only
	// just there. See Engine.Tell.
	Untold bool
	// JoinedAt is when a visitor was first seen in another network, and became a device like the others.
	JoinedAt time.Time

	// ClaimBroken marks a provisional device whose claim went quiet for long enough that the
	// address could have changed hands. It's never promoted or merged by a rule.
	ClaimBroken bool

	// MergedInto is set once Status is StatusMerged.
	MergedInto DeviceID
}

// DeviceMAC is a MAC address a device owns. Each (MAC, Space) belongs to one device.
type DeviceMAC struct {
	MAC MAC
	// Space is empty, unless a user split a cloned MAC: then this device owns the MAC only
	// in that address space, ahead of the device that owns it everywhere else.
	Space SpaceID
	// Presence is what's known of the MAC in each address space. A split takes it along.
	Presence []Presence
	// ByHand says that a user has decided whose it is, by merging devices or splitting one. No rule
	// takes it away from its device, and none merges that device into another. The engine sets it. Once
	// the last decision about a device is undone, the caller takes it back.
	ByHand bool
}

// fromAddress reports whether a name came from an address that nobody knows a MAC for.
func (n Name) fromAddress() bool {
	return n.MAC.IsZero() && n.Source != NameUser && n.Source != NameRDNS
}

// byHand reports whether a user has merged or split a device.
func (d *Device) byHand() bool {
	return slices.ContainsFunc(d.MACs, func(m DeviceMAC) bool { return m.ByHand })
}

// kept reports whether a device means something to users: they've named, tagged or annotated it, marked it
// as known, or decided what belongs to it.
func (d *Device) kept() bool {
	return d.Curated || d.PrimaryName().Source == NameUser || d.byHand()
}

func (d *Device) decided() {
	for i := range d.MACs {
		d.MACs[i].ByHand = true
	}
}

// Presence is what evidence says about one MAC in one address space.
type Presence struct {
	Space SpaceID

	FirstSeen          time.Time
	LastSeen           time.Time
	LastConfirmedAlive time.Time
	Site               SiteID
	SiteAt             time.Time

	// Spans is when the MAC itself was heard, by evidence that came from the device rather
	// than from another device's cache.
	Spans []Span
	// Sources is who reported the MAC itself. The absence rules need to know whose silence
	// counts.
	Sources []Source
}

// Conflict is a MAC that was in two or more address spaces at the same time.
type Conflict struct {
	MAC    MAC
	Spaces []SpaceID
}

func (d *Device) clone() *Device {
	c := *d
	c.MACs = slices.Clone(d.MACs)
	for i := range c.MACs {
		c.MACs[i].Presence = slices.Clone(c.MACs[i].Presence)
		for j := range c.MACs[i].Presence {
			p := &c.MACs[i].Presence[j]
			p.Spans, p.Sources = slices.Clone(p.Spans), slices.Clone(p.Sources)
		}
	}
	c.Names = slices.Clone(d.Names)
	c.Conflicts = slices.Clone(d.Conflicts)
	for i := range c.Conflicts {
		c.Conflicts[i].Spaces = slices.Clone(c.Conflicts[i].Spaces)
	}
	return &c
}

// normalize puts the row in a canonical form, so that rows can be compared.
func (d *Device) normalize() {
	for _, t := range []*time.Time{
		&d.StatusAt, &d.SiteAt, &d.FirstSeen, &d.LastSeen, &d.LastConfirmedAlive, &d.IndexedLastSeen, &d.VisitorSince, &d.JoinedAt,
	} {
		*t = stamp(*t)
	}
	d.MACs = nilIfEmpty(d.MACs)
	slices.SortFunc(d.MACs, func(a, b DeviceMAC) int {
		return cmp.Or(a.MAC.Compare(b.MAC), cmp.Compare(a.Space, b.Space))
	})
	for i := range d.MACs {
		m := &d.MACs[i]
		m.Presence = nilIfEmpty(m.Presence)
		slices.SortFunc(m.Presence, func(a, b Presence) int { return cmp.Compare(a.Space, b.Space) })
		for j := range m.Presence {
			p := &m.Presence[j]
			for _, t := range []*time.Time{&p.FirstSeen, &p.LastSeen, &p.LastConfirmedAlive, &p.SiteAt} {
				*t = stamp(*t)
			}
			p.Spans, p.Sources = normalizeSpans(p.Spans), normalizeSources(p.Sources)
		}
	}
	d.Names = nilIfEmpty(d.Names)
	slices.SortFunc(d.Names, func(a, b Name) int {
		return cmp.Or(cmp.Compare(a.Source.rank(), b.Source.rank()), a.MAC.Compare(b.MAC), cmp.Compare(a.Space, b.Space))
	})
	for i := range d.Names {
		n := &d.Names[i]
		n.First, n.Last, n.OtherLast = stamp(n.First), stamp(n.Last), stamp(n.OtherLast)
	}
	d.Conflicts = nilIfEmpty(d.Conflicts)
	slices.SortFunc(d.Conflicts, func(a, b Conflict) int { return a.MAC.Compare(b.MAC) })
	for i := range d.Conflicts {
		slices.Sort(d.Conflicts[i].Spaces)
	}
}

// CloseReason says why a binding ended.
type CloseReason string

const (
	// CloseTaken means another MAC took the address.
	CloseTaken CloseReason = "taken"
	// CloseAbsent means the absence rules closed it: misses, or nothing seen for too long.
	CloseAbsent CloseReason = "absent"
	// CloseUnwatched means that everyone who had seen the holder there has stopped looking for
	// good, and nobody else looks. The host may well still be there, but nobody can tell any more.
	CloseUnwatched CloseReason = "unwatched"
	// CloseClaimed means the address answered for so long without its MAC being seen that a
	// provisional device claimed it.
	CloseClaimed CloseReason = "claimed"
	// CloseMerged and CloseRetired mean the provisional device that held it was merged, or
	// retired.
	CloseMerged  CloseReason = "merged"
	CloseRetired CloseReason = "retired"
	// CloseContestOver means that a contest for the address ended, and by then nobody had been
	// seen there for as long as absence takes.
	CloseContestOver CloseReason = "contest_over"
	// CloseContested marks what a contest's losing side did at the address while the holder
	// stayed the same. It was never the current binding.
	CloseContested CloseReason = "contested"
	// CloseLate marks a binding only ever known from evidence that was already out of date
	// when it arrived. It was never the current one.
	CloseLate CloseReason = "late"
)

// absent reports whether a binding ended because nobody had seen its holder for long enough. It
// makes no difference to who gets the address next whether that was for want of a host, or of
// somebody to look for it.
func (r CloseReason) absent() bool { return r == CloseAbsent || r == CloseUnwatched }

// Binding records that a device held an address over a stretch of time.
//
// A binding with a virtual gateway MAC and no device is a gateway address record. One with
// no MAC is a provisional device's: it only says that the address answered. If it has no
// device either, the device was merged, and what's known of the time before the merge
// stays with the address.
type Binding struct {
	ID   BindingID
	Addr AddrKey
	// MAC is the one that its device was last seen using the address with. The MACs of one
	// device count as one, so if another shows up it's still the same binding, and the ones
	// before it are in Earlier.
	MAC     MAC
	Earlier []MAC
	Device  DeviceID
	// Generation is the address's generation while this binding is current. Enrichment
	// results apply only while it holds. Zero means the binding was never current.
	Generation int64
	// GenerationAt is when that generation began. The absence rules count misses from there.
	GenerationAt time.Time

	// OpenedAt is the first evidence of the holder: the first to name its MAC, if it has
	// one. ClosedAt is zero while it's open.
	OpenedAt    time.Time
	ClosedAt    time.Time
	CloseReason CloseReason
	// Contested is set on the open binding of an address that several hosts are using. The
	// absence rules leave it open, no job targets it, and the lookup API passes it on.
	Contested bool

	// LastBound is the newest evidence that named both the address and the MAC. Only that
	// decides who holds the address.
	LastBound time.Time
	// LastObserved is the newest evidence of any kind, and LastConfirmedAlive the newest
	// direct answer. Both include answers without a MAC that joined the binding.
	LastObserved       time.Time
	LastConfirmedAlive time.Time
	// Interval is the longest interval of the sources that reported the binding.
	Interval time.Duration

	// Seen covers the times at which the binding counts as recently observed.
	Seen    []Span
	Sources []Source
	// Lookups holds each eye's newest reverse DNS lookup from the binding's time.
	Lookups []Lookup
	Blame   Blame
	// Visitors is the network for visitors that the address was last seen in, if it was in one. For most addresses,
	// the configured networks say so too, but not for an IPv6 address that's in none of them.
	Visitors NetworkID
}

// Source is the provenance of a piece of state: which method reported it, through which
// eye or switch, and when.
type Source struct {
	Method      Method
	Reporter    string
	First, Last time.Time
}

// RelevantUntil returns the time up to which evidence can still concern the binding: its
// end, the end of its last freshness window, or the last evidence it accounts for,
// whichever is latest. It's zero while the binding is open. Storing it with the row lets
// Loader.BindingsAt select on it.
func (b *Binding) RelevantUntil() time.Time {
	if b.Open() {
		return time.Time{}
	}
	t := b.ClosedAt
	for _, s := range b.Seen {
		t = latest(t, s.Until)
	}
	for _, s := range b.Sources {
		t = latest(t, s.Last)
	}
	return t
}

// LastHeld returns the last evidence that the binding's holder had the address: the newest
// that named its MAC, or for a binding without one the newest answer.
func (b *Binding) LastHeld() time.Time {
	if b.MAC.IsZero() {
		return b.LastObserved
	}
	return b.LastBound
}

// accounts reports whether evidence of this kind, from this reporter and time, lies within
// what the binding already has from there.
func (b *Binding) accounts(m Method, reporter string, at time.Time) bool {
	return slices.ContainsFunc(b.Sources, func(s Source) bool {
		return s.Method == m && s.Reporter == reporter && within(at, s.First, s.Last)
	})
}

// has reports whether the binding was seen with a MAC.
func (b *Binding) has(m MAC) bool { return b.MAC == m || slices.Contains(b.Earlier, m) }

// namesHost reports whether the binding names a host: neither a gateway, nor an address that
// merely answered.
func (b *Binding) namesHost() bool {
	_, gateway := b.Gateway()
	return !b.MAC.IsZero() && !gateway
}

// absorb adds the evidence of another binding of the same device.
func (b *Binding) absorb(o *Binding) {
	b.LastBound = latest(b.LastBound, o.LastBound)
	b.LastObserved = latest(b.LastObserved, o.LastObserved)
	b.LastConfirmedAlive = latest(b.LastConfirmedAlive, o.LastConfirmedAlive)
	b.Interval = max(b.Interval, o.Interval)
	b.Seen = append(b.Seen, o.Seen...)
	for _, s := range o.Sources {
		b.Sources = addSource(b.Sources, s.Method, s.Reporter, s.First)
		b.Sources = addSource(b.Sources, s.Method, s.Reporter, s.Last)
	}
	for _, m := range append(slices.Clone(o.Earlier), o.MAC) {
		if !b.has(m) {
			b.Earlier = append(b.Earlier, m)
		}
	}
}

// Open reports whether the binding is current.
func (b *Binding) Open() bool { return b.ClosedAt.IsZero() }

// overBy reports whether it began before some time and had ended by then.
func (b *Binding) overBy(t time.Time) bool {
	return !b.Open() && b.OpenedAt.Before(t) && !b.ClosedAt.After(t)
}

// Gateway returns the redundancy group, if this is a gateway address record.
func (b *Binding) Gateway() (VirtualGateway, bool) { return ParseVirtualGateway(b.MAC) }

// Holds reports whether a result issued for the given generation still applies.
func (b *Binding) Holds(generation int64) bool {
	return b.Open() && generation > 0 && b.Generation == generation
}

func (b *Binding) clone() *Binding {
	c := *b
	c.Earlier = slices.Clone(b.Earlier)
	c.Seen = slices.Clone(b.Seen)
	c.Sources = slices.Clone(b.Sources)
	c.Lookups = cloneLookups(b.Lookups)
	return &c
}

func (b *Binding) normalize() {
	for _, t := range []*time.Time{&b.GenerationAt, &b.OpenedAt, &b.ClosedAt, &b.LastBound, &b.LastObserved, &b.LastConfirmedAlive} {
		*t = stamp(*t)
	}
	b.Earlier = nilIfEmpty(b.Earlier)
	slices.SortFunc(b.Earlier, MAC.Compare)
	b.Seen = normalizeSpans(b.Seen)
	b.Sources = normalizeSources(b.Sources)
	b.Lookups = normalizeLookups(b.Lookups)
}

func cloneLookups(list []Lookup) []Lookup {
	out := slices.Clone(list)
	for i := range out {
		out[i].Names = slices.Clone(out[i].Names)
	}
	return out
}

func normalizeLookups(list []Lookup) []Lookup {
	for i := range list {
		list[i].At, list[i].Names = stamp(list[i].At), nilIfEmpty(list[i].Names)
	}
	slices.SortFunc(list, func(a, b Lookup) int { return cmp.Compare(a.Reporter, b.Reporter) })
	return nilIfEmpty(list)
}

// Address is the (address space, IP) record.
type Address struct {
	Key AddrKey
	// Generation is the last generation handed out here. It only ever increases.
	Generation int64
	// Router is the infrastructure device that has this address on one of its own
	// interfaces, if any. The caller fills it in; the engine never changes it.
	Router DeviceID
	// Answered is when that device last answered a reading, if it's read at this address or lists it as its own. Zero:
	// never. Failed is when the newest reading of it started, if that one failed. Or it's now, if it isn't read because
	// somebody else is there than an administrator has approved. The caller fills these in too, and the engine never
	// changes them.
	Answered time.Time
	Failed   time.Time
	// Polled says that a device is read here, also if it hasn't answered yet, or is out of service for now: whoever
	// gets its login has to be the only one here. Shared are the MACs that Router surely has on its interfaces although
	// they're another polled device's: a pair can have some in common. And the one that somebody has approved for it, although
	// it doesn't list that. The caller fills these in too, and the engine never changes them.
	Polled bool
	Shared []MAC
	// Jobs holds the issue times of the enrichment jobs in flight for this address. The
	// caller fills it in too.
	Jobs []time.Time

	// Claim is set while answers wait for a MAC to turn up.
	Claim *Claim
	// Contests holds the times in which several hosts used the address, oldest first, for as
	// long as evidence about them can still arrive.
	Contests []Contest
	// Waiting holds each eye's newest reverse DNS lookup that no binding covers yet, and Apart
	// each eye's newest from inside a contest, which nobody can claim.
	Waiting, Apart []Lookup
	// LookedUp lists the lookups that have been applied, so that each counts once.
	LookedUp []LookupRef
	// Provisional is the address's provisional device, active or stale. There's at most one.
	Provisional DeviceID
}

// Claim is a pending claim: something answered at an address, and nobody knows its MAC.
// There's no device yet, so there's nothing to index or announce.
type Claim struct {
	// Since and Last are the first and last answers.
	Since, Last time.Time
	// HoldUntil is when the claim stops waiting, if no sweep of the address completes
	// before that: the earliest that any of its answers allows.
	HoldUntil time.Time
	// Baseline says the first answer came from new coverage's first cycle.
	Baseline bool
}

// Answer is an answer without a MAC, kept on its address's record for as long as it isn't
// known whose it was. (Addr, At, Method, Reporter) identifies it.
type Answer struct {
	Addr     AddrKey
	At       time.Time
	Method   Method
	Reporter string
	Site     SiteID
	Interval time.Duration
	Baseline bool
	// HoldUntil is how long this answer lets a claim wait for a MAC.
	HoldUntil time.Time
}

func (a Answer) same(b Answer) bool {
	return a.Addr == b.Addr && a.At.Equal(b.At) && a.Method == b.Method && a.Reporter == b.Reporter
}

func (a *Address) clone() *Address {
	c := *a
	c.Jobs, c.Shared = slices.Clone(a.Jobs), slices.Clone(a.Shared)
	if a.Claim != nil {
		claim := *a.Claim
		c.Claim = &claim
	}
	c.Contests = slices.Clone(a.Contests)
	c.Waiting, c.Apart = cloneLookups(a.Waiting), cloneLookups(a.Apart)
	c.LookedUp = slices.Clone(a.LookedUp)
	return &c
}

func (a *Address) normalize() {
	a.Answered, a.Failed = stamp(a.Answered), stamp(a.Failed)
	a.Jobs = nilIfEmpty(a.Jobs)
	for i := range a.Jobs {
		a.Jobs[i] = stamp(a.Jobs[i])
	}
	if c := a.Claim; c != nil {
		c.Since, c.Last, c.HoldUntil = stamp(c.Since), stamp(c.Last), stamp(c.HoldUntil)
	}
	a.Contests = nilIfEmpty(a.Contests)
	for i := range a.Contests {
		c := &a.Contests[i]
		c.First, c.From, c.Last, c.Until = stamp(c.First), stamp(c.From), stamp(c.Last), stamp(c.Until)
	}
	a.Waiting, a.Apart = normalizeLookups(a.Waiting), normalizeLookups(a.Apart)
	a.LookedUp = nilIfEmpty(a.LookedUp)
	for i := range a.LookedUp {
		a.LookedUp[i].At = stamp(a.LookedUp[i].At)
	}
	slices.SortFunc(a.LookedUp, func(a, b LookupRef) int {
		return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.Reporter, b.Reporter))
	})
}

func addSource(list []Source, m Method, reporter string, at time.Time) []Source {
	for i := range list {
		if s := &list[i]; s.Method == m && s.Reporter == reporter {
			s.First, s.Last = earliest(s.First, at), latest(s.Last, at)
			return list
		}
	}
	return append(list, Source{Method: m, Reporter: reporter, First: at, Last: at})
}

func normalizeSources(list []Source) []Source {
	for i := range list {
		list[i].First, list[i].Last = stamp(list[i].First), stamp(list[i].Last)
	}
	slices.SortFunc(list, func(a, b Source) int {
		return cmp.Or(cmp.Compare(a.Method, b.Method), cmp.Compare(a.Reporter, b.Reporter))
	})
	return nilIfEmpty(list)
}

func normalizeSpans(spans []Span) []Span {
	for i := range spans {
		s := &spans[i]
		s.First, s.Last, s.From, s.Until = stamp(s.First), stamp(s.Last), stamp(s.From), stamp(s.Until)
	}
	return nilIfEmpty(spans)
}

func nilIfEmpty[T any](s []T) []T {
	if len(s) == 0 {
		return nil
	}
	return s
}
