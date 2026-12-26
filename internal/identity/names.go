package identity

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"
)

// NameSource is where a device's name came from.
type NameSource string

const (
	NameUser    NameSource = "user"    // set by a user
	NameDHCP    NameSource = "dhcp"    // DHCP option 12
	NameLease   NameSource = "lease"   // what a DHCP server has in its list of leases: the same, but second-hand
	NameSignIn  NameSource = "sign_in" // the computer account that a device has signed in to the network with
	NameMDNS    NameSource = "mdns"    // the mDNS host name
	NameNetBIOS NameSource = "netbios" // the NetBIOS name
	NameRDNS    NameSource = "rdns"    // reverse DNS, by way of the device's bindings
)

// nameSources is in order of priority: the first source that has a name gives the
// device's primary one.
var nameSources = []NameSource{NameUser, NameDHCP, NameLease, NameSignIn, NameMDNS, NameNetBIOS, NameRDNS}

// NameSources returns them, the best first.
func NameSources() []NameSource { return slices.Clone(nameSources) }

func (s NameSource) rank() int { return slices.Index(nameSources, s) }

// place is the rank, with sources that nobody knows after all others.
func place(s NameSource) int {
	if n := s.rank(); n >= 0 {
		return n
	}
	return len(nameSources)
}

// method is how a binding's sources list a name that joined through it. That's how the
// binding remembers which names it has passed on.
func (s NameSource) method() Method { return Method(s + "_name") }

// IsName reports whether a binding's source passed on a name, rather than evidence that
// anyone was there.
func (m Method) IsName() bool { return strings.HasSuffix(string(m), "_name") }

// Name is the current name from one source, for one of a device's MACs.
type Name struct {
	Source NameSource
	// MAC and Space say which of the device's MACs the name came with, and where. They're
	// empty for a name that a user set, and for a provisional device's.
	MAC      MAC
	Space    SpaceID
	Name     string
	Reporter string
	// First and Last are when this name was seen, since the source last gave another one.
	First, Last time.Time
	// OtherLast is when the source last gave a different name.
	OtherLast time.Time
}

// PrimaryName returns the name to show for a device, or the zero Name if it has none. If
// the best source has names for several MACs, it's the newest. One from a source that this version doesn't know comes last: a
// newer version has written it, and somebody has gone back since.
func (d Device) PrimaryName() Name {
	if len(d.Names) == 0 {
		return Name{}
	}
	return slices.MinFunc(d.Names, func(a, b Name) int {
		return cmp.Or(cmp.Compare(place(a.Source), place(b.Source)), b.Last.Compare(a.Last), cmp.Compare(a.Name, b.Name))
	})
}

// saidName is the name to show for a device without its sign-ins. People are told when that changes. What a computer signs in with isn't what
// the device says of itself.
func (d Device) saidName() Name {
	d.Names = slices.DeleteFunc(slices.Clone(d.Names), func(n Name) bool { return n.Source == NameSignIn })
	return d.PrimaryName()
}

// comparable returns the form in which names are compared: in lower case, and without the
// domains that every name on the network shares.
func (e *Engine) comparable(name string) string {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	best := name
	for _, domain := range append([]string{"local", "home.arpa"}, e.cfg.SearchDomains...) {
		domain = strings.ToLower(strings.Trim(domain, "."))
		if short, ok := strings.CutSuffix(name, "."+domain); ok && domain != "" && short != "" && len(short) < len(best) {
			best = short
		}
	}
	return best
}

// nameSubject checks a name, and returns who it's about: a MAC, or else an address.
func (e *Engine) nameSubject(n NameObservation, now time.Time) (key AddrKey, mac MAC, at time.Time, drop DropReason) {
	switch {
	case n.Reflected:
		return key, mac, at, DropReflected
	case n.Source.rank() < 0 || n.Source == NameUser || n.Source == NameRDNS || cleanName(n.Name) == "" || n.Source == NameMDNS && forOneCall.MatchString(cleanName(n.Name)):
		return key, mac, at, DropBadName
	case n.ObservedAt.IsZero():
		return key, mac, at, DropNoTime
	}
	received := stamp(n.ReceivedAt)
	if received.IsZero() {
		received = now
	}
	at = stamp(n.ObservedAt)
	if limit := received.Add(e.cfg.ClockTolerance); at.After(limit) {
		at = limit
	}
	if !n.MAC.IsZero() {
		return key, n.MAC, at, ""
	}
	key, err := ScopeAddr(n.Space, "", n.IP)
	if err != nil {
		return key, mac, at, DropNoAddress
	}
	return key, mac, at, ""
}

// forOneCall fits the names that browsers make up for WebRTC, so that a web page doesn't get to see the
// computer's address: a random UUID, and another one each time. They're announced over mDNS next to the computer's
// own name, which would change all the time. A few devices always go by a UUID, but that's no name for people.
var forOneCall = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\.local$`)

// Nobodys reports whether a name is one that a computer's own resolver makes up, and no device's: systemd-resolved answers with
// these for its default gateway, its own address on the way there, and its two own addresses. An eye that asks through it gets
// them over reverse DNS.
func Nobodys(name string) bool {
	switch strings.ToLower(cleanName(name)) {
	case "_gateway", "_outbound", "_localdnsstub", "_localdnsproxy":
		return true
	}
	return false
}

func cleanName(s string) string {
	return strings.TrimSuffix(strings.Trim(s, " \t\r\n\x00"), ".")
}

// name applies one name. A name says nothing about whether the device is alive, so it
// doesn't move any other field.
func (r *run) name(n NameObservation) DropReason {
	key, mac, at, reason := r.nameSubject(n, r.now)
	if reason != "" {
		return reason
	}
	name := Name{Source: n.Source, MAC: mac, Space: n.Space, Name: cleanName(n.Name), Reporter: n.Reporter, First: at, Last: at}
	if !mac.IsZero() {
		d := r.st.owner(mac, n.Space)
		if d == nil {
			return DropNoDevice
		}
		if r.misnamed(d, name) {
			return DropDisputed
		}
		setName(d, name)
		return ""
	}
	// Like an answer, a name joins one binding, and stays there.
	via := n.Source.method()
	for _, b := range r.st.at[key] {
		if !b.accounts(via, n.Reporter, at) {
			continue
		}
		// The one thing left to decide is which of two names given at the same instant counts.
		if d := r.st.device(b.Device); d != nil {
			name.MAC, name.Space = b.nameScope()
			if i := nameIndex(d, name); i >= 0 && d.Names[i].Last.Equal(at) {
				setName(d, name)
			}
		}
		return ""
	}
	b := r.st.bindingAt(key, at)
	if b == nil || r.st.device(b.Device) == nil {
		return DropNoDevice
	}
	name.MAC, name.Space = b.nameScope()
	b.Sources = addSource(b.Sources, via, n.Reporter, at)
	if r.misnamed(r.st.device(b.Device), name) {
		return DropDisputed
	}
	setName(r.st.device(b.Device), name)
	return ""
}

// DeviceAt returns the device that evidence about an address joins, if it named only the
// address and not the MAC: the one whose binding was open and recently observed at that
// time. Passive services find their device with it too. It returns nil if nobody is known
// to have had the address.
func (st *State) DeviceAt(key AddrKey, at time.Time) *Device {
	if b := st.bindingAt(key, at); b != nil {
		return st.device(b.Device)
	}
	return nil
}

func (st *State) bindingAt(key AddrKey, at time.Time) *Binding {
	if b := st.attribute(key, at); b != nil {
		return b
	}
	if b := st.openAt(key); b != nil && b.MAC.IsZero() {
		if within(at, b.OpenedAt.Add(-b.Interval), b.LastObserved.Add(b.Interval)) {
			return b
		}
	}
	return nil
}

// nameScope returns what a name that joined through the binding belongs to.
func (b *Binding) nameScope() (MAC, SpaceID) {
	if b.MAC.IsZero() {
		return MAC{}, ""
	}
	return b.MAC, b.Addr.Space
}

// nameIndex finds the device's name from the same source and for the same MAC, or -1.
func nameIndex(d *Device, n Name) int {
	return slices.IndexFunc(d.Names, func(o Name) bool {
		return o.Source == n.Source && o.MAC == n.MAC && o.Space == n.Space
	})
}

// setName merges a name into a device's. For each source and MAC, the newest name wins, and
// of two at the same instant the one that sorts first.
func setName(d *Device, n Name) {
	i := nameIndex(d, n)
	if i < 0 {
		d.Names = append(d.Names, n)
		return
	}
	have := &d.Names[i]
	switch {
	case n.Name == have.Name:
		if n.First.After(have.OtherLast) {
			have.First = earliest(have.First, n.First)
		}
		if n.Last.After(have.Last) {
			have.Last, have.Reporter = n.Last, n.Reporter
		}
	case n.Last.After(have.Last), n.Last.Equal(have.Last) && n.Name < have.Name:
		n.OtherLast = latest(n.OtherLast, latest(have.Last, have.OtherLast))
		*have = n
	default:
		have.OtherLast = latest(have.OtherLast, n.Last)
	}
}

// mergeNames adds the names of a device that's being merged into d. A name that a user
// gave d stays.
func mergeNames(d *Device, names []Name) {
	named := slices.ContainsFunc(d.Names, func(n Name) bool { return n.Source == NameUser })
	for _, n := range names {
		// The reverse DNS name follows from the bindings.
		if n.Source != NameRDNS && (n.Source != NameUser || !named) {
			setName(d, n)
		}
	}
}

// namesFor returns the names that a provisional device passes on when a MAC turns up at its
// address: like its other evidence, the ones inside the window. A name that a user set
// always goes along.
func namesFor(names []Name, s sighting) []Name {
	from, to := s.at.Add(-s.window), s.at.Add(s.window)
	var out []Name
	for _, n := range names {
		if n.Source == NameRDNS {
			continue
		}
		if n.Source != NameUser {
			if !within(n.Last, from, to) {
				continue
			}
			n.First, n.MAC, n.Space = latest(n.First, from), s.mac, s.space
		}
		out = append(out, n)
	}
	return out
}

// announceName emits device.hostname_changed if a device's primary name changed. Its first
// name isn't a change, and neither is what a user calls it: that's a device.updated event. Nor is its first name from a
// lease. All devices get those in the minute in which somebody adds a DHCP server.
func (r *run) announceName(base, d *Device) {
	if base == nil || base.Kind != d.Kind || d.Status == StatusMerged || r.byUser {
		return // a promoted device starts over with the names inside the window
	}
	before, after := base.saidName(), d.saidName()
	if before.Name == "" || after.Source == NameUser || r.comparable(before.Name) == r.comparable(after.Name) {
		return
	}
	if after.Source == NameLease && !slices.ContainsFunc(base.Names, func(n Name) bool { return n.Source == NameLease }) {
		return
	}
	at := after.Last
	if after.Name == "" {
		at = r.now // only reverse DNS takes a name away
	}
	r.chargeName(before, after)
	r.emit(Event{Type: EventHostnameChanged, At: at, OldName: before.Name, NewName: after.Name}, d)
}
