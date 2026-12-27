package topology

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Linger is how long something that was there still counts after the last look that found it:
// a neighbor on a port, and an address in a forwarding table. Neighbors go missing while a
// link comes back, and a switch forgets a quiet host within minutes.
const Linger = time.Hour

// Role says what a port is to the hosts in the forwarding table on it.
type Role string

const (
	// Edge ports are where hosts are plugged in, directly or through something that nobody
	// polls.
	Edge Role = "edge"
	// Uplink ports lead to another switch, which knows better where the hosts behind it are.
	Uplink Role = "uplink"
	// Unknown means that it can't be told yet: the switch's neighbors haven't been read, or the
	// neighbor's own forwarding table.
	Unknown Role = "unknown"
)

// Reason is why a port has its role.
type Reason string

const (
	// ByDefault: nothing says that it's an uplink.
	ByDefault Reason = ""
	// Overridden: an administrator said so.
	Overridden Reason = "override"
	// ByNeighbor: a switch that's polled is at the other end.
	ByNeighbor Reason = "neighbor"
	// ByAddress: another switch's own address is in the forwarding table there.
	ByAddress Reason = "address"
	// Waiting: see Unknown.
	Waiting Reason = "waiting"
)

// Link is a neighbor on a port, once it's known who it is.
type Link struct {
	Port string
	// Device is the ID of a polled device, or "" for one that isn't. At is its port at the other end of the cable, or "" if nobody can
	// tell which that is.
	Device, At string
	// Who is the same for all that one machine announces, such as over LLDP and CDP. If it's empty, nobody knows.
	Who string
	// Last is the newest look at the neighbors that found it.
	Last time.Time
	// Switch says that it announces itself as one, whether it's polled or not. Access says that it's a phone or an access
	// point. Those forward too, and whoever is connected through one is there. Many devices say neither.
	Switch, Access bool
}

// Forwards says whether a device has a forwarding table to go by.
type Forwards int

// Whether a device forwards.
const (
	// ForwardsUnknown means that it hasn't been read yet.
	ForwardsUnknown Forwards = iota
	// ForwardsNothing is for a router, an access point or anything else whose table is missing
	// or empty. The hosts behind it count as plugged into the port that leads to it.
	ForwardsNothing
	// ForwardsHosts is for a switch.
	ForwardsHosts
)

// Switch is what's known of a polled device when its ports are told apart.
type Switch struct {
	Device string
	// Ports only need their names and LAGs.
	Ports []Port
	// Links are its neighbors, those that went missing lately too.
	Links []Link
	// LinksRead is the newest complete look at its neighbors. Zero: there hasn't been one. LinksBefore is the one in the round
	// before that, or zero if nobody knows.
	LinksRead, LinksBefore time.Time
	// Carries says on which ports the switch has the addresses of each other polled device.
	Carries map[string][]string
	// Peers are the polled devices that it shares LAGs with.
	Peers     []string
	Forwards  Forwards
	Overrides map[string]Role
	// Crowded are the ports that have many devices, or had until lately. See Crowding.
	Crowded map[string]bool
	// AccessPoint says that it's one.
	AccessPoint bool
}

// Assignment is a port's role, and why it has it.
type Assignment struct {
	Role   Role
	Reason Reason
	// Device is the polled device that the port leads to, if that's the reason.
	Device string
	// LeadsOn says that a switch announces itself on the port, or that there's a crowd. If the role is Edge, nobody reads
	// what's there, and the hosts on the port are somewhere behind it. ByCrowd says that nobody announces a switch.
	LeadsOn, ByCrowd bool
	// Firm says that hosts are plugged in there however many there are: a person says so, or there's a phone or an access
	// point, and nothing else that announces itself. Unread says that a switch announces itself there that nobody reads. Nobody
	// stores either.
	Firm, Unread bool
	// Said is whether only the device at the other end says that it's there. That isn't stored either.
	Said bool
}

// Assign says what each port of each device is, by the devices' IDs and the ports' names. The
// members of a LAG have the LAG's role.
func Assign(all []Switch) map[string]map[string]Assignment {
	forwards, points := map[string]Forwards{}, map[string]bool{}
	for _, s := range all {
		forwards[s.Device], points[s.Device] = s.Forwards, s.AccessPoint
	}
	said := saidByOthers(all)
	out := map[string]map[string]Assignment{}
	for _, s := range all {
		out[s.Device] = s.assign(forwards, points, said[s.Device])
	}
	return out
}

// otherEnd is a device that says which port of another one it's connected to. now is whether it did so the last time that it was asked.
type otherEnd struct {
	device string
	now    bool
}

// saidByOthers has what devices say about each other's ports, by those: a switch may not hear a neighbor that hears it, because it speaks
// another protocol, or can't be asked for its neighbors. What one hears lasts for as long at the other end as at its own.
//
// Two can't be on one port, unless something is in between that nobody reads, and that passes on what they announce. Then they hear each
// other there, too. If they don't, one of them is wrong, and nobody knows which.
func saidByOthers(all []Switch) map[string]map[string]otherEnd {
	type end struct {
		otherEnd
		port string // its own, or the LAG that it's in
	}
	ends, switches := map[Place][]end{}, map[string]Switch{}
	for _, s := range all {
		switches[s.Device] = s
		top := s.top()
		current := s.current(top)
		for _, l := range s.Links {
			if l.Device == "" || l.At == "" || l.Device == s.Device || s.gone(l) && (current[top[l.Port]] || s.forgotten(l)) {
				continue
			}
			on := Place{l.Device, l.At}
			ends[on] = append(ends[on], end{otherEnd{s.Device, !s.gone(l)}, top[l.Port]})
		}
	}
	hears := func(a, b end) bool {
		s := switches[a.device]
		top := s.top()
		return slices.ContainsFunc(s.Links, func(l Link) bool { return l.Device == b.device && top[l.Port] == a.port && !s.gone(l) })
	}
	out := map[string]map[string]otherEnd{}
	for on, list := range ends {
		if slices.ContainsFunc(list, func(e end) bool { return e.now }) {
			list = slices.DeleteFunc(list, func(e end) bool { return !e.now })
		}
		if slices.ContainsFunc(list, func(a end) bool {
			return slices.ContainsFunc(list, func(b end) bool { return a.device != b.device && !hears(a, b) })
		}) {
			continue
		}
		if out[on.Device] == nil {
			out[on.Device] = map[string]otherEnd{}
		}
		out[on.Device][on.Port] = slices.MinFunc(list, func(a, b end) int { return cmp.Compare(a.device, b.device) }).otherEnd
	}
	return out
}

// top has the LAG that each port is in, or the port itself.
func (s Switch) top() map[string]string {
	top := map[string]string{}
	for _, p := range s.Ports {
		top[p.Name] = cmp.Or(p.LAG, p.Name)
	}
	return top
}

// current are the LAGs, and the ports outside of one, on which somebody announced himself at the newest look.
func (s Switch) current(top map[string]string) map[string]bool {
	current := map[string]bool{}
	for _, l := range s.Links {
		if !s.gone(l) {
			current[top[l.Port]] = true
		}
	}
	return current
}

// weight compares two reasons for a port to be something: it's positive if the first one
// counts.
func weight(a, b Assignment) int {
	n := func(a Assignment) int {
		return slices.Index([]Reason{ByDefault, Waiting, ByAddress, ByNeighbor, Overridden}, a.Reason)
	}
	return cmp.Or(cmp.Compare(n(a), n(b)), cmp.Compare(b.Device, a.Device), cmp.Compare(a.Role, b.Role))
}

// gone says that the newest look at the neighbors didn't find one of them.
func (s Switch) gone(l Link) bool { return l.Last.Before(s.LinksRead) }

// forgotten says that a neighbor has been missing for so long that it isn't there any more. If nobody could read the switch for a
// while, such as during a power cut, the first look after that can come before the neighbor has announced itself again. So it
// takes a second one.
func (s Switch) forgotten(l Link) bool {
	return s.LinksRead.Sub(l.Last) > Linger && (s.LinksBefore.IsZero() || s.LinksBefore.Sub(l.Last) > apart)
}

// said is what others say about its ports.
func (s Switch) assign(forwards map[string]Forwards, points map[string]bool, said map[string]otherEnd) map[string]Assignment {
	top := s.top()
	current := s.current(top)
	found := map[string]Assignment{} // by LAG, or port outside of one
	// better keeps what weighs more, and of two that weigh the same the first by its device.
	better := func(port string, a Assignment) {
		group, ok := top[port]
		if !ok {
			return
		}
		if have, ok := found[group]; !ok || weight(a, have) > 0 {
			found[group] = a
		}
	}
	leads := func(port, device string, why Reason) {
		if device == "" || device == s.Device {
			return
		}
		switch forwards[device] {
		case ForwardsHosts:
			better(port, Assignment{Role: Uplink, Reason: why, Device: device})
		case ForwardsUnknown:
			better(port, Assignment{Role: Unknown, Reason: Waiting, Device: device})
		}
	}
	// Whoever says that it's at the other end of a port is, unless somebody else announces himself there. One that has only just gone
	// quiet doesn't count, if the other one says it now.
	settled := map[string]bool{}
	for port, is := range said {
		if slices.ContainsFunc(s.Links, func(l Link) bool {
			return top[l.Port] == top[port] && l.Device != is.device && (!s.gone(l) || !is.now && !current[top[port]] && !s.forgotten(l))
		}) {
			continue
		}
		leads(port, is.device, ByNeighbor)
		settled[top[port]] = settled[top[port]] || is.now
	}
	heardHere := map[Place]bool{} // which polled devices announce themselves on each LAG or port
	// Those who announce themselves on each LAG, or port outside of one. There can be several if something in between passes
	// that on, such as a cheap switch. A phone or an access point among them says nothing about the others, so it only counts alone.
	type machine struct {
		device           string
		switches, access bool
	}
	heard := map[string]map[string]machine{}
	for i, l := range s.Links {
		if s.gone(l) && (current[top[l.Port]] || s.forgotten(l)) {
			continue
		}
		on, who := top[l.Port], cmp.Or(l.Who, l.Device, fmt.Sprint(i))
		if !s.gone(l) || !settled[on] {
			leads(l.Port, l.Device, ByNeighbor)
			heardHere[Place{l.Device, on}] = true
		}
		if heard[on] == nil {
			heard[on] = map[string]machine{}
		}
		m := heard[on][who]
		heard[on][who] = machine{cmp.Or(m.device, l.Device), m.switches || l.Switch, m.access || l.Access || points[l.Device]}
	}
	silent := map[string]int{} // the access points that are read and don't announce themselves
	for device, ports := range s.Carries {
		for _, port := range ports {
			leads(port, device, ByAddress)
			if on := top[port]; points[device] && !slices.ContainsFunc(slices.Collect(maps.Values(heard[on])), func(m machine) bool { return m.device == device }) {
				silent[on]++
			}
		}
	}
	leadsOn, byCrowd, access, unread := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for on, n := range silent {
		access[on] = n == 1 && len(heard[on]) == 0
	}
	for on, machines := range heard {
		for _, m := range machines {
			switch {
			case m.access:
				access[on] = len(machines) == 1 && silent[on] == 0
			case m.switches:
				leadsOn[on], unread[on] = true, unread[on] || m.device == ""
			}
		}
	}
	for port, crowded := range s.Crowded {
		if on := top[port]; crowded && !access[on] && !leadsOn[on] {
			leadsOn[on], byCrowd[on] = true, true
		}
	}
	for port, role := range s.Overrides {
		better(port, Assignment{Role: role, Reason: Overridden})
		if role == Edge {
			leadsOn[top[port]], byCrowd[top[port]], unread[top[port]] = false, false, false
		}
	}

	out := make(map[string]Assignment, len(s.Ports))
	for _, p := range s.Ports {
		a, ok := found[top[p.Name]]
		switch {
		case ok:
		case s.LinksRead.IsZero():
			a = Assignment{Role: Unknown, Reason: Waiting}
		default:
			a = Assignment{Role: Edge}
		}
		a.LeadsOn, a.ByCrowd, a.Unread = leadsOn[top[p.Name]], byCrowd[top[p.Name]], unread[top[p.Name]]
		a.Firm = access[top[p.Name]] || a.Role == Edge && a.Reason == Overridden
		a.Said = a.Reason == ByNeighbor && !heardHere[Place{a.Device, top[p.Name]}]
		out[p.Name] = a
	}
	return out
}

// Carried works out Switch.Carries from what one switch's forwarding table has had, given who
// each address belongs to. A device can be on several ports, with an address on each. If the
// table has none of a device's addresses right now, the newest entry says where it is, for as
// long as Linger.
func Carried(runs []Run, owner func(identity.MAC) string) map[string][]string {
	current, newest := map[string]map[string]bool{}, map[string]Run{}
	for _, r := range runs {
		device := owner(r.MAC)
		if device == "" {
			continue
		}
		if r.Current {
			if current[device] == nil {
				current[device] = map[string]bool{}
			}
			current[device][r.Port] = true
		}
		// If two tables last saw the same entry for the same span, use the later
		// reading to measure how long the entry has been gone.
		if have, ok := newest[device]; !ok || r.newer(have) || (r.Polled.After(have.Polled) && !have.newer(r)) {
			newest[device] = r
		}
	}
	out := map[string][]string{}
	for device, r := range newest {
		if ports := current[device]; ports != nil {
			out[device] = slices.Sorted(maps.Keys(ports))
		} else if r.Polled.Sub(r.Last) <= Linger {
			out[device] = []string{r.Port}
		}
	}
	return out
}
