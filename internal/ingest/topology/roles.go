package topology

import (
	"cmp"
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
	// Device is the ID of a polled device, or "" for one that isn't.
	Device string
	// Last is the newest look at the neighbors that found it.
	Last time.Time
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
	// LinksRead is the newest complete look at its neighbors. Zero: there hasn't been one.
	LinksRead time.Time
	// Carries says on which ports the switch has the addresses of each other polled device.
	Carries map[string][]string
	// Peers are the polled devices that it shares LAGs with.
	Peers     []string
	Forwards  Forwards
	Overrides map[string]Role
}

// Assignment is a port's role, and why it has it.
type Assignment struct {
	Role   Role
	Reason Reason
	// Device is the polled device that the port leads to, if that's the reason.
	Device string
}

// Assign says what each port of each device is, by the devices' IDs and the ports' names. The
// members of a LAG have the LAG's role.
func Assign(all []Switch) map[string]map[string]Assignment {
	forwards := map[string]Forwards{}
	for _, s := range all {
		forwards[s.Device] = s.Forwards
	}
	out := map[string]map[string]Assignment{}
	for _, s := range all {
		out[s.Device] = s.assign(forwards)
	}
	return out
}

// weight compares two reasons for a port to be something: it's positive if the first one
// counts.
func weight(a, b Assignment) int {
	n := func(a Assignment) int {
		return slices.Index([]Reason{ByDefault, Waiting, ByAddress, ByNeighbor, Overridden}, a.Reason)
	}
	return cmp.Or(cmp.Compare(n(a), n(b)), cmp.Compare(b.Device, a.Device), cmp.Compare(a.Role, b.Role))
}

func (s Switch) assign(forwards map[string]Forwards) map[string]Assignment {
	top := map[string]string{}
	for _, p := range s.Ports {
		top[p.Name] = cmp.Or(p.LAG, p.Name)
	}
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
			better(port, Assignment{Uplink, why, device})
		case ForwardsUnknown:
			better(port, Assignment{Unknown, Waiting, device})
		}
	}
	current := map[string]bool{}
	for _, l := range s.Links {
		if !l.Last.Before(s.LinksRead) {
			current[top[l.Port]] = true
		}
	}
	for _, l := range s.Links {
		if gone := l.Last.Before(s.LinksRead); !gone || (!current[top[l.Port]] && s.LinksRead.Sub(l.Last) <= Linger) {
			leads(l.Port, l.Device, ByNeighbor)
		}
	}
	for device, ports := range s.Carries {
		for _, port := range ports {
			leads(port, device, ByAddress)
		}
	}
	for port, role := range s.Overrides {
		better(port, Assignment{Role: role, Reason: Overridden})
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
		if have, ok := newest[device]; !ok || r.newer(have) {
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
