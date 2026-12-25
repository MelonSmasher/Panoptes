package topology

import (
	"maps"
	"slices"
)

// Wiring is what's known about every port of every polled device. It has all that Locate
// needs to know, apart from how many hosts are where.
type Wiring struct {
	assigned map[string]map[string]Assignment
	places   map[Place]Place
}

// Wire puts together what's known about the polled devices.
func Wire(all []Switch) *Wiring {
	w := &Wiring{assigned: Assign(all), places: map[Place]Place{}}
	for _, s := range all {
		for _, p := range s.Ports {
			if p.LAG != "" {
				w.places[Place{s.Device, p.Name}] = Place{s.Device, p.LAG}
			}
		}
	}
	shared := shared(all)
	for member, lag := range w.places {
		if to, ok := shared[lag]; ok {
			w.places[member] = to
		}
	}
	for from, to := range shared {
		if from != to {
			w.places[from] = to
		}
	}
	// If one of the two switches knows that a shared LAG is an uplink, it's one for both.
	for from, to := range shared {
		a, b := w.assigned[from.Device][from.Port], w.assigned[to.Device][to.Port]
		if weight(b, a) > 0 {
			a, from, to = b, to, from
		}
		w.assigned[to.Device][to.Port] = a
	}
	for _, s := range all {
		for _, p := range s.Ports {
			if p.LAG != "" {
				w.assigned[s.Device][p.Name] = w.assigned[s.Device][p.LAG]
			}
		}
	}
	return w
}

// shared finds the LAGs that two switches share. Both have the same number for one, and that
// only means something between the two: another pair can use it for another LAG. It returns the
// place that stands for both, by either of them.
func shared(all []Switch) map[Place]Place {
	numbered := map[string]map[uint32]string{} // the ports, by device and number
	for _, s := range all {
		numbered[s.Device] = map[uint32]string{}
		for _, p := range s.Ports {
			if p.MLAG != 0 {
				numbered[s.Device][p.MLAG] = p.Name
			}
		}
	}
	peers := map[string]map[string]bool{}
	pair := func(a, b string) {
		if peers[a] == nil {
			peers[a] = map[string]bool{}
		}
		peers[a][b] = true
	}
	for _, s := range all {
		for _, p := range s.Peers {
			if p != s.Device && numbered[p] != nil && agrees(all, p, s.Device) {
				pair(s.Device, p) // one of the two may not say who the other is
				pair(p, s.Device)
			}
		}
	}
	out := map[Place]Place{}
	for device, others := range peers {
		for number, port := range numbered[device] {
			var other []Place
			for o := range others {
				if p, ok := numbered[o][number]; ok {
					other = append(other, Place{o, p})
				}
			}
			if len(other) != 1 {
				continue // it's shared with nobody, or it can't be said with whom
			}
			mine := Place{device, port}
			if mine.compare(other[0]) < 0 {
				out[mine] = mine
			} else {
				out[mine] = other[0]
			}
		}
	}
	// It takes both to say so: with three switches in a row, the one in the middle can't tell.
	maps.DeleteFunc(out, func(from, to Place) bool { return from != to && out[to] != to })
	alone := map[Place]int{}
	for _, to := range out {
		alone[to]++
	}
	maps.DeleteFunc(out, func(_, to Place) bool { return alone[to] < 2 })
	return out
}

// agrees reports whether a switch can be sharing LAGs with another that says so. It may not say itself
// with whom it does, but if it names others, it's not that one.
func agrees(all []Switch, device, with string) bool {
	return !slices.ContainsFunc(all, func(s Switch) bool { return s.Device == device && len(s.Peers) > 0 && !slices.Contains(s.Peers, with) })
}

// Place returns the place of a port: itself, or the LAG that it's in. For a LAG that two
// switches share, it's the same one for both.
func (w *Wiring) Place(device, port string) Place {
	p := Place{device, port}
	if to, ok := w.places[p]; ok {
		return to
	}
	return p
}

// Role returns the role of a port. That of a port that the device doesn't have any more isn't
// known.
func (w *Wiring) Role(device, port string) Role {
	if a, ok := w.assigned[device][port]; ok {
		return a.Role
	}
	return Unknown
}

// Assigned returns the role of a device's port, and the reason for it.
func (w *Wiring) Assigned(device, port string) Assignment { return w.assigned[device][port] }

// Ports returns every port of every device, in no particular order.
func (w *Wiring) Ports() []Place {
	var out []Place
	for device, ports := range w.assigned {
		for port := range ports {
			out = append(out, Place{device, port})
		}
	}
	return out
}
