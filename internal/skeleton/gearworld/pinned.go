package gearworld

import "strconv"

// older has the eyes of a story go by the engine alone, as before they knew which MAC addresses are a device's own.
func older(play func(*Scene)) func(*Scene) {
	return func(s *Scene) {
		for _, e := range s.eyes {
			e.older = true
		}
		play(s)
	}
}

// swapped has access points change their addresses in a power cut: two that keep their engine IDs, or four that make up new ones.
func swapped(n int, newID bool) func(*Scene) {
	return func(s *Scene) {
		var all []*box
		ids := map[*box]string{}
		for i := range n {
			ap := s.gear("ap-"+strconv.Itoa(i), "192.0.2."+strconv.Itoa(20+i))
			ap.newID = newID
			all = append(all, ap)
		}
		s.pressed().Hours(6)
		for _, ap := range all {
			ids[ap], ap.on = s.want(ap, Read).ID, false
		}
		s.Hours(2)
		for i, ap := range all {
			s.start(ap)
			s.move(ap, at(home, "192.0.2."+strconv.Itoa(20+(i+1)%n)))
		}
		s.Hours(30)
		for _, ap := range all {
			if g := s.want(ap, Read); g.ID != ids[ap] || g.At != ap.at0() {
				s.t.Errorf("%s was %s, and is %s at %v, not at %v", ap.name, ids[ap], g.ID, g.At, ap.at0())
			}
		}
	}
}

// movesToAHost has known gear move to a free address that a host gets in the same hour.
func movesToAHost(s *Scene) {
	b := s.gear("ap-b", "192.0.2.21")
	s.pressed().Hours(5)
	its := at(home, "192.0.2.20")
	s.Hours(2)
	s.start(b)
	s.move(b, its)
	host := s.addHost("host", its, false)
	s.guarded(its, b, 5)
	s.wantGot(host, loginV3.ID, 0, 0)
}

// Pinned are the stories about which device a login is for, while others come to its address. Each is played with today's eye and with an older one.
var Pinned = []Story{
	{"two access points swap their addresses in a power cut", swapped(2, false)},
	{"two access points swap their addresses in a power cut, with older eyes", older(swapped(2, false))},
	{"four access points with new engine IDs swap their addresses in a power cut, with older eyes", older(swapped(4, true))},
	{"known gear moves to a free address, and a host gets it in the same hour", movesToAHost},
	{"known gear moves to a free address, and a host gets it in the same hour, with older eyes", older(movesToAHost)},
}
