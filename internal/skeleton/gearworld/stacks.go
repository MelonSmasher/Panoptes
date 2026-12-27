package gearworld

import "slices"

// Joined are the stories of two stacks that somebody makes one of.
var Joined = []Story{
	{"two known stacks become one, and are taken apart again after a week", func(s *Scene) {
		a, b := s.gear("a", "192.0.2.1"), s.gear("b", "192.0.2.2")
		a.made.Serials, b.made.Serials = []string{"A", "B"}, []string{"C", "D"}
		s.pressed().Hours(6)
		first, second := s.want(a, Read).ID, s.want(b, Read).ID
		alone := a.made
		// b's members restart as members of a, and nothing has b's address any more.
		b.on = false
		a.made.Serials, a.made.Ports = slices.Concat(a.made.Serials, b.made.Serials), slices.Concat(a.made.Ports, b.made.Ports)
		s.start(a)
		s.Hours(7 * 24)
		if g := s.want(a, Read); g.ID != first {
			s.t.Errorf("the larger stack is %s, and a was %s", g.ID, first)
		}
		was := map[*box]int{a: s.readings(a), b: s.readings(b)}
		a.made = alone
		s.start(a)
		s.start(b)
		s.Hours(60)
		s.different(a, b)
		if g := s.want(a, Read); g.ID != first || g.At != a.at0() {
			s.t.Errorf("a was %s, and is %s at %v", first, g.ID, g.At)
		}
		if g := s.want(b, Read); g.At != b.at0() {
			s.t.Errorf("b was %s, and is %s at %v", second, g.ID, g.At)
		}
		for x, n := range was {
			if s.readings(x)-n < 40 {
				s.t.Errorf("%s was read %d times in the 60 hours after that", x.name, s.readings(x)-n)
			}
		}
	}},
}
