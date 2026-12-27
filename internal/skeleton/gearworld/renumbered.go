package gearworld

import (
	"slices"
	"strconv"
)

// More are the stories about what happens to real networks and hasn't happened to ours yet.
var More = slices.Concat(Abroad, Replaced, Proxied, AllAtOnce, Joined, Pinned, Restored, HandedOver)

// AllAtOnce are the stories of something that's done to many switches.
var AllAtOnce = []Story{
	{"a whole network gets new addresses in one night, and most of them were another switch's", func(s *Scene) {
		const n = 40
		var all []*box
		for i := range n {
			all = append(all, s.gear("switch-"+strconv.Itoa(i), "192.0.2."+strconv.Itoa(10+i)))
		}
		s.pressed().Hours(24)
		ids := map[*box]string{}
		for _, b := range all {
			ids[b] = s.want(b, Read).ID
		}
		for i, b := range all {
			s.start(b)
			s.move(b, at(home, "192.0.2."+strconv.Itoa(10+(i+7)%n+3))) // three are at addresses that nobody had
		}
		s.Hours(36)
		for _, b := range all {
			if g := s.want(b, Read); g.ID != ids[b] || g.At != b.at0() {
				s.t.Errorf("%s was %s, and is %s at %v, not at %v", b.name, ids[b], g.ID, g.At, b.at0())
			}
			s.counted(b, 1)
		}
	}},
	{"a new passphrase is only on half of the switches for three days, and a new switch comes with it", func(s *Scene) {
		var done, later []*box
		for i := range 20 {
			b := s.gear("switch-"+strconv.Itoa(i), "192.0.2."+strconv.Itoa(20+i))
			if i%2 == 0 {
				done = append(done, b)
			} else {
				later = append(later, b)
			}
		}
		s.pressed().Hours(12)
		ids := map[*box]string{}
		for _, b := range slices.Concat(done, later) {
			ids[b] = s.want(b, Read).ID
		}
		s.reenters(loginV3.ID)
		for _, b := range done {
			b.secret = s.secretsNow()
		}
		s.Hours(24)
		next := s.gear("next", "192.0.2.80") // it gets the new one
		was := map[*box]int{}
		for _, b := range done {
			was[b] = s.readings(b)
		}
		s.Hours(48)
		s.want(next, Read)
		for _, b := range done {
			s.want(b, Read)
			if n := s.readings(b) - was[b]; n < 40 {
				s.t.Errorf("%s has the new passphrase, and was read %d times in 48 hours", b.name, n)
			}
		}
		for _, b := range later {
			b.secret = s.secretsNow()
		}
		s.Hours(26)
		for _, b := range slices.Concat(done, later) {
			if g := s.want(b, Read); g.ID != ids[b] {
				s.t.Errorf("%s was %s, and is %s", b.name, ids[b], g.ID)
			}
		}
	}},
}
