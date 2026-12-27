package gearworld

import "net/netip"

// Proxied are the stories of a router that answers ARP for every address of a network (proxy ARP). What it gets for others, it passes on to them.
var Proxied = []Story{
	{"a router answers for every address for two days, and then it stops", func(s *Scene) {
		core, other, router := s.gear("core", "192.0.2.1"), s.gear("other", "192.0.2.2"), s.gear("router", "192.0.2.254")
		s.pressed().Hours(6)
		known := []*box{core, other, router}
		ids := map[*box]string{}
		for _, x := range known {
			ids[x] = s.want(x, Read).ID
		}
		router.proxy = attachedNet
		var late *box
		for hour := range 2 * 24 {
			was := map[*box]int{}
			for _, x := range known {
				was[x] = s.readings(x)
			}
			s.Hour()
			for _, x := range known {
				if s.readings(x) == was[x] {
					s.t.Errorf("%v: %s isn't read in this hour", s.Now, x.name)
				}
			}
			if hour == 24 {
				late = s.gear("late", "192.0.2.30")
			}
		}
		router.proxy = netip.Prefix{}
		s.Hours(30)
		for _, x := range known {
			if g := s.want(x, Read); g.ID != ids[x] || g.At != x.at0() {
				s.t.Errorf("%s was %s, and is %s at %v", x.name, ids[x], g.ID, g.At)
			}
		}
		s.want(late, Read)
		if all := s.sys.Gear(); len(all) != 4 {
			s.t.Errorf("there are 4 pieces of gear, and it says %d: %v", len(all), all)
		}
	}},
}
