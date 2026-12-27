package gearworld

import (
	"slices"
	"strconv"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// abroad is another network with the same addresses as ours, such as somebody's home.
const abroad = "abroad"

var (
	ourGateway   = identity.MustParseMAC("00:11:d8:0a:00:01")
	theirGateway = identity.MustParseMAC("00:11:d8:0b:00:01")
	newGateway   = identity.MustParseMAC("00:11:d8:0c:00:01")
	sharedMAC    = identity.MustParseMAC("00:00:5e:00:01:01") // of virtual router 1, wherever that is
)

// neighbors puts six computers into the network that an eye is attached to, here or abroad.
func (s *Scene) neighbors(e *eye, net string) {
	ip := e.attached.Addr()
	for range 100 {
		ip = ip.Next()
	}
	for i := range 6 {
		s.addHost(net+"pc-"+strconv.Itoa(i), Place{e.space, ip}, false).net = net
		ip = ip.Next()
	}
}

// stranger is somebody else's switch. It answers over SNMP, and knows none of our logins.
func (s *Scene) stranger(name, ip string) *box {
	b := s.addHost(name, at(home, ip), true)
	b.net = abroad
	return b
}

// settled is a network that has been there for a while, with a switch that eye reads.
func (s *Scene) settled(e *eye, ours, theirs identity.MAC) {
	s.gateways = map[string]identity.MAC{"": ours, abroad: theirs}
	s.neighbors(e, "")
	s.neighbors(e, abroad)
}

// readings is how often it was read so far.
func (s *Scene) readings(b *box) (n int) {
	for _, x := range s.answers {
		if x == b {
			n++
		}
	}
	return n
}

// isBack checks that a switch is read again as before, by itself.
func (s *Scene) isBack(b *box, id string) {
	s.t.Helper()
	was := s.readings(b)
	s.Hours(5)
	if g := s.want(b, Read); g.ID != id || g.At != b.at[0] {
		s.t.Errorf("it was %s at %v, and is %s at %v", id, b.at[0], g.ID, g.At)
	}
	if s.readings(b) == was {
		s.t.Errorf("%s isn't read any more", b.name)
	}
}

// awayV3 takes eye-1 to another network for some hours, where one switch has the address of ours, and another one is new.
func awayV3(ours, theirs identity.MAC, cut bool, hours int) func(*Scene) {
	return func(s *Scene) {
		core, e := s.gear("core", "192.0.2.1"), s.eyes[0]
		s.settled(e, ours, theirs)
		s.pressed().Hours(30)
		id := s.want(core, Read).ID
		same, other := s.stranger("theirs-at-ours", "192.0.2.1"), s.stranger("theirs-new", "192.0.2.77")
		e.net, e.cut = abroad, cut
		s.Hours(hours)
		s.wantGot(same, loginV3.ID, 0, 0)
		s.wantGot(other, loginV3.ID, 0, 0)
		e.net, e.cut = "", false
		s.isBack(core, id)
	}
}

// awayV2C is the same for a device that's read over SNMPv2c, in the eye's own network or behind a router.
func awayV2C(eye int, ip string, cut bool) func(*Scene) {
	return func(s *Scene) {
		ap, e := s.add("ap", 1, []Place{at(home, ip)}, loginV2C.ID), s.eyes[eye]
		ap.v2c = true
		s.settled(e, ourGateway, theirGateway)
		s.pressed().press(ap, loginV2C.ID, true)
		s.Hours(30)
		id := s.want(ap, Read).ID
		same := s.stranger("theirs-at-ours", ip)
		s.eyes[1-eye].alive = false // only one of them is about this
		e.net, e.cut = abroad, cut
		s.Hours(10)
		s.wantGot(same, loginV2C.ID, 0, 0)
		s.eyes[1-eye].alive, e.net, e.cut = true, "", false
		s.isBack(ap, id)
	}
}

// cutOff has both eyes without a way to the server for three days, while two switches swap their addresses, and maybe somebody changes the passphrase.
func cutOff(passphrase bool) func(*Scene) {
	return func(s *Scene) {
		a, b, stays := s.gear("a", "192.0.2.1"), s.gear("b", "192.0.2.2"), s.gear("c", "192.0.2.3")
		s.pressed().Hours(6)
		ids := map[*box]string{}
		for _, x := range []*box{a, b, stays} {
			ids[x] = s.want(x, Read).ID
		}
		for _, e := range s.eyes {
			e.cut = true
		}
		s.Hours(3)
		if passphrase {
			s.reenters(loginV3.ID)
			for _, x := range []*box{a, b, stays} {
				x.secret = s.secretsNow()
			}
		}
		at := a.at0()
		s.start(a)
		s.start(b)
		s.move(a, b.at0())
		s.move(b, at)
		s.Hours(3 * 24)
		for _, e := range s.eyes {
			e.cut = false
		}
		s.Hours(12)
		for _, x := range []*box{a, b, stays} {
			if g := s.want(x, Read); g.ID != ids[x] || g.At != x.at0() {
				s.t.Errorf("%s was %s, and is %s at %v, not at %v", x.name, ids[x], g.ID, g.At, x.at0())
			}
		}
	}
}

// Abroad are the stories of an eye that goes on with an old config. First those of one that's taken to another network with the same addresses, while its config has the logins of ours.
var Abroad = []Story{
	{"an eye is taken to another network with the same addresses", awayV3(ourGateway, theirGateway, false, 10)},
	// Another gateway counts after a week elsewhere in the server.
	{"an eye is in another network with the same addresses for eight days", awayV3(ourGateway, theirGateway, false, 8*24)},
	{"an eye is taken to another network with the same addresses, and can't reach the server from there", awayV3(ourGateway, theirGateway, true, 10)},
	{"an eye is taken to another network whose gateway has the same virtual MAC address", awayV3(sharedMAC, sharedMAC, true, 10)},
	{"an eye is taken abroad after a restore from before it knew its network", func(s *Scene) {
		core, e := s.gear("core", "192.0.2.1"), s.eyes[0]
		s.settled(e, sharedMAC, sharedMAC)
		s.pressed().Hours(4)
		id := s.want(core, Read).ID
		if !s.backsUp() { // the backup has the device, but not yet a day's evidence of its neighbors
			return
		}
		s.Hours(26)
		s.restores()
		same := s.stranger("theirs-at-ours", "192.0.2.1")
		e.net = abroad
		s.Hours(10)
		s.wantGot(same, loginV3.ID, 0, 0)
		e.net = ""
		s.isBack(core, id)
	}},
	{"an eye that reads its neighbor over SNMPv2c is taken to another network", awayV2C(0, "192.0.2.20", true)},
	{"an eye that reads over SNMPv2c through a router is taken to another network", awayV2C(1, "203.0.113.20", false)},
	{"an eye that reads over SNMPv2c through a router is taken to another network, and can't reach the server from there", awayV2C(1, "203.0.113.20", true)},
	{"no eye reaches the server for three days, and two switches swap their addresses meanwhile", cutOff(false)},
	{"no eye reaches the server for three days, and two switches swap their addresses and get a new passphrase meanwhile", cutOff(true)},
	// Nobody can tell this from another network. It stops until a person says that it's right, or the old one is back.
	{"the gateway is another one, and there are too few others to tell where the eye is", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.gateways = map[string]identity.MAC{"": ourGateway}
		s.pressed().Hours(30)
		id := s.want(core, Read).ID
		s.gateways[""] = newGateway
		before := s.got(core, loginV3.ID)
		s.Hours(10)
		if n := s.got(core, loginV3.ID) - before; n > 0 {
			s.t.Errorf("the login went out %d times, and the eye can't tell where it is", n)
		}
		s.gateways[""] = ourGateway
		s.isBack(core, id)
	}},
	{"only the gateway is another one, and everybody else is still there", func(s *Scene) {
		core, ap := s.gear("core", "192.0.2.1"), s.add("ap", 1, []Place{at(home, "203.0.113.20")}, loginV2C.ID)
		ap.v2c = true
		s.settled(s.eyes[0], ourGateway, theirGateway)
		s.neighbors(s.eyes[1], "")
		s.pressed().press(ap, loginV2C.ID, true)
		s.Hours(30)
		ids := []string{s.want(core, Read).ID, s.want(ap, Read).ID}
		s.gateways[""] = newGateway
		for range 10 {
			before := []int{s.readings(core), s.readings(ap)}
			if s.Hour(); s.readings(core) == before[0] || s.readings(ap) == before[1] {
				s.t.Errorf("%v: they aren't read in this hour, and only the gateway has changed", s.Now)
			}
		}
		if now := []string{s.want(core, Read).ID, s.want(ap, Read).ID}; !slices.Equal(now, ids) {
			s.t.Errorf("they were %v, and are %v", ids, now)
		}
	}},
}
