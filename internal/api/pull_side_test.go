package api

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// madeUpNetwork is a small network that nobody would build: up to 6 switches and 3 routers, with any cables between them. Some ports are down, some routers
// only claim to be one, and some devices are only in the forwarding tables, or in none.
type madeUpNetwork struct {
	in *pullInput
	// at is where each device really is, and switches are all machines that have ports.
	at       map[string]string
	ports    map[string]string
	switches []string
	cables   [][4]string
	routers  []string
	// cores are the switches that route for many networks, and named is the one that a gateway is plugged into.
	cores []string
	named string
	// messy says that switches list VLANs on their cables, and that there are some that nobody reads.
	messy bool
}

func makeUpNetwork(r *rand.Rand) madeUpNetwork {
	var ids []string
	for i := range 2 + r.IntN(5) {
		ids = append(ids, fmt.Sprint("s", i))
	}
	routers := []string{}
	for i := range r.IntN(4) {
		routers = append(routers, fmt.Sprint("r", i))
	}
	m := madeUpNetwork{in: pullable(append(slices.Clone(ids), routers...)...), at: map[string]string{}, ports: map[string]string{}, switches: ids, routers: routers}
	in := m.in
	in.networks = nil
	networks := []string{}
	for i := range 6 {
		networks = append(networks, fmt.Sprintf("198.18.%d.0/24", i))
		in.networks = append(in.networks, spaceNet{"lan", netip.MustParsePrefix(networks[i])})
	}
	some := func(least, most int) []string {
		of := slices.Clone(networks)
		r.Shuffle(len(of), func(i, j int) { of[i], of[j] = of[j], of[i] })
		return of[:least+r.IntN(most-least+1)]
	}
	port := map[string]int{}
	next := func(id string) string { port[id]++; return fmt.Sprint(port[id]) }
	join := func(a, b string) {
		c := [4]string{a, next(a), b, next(b)}
		in.cable(c[0], c[1], c[2], c[3])
		m.cables = append(m.cables, c)
	}
	// Mostly it's all one, and sometimes there's a cable more, or something that isn't connected.
	for i, id := range ids[1:] {
		if r.IntN(8) > 0 {
			join(ids[r.IntN(i+1)], id)
		}
	}
	for range r.IntN(3) {
		if a, b := ids[r.IntN(len(ids))], ids[r.IntN(len(ids))]; a != b {
			join(a, b)
		}
	}
	for _, id := range routers {
		in.router(id, some(1, 4)...)
		join(ids[r.IntN(len(ids))], id)
		if r.IntN(4) == 0 {
			join(ids[r.IntN(len(ids))], id)
		}
	}
	for _, id := range ids {
		if r.IntN(3) == 0 {
			in.gets(id, some(0, 6)...)
		}
	}
	silent := map[string]bool{}
	for i := range in.devices {
		id := in.devices[i].id
		silent[id] = strings.HasPrefix(id, "r") || r.IntN(5) == 0
		in.devices[i].learned = !silent[id]
	}
	claims := map[string]bool{}
	for i := range in.talkers {
		if to := in.talkers[i].remote; strings.HasPrefix(to, "s") && r.IntN(2) == 0 {
			in.talkers[i].capabilities = []string{"bridge", "router"}
			claims[to] = true
		}
	}
	for id := range claims {
		if len(in.addresses["d-"+id]) >= enoughNetworks {
			m.cores = append(m.cores, id)
		}
	}
	if r.IntN(3) == 0 { // an eye names one, on some port
		id := ids[r.IntN(len(ids))]
		in.named(fmt.Sprintf("198.18.%d.1", r.IntN(6)), id, "40")
		m.named = id
	}
	for _, id := range ids {
		for i := range r.IntN(3) {
			for range 1 + r.IntN(5) {
				who := fmt.Sprintf("pc%d", len(m.at))
				m.at[who], m.ports[who] = id, fmt.Sprint(20+i)
				network := networks[r.IntN(6)]
				ip := netip.MustParsePrefix(network).Addr().Next()
				for range 10 + len(m.at) {
					ip = ip.Next()
				}
				x := pulledMAC{device: who, at: place{"d-" + id, fmt.Sprint(20 + i)}, addresses: []spaceAddress{{"lan", ip}}, quiet: r.IntN(8) == 0}
				if r.IntN(4) == 0 {
					x.addresses, x.quiet = nil, false
				}
				in.owners[who] = pulledDevice{name: who}
				if r.IntN(4) > 0 {
					in.macs = append(in.macs, x)
					continue
				}
				// Nobody knows its port. Perhaps some switches hear it: on its own port, on one that's down, or on a cable.
				lost := pulledMAC{device: who, addresses: x.addresses}
				if r.IntN(2) == 0 {
					lost.heard = append(lost.heard, hearing{x.at, r.IntN(2) * 10})
				}
				if r.IntN(3) == 0 {
					lost.heard = append(lost.heard, hearing{place{"d-" + ids[r.IntN(len(ids))], "30"}, 10})
				}
				if len(m.cables) > 0 && r.IntN(3) == 0 {
					c := m.cables[r.IntN(len(m.cables))]
					lost.heard = append(lost.heard, hearing{place{"d-" + c[0], c[1]}, 0})
				}
				in.placeless = append(in.placeless, lost)
			}
		}
		in.down(id, "30")
	}
	for _, c := range m.cables {
		if r.IntN(12) == 0 {
			in.down(c[0], c[1])
		}
	}
	if m.messy = r.IntN(3) == 0; m.messy {
		for i := range 1 + r.IntN(2) {
			for _, by := range []string{ids[r.IntN(len(ids))], ids[r.IntN(len(ids))]} {
				in.stranger(by, fmt.Sprint(50+i), "lldp", fmt.Sprint("00:00:5e:00:53:7", i), by, fmt.Sprint("sw-far-", i), "bridge")
			}
		}
		for _, c := range m.cables {
			for i, id := range []string{c[0], c[2]} {
				if strings.HasPrefix(id, "s") && r.IntN(2) == 0 {
					in.vlansOn(id, c[2*i+1], [][]int{{1}, {10}, {1, 10}, {1, 10, 20}}[r.IntN(4)]...)
				}
			}
		}
		for i := range in.macs {
			in.macs[i].vlan = []int{0, 1, 10, 20}[r.IntN(4)]
		}
	}
	return m
}

// String is for whoever has to find out what went wrong.
func (m madeUpNetwork) String() string {
	var out strings.Builder
	for _, c := range m.cables {
		fmt.Fprintf(&out, "%s %s - %s %s%s; ", c[0], c[1], c[2], c[3], map[bool]string{true: " down"}[m.in.states[place{"d-" + c[0], c[1]}].down])
	}
	for _, d := range m.in.devices {
		fmt.Fprintf(&out, "%s %s learned %v, %v; ", d.id, d.typ, d.learned, m.in.addresses["d-"+d.id])
	}
	for _, x := range append(slices.Clone(m.in.macs), m.in.placeless...) {
		fmt.Fprintf(&out, "%s on %s, at %v, quiet %v, heard %v; ", x.device, m.at[x.device], x.addresses, x.quiet, x.heard)
	}
	for _, g := range m.in.gateways {
		fmt.Fprintf(&out, "named %v at %v; ", g.ip, g.at)
	}
	return out.String()
}

// pulls are all that can be pulled there.
func (m madeUpNetwork) pulls() (reqs []*apiv1.WhatIfPulledRequest) {
	for _, c := range m.cables {
		reqs = append(reqs, between(c[0], c[1], c[2], c[3]), port(c[0], c[1]), port(c[2], c[3]))
	}
	for _, id := range append(slices.Clone(m.switches), m.routers...) {
		reqs = append(reqs, node(id))
	}
	for _, id := range m.switches {
		for _, p := range []string{"20", "21", "22", "40"} {
			reqs = append(reqs, port(id, p))
		}
	}
	return reqs
}

// reaches says by the cables alone, and without any of the rules, from which switches there's a way to some router.
func (m madeUpNetwork) reaches(without *apiv1.WhatIfPulledRequest) map[string]bool {
	gone := func(c [4]string) bool {
		if m.in.states[place{"d-" + c[0], c[1]}].down {
			return true
		}
		if without == nil {
			return false
		}
		a, b := "d-"+c[0], "d-"+c[2]
		if without.GetPort() == "" {
			return without.GetNodeId() == a || without.GetNodeId() == b
		}
		return without.GetNodeId() == a && without.GetPort() == c[1] || without.GetNodeId() == b && without.GetPort() == c[3]
	}
	found := map[string]bool{}
	for _, id := range append(slices.Clone(m.routers), append(slices.Clone(m.cores), m.named)...) {
		if id == "" || id == m.named && without.GetPort() == "40" && without.GetNodeId() == "d-"+id && !slices.Contains(m.cores, id) {
			continue
		}
		if without == nil || without.GetPort() != "" || without.GetNodeId() != "d-"+id {
			found[id] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for _, c := range m.cables {
			if !gone(c) && found[c[0]] != found[c[2]] {
				found[c[0]], found[c[2]], changed = true, true, true
			}
		}
	}
	return found
}

// Whatever the network looks like: it's worked out, nobody is left out who has lost every way to every router, and a device, somebody whose port nobody
// knows, the switch that they're on and an eye there are never told apart.
func TestPropertyWhatIfPulled(t *testing.T) {
	t.Parallel()
	for seed := range uint64(1500) {
		build := func() madeUpNetwork { return makeUpNetwork(rand.New(rand.NewPCG(seed, 7))) } //nolint:gosec // it has to be the same again
		m := build()
		before := m.reaches(nil)
		for _, req := range m.pulls() {
			what := fmt.Sprintf("network %d, %v", seed, req)
			// One of each kind on every switch, of whom nobody knows the network.
			m := build()
			for i, id := range m.switches {
				at := place{"d-" + id, "35"}
				ip := []spaceAddress{{"lan", netip.AddrFrom4([4]byte{203, 0, 113, byte(10 + i)})}}
				m.in.macs = append(m.in.macs, pulledMAC{device: "device-" + id, at: at})
				m.in.placeless = append(m.in.placeless, pulledMAC{device: "unplaced-" + id, addresses: ip, heard: []hearing{{at, 0}}})
				m.in.owners["device-"+id], m.in.owners["unplaced-"+id] = pulledDevice{}, pulledDevice{}
				m.in.eyes = append(m.in.eyes, pulledEye{id: id, name: "eye-" + id, at: []pulledMAC{{at: at}}})
			}
			got := func() *apiv1.WhatIfPulledResponse {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("%s: %v", what, r)
					}
				}()
				got, err := whatIfPulled(m.in, req)
				if err == errNotOnMap && len(req.GetPort()) == 2 { //nolint:errorlint // nobody is on it, so there's nothing to pull
					return nil
				}
				if err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				return got
			}()
			if got == nil || got.GetDown() {
				continue
			}
			is := map[string]string{}   // what's said of everybody
			partly := map[string]bool{} // switches that are in it for those on them, who can lose one network only
			for _, g := range got.GetGroups() {
				for _, d := range g.GetList() {
					is[d.GetDevice().GetId()] = map[bool]string{false: "cut off", true: "may be"}[g.GetMay()]
				}
			}
			for _, b := range got.GetBehind() {
				if !b.GetPicked() {
					partly[b.GetNodeId()] = b.GetDevices() > 0 || !b.GetRead()
					is[b.GetNodeId()] = map[bool]string{false: "cut off", true: "may be"}[b.GetWayUnknown()]
				}
			}
			for _, e := range got.GetEyes() {
				is[e.GetName()] = map[bool]string{false: "cut off", true: "may be"}[e.GetUnknown()]
			}
			uncounted := uint32(0)
			for _, u := range got.GetUnknown() {
				if u.GetReason() == apiv1.WhatIfPulledResponse_Unknown_REASON_NO_PLACE {
					uncounted += u.GetDevices()
				}
			}
			after := m.reaches(req)
			for _, id := range m.switches {
				picked := req.GetPort() == "" && req.GetNodeId() == "d-"+id
				if is["device-"+id] == "may be" && is["unplaced-"+id] == "" && uncounted > 0 {
					is["unplaced-"+id] = "may be" // without a port, they aren't in the table then, but among those that aren't counted
				}
				all := []string{is["device-"+id], is["unplaced-"+id], is["eye-"+id]}
				// If one of its VLANs is lost for certain, that counts for the switch, whatever becomes of the others.
				if !picked && (!partly["d-"+id] || is["device-"+id] != "" && (is["device-"+id] != "may be" || is["d-"+id] != "cut off")) {
					all = append(all, is["d-"+id])
				}
				if len(slices.Compact(slices.Clone(all))) > 1 {
					t.Errorf("%s: on %s, the device, the one without a port, the eye and the switch are %q: %s\n%s", what, id, all, outcomeOf(got), m)
					return
				}
			}
			missing := uint32(0)
			for who, id := range m.at {
				if !before[id] || after[id] && (req.GetNodeId() != "d-"+id || req.GetPort() != m.ports[who]) || is[who] == "cut off" || m.messy {
					continue
				}
				switch i := slices.IndexFunc(m.in.macs, func(x pulledMAC) bool { return x.device == who }); {
				case i < 0:
					// It's only about those that no table has where they aren't.
					j := slices.IndexFunc(m.in.placeless, func(x pulledMAC) bool { return x.device == who })
					if x := m.in.placeless[j]; !slices.ContainsFunc(x.heard, func(h hearing) bool { return h.node != "d-"+id || h.port != m.ports[who] }) && len(x.addresses) > 0 {
						missing++
					}
				default:
					t.Errorf("%s: %s on %s has lost every way to every router, and isn't cut off: %s\n%s", what, who, id, outcomeOf(got), m)
					return
				}
			}
			if missing > uncounted {
				t.Errorf("%s: %d without a port have lost every way to every router, and only %d are said not to be counted: %s\n%s", what, missing, uncounted, outcomeOf(got), m)
				return
			}
		}
	}
}

// A core with several routers or none, and a lab's router behind an access switch. 100 devices there have a gateway that nobody knows.
func TestWhatIfPulledWhichRouter(t *testing.T) {
	t.Parallel()
	const guest, side = "203.0.113.0/24", "; which side has the gateway?"
	nets := func(from, n int) (list []string) {
		for i := range n {
			list = append(list, fmt.Sprintf("198.18.%d.0/24", from+i))
		}
		return list
	}
	// two has the office's networks at the core, and the lab's behind the annex.
	two := func(coreNets, coreUsers, labNets, labUsers int, more ...func(in *pullInput)) *pullInput {
		in := pullable("core", "annex", "gw-lab")
		in.networks = append(in.networks, spaceNet{"lan", netip.MustParsePrefix(guest)})
		in.router("core", nets(0, coreNets)...)
		in.router("gw-lab", nets(100, labNets)...)
		in.cable("core", "1", "annex", "1")
		in.cable("annex", "2", "gw-lab", "1")
		in.plugIn(100, "annex", "9", guest, 1)
		if coreUsers > 0 {
			in.plugIn(coreUsers, "core", "9", nets(0, 1)[0], 1)
		}
		in.plugIn(labUsers, "annex", "8", nets(100, 1)[0], 1)
		for _, f := range more {
			f(in)
		}
		return in
	}
	cable := between("core", "1", "annex", "1")
	const cut = "100 lost; behind it annex 100, gw-lab 0"
	for _, tt := range []struct {
		what string
		in   *pullInput
		pull *apiv1.WhatIfPulledRequest
		want string
	}{
		{"most use the core's", two(3, 50, 1, 10), cable, cut},
		{"those who were in the lab once don't count", two(3, 50, 1, 10, func(in *pullInput) {
			in.plugIn(60, "annex", "8", nets(100, 1)[0], 1)
			for i := len(in.macs) - 60; i < len(in.macs); i++ {
				in.macs[i].quiet = true
			}
		}), cable, cut},
		{"each device in the lab counts once, on however many ports", two(3, 50, 1, 30, func(in *pullInput) {
			for _, x := range slices.Clone(in.macs) {
				if x.at == (place{"d-annex", "8"}) {
					x.at.port = "7"
					in.macs = append(in.macs, x)
				}
			}
		}), cable, cut},
		{"two routers at the core, whose users count together", two(1, 40, 1, 50, func(in *pullInput) {
			in.devices = append(in.devices, mapDevice{id: "core-2", name: "Switch core-2", device: &apiv1.Named{Id: "core-2-dev"}, lastSeen: &mapTime, switching: true, learned: true, site: in.devices[0].site})
			in.spaces["d-core-2"] = "lan"
			in.router("core-2", nets(50, 1)...)
			in.cable("core", "2", "core-2", "1")
			in.plugIn(40, "core-2", "9", nets(50, 1)[0], 1)
		}), cable, cut},
		{"a busy lab, and a core that routes more and has users: nobody knows", two(10, 50, 1, 80), cable, "0 lost; behind it core 0" + side},
		{"a busy lab, and a core that nobody is known to use", two(3, 0, 1, 80), cable, "0 lost; behind it core 0"},
		{"the core has both", two(10, 80, 1, 50), cable, cut},
		{"the core itself", two(3, 50, 1, 10), node("core"), "150 lost; to core; behind it annex 100, gw-lab 0"},
		{"a core that only says that it routes", two(0, 0, 1, 1, func(in *pullInput) {
			in.devices[0].typ = ""
			in.gets("core", nets(0, 20)...)
			for i := range in.talkers {
				in.talkers[i].capabilities = []string{"bridge", "router"}
			}
			in.plugIn(150, "core", "9", nets(0, 1)[0], 1)
		}), cable, cut},
	} {
		got, err := whatIfPulled(tt.in, tt.pull)
		if s := outcomeOf(got); err != nil || s != tt.want {
			t.Errorf("%s:\n        got  %s, %v\n        want %s", tt.what, s, err, tt.want)
		}
	}
}

// An eye is asked about like everybody else on the same switch, also if that one says that it routes for the network that the eye hears.
func TestWhatIfPulledEyeBehindWeaker(t *testing.T) {
	t.Parallel()
	in := pullable("core", "access")
	for i := range 8 {
		in.gets("core", fmt.Sprintf("198.18.%d.0/24", i))
	}
	for i := range 4 {
		in.gets("access", fmt.Sprintf("198.18.%d.0/24", i))
	}
	in.cable("core", "1", "access", "1")
	for i := range in.talkers {
		in.talkers[i].capabilities = []string{"bridge", "router"}
	}
	in.plugIn(5, "access", "9", "198.18.0.0/24", 1)
	in.eyes = []pulledEye{{id: "x", name: "eye", at: []pulledMAC{{at: place{"d-access", "7"}, vlan: 1}}, hears: []spaceNet{{"lan", netip.MustParsePrefix("198.18.0.0/24")}}}}
	got, err := whatIfPulled(in, between("core", "1", "access", "1"))
	if s := outcomeOf(got); err != nil || s != "5 lost; behind it access 5; eye hears 198.18.0.0/24 reads" {
		t.Errorf("it's %s, %v", s, err)
	}
}

// A port is down, and a table still has somebody there whose port nobody knows.
func TestWhatIfPulledHeardOnDeadPort(t *testing.T) {
	t.Parallel()
	in := pullable("core", "annex")
	in.router("core", officeNet)
	in.cable("core", "1", "annex", "1")
	in.plugIn(3, "annex", "9", officeNet, 1)
	in.down("annex", "20")
	in.placeless = []pulledMAC{{device: "gone", addresses: []spaceAddress{{"lan", netip.MustParseAddr("192.0.2.9")}}, heard: []hearing{{place{"d-annex", "20"}, 1}}}}
	got, err := whatIfPulled(in, between("core", "1", "annex", "1"))
	if s := outcomeOf(got); err != nil || s != "3 lost; to core; behind it annex 3; 1 no_place" {
		t.Errorf("it's %s, %v", s, err)
	}
}

// Somebody without a known port has an address in two networks, whose gateways are on both sides. Whichever comes first, it's the same.
func TestWhatIfPulledTwoAddressesWithoutPlace(t *testing.T) {
	t.Parallel()
	for _, addresses := range [][]string{{"192.0.2.9", "198.51.100.9"}, {"198.51.100.9", "192.0.2.9"}} {
		in := pullable("core", "annex", "gw-lab")
		in.router("core", officeNet)
		in.router("gw-lab", labNet)
		in.cable("core", "1", "annex", "1")
		in.cable("annex", "2", "gw-lab", "1")
		in.plugIn(9, "core", "9", officeNet, 1)
		who := pulledMAC{device: "both", heard: []hearing{{place{"d-core", "1"}, 0}}}
		for _, a := range addresses {
			who.addresses = append(who.addresses, spaceAddress{"lan", netip.MustParseAddr(a)})
		}
		in.placeless = []pulledMAC{who}
		got, err := whatIfPulled(in, between("core", "1", "annex", "1"))
		if s := outcomeOf(got); err != nil || !strings.Contains(s, "1 no_place") || got.GetDevices() != 0 {
			t.Errorf("%v: it's %s, %v", addresses, s, err)
		}
	}
}

// Every client has one gateway that works for it now, and all switches list the VLANs on their cables. So it's known who loses it, and that's checked
// with a search that knows none of the rules. Only if another router serves the same network can the answer be less certain.
func TestPropertyWhatIfPulledOwnGateway(t *testing.T) {
	t.Parallel()
	type client struct {
		device, on, port, gateway string
		vlan                      int
	}
	for seed := range uint64(500) {
		r := rand.New(rand.NewPCG(seed, 13)) //nolint:gosec // it has to be the same again
		var ids []string
		for i := range 2 + r.IntN(5) {
			ids = append(ids, fmt.Sprint("s", i))
		}
		type cable struct {
			ends  [4]string
			vlans []int
		}
		var cables []cable
		ports := map[string]int{}
		join := func(a, b string) {
			ports[a]++
			ports[b]++
			cables = append(cables, cable{[4]string{a, fmt.Sprint(ports[a]), b, fmt.Sprint(ports[b])}, [][]int{{10, 20}, {10, 20}, {10}, {20}}[r.IntN(4)]})
		}
		for i, id := range ids[1:] {
			join(ids[r.IntN(i+1)], id)
		}
		for range r.IntN(3) {
			if a, b := ids[r.IntN(len(ids))], ids[r.IntN(len(ids))]; a != b {
				join(a, b)
			}
		}
		// Each VLAN is a network. Up to three routers serve one or both of them, and an eye can name one of those, or something on a port.
		network := map[int]string{10: "198.18.10.0/24", 20: "198.18.20.0/24"}
		serves := map[int][]string{}
		var routers []string
		for i := range r.IntN(4) {
			id := fmt.Sprint("r", i)
			routers = append(routers, id)
			join(ids[r.IntN(len(ids))], id)
			for _, vlan := range [][]int{{10}, {20}, {10, 20}}[r.IntN(3)] {
				serves[vlan] = append(serves[vlan], id)
			}
		}
		named, on := map[int]string{}, map[int]string{}
		for _, vlan := range []int{10, 20} {
			switch k := r.IntN(4); {
			case k == 0 && len(serves[vlan]) > 0:
				named[vlan] = serves[vlan][r.IntN(len(serves[vlan]))]
			case k == 1:
				named[vlan], on[vlan] = "gw", ids[r.IntN(len(ids))]
			}
		}
		// ways says from which machines there's a way to another one in a VLAN. Routers pass nothing on. 0: by the cables alone.
		ways := func(from string, vlan int, without *apiv1.WhatIfPulledRequest) map[string]bool {
			found := map[string]bool{}
			if without != nil && without.GetPort() == "" && without.GetNodeId() == "d-"+from {
				return found
			}
			found[from] = true
			for queue := []string{from}; len(queue) > 0; queue = queue[1:] {
				if at := queue[0]; at != from && strings.HasPrefix(at, "r") {
					continue
				}
				for _, c := range cables {
					for i := range 2 {
						a, b := c.ends[2*i], c.ends[2-2*i]
						if a != queue[0] || found[b] || vlan != 0 && !slices.Contains(c.vlans, vlan) {
							continue
						}
						if without != nil {
							one, two := without.GetNodeId() == "d-"+c.ends[0], without.GetNodeId() == "d-"+c.ends[2]
							if without.GetPort() == "" && (one || two) || without.GetPort() != "" && (one && without.GetPort() == c.ends[1] || two && without.GetPort() == c.ends[3]) {
								continue
							}
						}
						found[b] = true
						queue = append(queue, b)
					}
				}
			}
			return found
		}
		// keeps says whether somebody on a switch reaches a gateway.
		keepsBy := func(id string, by, vlan int, gateway string, without *apiv1.WhatIfPulledRequest) bool {
			if gateway != "gw" {
				return ways(id, by, without)[gateway]
			}
			return ways(id, by, without)[on[vlan]] && (without.GetPort() != "40" || without.GetNodeId() != "d-"+on[vlan])
		}
		keeps := func(id string, vlan int, gateway string, without *apiv1.WhatIfPulledRequest) bool {
			return keepsBy(id, vlan, vlan, gateway, without)
		}
		var clients []client
		for i := range 8 {
			vlan, id := []int{10, 20}[r.IntN(2)], ids[r.IntN(len(ids))]
			var can []string
			for _, g := range append(slices.Clone(serves[vlan]), named[vlan]) {
				if g != "" && !slices.Contains(can, g) && keeps(id, vlan, g, nil) {
					can = append(can, g)
				}
			}
			if len(can) > 0 {
				clients = append(clients, client{fmt.Sprint("pc", i), id, fmt.Sprint(20 + r.IntN(2)), can[r.IntN(len(can))], vlan})
			}
		}
		build := func() *pullInput {
			in := pullable(append(slices.Clone(ids), routers...)...)
			in.networks = nil
			for _, id := range routers {
				in.router(id)
			}
			for _, vlan := range []int{10, 20} {
				in.networks = append(in.networks, spaceNet{"lan", netip.MustParsePrefix(network[vlan])})
				for i, id := range serves[vlan] {
					ip := netip.MustParsePrefix(network[vlan]).Addr().Next()
					for range i {
						ip = ip.Next()
					}
					in.addresses["d-"+id] = append(in.addresses["d-"+id], spaceNet{"lan", netip.PrefixFrom(ip, 24)})
					if named[vlan] == id {
						in.gateways = append(in.gateways, namedGateway{spaceAddress: spaceAddress{"lan", ip}, name: id, node: "d-" + id})
					}
				}
				if named[vlan] == "gw" {
					in.named(strings.Replace(network[vlan], "0/24", "9", 1), on[vlan], "40").at.vlan = vlan
				}
			}
			for _, c := range cables {
				in.cable(c.ends[0], c.ends[1], c.ends[2], c.ends[3])
				in.vlansOn(c.ends[0], c.ends[1], c.vlans...)
				in.vlansOn(c.ends[2], c.ends[3], c.vlans...)
			}
			for _, c := range clients {
				in.owners[c.device] = pulledDevice{name: c.device}
				in.also(c.device, c.on, c.port, network[c.vlan], c.vlan)
			}
			return in
		}
		var pulls []*apiv1.WhatIfPulledRequest
		for _, c := range cables {
			pulls = append(pulls, between(c.ends[0], c.ends[1], c.ends[2], c.ends[3]), port(c.ends[0], c.ends[1]), port(c.ends[2], c.ends[3]))
		}
		for _, id := range append(slices.Clone(ids), routers...) {
			pulls = append(pulls, node(id), port(id, "20"), port(id, "21"), port(id, "40"))
		}
		for _, req := range pulls {
			got, err := whatIfPulled(build(), req)
			if err == errNotOnMap && len(req.GetPort()) == 2 { //nolint:errorlint // nobody is on it
				continue
			}
			if err != nil {
				t.Fatalf("network %d, %v: %v", seed, req, err)
			}
			is := map[string]string{}
			for _, g := range got.GetGroups() {
				for _, d := range g.GetList() {
					is[d.GetDevice().GetId()] = map[bool]string{false: "cut off", true: "may be"}[g.GetMay()]
				}
			}
			for _, c := range clients {
				unplugged := req.GetNodeId() == "d-"+c.on && req.GetPort() == c.port
				keepsIt := keeps(c.on, c.vlan, c.gateway, req) && !unplugged
				others, left := false, false
				for _, g := range append(slices.Clone(serves[c.vlan]), named[c.vlan]) {
					if g != "" && g != c.gateway {
						others = true
						left = left || keeps(c.on, c.vlan, g, req) && !unplugged
					}
				}
				wrong, eye := "", named[c.vlan]
				if eye != "" && !keeps(c.on, c.vlan, eye, nil) && keepsBy(c.on, 0, c.vlan, eye, nil) {
					// Only the cables lead to the named one, and another one is in their VLAN. Without either, nobody knows.
					switch eyes := keepsBy(c.on, 0, c.vlan, eye, req) && !unplugged; {
					case eyes != (keepsIt || left) && is[c.device] != "may be":
						wrong = "has lost one of two that it could use"
					case !eyes && !keepsIt && !left && is[c.device] != "cut off":
						wrong = "has none left at all"
					case eyes && (keepsIt || left) && is[c.device] == "cut off":
						wrong = "still has both"
					}
				}
				switch {
				case wrong != "" || eye != "" && !keeps(c.on, c.vlan, eye, nil) && keepsBy(c.on, 0, c.vlan, eye, nil):
				case keepsIt && is[c.device] == "cut off":
					wrong = "keeps its gateway"
				case keepsIt && !others && is[c.device] != "":
					wrong = "keeps its only gateway"
				case !keepsIt && !left && is[c.device] != "cut off":
					wrong = "has none left"
				}
				if wrong != "" {
					t.Errorf("network %d, %v: %v %s, and it's said to be %q: %s\ncables %v, routers %v, named %v on %v", seed, req, c, wrong, is[c.device], outcomeOf(got), cables, serves, named, on)
					return
				}
			}
		}
	}
}

// An eye names one of two routers in a network. Nine clients can use either one.
func TestWhatIfPulledNamedAndAnother(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		what string
		pull *apiv1.WhatIfPulledRequest
		want string
	}{
		{"the cable of the named one", between("r1", "1", "x", "1"), "0 lost; behind it r2 0, x 0; 9 another_router 192.0.2.0/24"},
		{"the named one itself", node("r1"), "0 lost; behind it r2 0, x 0; 9 another_router 192.0.2.0/24"},
		{"the other one's cable", between("r2", "1", "x", "2"), "0 lost; behind it r2 0"},
		{"the switch between them", node("x"), "9 lost; to r1; behind it r2 0"},
	} {
		in := pullable("r1", "r2", "x")
		in.router("r1", officeNet)
		in.router("r2", officeNet)
		in.gateways = []namedGateway{{spaceAddress: spaceAddress{"lan", netip.MustParseAddr("192.0.2.1")}, name: "r1", node: "d-r1"}}
		in.cable("r1", "1", "x", "1")
		in.cable("r2", "1", "x", "2")
		in.plugIn(9, "x", "9", officeNet, 10)
		got, err := whatIfPulled(in, tt.pull)
		if s := outcomeOf(got); err != nil || s != tt.want {
			t.Errorf("%s:\n        got  %s, %v\n        want %s", tt.what, s, err, tt.want)
		}
	}
}

// The switches list the clients' VLAN on the way to the other router, and not on the way to the one that an eye names. A list can have a gap, so nobody
// knows which one the clients use.
func TestWhatIfPulledNamedByCablesOnly(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		what string
		pull *apiv1.WhatIfPulledRequest
		want string
	}{
		{"the one in their VLAN", node("r2"), "0 lost; 9 another_router 192.0.2.0/24"},
		{"its cable", between("r2", "1", "x", "2"), "0 lost; behind it r2 0; 9 another_router 192.0.2.0/24"},
		{"the named one", node("r1"), "0 lost; behind it r2 0, x 0, y 0; 9 another_router 192.0.2.0/24"},
		{"the switch between them", node("x"), "9 lost; to r1; behind it r2 0, y 0"},
		{"something else", between("x", "5", "y", "1"), "0 lost; behind it y 0"},
		{"its cable, and only a switch that nobody reads leads there, too", between("r2", "1", "x", "2"), "0 lost; 9 another_router 192.0.2.0/24"},
	} {
		in := pullable("r1", "r2", "x", "y")
		in.router("r1", officeNet)
		in.router("r2", officeNet)
		in.gateways = []namedGateway{{spaceAddress: spaceAddress{"lan", netip.MustParseAddr("192.0.2.1")}, name: "r1", node: "d-r1"}}
		in.cable("r1", "1", "x", "1")
		in.cable("r2", "1", "x", "2")
		in.cable("x", "5", "y", "1")
		in.vlansOn("x", "1", 30)
		in.vlansOn("x", "2", 10)
		in.plugIn(9, "x", "9", officeNet, 10)
		if strings.Contains(tt.what, "nobody reads") {
			in.vlansOn("x", "5", 1)
			in.cable("y", "2", "r2", "2")
			in.stranger("x", "7", "lldp", "00:00:5e:00:53:71", "1", "sw-far", "bridge")
			in.stranger("y", "7", "lldp", "00:00:5e:00:53:71", "2", "sw-far", "bridge")
		}
		got, err := whatIfPulled(in, tt.pull)
		if s := outcomeOf(got); err != nil || s != tt.want {
			t.Errorf("%s:\n        got  %s, %v\n        want %s", tt.what, s, err, tt.want)
		}
	}
}

// The core and the lab's router are both in the guests' network, and only the core has their VLAN. The lab has one user more of its own.
func TestWhatIfPulledUsersInTheirVLAN(t *testing.T) {
	t.Parallel()
	const guests = "203.0.113.0/24"
	in := pullable("core", "x", "lab")
	in.networks = append(in.networks, spaceNet{"lan", netip.MustParsePrefix(guests)})
	in.router("core", guests, officeNet)
	in.router("lab", guests, labNet)
	in.cable("core", "1", "x", "1")
	in.cable("x", "2", "lab", "1")
	in.vlansOn("core", "1", 10, 20)
	in.vlansOn("x", "1", 10, 20)
	in.vlansOn("x", "2", 30)
	in.vlansOn("lab", "1", 30)
	in.plugIn(20, "x", "9", guests, 10)
	in.plugIn(1, "x", "8", labNet, 30)
	in.plugIn(5, "x", "7", "198.18.0.0/24", 40) // nobody knows their gateway, and no cable lists their VLAN: it goes by who uses which router
	got, err := whatIfPulled(in, between("core", "1", "x", "1"))
	if s := outcomeOf(got); err != nil || got.GetDevices() != 25 {
		t.Errorf("it's %s, %v", s, err)
	}
}

// Networks that the third reading found.
func TestWhatIfPulledThirdReading(t *testing.T) {
	t.Parallel()
	const guests = "203.0.113.0/24"
	// around is a guest's switch behind a router that stands between it and the core, with a second way. Nobody knows an address of that router, or else
	// it could be the guest's gateway itself.
	around := func(second func(in *pullInput)) *pullInput {
		in := pullable("core", "s1", "mid", "s2")
		in.networks = append(in.networks, spaceNet{"lan", netip.MustParsePrefix(guests)})
		in.router("core", officeNet)
		in.router("mid")
		in.cable("core", "1", "s1", "1")
		in.cable("s1", "2", "mid", "9")
		in.cable("mid", "1", "s2", "1")
		in.plugIn(50, "s1", "9", officeNet, 10)
		in.plugIn(1, "s2", "9", guests, 20)
		second(in)
		return in
	}
	// pretends has a firewall that an eye names, and something else with an address in the office's network.
	pretends := func(polled bool, typ string, networks ...string) *pullInput {
		in := pullable("fw", "s1", "other")
		in.networks = append(in.networks, spaceNet{"lan", netip.MustParsePrefix(guests)})
		in.cable("s1", "2", "other", "1")
		if polled {
			in.router("fw", officeNet)
			in.cable("fw", "1", "s1", "1")
			in.gateways = []namedGateway{{spaceAddress: spaceAddress{"lan", netip.MustParseAddr("192.0.2.1")}, name: "fw", node: "d-fw"}}
		} else {
			in.named("192.0.2.1", "s1", "1")
		}
		if in.gets("other", networks...); typ != "" {
			in.router("other")
		} else {
			for i := range in.talkers {
				if in.talkers[i].remote == "other" {
					in.talkers[i].capabilities = []string{"bridge", "router"}
				}
			}
		}
		in.plugIn(50, "s1", "9", officeNet, 10)
		in.plugIn(100, "s1", "8", guests, 20)
		return in
	}
	four := []string{officeNet, "198.18.0.0/24", "198.18.1.0/24", "198.18.2.0/24"}
	small := pullable("core", "s1", "s2", "lab")
	small.networks = append(small.networks, spaceNet{"lan", netip.MustParsePrefix(guests)})
	small.router("core", officeNet)
	small.router("lab", labNet)
	small.cable("core", "1", "s1", "9")
	small.cable("s1", "1", "s2", "1")
	small.cable("s2", "3", "lab", "1")
	small.stranger("s1", "2", "lldp", "00:00:5e:00:53:71", "1", "sw-far", "bridge")
	small.stranger("s2", "2", "lldp", "00:00:5e:00:53:71", "2", "sw-far", "bridge")
	small.plugIn(50, "s1", "8", officeNet, 1)
	small.plugIn(4, "s2", "8", guests, 1)
	// middle is cut in two, and north and south have a gateway each.
	middle := pullable("north", "south", "m1", "m2")
	for i, site := range []string{"north", "south", "middle", "middle"} {
		middle.devices[i].site = &apiv1.Named{Id: site, Name: site}
	}
	middle.networks = append(middle.networks, spaceNet{"lan", netip.MustParsePrefix(guests)})
	middle.router("north", officeNet)
	middle.router("south", labNet, "198.18.0.0/24") // more than north, and that says nothing if both count
	middle.cable("north", "1", "m1", "1")
	middle.cable("m1", "2", "m2", "2")
	middle.cable("m2", "1", "south", "1")
	middle.plugIn(100, "m1", "9", officeNet, 1)
	middle.plugIn(50, "m2", "9", labNet, 1)
	middle.plugIn(7, "m2", "8", guests, 1)

	for _, tt := range []struct {
		what string
		in   *pullInput
		pull *apiv1.WhatIfPulledRequest
		want string
	}{
		{"the second way behind a router leads through a switch that nobody reads", around(func(in *pullInput) {
			in.stranger("mid", "2", "lldp", "00:00:5e:00:53:71", "1", "sw-far", "bridge")
			in.stranger("s2", "2", "lldp", "00:00:5e:00:53:71", "2", "sw-far", "bridge")
		}), between("mid", "1", "s2", "1"), "0 lost; behind it s2 0; 1 between 203.0.113.0/24"},
		{"the second way behind a router doesn't have their VLAN", around(func(in *pullInput) {
			in.cable("mid", "2", "s2", "2")
			for _, p := range []string{"1", "2"} {
				in.vlansOn("mid", p, 10)
				in.vlansOn("s2", p, 10)
			}
		}), between("mid", "1", "s2", "1"), "1 lost; behind it s2 1; no VLAN 20 on s2 2"},
		{"the second way behind a router is as good", around(func(in *pullInput) { in.cable("mid", "2", "s2", "2") }), between("mid", "1", "s2", "1"), "0 lost; 1 another way; 1 with unknown VLANs; through s2 2 to mid"},
		{"a small router next to them, and only a switch that nobody reads leads to the core", small, between("s1", "1", "s2", "1"), "0 lost; behind it lab 0, s2 0; 4 between 203.0.113.0/24"},
		{"a switch only has an address where the firewall is", pretends(true, "", four...), node("fw"), "150 lost; to fw; behind it s1 150, other 0; 50 with a router"},
		{"its cable", pretends(true, "", four...), between("fw", "1", "s1", "1"), "150 lost; to fw; behind it s1 150, other 0; 50 with a router"},
		{"the port of one that nobody polls", pretends(false, "", four...), port("s1", "1"), "150 lost; to gw; behind it s1 150, other 0; 50 with a router"},
		{"a lab's router is in the office's network", pretends(true, "router", officeNet, labNet), node("fw"), "100 lost; behind it s1 100, other 0; 50 another_router 192.0.2.0/24"},
		{"a site is cut in two, and each half is still connected with another one", middle, between("m1", "2", "m2", "2"), "0 lost; apart north; and south"},
	} {
		got, err := whatIfPulled(tt.in, tt.pull)
		if s := outcomeOf(got); err != nil || s != tt.want {
			t.Errorf("%s:\n        got  %s, %v\n        want %s", tt.what, s, err, tt.want)
		}
	}
}

// Hardly a cable has the VLAN, so each switch is alone in it. The machines are looked through once, and not once for each.
func TestWhatIfPulledVLANsOfTheirOwn(t *testing.T) {
	t.Parallel()
	steps := func(n int) int {
		ids := []string{"core"}
		for i := range n {
			ids = append(ids, fmt.Sprint("s", i))
		}
		in := pullable(ids...)
		for i, id := range ids[1:] {
			in.cable("core", fmt.Sprint(i+1), id, "1")
			in.vlansOn("core", fmt.Sprint(i+1), 1)
			in.vlansOn(id, "1", 1)
			in.plugIn(1, id, "9", "203.0.113.0/24", 20)
		}
		p := newPuller(in)
		if _, err := p.answer(between("core", "1", "s0", "1")); err != nil {
			t.Fatal(err)
		}
		return p.steps
	}
	if few, many := steps(50), steps(500); many > 20*few {
		t.Errorf("it takes %d steps for 50 switches, and %d for 500", few, many)
	}
}

// Guests, of whose network nobody knows a gateway, are where the core is, with 30 devices that use it. In between are switches and routers, some of
// which only have an address where the core has one. Who's still connected with the core is found out with a search of its own.
func TestPropertyWhatIfPulledGuests(t *testing.T) {
	t.Parallel()
	const guests = "203.0.113.0/24"
	for seed := range uint64(500) {
		r := rand.New(rand.NewPCG(seed, 17)) //nolint:gosec // it has to be the same again
		type cable struct {
			ends   [4]string
			vlans  []int
			unread bool
		}
		var cables []cable
		ports := map[string]int{}
		next := func(id string) string { ports[id]++; return fmt.Sprint(ports[id]) }
		lists := r.IntN(2) == 0
		join := func(a, b string) {
			c := cable{ends: [4]string{a, next(a), b, next(b)}}
			if c.vlans = []int{10, 20}; lists && r.IntN(3) == 0 {
				c.vlans = []int{10}
			}
			cables = append(cables, c)
		}
		// The core is next to s0, where its users are, too. Everything else hangs on that somewhere.
		ids, routers, switches := []string{"core", "s0"}, []string{}, []string{"s0"}
		join("core", "s0")
		for i := range 2 + r.IntN(5) {
			id := fmt.Sprint("s", i+1)
			if r.IntN(3) == 0 {
				id = fmt.Sprint("r", i+1)
				routers = append(routers, id)
			} else {
				switches = append(switches, id)
			}
			join(ids[1+r.IntN(len(ids)-1)], id)
			ids = append(ids, id)
		}
		for range r.IntN(3) {
			if a, b := ids[1+r.IntN(len(ids)-1)], ids[1+r.IntN(len(ids)-1)]; a != b {
				join(a, b)
			}
		}
		// A switch that nobody reads can be a second way between two of them.
		var strangers [][4]string
		if a, b := ids[1+r.IntN(len(ids)-1)], ids[1+r.IntN(len(ids)-1)]; r.IntN(3) == 0 && a != b {
			strangers = append(strangers, [4]string{a, next(a), b, next(b)})
			cables = append(cables, cable{[4]string{a, strangers[0][1], "far", "1"}, []int{10, 20}, true}, cable{[4]string{b, strangers[0][3], "far", "2"}, []int{10, 20}, true})
		}
		pretender, named, known := "", r.IntN(2) == 0, r.IntN(2) == 0 // known: the routers' addresses
		if named && len(switches) > 1 && r.IntN(2) == 0 {
			pretender = switches[1+r.IntN(len(switches)-1)]
		}
		var where []string
		for range 4 {
			where = append(where, switches[r.IntN(len(switches))])
		}
		build := func() *pullInput {
			in := pullable(ids...)
			in.networks = append(in.networks, spaceNet{"lan", netip.MustParsePrefix(guests)})
			in.router("core", officeNet)
			if named {
				in.gateways = []namedGateway{{spaceAddress: spaceAddress{"lan", netip.MustParseAddr("192.0.2.1")}, name: "core", node: "d-core"}}
			}
			for i, id := range routers {
				if in.router(id); known {
					in.gets(id, fmt.Sprintf("198.18.%d.0/24", 100+i))
				}
			}
			for _, c := range cables {
				if c.unread {
					in.stranger(c.ends[0], c.ends[1], "lldp", "00:00:5e:00:53:71", c.ends[3], "sw-far", "bridge")
					continue
				}
				in.cable(c.ends[0], c.ends[1], c.ends[2], c.ends[3])
				if lists {
					in.vlansOn(c.ends[0], c.ends[1], c.vlans...)
					in.vlansOn(c.ends[2], c.ends[3], c.vlans...)
				}
			}
			if pretender != "" {
				in.gets(pretender, officeNet, "198.18.0.0/24", "198.18.1.0/24", "198.18.2.0/24")
				for i := range in.talkers {
					if in.talkers[i].remote == pretender {
						in.talkers[i].capabilities = []string{"bridge", "router"}
					}
				}
			}
			in.plugIn(30, "s0", "30", officeNet, 10)
			for i, id := range where {
				who := fmt.Sprint("guest", i)
				in.owners[who] = pulledDevice{name: who}
				in.also(who, id, "31", guests, 20)
			}
			return in
		}
		cut := func(c cable, req *apiv1.WhatIfPulledRequest) bool {
			one, two := req.GetNodeId() == "d-"+c.ends[0], req.GetNodeId() == "d-"+c.ends[2]
			if req.GetPort() == "" {
				return one || two
			}
			return one && req.GetPort() == c.ends[1] || two && req.GetPort() == c.ends[3]
		}
		// ways goes along all ways from somewhere to the core that turn back nowhere. They go through routers, too.
		type found struct {
			any, sure     bool // is there one afterwards, and one that's all read
			through, read bool // does one go through what's pulled, and one that's all read
			in20          bool // is there one now in VLAN 20
		}
		var ways func(at string, been []string, req *apiv1.WhatIfPulledRequest, now found, is *found)
		ways = func(at string, been []string, req *apiv1.WhatIfPulledRequest, now found, is *found) {
			if at == "core" {
				is.any, is.sure = is.any || !now.through, is.sure || !now.through && now.sure
				is.through, is.read, is.in20 = is.through || now.through, is.read || now.through && now.sure, is.in20 || now.in20
				return
			}
			for _, c := range cables {
				for i := range 2 {
					if to := c.ends[2-2*i]; c.ends[2*i] == at && !slices.Contains(been, to) {
						ways(to, append(slices.Clone(been), to), req, found{sure: now.sure && !c.unread, through: now.through || cut(c, req), in20: now.in20 && slices.Contains(c.vlans, 20)}, is)
					}
				}
			}
		}
		// inVLAN are the machines that the guests' VLAN leads to. If one of them routes, and the core isn't one, that's their gateway by the rules. And
		// if there are several switches, it goes by the VLAN's own parts, and not by the core. Neither is checked here.
		inVLAN := func(id string) (seen []string, routed bool) {
			seen = []string{id}
			for i := 0; i < len(seen); i++ {
				for _, c := range cables {
					for k := range 2 {
						if to := c.ends[2-2*k]; c.ends[2*k] == seen[i] && slices.Contains(c.vlans, 20) && !slices.Contains(seen, to) {
							seen = append(seen, to)
						}
					}
				}
			}
			return seen, slices.ContainsFunc(seen, func(at string) bool { return at == pretender || slices.Contains(routers, at) })
		}
		var pulls []*apiv1.WhatIfPulledRequest
		for _, c := range cables {
			if !c.unread {
				pulls = append(pulls, between(c.ends[0], c.ends[1], c.ends[2], c.ends[3]), port(c.ends[2], c.ends[3]))
			}
			pulls = append(pulls, port(c.ends[0], c.ends[1]))
		}
		for _, id := range ids {
			pulls = append(pulls, node(id))
		}
		for _, req := range pulls {
			got, err := whatIfPulled(build(), req)
			if err != nil {
				t.Fatalf("network %d, %v: %v", seed, req, err)
			}
			is := map[string]string{}
			for _, g := range got.GetGroups() {
				for _, d := range g.GetList() {
					is[d.GetDevice().GetId()] = map[bool]string{false: "cut off", true: "may be"}[g.GetMay()]
				}
			}
			for i, id := range where {
				who := fmt.Sprint("guest", i)
				if req.GetPort() == "" && req.GetNodeId() == "d-"+id {
					continue
				}
				var has found
				ways(id, []string{id}, req, found{sure: true, in20: true}, &has)
				near, routed := inVLAN(id)
				if !has.in20 && (routed || len(near) > 1) {
					continue
				}
				wrong := ""
				switch {
				case !has.any && is[who] != "cut off" && (len(strangers) == 0 || is[who] != "may be"): // that one can lead anywhere
					wrong = "has no way left"
				case !has.through && has.in20 && (is[who] == "cut off" || is[who] != "" && len(strangers) == 0): // what leads to any router counts, too
					wrong = "never went through it"
				case !lists && has.sure && is[who] != "":
					wrong = "still has a way"
				case !lists && has.any && !has.sure && is[who] != "may be":
					wrong = "only has a way that nobody reads"
				case has.read && !has.in20 && is[who] == "":
					wrong = "could have gone through it, and no cable there lists the VLAN"
				}
				if wrong != "" {
					t.Errorf("network %d, %v: %s on %s %s, and it's said to be %q: %s\ncables %v, named %v, pretends %q", seed, req, who, id, wrong, is[who], outcomeOf(got), cables, named, pretender)
					return
				}
			}
		}
	}
}
