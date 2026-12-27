package api

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/leases"
	"github.com/melonsmasher/panoptes/internal/ingest/senders"
)

// String is how the tests write a need: "scopes 2 only one 10.30.0.0/22=412 ...".
func (n need) String() string {
	out := []string{map[needFrom]string{fromScopes: "scopes", fromHeard: "heard", fromSignIns: "sign-ins", fromDNS: "dns"}[n.from], fmt.Sprint(n.number)}
	if n.probably {
		out = slices.Insert(out, 0, "probably")
	}
	if n.shared != 0 {
		out = append(out, map[needShared]string{theOnlyOne: "only", oneOfTwo: "one of two", bothLost: "both", partnerUnknown: "partner?"}[n.shared])
	}
	for _, in := range n.networks {
		out = append(out, fmt.Sprintf("%s=%d", in.net, in.number))
	}
	return strings.Join(out, " ")
}

func (d neededDevice) String() string {
	names := map[offered]string{offersDHCP: "DHCP", offersDNS: "DNS", offersDirectory: "directory", offersSignIn: "sign-in", offersFiles: "files", offersDatabase: "database", offersWeb: "web"}
	var has []string
	for _, o := range d.services {
		has = append(has, names[o])
	}
	out := d.id + ": " + strings.Join(has, ", ")
	if d.critical {
		out = d.id + " (critical): " + strings.Join(has, ", ")
	}
	for _, n := range d.needs {
		out += "; " + n.String()
	}
	return out
}

var needsNow = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

// losing is VLAN 20 with 10.20.0.0/24, and whoever is given has an address in it, such as "dc 10.20.0.10". A second one, such as 192.0.2.10, stays.
type losing struct{ *needsInput }

func vlan20(devices ...string) *losing {
	l := &losing{&needsInput{lost: map[string]lostAt{}, gone: []spaceNet{{"lan", netip.MustParsePrefix("10.20.0.0/24")}}, now: needsNow, devices: map[string]*lostDevice{}, scopes: map[spaceNet][]servedNet{}, given: map[string][]leases.Given{}, signIns: map[string]int{}}}
	for _, text := range devices {
		words := strings.Fields(text)
		d := &lostDevice{kind: computer}
		for _, ip := range words[1:] {
			d.at = append(d.at, lostAddress{"lan", netip.MustParseAddr(ip), needsNow.Add(-30 * 24 * time.Hour)})
		}
		l.devices[words[0]], l.lost[words[0]] = d, lostAt{all: len(words) == 2}
	}
	return l
}

// dhcp is a server that sends its leases from an address, with its networks, such as "10.30.0.0/24=12".
func (l *losing) dhcp(id, device, from string, networks ...string) *losing {
	s := senders.Server{Kind: senders.DHCP, ID: id, Name: id, Device: device, Confirmed: true, Space: "lan", Heard: needsNow}
	if from != "" {
		s.From = netip.MustParseAddr(from)
	} else {
		s.Why = senders.NotYet
	}
	l.senders = append(l.senders, s)
	for _, text := range networks {
		n := servedNet{server: id, read: needsNow}
		text, n.paired = strings.CutSuffix(text, " paired")
		net, used, _ := strings.Cut(text, "=")
		_, _ = fmt.Sscan(used, &n.inUse)
		at := spaceNet{"lan", netip.MustParsePrefix(net)}
		l.scopes[at] = append(l.scopes[at], n)
	}
	return l
}

// silent says that a server has last said something about a network that long ago.
func (l *losing) silent(server, net string, ago time.Duration) *losing {
	all := l.scopes[spaceNet{"lan", netip.MustParsePrefix(net)}]
	all[slices.IndexFunc(all, func(n servedNet) bool { return n.server == server })].read = needsNow.Add(-ago)
	return l
}

func (l *losing) hears(net, ip string, ago time.Duration) *losing {
	l.heard = append(l.heard, heardServer{"lan", netip.MustParsePrefix(net), netip.MustParseAddr(ip), needsNow.Add(-ago)})
	return l
}

func (l *losing) gives(net string, dns ...string) *losing {
	g := leases.Given{Network: netip.MustParsePrefix(net)}
	for _, ip := range dns {
		g.DNS = append(g.DNS, netip.MustParseAddr(ip))
	}
	l.given["lan"] = append(l.given["lan"], g)
	return l
}

func (l *losing) opens(device, ip string, port int, protocol, product string) *losing {
	l.devices[device].open = append(l.devices[device].open, neededPort{"lan", netip.MustParseAddr(ip), port, protocol, product})
	return l
}

func (l *losing) with(change func(in *needsInput)) *losing { change(l.needsInput); return l }

func TestWhoNeedsThem(t *testing.T) {
	t.Parallel()
	const hour, day = time.Hour, 24 * time.Hour
	const a, b, c = "10.30.0.0/24", "10.40.0.0/24", "10.50.0.0/24"
	for name, tt := range map[string]struct {
		in   *losing
		want string // the devices, and what's in brackets is without a place
	}{
		"the only DHCP server":       {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4", b+"=9", "10.20.0.0/24=50"), "dhcp: DHCP; scopes 2 only 10.40.0.0/24=9 10.30.0.0/24=4"},
		"only of the VLAN itself":    {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", "10.20.0.0/24=50"), "dhcp: DHCP"},
		"a partner outside the VLAN": {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4 paired").dhcp("two", "far", "10.60.0.12", a+"=4 paired"), "dhcp: DHCP; scopes 1 one of two 10.30.0.0/24=4"},
		"both are in it": {vlan20("dhcp 10.20.0.12", "dhcq 10.20.0.13").dhcp("one", "dhcp", "10.20.0.12", a+"=4 paired").dhcp("two", "dhcq", "10.20.0.13", a+"=4 paired"),
			"dhcp: DHCP; scopes 1 both 10.30.0.0/24=4 | dhcq: DHCP; scopes 1 both 10.30.0.0/24=4"},
		"the other one is in it, and nobody knows which device it is": {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4").dhcp("two", "", "10.20.0.13", a+"=4"), "dhcp: DHCP; scopes 1 both 10.30.0.0/24=4 [two]"},
		"a partner that never sends anything":                         {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4 paired"), "dhcp: DHCP; scopes 1 partner? 10.30.0.0/24=4"},
		"the other one has never said where it sends from":            {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4").dhcp("two", "", "", a+"=4"), "dhcp: DHCP; scopes 1 partner? 10.30.0.0/24=4 [two]"},
		"the other one is behind a proxy": {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4").dhcp("two", "", "203.0.113.7", a+"=4").with(func(in *needsInput) { in.senders[1].Why = senders.Proxy }),
			"dhcp: DHCP; scopes 1 partner? 10.30.0.0/24=4 [two]"},
		"the other one is somewhere else, and nobody knows which device it is": {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4").dhcp("two", "", "10.60.0.12", a+"=4"), "dhcp: DHCP; scopes 1 one of two 10.30.0.0/24=4"},
		"a firewall passes on what the other one sends": {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4").dhcp("two", "", "10.60.0.1", a+"=4").with(func(in *needsInput) { in.senders[1].Why = senders.PassesOn }),
			"dhcp: DHCP; scopes 1 partner? 10.30.0.0/24=4 [two]"},
		"the other one hasn't said anything for weeks": {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4").dhcp("two", "far", "10.60.0.12", a+"=4").silent("two", a, 20*day),
			"dhcp: DHCP; scopes 1 partner? 10.30.0.0/24=4"},
		"it hasn't said anything itself for a while": {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4", b+"=1").silent("one", a, 20*day).silent("one", b, 40*day),
			"dhcp: DHCP; scopes 1 only 10.30.0.0/24=4"},
		"an eye hears another one":                {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4", b+"=1").hears(a, "10.30.0.2", hour), "dhcp: DHCP; scopes 1 only 10.40.0.0/24=1; scopes 1 one of two 10.30.0.0/24=4"},
		"an eye heard another one long ago":       {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4").hears(a, "10.30.0.2", 20*day), "dhcp: DHCP; scopes 1 only 10.30.0.0/24=4"},
		"an eye hears it and nobody else":         {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4").hears(a, "10.20.0.12", hour).hears(b, "10.20.0.12", hour), "dhcp: DHCP; scopes 1 only 10.30.0.0/24=4"},
		"only eyes know that it gives out any":    {vlan20("dhcp 10.20.0.12").hears(a, "10.20.0.12", hour).hears(b, "10.20.0.12", hour).hears(b, "10.20.0.12", 2*hour).hears("10.20.0.0/24", "10.20.0.12", hour), "dhcp: DHCP; heard 2 10.30.0.0/24=0 10.40.0.0/24=0"},
		"eyes hear it, and only in the VLAN":      {vlan20("dhcp 10.20.0.12").hears("10.20.0.0/24", "10.20.0.12", hour), "dhcp: DHCP"},
		"somebody else had the address then":      {vlan20("pc 10.20.0.12").hears(a, "10.20.0.12", 40*day), ""},
		"it isn't certain that it's that server":  {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4").with(func(in *needsInput) { in.senders[0].Confirmed = false }), "dhcp: DHCP; probably scopes 1 only 10.30.0.0/24=4"},
		"it keeps the address that it sends from": {vlan20("dhcp 10.20.0.12 192.0.2.12").dhcp("one", "dhcp", "192.0.2.12", a+"=4"), "dhcp: DHCP; probably scopes 1 only 10.30.0.0/24=4"},
		"another server that isn't lost":          {vlan20("pc 10.20.0.12").dhcp("one", "far", "10.60.0.12", a+"=4"), ""},

		"DHCP and sign-ins on one machine": {vlan20("srv 10.20.0.12").dhcp("one", "srv", "10.20.0.12", a+"=4").with(func(in *needsInput) {
			in.senders = append(in.senders, senders.Server{Kind: senders.SignIn, ID: "nps", Name: "NPS", Device: "srv", Confirmed: true, From: netip.MustParseAddr("10.20.0.12")})
			in.signIns["nps"] = 640
		}), "srv: DHCP, sign-in; scopes 1 only 10.30.0.0/24=4; sign-ins 640"},
		"it isn't certain that it's that sign-in server": {vlan20("srv 10.20.0.12", "sry 10.20.0.13 192.0.2.13").with(func(in *needsInput) {
			in.senders = []senders.Server{{Kind: senders.SignIn, ID: "nps", Device: "srv", From: netip.MustParseAddr("10.20.0.12")}, {Kind: senders.SignIn, ID: "npt", Device: "sry", Confirmed: true, From: netip.MustParseAddr("192.0.2.13")}}
			in.signIns["nps"], in.signIns["npt"] = 64, 640
		}), "sry: sign-in; probably sign-ins 640 | srv: sign-in; probably sign-ins 64"},
		"a sign-in server that nobody went through": {vlan20("srv 10.20.0.12").with(func(in *needsInput) {
			in.senders = []senders.Server{{Kind: senders.SignIn, ID: "nps", Device: "srv", Confirmed: true, From: netip.MustParseAddr("10.20.0.12")}}
		}), "srv: sign-in"},

		"the only DNS server":                           {vlan20("dc 10.20.0.10").gives(a, "10.20.0.10").gives(b, "10.20.0.10").gives("10.20.0.0/24", "10.20.0.10"), "dc: DNS; dns 2 only 10.30.0.0/24=0 10.40.0.0/24=0"},
		"another DNS server stays":                      {vlan20("dc 10.20.0.10").gives(a, "10.20.0.10", "9.9.9.9").gives(b, "10.20.0.10"), "dc: DNS; dns 1 only 10.40.0.0/24=0; dns 1 one of two 10.30.0.0/24=0"},
		"all DNS servers are in it":                     {vlan20("dc 10.20.0.10", "dd 10.20.0.11").gives(a, "10.20.0.10", "10.20.0.11"), "dc: DNS; dns 1 both 10.30.0.0/24=0 | dd: DNS; dns 1 both 10.30.0.0/24=0"},
		"the other DNS server is nobody's":              {vlan20("dc 10.20.0.10").gives(a, "10.20.0.10", "10.20.0.77"), "dc: DNS; dns 1 both 10.30.0.0/24=0"},
		"two servers name different ones":               {vlan20("dc 10.20.0.10").gives(a, "10.20.0.10").gives(a, "10.60.0.10"), "dc: DNS; dns 1 one of two 10.30.0.0/24=0"},
		"a DNS server at an address that it keeps":      {vlan20("dc 10.20.0.10 192.0.2.10").gives(a, "192.0.2.10"), ""},
		"a DNS server that's cut off, with two of them": {vlan20("dc 10.20.0.10 10.20.0.11").gives(a, "10.20.0.10", "10.20.0.11"), "dc: DNS; dns 1 only 10.30.0.0/24=0"},

		"whoever is cut off offers nothing anywhere": {vlan20("dc 10.77.0.10", "web 10.77.0.52").gives(a, "10.77.0.10", "10.20.0.11").opens("web", "10.77.0.52", 443, "http", "nginx"), "dc: DNS; dns 1 both 10.30.0.0/24=0 | web: web"},
		"services": {vlan20("files 10.20.0.31", "db 10.20.0.40", "web 10.20.0.52", "dc 10.20.0.10", "nas 10.20.0.60", "ns 10.20.0.61", "box 10.20.0.62").
			opens("files", "10.20.0.31", 445, "smb", "").opens("files", "10.20.0.31", 22, "ssh", "OpenSSH").opens("db", "10.20.0.40", 5432, "postgresql", "").opens("web", "10.20.0.52", 443, "http", "nginx").
			opens("dc", "10.20.0.10", 88, "", "").opens("dc", "10.20.0.10", 389, "", "").opens("nas", "10.20.0.60", 2049, "", "").opens("ns", "10.20.0.61", 53, "dns", "").opens("box", "10.20.0.62", 8443, "http", ""),
			"ns: DNS | dc: directory | files: files | nas: files | db: database | web: web"},
		"a search index is a database":            {vlan20("es 10.20.0.40").opens("es", "10.20.0.40", 9200, "http", "Elastic"), "es: database"},
		"services at an address that it keeps":    {vlan20("web 10.20.0.52 192.0.2.52").opens("web", "192.0.2.52", 443, "http", "nginx").opens("web", "10.20.0.52", 445, "smb", ""), "web: files"},
		"LDAP alone is no directory of a network": {vlan20("app 10.20.0.10").opens("app", "10.20.0.10", 389, "", ""), ""},
		"a domain controller by its directory":    {vlan20("dc 10.20.0.10").with(func(in *needsInput) { in.devices["dc"].controller = true }), "dc: directory"},
		"Windows 11 with a share": {vlan20("pc 10.20.0.70", "srv 10.20.0.71").opens("pc", "10.20.0.70", 445, "smb", "").opens("pc", "10.20.0.70", 80, "http", "").opens("srv", "10.20.0.71", 445, "smb", "").
			with(func(in *needsInput) { in.devices["pc"].desktop = true }), "srv: files"},
		"a printer has a web page and a share":      {vlan20("prn 10.20.0.80").opens("prn", "10.20.0.80", 80, "http", "").opens("prn", "10.20.0.80", 445, "smb", "").with(func(in *needsInput) { in.devices["prn"].kind = "printer" }), ""},
		"a web page of something that nobody knows": {vlan20("x 10.20.0.81").opens("x", "10.20.0.81", 80, "http", "").with(func(in *needsInput) { in.devices["x"].kind = "" }), ""},

		"critical ones first, then those that others need": {vlan20("web 10.20.0.52", "dhcp 10.20.0.12", "door 10.20.0.90", "dc 10.20.0.10").opens("web", "10.20.0.52", 80, "http", "").dhcp("one", "dhcp", "10.20.0.12", a+"=4").gives(a, "10.20.0.10", "9.9.9.9").
			gives(b, "10.20.0.10", "9.9.9.9").with(func(in *needsInput) { in.devices["door"].critical, in.devices["door"].kind = true, "security-misc" }),
			"door (critical):  | dhcp: DHCP; scopes 1 only 10.30.0.0/24=4 | dc: DNS; dns 2 one of two 10.30.0.0/24=0 10.40.0.0/24=0 | web: web"},
		"the same network in another address space": {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4").with(func(in *needsInput) {
			in.senders = append(in.senders, senders.Server{Kind: senders.DHCP, ID: "lab", Device: "lab", Space: "lab", From: netip.MustParseAddr("10.60.0.12")})
			in.scopes[spaceNet{"lab", netip.MustParsePrefix(a)}] = []servedNet{{server: "lab", read: needsNow}}
		}), "dhcp: DHCP; scopes 1 only 10.30.0.0/24=4"},
		"nobody": {vlan20(), ""},
		"three networks and who has them": {vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", a+"=4", b+"=9", c+"=2 paired").dhcp("two", "far", "10.60.0.12", b+"=1"),
			"dhcp: DHCP; scopes 1 only 10.30.0.0/24=4; scopes 1 partner? 10.50.0.0/24=2; scopes 1 one of two 10.40.0.0/24=9"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := tt.in.work()
			var all []string
			for _, d := range got.first {
				all = append(all, d.String())
			}
			said := strings.Join(all, " | ")
			if len(got.withoutPlace) > 0 {
				said += fmt.Sprint(" ", got.withoutPlace)
			}
			if said != tt.want {
				t.Errorf("got\n  %s\nwant\n  %s", said, tt.want)
			}
		})
	}
}

func TestOthersMayUseThem(t *testing.T) {
	t.Parallel()
	of := func(kinds ...string) bool {
		l := vlan20()
		for i, kind := range kinds {
			id := fmt.Sprint(i)
			l.devices[id], l.lost[id] = &lostDevice{kind: kind}, lostAt{all: true}
		}
		return l.work().othersUnknown
	}
	if of() || of("printer", "webcam", "VoIP phone") {
		t.Error("nobody uses a printer without having it")
	}
	if !of("printer", computer) || !of("") {
		t.Error("a computer, or something unknown, can be anything to others")
	}
}

func TestOnlyTheLargestNetworksAreListed(t *testing.T) {
	t.Parallel()
	var nets []string
	for i := range 30 {
		nets = append(nets, fmt.Sprintf("10.30.%d.0/24=%d", i, i))
	}
	n := vlan20("dhcp 10.20.0.12").dhcp("one", "dhcp", "10.20.0.12", nets...).work().first[0].needs[0]
	if n.number != 30 || len(n.networks) != needNetworks || n.networks[0].number != 29 {
		t.Error(n)
	}
}

// Everything that can be found has its word in the API, and nothing is lost on the way.
func TestWhatTheyAreIsSaid(t *testing.T) {
	t.Parallel()
	d := neededDevice{critical: true, needs: []need{{from: fromHeard, number: 1}, {from: fromSignIns, number: 640, probably: true}}}
	for o := offersDHCP; o <= offersWeb; o++ {
		d.services = append(d.services, o)
	}
	for shared := theOnlyOne; shared <= partnerUnknown; shared++ {
		d.needs = append(d.needs, need{from: fromScopes, number: 2, shared: shared, networks: []neededIn{{netip.MustParsePrefix("10.30.0.0/22"), 412}}}, need{from: fromDNS, number: 3, shared: shared})
	}
	to := &apiv1.WhatIfPulledResponse_Server{Device: &apiv1.WhatIfPulledResponse_Device{Port: "1:7"}}
	d.say(to)
	if !to.GetDevice().GetCritical() || to.GetDevice().GetPort() != "1:7" || len(to.GetDevice().GetServices()) != 7 || slices.Contains(to.GetDevice().GetServices(), 0) || len(to.GetNeeds()) != len(d.needs) {
		t.Fatal(to)
	}
	for i, n := range to.GetNeeds() {
		if n.GetFrom() == 0 || int(n.GetNumber()) != d.needs[i].number || n.GetProbably() != d.needs[i].probably || (n.GetShared() == 0) != (d.needs[i].shared == 0) || len(n.GetNetworks()) != len(d.needs[i].networks) {
			t.Errorf("%v became %v", d.needs[i], n)
		}
	}
	if in := to.GetNeeds()[2].GetNetworks()[0]; in.GetCidr() != "10.30.0.0/22" || in.GetNumber() != 412 {
		t.Error(in)
	}
}
