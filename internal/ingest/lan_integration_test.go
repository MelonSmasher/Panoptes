//go:build integration

package ingest

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/snmp"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// lan is a made-up network of switches that forward like real ones, and answer over SNMP. It
// has no loops.
type lan struct {
	// now is a minute after the newest reading, for whoever goes by the network's own time.
	now    time.Time
	boxes  map[string]*box
	cables []cable
	hosts  map[string]*plugged // by MAC
}

// box is something that forwards: a switch, a phone or an access point.
type box struct {
	name string
	// calls is what it calls itself in LLDP, if that's something else, and announces the address that
	// it announces there.
	calls, announces string
	// number is in its MACs, and in its address: 192.0.2.<number>.
	number int
	// ip is set for one that can be polled. Its ID is its name.
	ip string
	// first is the ifIndex of port 1.
	first int
	// lag are the ports that are members of its LAG.
	lag []int
	// members says that its forwarding table has the member that a frame came in on, and not the LAG.
	members bool
	// says are its LLDP capabilities. Without any, it doesn't speak LLDP.
	says []byte
	// silent is for a device without a forwarding table.
	silent bool
	// quiet is for one that nobody has in a forwarding table any more, and hears is what it says that a
	// neighbor is, if that's not what the neighbor announces.
	quiet bool
	hears map[string][]byte
	// claims are MACs that it lists as its interfaces', with the address that it says is there, or "".
	claims [][2]string
	// cut says that its ARP cache can't be read to the end.
	cut bool
	// vrf is the one that the host at 192.0.2.50 is in, if it isn't the router's own.
	vrf string
	// serves is the address that a router has in a network that's behind it, and cache is its ARP
	// cache for that one: the MACs by address.
	serves string
	// uplinks are its default routes: the next router, and the number of the interface.
	uplinks map[string]int
	cache   map[string]string
	// cisco has a forwarding table for each VLAN, with bridge ports that are numbered anew in each.
	cisco bool
	// nexus is the version of NX-OS that a Cisco switch has, if it's a Nexus, and one that isn't asked for the table of each VLAN. The eye
	// finds that out by itself.
	nexus string
	// sysName is what it calls itself over SNMP, if that isn't its name.
	sysName string
	// loopback says that it's polled at an interface without a MAC.
	loopback bool
	// answers is its MAC where it's polled, if it isn't made up of its number.
	answers string
	// names are what some of its ports are called, instead of 0/1 and so on.
	names map[int]string
	// gone are the VLANs that it doesn't have any more.
	gone []int
	// ports is how many it has, up to 48, if it isn't 8, and down are those without a link.
	ports int
	down  []int
	// unclear is for one whose ports have other names in LLDP than anywhere else.
	unclear bool
	// medClass is its LLDP-MED device class (3 for a desk phone), if it sends one.
	medClass int
	// oneMAC is on all of its interfaces, if they don't have one each. numbers says that it announces its ports by their numbers
	// alone, such as 8 for 1:8.
	oneMAC  string
	numbers bool
	// portMAC has it announce an IP address as its chassis ID and its MAC as its port ID.
	portMAC bool
}

func (b *box) portName(port int) string { return cmp.Or(b.names[port], fmt.Sprintf("0/%d", port)) }

// vlans are the ones on a Cisco switch, whether anybody is in them or not.
func (b *box) vlans() []int {
	return slices.DeleteFunc([]int{1, 30, 40}, func(v int) bool { return slices.Contains(b.gone, v) })
}

// views are what a box answers in each context.
func (n *lan) views(b *box) map[string]*snmptest.View {
	v := n.view(b)
	out := map[string]*snmptest.View{"": v}
	if !b.cisco {
		return out
	}
	const bridge, qBridge, forwarding = "1.3.6.1.2.1.17.1.4.1", "1.3.6.1.2.1.17.7", "1.3.6.1.2.1.17.4.3.1"
	// This version isn't on Cisco's list for CVE-2021-34703. With one that is, or with none, the eye doesn't ask for LLDP.
	v.Set("1.3.6.1.2.1.1.1.0", snmptest.Str("Cisco IOS Software, Example Switch, Version 17.12.4, RELEASE SOFTWARE")).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.9.1.8"))
	if b.nexus != "" {
		v.Set("1.3.6.1.2.1.1.1.0", snmptest.Str("Cisco NX-OS(tm) n7000, Software (n7000-dk9), Version "+b.nexus+", RELEASE SOFTWARE")).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.9.12.3.1.3.1467"))
	}
	v.Set("1.3.6.1.4.1.9.9.46.1.1.1.0", snmptest.Int(2))
	carried := make([]byte, 128)
	for _, vlan := range b.vlans() {
		carried[vlan/8] |= 0x80 >> (vlan % 8)
		v.Row("1.3.6.1.4.1.9.9.46.1.3.1.1", fmt.Sprintf("1.%d", vlan), snmptest.Columns{2: snmptest.Int(1), 3: snmptest.Int(1), 4: snmptest.Str(fmt.Sprintf("VLAN%04d", vlan))})
	}
	trunk := map[int]bool{}
	for _, c := range n.cables {
		trunk[c.aPort] = trunk[c.aPort] || c.a == b.name
		trunk[c.bPort] = trunk[c.bPort] || c.b == b.name
	}
	access := map[int]int{}
	for _, h := range n.hosts {
		if h.box == b.name {
			access[h.port] = h.vlan
		}
	}
	for port := 1; port <= 8; port++ {
		index := fmt.Sprint(b.first - 1 + port)
		always, status := int64(2), int64(2) // no trunk, and none right now
		if trunk[port] {
			always, status = 5, 1
		} else if vlan := cmp.Or(access[port], 1); !slices.Contains(b.gone, vlan) {
			v.Set("1.3.6.1.4.1.9.9.68.1.2.2.1.2."+index, snmptest.Int(int64(vlan)))
		}
		v.Row("1.3.6.1.4.1.9.9.46.1.6.1.1", index, snmptest.Columns{4: snmptest.Bytes(carried...), 5: snmptest.Int(1), 13: snmptest.Int(always), 14: snmptest.Int(status)})
	}
	for _, vlan := range b.vlans() {
		table := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100)).Set("1.3.6.1.2.1.17.4.2.0", snmptest.Int(300))
		for port := 1; port <= 8; port++ {
			table.Set(fmt.Sprintf("%s.2.%d", bridge, b.numberIn(vlan, port)), snmptest.Int(int64(b.first-1+port)))
		}
		for mac, port := range n.forwards(b, vlan) {
			table.Row(forwarding, dotted(mac), snmptest.Columns{2: snmptest.Int(int64(b.numberIn(vlan, port))), 3: snmptest.Int(3)})
		}
		out[fmt.Sprintf("vlan-%d", vlan)] = table
		if vlan == 1 && b.nexus != "" { // it shows that one without a context, too
			v.Delete(bridge).Delete(forwarding)
			for _, x := range table.Vars() {
				if name := x.OID.String(); strings.HasPrefix(name, bridge) || strings.HasPrefix(name, forwarding) {
					v.Set(name, x.Value)
				}
			}
		}
	}
	v.Delete(qBridge)
	return out
}

// numberIn is a port's bridge port in the table of a VLAN. In VLAN 1, it's the port's number.
func (b *box) numberIn(vlan, port int) int { return (port-1+vlan-1)%8 + 1 }

// forwards are the ports to which a box forwards the hosts in a VLAN, by MAC.
func (n *lan) forwards(b *box, vlan int) map[string]int {
	out := map[string]int{}
	add := func(mac string, port int) {
		if port != 0 {
			out[mac] = port
		}
	}
	if vlan == 1 {
		for _, o := range n.boxes {
			if o != b && o.ip != "" {
				add(o.mac(0), n.towards(b.name, o.name))
			}
		}
	}
	for mac, h := range n.hosts {
		switch {
		case h.quiet || h.vlan != vlan:
		case h.box == b.name:
			add(mac, h.port)
		default:
			add(mac, n.towards(b.name, h.box))
		}
	}
	return out
}

type cable struct {
	a     string
	aPort int
	b     string
	bPort int
}

type plugged struct {
	box        string
	port, vlan int
	also       int // a second VLAN, if it isn't 0
	quiet      bool
}

// The bits of LLDP's capabilities.
var (
	isSwitch = []byte{0x20, 0x00}
	isPhone  = []byte{0x24, 0x00}
	isAP     = []byte{0x30, 0x00}
	// saysNothing is for one that announces itself, and not what it is.
	saysNothing = []byte{0x00, 0x00}
)

const (
	lagIndex  = 54
	mgmtIndex = 62
)

// time is for Config.Now.
func (n *lan) time() time.Time {
	if n.now.IsZero() {
		return time.Now()
	}
	return n.now
}

func newLAN() *lan { return &lan{boxes: map[string]*box{}, hosts: map[string]*plugged{}} }

// add adds a switch that can be polled.
func (n *lan) add(name string, number int) *box {
	b := &box{name: name, number: number, ip: fmt.Sprintf("192.0.2.%d", number), first: 1, says: isSwitch}
	n.boxes[name] = b
	return b
}

func (n *lan) connect(a string, aPort int, b string, bPort int) {
	n.cables = append(n.cables, cable{a, aPort, b, bPort})
}

// plug puts a host on a port, or moves it there.
func (n *lan) plug(mac, box string, port, vlan int) {
	n.hosts[mac] = &plugged{box: box, port: port, vlan: vlan}
}

func (b *box) mac(port int) string {
	if b.oneMAC != "" {
		return b.oneMAC
	}
	if port == 0 && b.answers != "" {
		return b.answers
	}
	return fmt.Sprintf("02:00:5e:%02x:00:%02x", b.number, port)
}

// logical is the ifIndex and the bridge port on which a physical port's traffic counts.
func (b *box) logical(port int) (ifIndex, bridgePort int) {
	if slices.Contains(b.lag, port) && !b.members {
		return b.first - 1 + lagIndex, lagIndex
	}
	return b.first - 1 + port, port
}

// towards returns the port of one box that leads to another, or 0. A cable between the two comes first.
func (n *lan) towards(from, to string) int {
	for _, c := range n.cables {
		switch {
		case c.a == from && c.b == to:
			return c.aPort
		case c.b == from && c.a == to:
			return c.bPort
		}
	}
	seen := map[string]bool{from: true}
	var reaches func(at string) bool
	reaches = func(at string) bool {
		if at == to {
			return true
		}
		if seen[at] {
			return false
		}
		seen[at] = true
		return slices.ContainsFunc(n.cables, func(c cable) bool { return c.a == at && reaches(c.b) || c.b == at && reaches(c.a) })
	}
	for _, c := range n.cables {
		if c.a == from && reaches(c.b) {
			return c.aPort
		}
		if c.b == from && reaches(c.a) {
			return c.bPort
		}
	}
	return 0
}

func dotted(mac string) string {
	var out []string
	for _, b := range hw(mac) {
		out = append(out, fmt.Sprint(b))
	}
	return strings.Join(out, ".")
}

// view is what a box answers right now. There's something in its name that must be gone when it's
// stored.
func (n *lan) view(b *box) *snmptest.View {
	v := snmptest.NewView()
	v.Set("1.3.6.1.2.1.1.1.0", snmptest.Str("Example Switch 8, version 1.0")).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.32473.1.8")).
		Set("1.3.6.1.2.1.1.4.0", snmptest.Str("network team")).Set("1.3.6.1.2.1.1.5.0", snmptest.Str("\x1b"+cmp.Or(b.sysName, b.name)+".example.org\u202e")).
		Set("1.3.6.1.2.1.1.6.0", snmptest.Str("rack "+fmt.Sprint(b.number)))
	iface := func(index, typ int, name, mac string) {
		v.Row("1.3.6.1.2.1.2.2.1", fmt.Sprint(index), snmptest.Columns{
			1: snmptest.Int(int64(index)), 2: snmptest.Str("Interface " + name), 3: snmptest.Int(int64(typ)), 4: snmptest.Int(1500),
			5: snmptest.Gauge(1_000_000_000), 6: snmptest.MAC(mac), 7: snmptest.Int(1), 8: snmptest.Int(1),
		})
		v.Row("1.3.6.1.2.1.31.1.1.1", fmt.Sprint(index), snmptest.Columns{1: snmptest.Str(name), 15: snmptest.Gauge(1000), 18: snmptest.Str("")})
	}
	for port := 1; port <= cmp.Or(b.ports, 8); port++ {
		index := b.first - 1 + port
		iface(index, 6, b.portName(port), b.mac(port))
		if slices.Contains(b.down, port) {
			v.Set(fmt.Sprintf("1.3.6.1.2.1.2.2.1.8.%d", index), snmptest.Int(2))
		}
		member := 0
		if slices.Contains(b.lag, port) {
			member = b.first - 1 + lagIndex
		}
		if member == 0 || b.members {
			v.Row("1.3.6.1.2.1.17.1.4.1", fmt.Sprint(port), snmptest.Columns{1: snmptest.Int(int64(port)), 2: snmptest.Int(int64(index))})
		}
		v.Set(fmt.Sprintf("1.2.840.10006.300.43.1.2.1.1.13.%d", index), snmptest.Int(int64(member)))
		if b.says != nil {
			v.Row("1.0.8802.1.1.2.1.3.7.1", fmt.Sprint(port), snmptest.Columns{2: snmptest.Int(5), 3: snmptest.Str(b.portName(port)), 4: snmptest.Str(fmt.Sprintf("Port %d", port))})
		}
	}
	if len(b.lag) > 0 {
		index := b.first - 1 + lagIndex
		iface(index, 161, "lag1", b.mac(0))
		v.Row("1.3.6.1.2.1.17.1.4.1", fmt.Sprint(lagIndex), snmptest.Columns{1: snmptest.Int(lagIndex), 2: snmptest.Int(int64(index))})
	}
	iface(b.first-1+mgmtIndex, 1, "mgmt", b.mac(0))
	v.Row("1.3.6.1.2.1.4.20.1", b.ip, snmptest.Columns{1: snmptest.IP(b.ip), 2: snmptest.Int(int64(b.first - 1 + mgmtIndex)), 3: snmptest.IP("255.255.255.0")})

	if b.loopback {
		v.Row("1.3.6.1.2.1.2.2.1", "99", snmptest.Columns{
			1: snmptest.Int(99), 2: snmptest.Str("Loopback0"), 3: snmptest.Int(24), 4: snmptest.Int(1500), 5: snmptest.Gauge(0), 6: snmptest.Bytes(), 7: snmptest.Int(1), 8: snmptest.Int(1),
		})
		v.Row("1.3.6.1.2.1.31.1.1.1", "99", snmptest.Columns{1: snmptest.Str("lo0"), 15: snmptest.Gauge(0), 18: snmptest.Str("")})
		v.Row("1.3.6.1.2.1.4.20.1", b.ip, snmptest.Columns{1: snmptest.IP(b.ip), 2: snmptest.Int(99), 3: snmptest.IP("255.255.255.255")})
	}
	for i, c := range b.claims {
		iface(100+i, 6, fmt.Sprintf("claim%d", i), c[0])
		if c[1] != "" {
			v.Row("1.3.6.1.2.1.4.20.1", c[1], snmptest.Columns{1: snmptest.IP(c[1]), 2: snmptest.Int(int64(100 + i)), 3: snmptest.IP("255.255.255.0")})
		}
	}
	for hop, index := range b.uplinks {
		v.Row("1.3.6.1.2.1.4.24.4.1", "0.0.0.0.0.0.0.0.0."+hop, snmptest.Columns{5: snmptest.Int(int64(index))})
	}
	if b.serves != "" {
		index := fmt.Sprint(b.first)
		v.Row("1.3.6.1.2.1.4.20.1", b.serves, snmptest.Columns{1: snmptest.IP(b.serves), 2: snmptest.Int(int64(b.first)), 3: snmptest.IP("255.255.255.0")})
		for ip, mac := range b.cache {
			v.Row("1.3.6.1.2.1.4.22.1", index+"."+ip, snmptest.Columns{1: snmptest.Int(int64(b.first)), 2: snmptest.MAC(mac), 3: snmptest.IP(ip), 4: snmptest.Int(3)})
		}
		// Its own address, and one that somebody typed in, are in there too.
		v.Row("1.3.6.1.2.1.4.22.1", index+"."+b.serves, snmptest.Columns{1: snmptest.Int(int64(b.first)), 2: snmptest.MAC(b.mac(1)), 3: snmptest.IP(b.serves), 4: snmptest.Int(4)})
	}
	for i, c := range n.cables {
		if c.b == b.name {
			c = cable{c.b, c.bPort, c.a, c.aPort}
		}
		if other := n.boxes[c.b]; c.a == b.name && b.says != nil && other.says != nil {
			says := other.says
			if h := b.hears[other.name]; h != nil {
				says = h
			}
			port, described := other.portName(c.bPort), fmt.Sprintf("Port %d", c.bPort)
			if other.numbers {
				port = port[strings.LastIndexAny(port, ":/")+1:]
			}
			if other.unclear {
				port, described = "somewhere", ""
			}
			chassisSub, chassisVal := snmptest.Int(4), snmptest.MAC(other.mac(0))
			portSub, portVal := snmptest.Int(5), snmptest.Str(port)
			if other.portMAC {
				chassisSub, chassisVal = snmptest.Int(5), snmptest.Bytes(1, 192, 0, 2, byte(other.number))
				portSub, portVal = snmptest.Int(3), snmptest.MAC(other.mac(0))
			}
			v.Row("1.0.8802.1.1.2.1.4.1.1", fmt.Sprintf("100.%d.%d", c.aPort, i+1), snmptest.Columns{
				4: chassisSub, 5: chassisVal, 6: portSub, 7: portVal,
				8: snmptest.Str(described), 9: snmptest.Str(cmp.Or(other.calls, other.name)), 10: snmptest.Str("Example"),
				11: snmptest.Bytes(says...), 12: snmptest.Bytes(says...),
			})
			if other.medClass != 0 {
				v.Row("1.0.8802.1.1.2.1.5.4795.1.3.1.1", fmt.Sprintf("100.%d.%d", c.aPort, i+1), snmptest.Columns{
					3: snmptest.Int(int64(other.medClass)),
				})
			}
			if other.announces != "" {
				v.Row("1.0.8802.1.1.2.1.4.2.1", fmt.Sprintf("100.%d.%d.1.4.%s", c.aPort, i+1, other.announces), snmptest.Columns{3: snmptest.Int(2), 4: snmptest.Int(1)})
			}
		}
	}
	if b.silent {
		return v
	}
	v.Set("1.3.6.1.2.1.17.4.2.0", snmptest.Int(300))
	entry := func(vlan int, mac string, port, status int) {
		if port == 0 {
			return
		}
		_, at := b.logical(port)
		v.Row("1.3.6.1.2.1.17.7.1.2.2.1", fmt.Sprintf("%d.%s", vlan, dotted(mac)), snmptest.Columns{2: snmptest.Int(int64(at)), 3: snmptest.Int(int64(status))})
		v.Set(fmt.Sprintf("1.3.6.1.2.1.17.7.1.4.2.1.3.0.%d", vlan), snmptest.Gauge(uint32(vlan)))
	}
	for _, o := range n.boxes {
		if o != b && o.ip != "" && !o.quiet {
			entry(1, o.mac(0), n.towards(b.name, o.name), 3)
		}
	}
	for mac, h := range n.hosts {
		if h.quiet {
			continue
		}
		port := h.port
		if h.box != b.name {
			port = n.towards(b.name, h.box)
		}
		entry(h.vlan, mac, port, 3)
		if h.also != 0 {
			entry(h.also, mac, port, 3)
		}
	}
	return v
}

// register adds the boxes that can be polled, the way that the api does.
func (n *lan) register(t testing.TB, w *world, names ...string) {
	t.Helper()
	n.registerAt(t, w, time.Now(), names...)
}

// registerAt is for boxes that somebody added at some time. That says nothing about when they
// answered first.
func (n *lan) registerAt(t testing.TB, w *world, since time.Time, names ...string) {
	t.Helper()
	for _, name := range names {
		w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, created_at)
			VALUES ('acme', $1, $1, $2::text::inet, 'hq', 'lan', 'east', $3)`, name, n.boxes[name].ip, since)
	}
}

// methods are what a poller reads of a device that follows the standard, in this order.
var methods = []envelopev1.Method{
	envelopev1.Method_METHOD_SNMP_SYSTEM, envelopev1.Method_METHOD_SNMP_INTERFACES, envelopev1.Method_METHOD_SNMP_ADDRESSES,
	envelopev1.Method_METHOD_SNMP_LLDP, envelopev1.Method_METHOD_SNMP_FDB,
}

// read has the eye's own poller read some boxes as they are now, one after the other, and
// returns what it reports as if that had been at a time in the story. Every table takes a
// second.
func (n *lan) read(t testing.TB, w *world, at time.Time, names ...string) []*envelopev1.Envelope {
	t.Helper()
	const community = "made-up-community"
	n.now = at.Add(time.Minute)
	var out []*envelopev1.Envelope
	for _, name := range names {
		methods, off := methods, []envelopev1.Method{envelopev1.Method_METHOD_SNMP_NEIGHBORS}
		if n.boxes[name].serves != "" {
			methods, off = append(slices.Clone(methods), off...), nil
		}
		// How many snapshots there are of each.
		profile, want := snmp.ProfileStandard, map[envelopev1.Method]int{}
		for _, m := range methods {
			want[m] = 1
		}
		if n.boxes[name].cisco {
			profile, off = snmp.ProfileCiscoIOS, append(slices.Clone(off), envelopev1.Method_METHOD_SNMP_CDP)
			want[envelopev1.Method_METHOD_SNMP_FDB] = len(n.boxes[name].vlans())
		}
		if n.boxes[name].nexus != "" {
			profile, want[envelopev1.Method_METHOD_SNMP_FDB] = snmp.ProfileAuto, 1
		}
		agent := snmptest.New(t, snmptest.Options{Community: community, Contexts: n.views(n.boxes[name])})
		results := make(chan snmp.Result, 16)
		p, err := snmp.NewPoller(snmp.Options{Together: true, Guard: func() error { return nil }, Report: func(r snmp.Result) { results <- r }})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Apply(snmp.Config{Version: 1, Devices: []snmp.Device{{
			ID: name, Address: agent.Serve(t), Profile: profile, Credentials: snmp.Credentials{Community: snmp.NewSecret(community)},
			Off: off,
		}}}); err != nil {
			t.Fatal(err)
		}
		got := map[envelopev1.Method][]*envelopev1.SnapshotChunk{}
		for slices.ContainsFunc(methods, func(m envelopev1.Method) bool { return len(got[m]) < want[m] }) {
			select {
			case r := <-results:
				if !r.Snapshot.GetHeader().GetComplete() {
					t.Fatalf("reading %s: %v", name, r.Snapshot.GetHeader())
				}
				m := r.Snapshot.GetHeader().GetMethod()
				got[m] = append(got[m], r.Snapshot)
			case <-time.After(30 * time.Second):
				t.Fatalf("%s only answered to %v", name, slices.Collect(maps.Keys(got)))
			}
		}
		p.Stop()
		for _, m := range methods {
			round := at
			for _, c := range got[m] {
				env := w.message("east", envelopev1.Kind_KIND_SNAPSHOT, at.Add(time.Second))
				c.Header.SnapshotId = "s" + env.GetMessageId()
				c.Header.StartedAt, c.Header.CompletedAt = timestamppb.New(at), timestamppb.New(at.Add(time.Second))
				if v := c.Header.GetTarget().GetDevice().GetContext(); v.GetVlanRound() != nil {
					v.VlanRound = timestamppb.New(round)
				}
				env.Payload = &envelopev1.Envelope_Snapshot{Snapshot: c}
				out = append(out, env)
				at = at.Add(time.Second)
			}
		}
	}
	return out
}

// only keeps the readings with some methods.
func only(envs []*envelopev1.Envelope, keep ...envelopev1.Method) []*envelopev1.Envelope {
	return slices.DeleteFunc(slices.Clone(envs), func(e *envelopev1.Envelope) bool {
		return !slices.Contains(keep, e.GetSnapshot().GetHeader().GetMethod())
	})
}

// one delivers messages one by one.
func (w *world) one(t testing.TB, i *Ingest, envs ...*envelopev1.Envelope) {
	t.Helper()
	for _, env := range envs {
		for _, d := range w.deliver(t, i, env) {
			if d.refused != nil {
				t.Fatalf("%v was refused: %v", env.GetSnapshot().GetHeader(), d.refused)
			}
		}
	}
}

const (
	whereEveryoneIs = `SELECT l.mac AS a, l.vlan AS b, l.infrastructure_device_id || ':' || l.port AS c,
		CASE WHEN l.current THEN 'here' ELSE 'quiet' END AS d FROM locations l ORDER BY 1, 2`
	whatPortsAre = `SELECT infrastructure_device_id || ':' || name AS a, role AS b, nullif(role_reason, '') AS c, leads_to AS d
		FROM infrastructure_interfaces WHERE role <> 'edge' ORDER BY 1`
	// The events, without the first cycle's.
	news = `SELECT type AS a, (SELECT min(m.mac::text) FROM device_macs m WHERE m.device_id = e.device_id) AS b FROM events e WHERE NOT baseline ORDER BY occurred_at, 1, 2`
)

func clone(envs []*envelopev1.Envelope) []*envelopev1.Envelope {
	out := make([]*envelopev1.Envelope, len(envs))
	for i, e := range envs {
		out[i] = proto.CloneOf(e)
	}
	return out
}

// lastEvent returns the newest event of a type.
func (w *world) lastEvent(t testing.TB, typ string) *eventsv1.Event {
	t.Helper()
	var b []byte
	if err := w.seen.QueryRow(t.Context(), `SELECT event FROM events WHERE type = $1 ORDER BY occurred_at DESC LIMIT 1`, typ).Scan(&b); err != nil {
		t.Fatalf("no %s: %v", typ, err)
	}
	ev := &eventsv1.Event{}
	if err := proto.Unmarshal(b, ev); err != nil {
		t.Fatal(err)
	}
	return ev
}
