package topology

import (
	"cmp"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"
)

// Protocol is how a neighbor made itself known.
type Protocol string

// The protocols.
const (
	LLDP Protocol = "lldp"
	CDP  Protocol = "cdp"
	EDP  Protocol = "edp" // Extreme's
)

// Neighbor is a device at the other end of a port, as it describes itself.
type Neighbor struct {
	// Port is where it was heard: a port of the device that heard it, by name. It can be a
	// member of a LAG.
	Port     string
	Protocol Protocol
	// ID is what tells it from others on the same port: its chassis, or for CDP its device ID.
	ID string
	// MAC is its chassis's address, if that's what it goes by.
	MAC identity.MAC
	// Name is its system name, and Description what it says it is.
	Name, Description string
	// Capabilities are what it's set up to do, such as "bridge" and "telephone", in order. If it
	// doesn't say, they're what it could do.
	Capabilities []string
	// RemotePort is the port at its own end, and RemotePortDescription what that one is called.
	RemotePort, RemotePortDescription string
	remotePortMAC                     identity.MAC
	// Addresses are the ones to manage it at.
	Addresses []netip.Addr
	// MED is what it adds over LLDP-MED, or nil.
	MED *MED
}

// MED is what an endpoint says of itself over LLDP-MED. All of it is its own word, and any of it can be empty. The names are
// also those in the database.
type MED struct {
	// Class is 1 to 3 for an endpoint, where 3 is one that people talk with, 4 for a switch or an access point, and 0 if it
	// says none of that.
	Class    int    `json:"class,omitempty"`
	Maker    string `json:"maker,omitempty"`
	Model    string `json:"model,omitempty"`
	Hardware string `json:"hardware,omitempty"`
	Firmware string `json:"firmware,omitempty"`
	Software string `json:"software,omitempty"`
	Serial   string `json:"serial,omitempty"`
	Asset    string `json:"asset,omitempty"`
	// Power is how much it asks for over the cable, in milliwatts.
	Power uint32 `json:"power,omitempty"`
}

// maxMED is how much is kept of each of its texts. The standard has 32 bytes at most.
const maxMED = 64

// neverFilledIn is what's in there if nobody has entered anything, also by the makers of boards: programs such as lldpd pass that on.
var neverFilledIn = []string{
	"", "n/a", "na", "none", "null", "unknown", "undefined", "invalid", "tbd", "not set", "not specified", "not available", "not applicable", "not provided",
	"to be filled by o.e.m.", "to be filled by o.e.m", "o.e.m.", "oem", "default string", "system manufacturer", "system product name", "system version", "system serial number",
	"chassis serial number", "base board serial number", "asset tag", "no asset tag", "chassis asset tag", "0123456789", "123456789",
}

// saysNothing is whether a whole text is one of those, or only zeros. "OEM-42" and "Asset Tag 104" are real.
func saysNothing(s string) bool {
	return strings.Trim(s, "0") == "" || strings.Trim(strings.ToLower(s), "f") == "" && len(s) >= 6 || slices.Contains(neverFilledIn, strings.ToLower(s))
}

func readMED(m *envelopev1.LldpMed) *MED {
	text := func(s string) string {
		if s = Line(s); saysNothing(s) {
			return ""
		}
		if len(s) > maxMED {
			s = strings.TrimSpace(strings.ToValidUTF8(s[:maxMED], ""))
		}
		return s
	}
	out := MED{
		Maker: text(m.GetManufacturer()), Model: text(m.GetModel()), Hardware: text(m.GetHardwareRevision()), Firmware: text(m.GetFirmwareRevision()),
		Software: text(m.GetSoftwareRevision()), Serial: text(m.GetSerialNumber()), Asset: text(m.GetAssetId()), Power: m.GetPowerRequired(),
	}
	if c := int(m.GetDeviceClass()) - 1; c >= 1 && c <= 4 {
		out.Class = c
	}
	if out == (MED{}) {
		return nil
	}
	return &out
}

// Message is what a device has sent that says this.
func (m *MED) Message() *envelopev1.LldpMed {
	text := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	out := &envelopev1.LldpMed{
		Manufacturer: text(m.Maker), Model: text(m.Model), HardwareRevision: text(m.Hardware), FirmwareRevision: text(m.Firmware),
		SoftwareRevision: text(m.Software), SerialNumber: text(m.Serial), AssetId: text(m.Asset),
	}
	if m.Class >= 1 && m.Class <= 4 {
		out.DeviceClass = envelopev1.LldpMedDeviceClass(m.Class + 1)
	}
	if power := m.Power; power > 0 {
		out.PowerRequired = &power
	}
	return out
}

// key orders neighbors, and tells them apart.
func (n Neighbor) key() [4]string { return [4]string{n.Port, string(n.Protocol), n.ID, n.RemotePort} }

func compareNeighbors(a, b Neighbor) int {
	x, y := a.key(), b.key()
	return slices.Compare(x[:], y[:])
}

// ReadNeighbors lists the neighbors that a device hears. Either of the first two can be nil.
// Those on a port that isn't in the device's list of interfaces are left out.
func ReadNeighbors(lldp *envelopev1.SnmpLldpRows, cdp *envelopev1.SnmpCdpRows, ports *Ports, device *envelopev1.SnmpInterfacesRows) []Neighbor {
	var out []Neighbor
	local := rules.LLDPInterfaces(lldp, device)
	for _, r := range lldp.GetNeighbors() {
		if p := ports.ByIndex(local[r.LocalPortNum]); p != nil && r.System != nil {
			out = append(out, FromLLDP(p.Name, r.System))
		}
	}
	names := map[string]string{}
	for _, p := range ports.List {
		for _, n := range []string{p.Name, p.Description} {
			if _, taken := names[n]; !taken && n != "" {
				names[n] = p.Name
			}
		}
	}
	called := map[uint32]string{}
	for _, r := range cdp.GetLocalPorts() {
		called[r.LocalIfIndex] = names[r.GetName()]
	}
	for _, r := range cdp.GetNeighbors() {
		// The name is the better guide: the number isn't always an interface's.
		port := called[r.LocalIfIndex]
		if p := ports.ByIndex(r.LocalIfIndex); port == "" && p != nil {
			port = p.Name
		}
		if port != "" && r.System != nil {
			out = append(out, FromCDP(port, r.System))
		}
	}
	slices.SortStableFunc(out, compareNeighbors)
	return slices.CompactFunc(out, func(a, b Neighbor) bool { return a.key() == b.key() })
}

// FromLLDP reads what a machine says about itself over LLDP. port is where that was heard.
func FromLLDP(port string, s *envelopev1.LldpSystem) Neighbor {
	n := Neighbor{
		Port: port, Protocol: LLDP, Name: Line(s.GetSystemName()), Description: Text(s.GetSystemDescription()),
		RemotePortDescription: Line(s.GetPortDescription()), MED: readMED(s.GetMed()),
	}
	id := s.GetChassisId()
	switch v := id.GetValue(); {
	case id.GetSubtype() == envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS && len(v) == 6:
		n.MAC = macOf(v)
		n.ID = n.MAC.String()
	case id.GetSubtype() == envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_NETWORK_ADDRESS:
		n.ID = networkAddress(v)
	default:
		n.ID = printable(v)
	}
	switch p := s.GetPortId(); {
	case p.GetSubtype() == envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_MAC_ADDRESS && len(p.GetValue()) == 6:
		n.remotePortMAC = macOf(p.GetValue())
		n.RemotePort = n.remotePortMAC.String()
	case p.GetSubtype() == envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_NETWORK_ADDRESS:
		n.RemotePort = networkAddress(p.GetValue())
	default:
		n.RemotePort = printable(p.GetValue())
	}
	caps := s.GetCapabilities().GetEnabled()
	if len(caps) == 0 {
		caps = s.GetCapabilities().GetSupported()
	}
	for _, c := range caps {
		n.Capabilities = append(n.Capabilities, capability(c, "LLDP_CAPABILITY_"))
	}
	for _, a := range s.GetManagementAddresses() {
		n.addAddress(a.Ip)
	}
	// Phones often give their address as their chassis.
	if a, err := netip.ParseAddr(n.ID); err == nil {
		n.addAddress(a.AsSlice())
	}
	n.tidy()
	return n
}

// FromCDP does the same for CDP.
func FromCDP(port string, s *envelopev1.CdpSystem) Neighbor {
	n := Neighbor{
		Port: port, Protocol: CDP, ID: Line(s.GetDeviceId()), Name: Line(s.GetDeviceId()), RemotePort: Line(s.GetPortId()),
		Description: Text(strings.TrimSpace(s.GetPlatform() + "\n" + s.GetVersion())),
	}
	// Some switches put their serial number after the name: core-1(ABC123).
	if name, serial, ok := strings.Cut(n.Name, "("); ok && name != "" && strings.HasSuffix(serial, ")") {
		n.Name = name
	}
	for _, c := range s.GetCapabilities().GetCapabilities() {
		n.Capabilities = append(n.Capabilities, capability(c, "CDP_CAPABILITY_"))
	}
	for _, ip := range slices.Concat(s.GetManagementIps(), s.GetIps()) {
		n.addAddress(ip)
	}
	n.tidy()
	return n
}

// ReadEDP lists the neighbors that one of Extreme's switches hears over EDP. Those on a port that isn't in the device's
// list of interfaces are left out.
func ReadEDP(edp *envelopev1.SnmpEdpRows, ports *Ports) []Neighbor {
	var out []Neighbor
	for _, r := range edp.GetNeighbors() {
		if p := ports.ByIndex(r.LocalIfIndex); p != nil {
			out = append(out, FromEDP(p.Name, r))
		}
	}
	slices.SortStableFunc(out, compareNeighbors)
	return slices.CompactFunc(out, func(a, b Neighbor) bool { return a.key() == b.key() })
}

// FromEDP does the same for EDP. Only switches speak it.
func FromEDP(port string, r *envelopev1.EdpNeighborRow) Neighbor {
	n := Neighbor{Port: port, Protocol: EDP, ID: net.HardwareAddr(r.GetDeviceId()).String(), Name: Line(r.GetName()), Capabilities: []string{"bridge"}}
	if id := r.GetDeviceId(); len(id) == 8 && id[0] == 0 && id[1] == 0 {
		n.MAC = macOf(id[2:])
		n.ID = n.MAC.String()
	}
	if v := Line(r.GetVersion()); v != "" {
		n.Description = "Version " + v
	}
	if r.GetPort() != 0 {
		n.RemotePort = strconv.FormatUint(uint64(r.GetPort()), 10)
		if r.GetSlot() != 0 {
			n.RemotePort = fmt.Sprintf("%d:%d", r.GetSlot(), r.GetPort())
		}
	}
	return n
}

// Same is whether two neighbors on one port are one machine that speaks two protocols.
func (n Neighbor) Same(other Neighbor) bool {
	if n.Port != other.Port {
		return false
	}
	if !n.MAC.IsZero() && !other.MAC.IsZero() {
		return n.MAC == other.MAC
	}
	return shortName(n.Name) != "" && shortName(n.Name) == shortName(other.Name)
}

func (n *Neighbor) addAddress(b []byte) {
	if a, ok := netip.AddrFromSlice(b); ok && !a.IsUnspecified() && !a.IsLoopback() && !a.IsLinkLocalUnicast() {
		n.Addresses = append(n.Addresses, a.Unmap())
	}
}

func (n *Neighbor) tidy() {
	slices.Sort(n.Capabilities)
	n.Capabilities = slices.Compact(n.Capabilities)
	slices.SortFunc(n.Addresses, netip.Addr.Compare)
	n.Addresses = slices.Compact(n.Addresses)
}

// aliases are the names that CDP has for what LLDP calls something else. A search shouldn't
// have to know which of them a device speaks.
var aliases = map[string]string{
	"phone": "telephone", "switch": "bridge", "transparent_bridge": "bridge", "source_route_bridge": "bridge",
}

func capability(c interface{ String() string }, prefix string) string {
	name := strings.ToLower(strings.TrimPrefix(c.String(), prefix))
	return cmp.Or(aliases[name], name)
}

// networkAddress reads an address the way LLDP writes it: a number for its family, and then
// the address itself.
func networkAddress(v []byte) string {
	if len(v) > 1 {
		if a, ok := netip.AddrFromSlice(v[1:]); ok {
			return a.String()
		}
	}
	return printable(v)
}

// printable returns what a device sent as text if it is text, and otherwise in the way that
// people write addresses.
func printable(v []byte) string {
	if s := string(v); utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return Line(s)
	}
	return net.HardwareAddr(v).String()
}

// Identity is what a polled device can be recognised by in what its neighbors hear.
type Identity struct {
	// Device is its ID.
	Device string
	// Name is what it calls itself: sysName. Given is what an administrator calls it.
	Name, Given string
	// MACs are those of its interfaces that are its own, and Addresses the ones it has, including the one that it's
	// polled at.
	MACs []identity.MAC
	// Listed are those that it lists as well, and that belong to another device: a router can be in the inventory a second time, by an
	// address that it doesn't list. They only name it together with what it's called.
	Listed    []identity.MAC
	Addresses []identity.AddrKey
	// Spaces are the address spaces that it's in: its own, and those of its VRFs.
	Spaces []identity.SpaceID
	// Ports are its interfaces, to find the other end of a link. nil: not known yet.
	Ports []Port
}

// Resolver finds out which device a neighbor is.
type Resolver struct {
	macs    map[identity.MAC]string
	listed  map[identity.MAC]string // by whoever lists it, whether or not it's their own
	addrs   map[identity.AddrKey]string
	names   map[string]string
	devices map[string]*Identity
}

// ambiguous marks what several devices have, so that it says nothing.
const ambiguous = "\x00"

// NewResolver takes every polled device.
func NewResolver(devices []Identity) *Resolver {
	r := &Resolver{map[identity.MAC]string{}, map[identity.MAC]string{}, map[identity.AddrKey]string{}, map[string]string{}, map[string]*Identity{}}
	for i := range devices {
		d := &devices[i]
		r.devices[d.Device] = d
		for _, m := range d.MACs {
			if usable(m) {
				claim(r.macs, m, d.Device)
			}
		}
		for _, m := range slices.Concat(d.MACs, d.Listed) {
			if usable(m) {
				claim(r.listed, m, d.Device)
			}
		}
		for _, a := range d.Addresses {
			a.IP = a.IP.Unmap()
			claim(r.addrs, a, d.Device)
		}
		if n := shortName(d.Name); n != "" {
			claim(r.names, n, d.Device)
		}
	}
	// If several have one name, it's the one's that an administrator calls that too.
	given := map[string]string{}
	for _, d := range devices {
		if n := shortName(d.Name); n != "" && n == shortName(d.Given) && r.names[n] == ambiguous {
			claim(given, n, d.Device)
		}
	}
	maps.Copy(r.names, given)
	return r
}

func claim[K comparable](m map[K]string, k K, device string) {
	if have, ok := m[k]; ok && have != device {
		device = ambiguous
	}
	m[k] = device
}

// shortName is a system name without the domain and in lower case: a device may give it with
// a domain to one neighbor, and without to the administrator.
func shortName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if _, err := netip.ParseAddr(s); err == nil {
		return s
	}
	s, _, _ = strings.Cut(s, ".")
	return s
}

// Resolve returns the ID of the device that a neighbor of a device is, or "" if it's none that's
// polled. Its hardware address says it best, then one that the device only lists together with its name, then its addresses, and last
// its name. What several devices share says nothing.
//
// Networks that have nothing to do with each other can have the same addresses. So an address only says
// something in the address spaces that the device that heard it is in. If it's another device's in each
// of several of those, it says nothing either.
func (r *Resolver) Resolve(by string, n Neighbor) string {
	var spaces []identity.SpaceID
	if d := r.devices[by]; d != nil {
		spaces = d.Spaces
	}
	try := func(id string, ok bool) string {
		if !ok || id == ambiguous {
			return ""
		}
		return id
	}
	for _, m := range []identity.MAC{n.MAC, n.PortMAC()} {
		if id, ok := r.macs[m]; ok {
			if id = try(id, ok); id != "" {
				return id
			}
		}
	}
	for _, m := range []identity.MAC{n.MAC, n.PortMAC()} {
		id, ok := r.listed[m]
		if id = try(id, ok); id != "" && r.devices[id].called(n.Name) {
			return id
		}
	}
	for _, a := range n.Addresses {
		found := map[netip.Addr]string{}
		for _, space := range spaces {
			if id, ok := r.addrs[identity.AddrKey{Space: space, IP: a}]; ok {
				claim(found, a, id)
			}
		}
		if id, ok := found[a]; ok {
			if id = try(id, ok); id != "" {
				return id
			}
		}
	}
	// Many switches have the name that they came with, and anybody can say any name. So it only counts
	// if nothing else that the neighbor says speaks against it.
	id, ok := r.names[shortName(n.Name)]
	if id = try(id, ok); id == "" || !r.fits(r.devices[id], n, spaces) {
		return ""
	}
	return id
}

// called is whether it's what the device calls itself, or an administrator does.
func (d *Identity) called(name string) bool {
	name = shortName(name)
	return name != "" && (name == shortName(d.Name) || name == shortName(d.Given))
}

// fits is whether a neighbor with the name of a device can be that device.
func (r *Resolver) fits(d *Identity, n Neighbor, spaces []identity.SpaceID) bool {
	if len(n.Addresses) > 0 {
		return slices.ContainsFunc(d.Addresses, func(a identity.AddrKey) bool {
			return slices.Contains(spaces, a.Space) && slices.Contains(n.Addresses, a.IP.Unmap())
		})
	}
	if d.Ports == nil {
		return true // nobody can tell yet
	}
	for _, fits := range n.remotePort(nil) { // that a device has some port 23 doesn't make it this one
		if slices.ContainsFunc(d.Ports, fits) {
			return true
		}
	}
	return false
}

// RemotePort returns the name of the port at the other end of a link, if the neighbor is a
// device that's polled, and one of its ports fits what it announced.
func (r *Resolver) RemotePort(device string, n Neighbor) string {
	d := r.devices[device]
	if d == nil {
		return ""
	}
	find := func(fits func(Port) bool) string {
		found := ""
		for _, p := range d.Ports {
			if fits(p) {
				if found != "" {
					return "" // it could be either
				}
				found = p.Name
			}
		}
		return found
	}
	for _, fits := range n.remotePort(d.Ports) {
		if p := find(fits); p != "" {
			return p
		}
	}
	return ""
}

// PortMAC is the port's address, if that's what the neighbor calls it by. Once it's been stored, only
// its name still has that.
func (n *Neighbor) PortMAC() identity.MAC {
	m := n.remotePortMAC
	if m.IsZero() {
		if mac, err := net.ParseMAC(n.RemotePort); err == nil && len(mac) == 6 {
			m = macOf(mac)
		}
	}
	if !usable(m) {
		return identity.MAC{}
	}
	return m
}

// remotePort returns the ways to recognise the port that a neighbor announces as its own, the best one
// first. ports are all that it can be, if it's known which device it is.
//
// Many switches announce a bare number, such as 23 for the port that they call 1:23. That can be another port's ifIndex, so it only
// counts as one if no port is called like that. If several are, as in a stack, it could be any of them.
func (n *Neighbor) remotePort(ports []Port) []func(Port) bool {
	var ways []func(Port) bool
	if mac := n.PortMAC(); !mac.IsZero() {
		ways = append(ways, func(p Port) bool { return p.MAC == mac && p.Physical() })
	}
	if n.RemotePort != "" {
		ways = append(ways,
			func(p Port) bool { return strings.EqualFold(p.Name, n.RemotePort) },
			func(p Port) bool { return strings.EqualFold(p.Description, n.RemotePort) },
		)
		number := func(p Port) bool { return p.Physical() && endsIn(p.Name, n.RemotePort) }
		if !slices.ContainsFunc(ports, number) {
			number = func(p Port) bool { return strconv.FormatUint(uint64(p.IfIndex), 10) == n.RemotePort }
		}
		ways = append(ways, number)
	}
	// A switch that isn't in a stack says slot 1 over EDP, and can call the port just by its number.
	if port, first := strings.CutPrefix(n.RemotePort, "1:"); first && n.Protocol == EDP {
		ways = append(ways, func(p Port) bool { return p.Name == port })
	}
	if n.RemotePortDescription != "" {
		ways = append(ways, func(p Port) bool {
			return p.Alias == n.RemotePortDescription || p.Description == n.RemotePortDescription
		})
	}
	return ways
}

// endsIn is whether a port is called by where it is and then this number: 1:23, 1/23 or Gi1/0/23 for 23.
func endsIn(name, number string) bool {
	where, ok := strings.CutSuffix(name, number)
	return ok && number != "" && strings.Trim(number, "0123456789") == "" && (strings.HasSuffix(where, ":") || strings.HasSuffix(where, "/"))
}
