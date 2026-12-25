package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mdlayher/packet"
	"github.com/vishvananda/netlink"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// The switches, and the SNMP side of the router, are simulated: they answer questions about
// themselves, and carry nothing. What they say is what a real network like this one would say.
//
//	router ── core-1 1/0/1        access-1 1/0/1 ── printer
//	eye    ── core-1 1/0/2        access-1 1/0/2 ── speaker
//	                              access-1 1/0/3 ── camera
//	intruder  core-1 1/0/3        access-1 1/0/4 ── desk
//	crowd  ── core-1 1/0/4        access-1 1/0/5 ── phone ── a PC
//	(free)    core-1 1/0/9        access-1 1/0/6 ── access point ~~ laptop
//	          core-1 1/0/23, 1/0/24 ══ access-1 1/0/23, 1/0/24, a LAG
//
// A switch knows a host's addresses for as long as the host says that it's on the network.
var plugs = []plug{
	{host: "router", on: "core-1", port: 1},
	{host: "eye", on: "core-1", port: 2, macs: []string{"00:00:5e:00:53:02"}}, // it isn't on the control network
	{host: "intruder", on: "core-1", port: 3},
	{host: "crowd", on: "core-1", port: 4},
	{host: "printer", on: "access-1", port: 1},
	{host: "speaker", on: "access-1", port: 2},
	{host: "camera", on: "access-1", port: 3},
	{host: "desk", on: "access-1", port: 4},
	{host: "phone", on: "access-1", port: 5},
	{host: "ap", on: "access-1", port: 6},
	{host: "laptop", on: "access-1", port: 6},
}

const (
	lastPort = 24
	lagIndex = 101 // the LAG's ifIndex and its number as a bridge port
	ownIndex = 130 // the interface with the switch's address
	aging    = 300

	// What anyone needs to read the lab's devices. The tests have the same.
	snmpUser, snmpAuth, snmpPriv = "panoptes", "a made-up passphrase", "another made-up one"
)

// plug is a host on a port.
type plug struct {
	host, on string
	port     int
	macs     []string // that are there now
}

// box is one of the two switches.
type box struct {
	name     string
	mac      net.HardwareAddr
	ip       netip.Prefix
	neighbor func(port int) *heardNeighbor // who announces themselves on a port over LLDP
	agent    *snmptest.Agent
}

// heardNeighbor is what LLDP says about the other end.
type heardNeighbor struct {
	chassisKind, portKind int
	chassis, port         snmptest.Value
	name, description     string
	capabilities          byte // the first byte of LLDP's bit map
	manage                netip.Addr
}

// LLDP's capabilities.
const (
	canBridge    = 0x20
	canWLAN      = 0x10
	canRoute     = 0x08
	canTelephone = 0x04
)

// network is the two switches and what's plugged into them.
type network struct {
	core, access *box

	mu    sync.Mutex
	plugs []plug
}

func newNetwork(h *host) *network {
	n := &network{plugs: slices.Clone(plugs)}
	second, ip := h.nth(1)
	n.core, n.access = &box{name: "core-1", mac: h.mac, ip: h.ip}, &box{name: "access-1", mac: second, ip: ip}
	peer := func(b *box) func(port int) *heardNeighbor {
		return func(port int) *heardNeighbor {
			return &heardNeighbor{
				chassisKind: 4, chassis: snmptest.Bytes(b.mac...), portKind: 5, port: snmptest.Str(portName(port)),
				name: b.name, description: "Example Switch OS 7.1", capabilities: canBridge, manage: b.ip.Addr(),
			}
		}
	}
	toCore, toAccess := peer(n.core), peer(n.access)
	n.core.neighbor = func(port int) *heardNeighbor {
		switch port {
		case 1:
			return &heardNeighbor{
				chassisKind: 4, chassis: snmptest.MAC("00:04:f2:00:00:01"), portKind: 5, port: snmptest.Str("lan0"),
				name: "router-1", description: "Example Router OS 3.2", capabilities: canRoute, manage: netip.MustParseAddr("192.0.2.1"),
			}
		case lastPort - 1, lastPort:
			return toAccess(port)
		}
		return nil
	}
	n.access.neighbor = func(port int) *heardNeighbor {
		switch port {
		case 5: // a phone goes by its address, and by the MAC address of its port
			return &heardNeighbor{
				chassisKind: 5, chassis: snmptest.Bytes(1, 192, 0, 2, 15), portKind: 3, port: snmptest.MAC("00:04:13:00:00:15"),
				name: "phone-15", capabilities: canBridge | canTelephone,
			}
		case 6:
			return &heardNeighbor{
				chassisKind: 4, chassis: snmptest.MAC("00:0b:86:00:00:17"), portKind: 5, port: snmptest.Str("eth0"),
				name: "ap-1", description: "Example Access Point", capabilities: canBridge | canWLAN, manage: netip.MustParseAddr("192.0.2.17"),
			}
		case lastPort - 1, lastPort:
			return toCore(port)
		}
		return nil
	}
	return n
}

func portName(port int) string { return fmt.Sprintf("1/0/%d", port) }

func (b *box) portMAC(port int) net.HardwareAddr {
	mac := slices.Clone(b.mac)
	mac[3], mac[4] = 0x10, mac[5]
	mac[5] = byte(port) //nolint:gosec // there are 24
	return mac
}

func newAgent() *snmptest.Agent {
	return snmptest.NewAgent(snmptest.Options{
		Users: []snmptest.User{{Name: snmpUser, Auth: snmptest.SHA256, AuthPassphrase: snmpAuth, Priv: snmptest.AES128, PrivPassphrase: snmpPriv}},
	})
}

// answer has an agent answer at an address until ctx ends.
func answer(ctx context.Context, a *snmptest.Agent, at netip.Addr) error {
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(at, 161)))
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { _ = conn.Close() })
	a.Answer(conn)
	return ctx.Err()
}

// run plays both switches.
func (n *network) run(ctx context.Context, h *host) error {
	n.core.agent, n.access.agent = newAgent(), newAgent()
	n.tell()
	failed := make(chan error, 3)
	for _, b := range []*box{n.core, n.access} {
		go func() { failed <- answer(ctx, b.agent, b.ip.Addr()) }()
	}
	go func() { failed <- n.announce(ctx, h) }()
	for {
		n.look(ctx)
		select {
		case <-ctx.Done():
			return nil
		case err := <-failed:
			return err
		case <-time.After(time.Second):
		}
	}
}

// look asks the hosts whether they're on the network, and with which addresses.
func (n *network) look(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	macs := make([][]string, len(plugs))
	var asking sync.WaitGroup
	for i, p := range plugs {
		if p.macs != nil {
			macs[i] = p.macs
			continue
		}
		asking.Go(func() {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+p.host+controlPort+"/link", nil)
			if err != nil {
				return
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return // then its cable isn't plugged in, as far as a switch can tell
			}
			defer func() { _ = resp.Body.Close() }()
			_ = json.NewDecoder(resp.Body).Decode(&macs[i])
		})
	}
	asking.Wait()
	n.mu.Lock()
	changed := false
	for i, p := range plugs {
		j := slices.IndexFunc(n.plugs, func(o plug) bool { return o.host == p.host })
		if !slices.Equal(n.plugs[j].macs, macs[i]) {
			n.plugs[j].macs, changed = macs[i], true
		}
	}
	n.mu.Unlock()
	if changed {
		n.tell()
	}
}

// move plugs a host into another port, such as core-1/1/0/9.
func (n *network) move(host, to string) error {
	name, port, _ := strings.Cut(to, "/")
	var number int
	if _, err := fmt.Sscanf(port, "1/0/%d", &number); err != nil || number < 1 || number > lastPort-2 || name != n.core.name && name != n.access.name {
		return fmt.Errorf("%q isn't a port, such as core-1/1/0/9", to)
	}
	n.mu.Lock()
	i := slices.IndexFunc(n.plugs, func(p plug) bool { return p.host == host })
	if i >= 0 {
		n.plugs[i].on, n.plugs[i].port = name, number
	}
	n.mu.Unlock()
	if i < 0 {
		return fmt.Errorf("there's no host %q on a switch", host)
	}
	n.tell()
	return nil
}

// tell gives both agents new tables.
func (n *network) tell() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.core.agent.SetViews(map[string]*snmptest.View{"": n.core.tables(n.access, n.plugs)})
	n.access.agent.SetViews(map[string]*snmptest.View{"": n.access.tables(n.core, n.plugs)})
}

// ---------------------------------------------------------------- the tables

// The entries of the tables that the switches have.
const (
	sysGroup   = "1.3.6.1.2.1.1"
	ifEntry    = "1.3.6.1.2.1.2.2.1"
	ifXEntry   = "1.3.6.1.2.1.31.1.1.1"
	ifStack    = "1.3.6.1.2.1.31.1.2.1.3"
	lagMember  = "1.2.840.10006.300.43.1.2.1.1.13"
	ipAddr     = "1.3.6.1.2.1.4.20.1"
	ipNetMedia = "1.3.6.1.2.1.4.22.1"
	basePort   = "1.3.6.1.2.1.17.1.4.1"
	agingTime  = "1.3.6.1.2.1.17.4.2.0"
	fdbEntry   = "1.3.6.1.2.1.17.7.1.2.2.1"
	vlanNow    = "1.3.6.1.2.1.17.7.1.4.2.1"
	vlanStatic = "1.3.6.1.2.1.17.7.1.4.3.1"
	portVLAN   = "1.3.6.1.2.1.17.7.1.4.5.1.1"
	lldpLocal  = "1.0.8802.1.1.2.1.3.7.1"
	lldpRemote = "1.0.8802.1.1.2.1.4.1.1"
	lldpManage = "1.0.8802.1.1.2.1.4.2.1"
)

func system(description, objectID, name, location string) *snmptest.View {
	return snmptest.NewView().Set(sysGroup+".1.0", snmptest.Str(description)).Set(sysGroup+".2.0", snmptest.OID(objectID)).
		Set(sysGroup+".3.0", snmptest.Ticks(8_640_000)).Set(sysGroup+".4.0", snmptest.Str("the network team")).
		Set(sysGroup+".5.0", snmptest.Str(name)).Set(sysGroup+".6.0", snmptest.Str(location))
}

// iface adds an interface. kind is an IANAifType number.
func iface(v *snmptest.View, index int, name, alias string, kind int64, mac net.HardwareAddr, up bool) {
	oper := int64(2)
	if up {
		oper = 1
	}
	v.Row(ifEntry, fmt.Sprint(index), snmptest.Columns{
		1: snmptest.Int(int64(index)), 2: snmptest.Str(name), 3: snmptest.Int(kind), 4: snmptest.Int(1500), 5: snmptest.Gauge(1_000_000_000),
		6: snmptest.Bytes(mac...), 7: snmptest.Int(1), 8: snmptest.Int(oper),
	})
	v.Row(ifXEntry, fmt.Sprint(index), snmptest.Columns{1: snmptest.Str(name), 15: snmptest.Gauge(1000), 18: snmptest.Str(alias)})
}

// ownAddress adds an IPv4 address of the device itself.
func ownAddress(v *snmptest.View, index int, p netip.Prefix) {
	mask := net.IP(net.CIDRMask(p.Bits(), 32))
	v.Row(ipAddr, p.Addr().String(), snmptest.Columns{
		1: snmptest.IP(p.Addr().String()), 2: snmptest.Int(int64(index)), 3: snmptest.IP(mask.String()), 4: snmptest.Int(1),
	})
}

func macIndex(s string) string {
	mac, err := net.ParseMAC(s)
	if err != nil {
		panic(err) // the hosts have checked theirs
	}
	return arcs(mac)
}

func arcs(b []byte) string {
	var parts []string
	for _, one := range b {
		parts = append(parts, fmt.Sprint(one))
	}
	return strings.Join(parts, ".")
}

// portMap is a list of ports the way that Q-BRIDGE-MIB writes it.
func portMap(ports ...int) snmptest.Value {
	b := make([]byte, 16)
	for _, p := range ports {
		b[(p-1)/8] |= 0x80 >> ((p - 1) % 8)
	}
	return snmptest.Bytes(b...)
}

// tables are everything that a switch says about itself.
func (b *box) tables(other *box, plugs []plug) *snmptest.View {
	v := system("Example Switch OS 7.1, 24 ports", "1.3.6.1.4.1.32473.1.24", b.name, "the lab")
	v.Set(agingTime, snmptest.Int(aging))
	known := map[string]int{other.mac.String(): lagIndex} // which port an address is on
	used := map[int]string{}
	for _, p := range plugs {
		port := p.port
		if p.on != b.name {
			port = lagIndex // it's behind the other switch
		} else if len(p.macs) > 0 {
			used[port] = p.host
		}
		for _, mac := range p.macs {
			known[mac] = port
		}
	}
	var edge []int
	for port := 1; port <= lastPort; port++ {
		inLAG := port > lastPort-2
		iface(v, port, portName(port), used[port], 6, b.portMAC(port), inLAG || used[port] != "")
		lag := int64(0)
		if inLAG {
			lag = lagIndex
			v.Set(fmt.Sprintf("%s.%d.%d", ifStack, lagIndex, port), snmptest.Int(1))
		} else {
			edge = append(edge, port)
			v.Set(fmt.Sprintf("%s.%d", portVLAN, port), snmptest.Gauge(30))
		}
		v.Set(fmt.Sprintf("%s.%d", lagMember, port), snmptest.Int(lag))
		v.Row(basePort, fmt.Sprint(port), snmptest.Columns{1: snmptest.Int(int64(port)), 2: snmptest.Int(int64(port))})
		v.Row(lldpLocal, fmt.Sprint(port), snmptest.Columns{2: snmptest.Int(5), 3: snmptest.Str(portName(port)), 4: snmptest.Str(used[port])})
		if n := b.neighbor(port); n != nil {
			n.write(v, port)
		}
	}
	iface(v, lagIndex, "lag1", "to "+other.name, 161, b.portMAC(lastPort-1), true)
	v.Row(basePort, fmt.Sprint(lagIndex), snmptest.Columns{1: snmptest.Int(lagIndex), 2: snmptest.Int(lagIndex)})
	v.Set(fmt.Sprintf("%s.%d", portVLAN, lagIndex), snmptest.Gauge(1))
	iface(v, ownIndex, "vlan30", "management", 136, b.mac, true)
	ownAddress(v, ownIndex, b.ip)

	all := append(slices.Clone(edge), lagIndex)
	v.Row(vlanNow, "0.30", snmptest.Columns{3: snmptest.Gauge(30), 4: portMap(all...), 5: portMap(edge...), 6: snmptest.Int(2), 7: snmptest.Ticks(100)})
	v.Row(vlanStatic, "30", snmptest.Columns{1: snmptest.Str("office"), 2: portMap(all...), 3: portMap(), 4: portMap(edge...), 5: snmptest.Int(1)})
	for mac, port := range known {
		v.Row(fdbEntry, "30."+macIndex(mac), snmptest.Columns{2: snmptest.Int(int64(port)), 3: snmptest.Int(3)})
	}
	return v
}

func (n *heardNeighbor) write(v *snmptest.View, port int) {
	index := fmt.Sprintf("100.%d.1", port)
	v.Row(lldpRemote, index, snmptest.Columns{
		4: snmptest.Int(int64(n.chassisKind)), 5: n.chassis, 6: snmptest.Int(int64(n.portKind)), 7: n.port, 8: snmptest.Str(""),
		9: snmptest.Str(n.name), 10: snmptest.Str(n.description), 11: snmptest.Bytes(n.capabilities, 0), 12: snmptest.Bytes(n.capabilities, 0),
	})
	if n.manage.IsValid() {
		v.Row(lldpManage, index+".1.4."+n.manage.String(), snmptest.Columns{3: snmptest.Int(2), 4: snmptest.Int(ownIndex), 5: snmptest.OID("0.0")})
	}
}

// ---------------------------------------------------------------- what the switches hear and say

// link returns the MAC addresses that this host has on the network now.
func (h *host) link() ([]string, error) {
	link, err := netlink.LinkByName(h.iface)
	if err != nil {
		return nil, err
	}
	macs := []string{}
	if link.Attrs().Flags&net.FlagUp != 0 {
		macs = append(macs, h.mac.String())
		for i := 1; i <= h.more; i++ {
			mac, _ := h.nth(i)
			macs = append(macs, mac.String())
		}
	}
	return macs, nil
}

// announce says over CDP what's at the other end of the eye's cable, the way a switch does. LLDP
// would do as well, but the bridge that Docker makes for the cable keeps that to itself.
func (n *network) announce(ctx context.Context, h *host) error {
	iface, err := net.InterfaceByName(h.cable)
	if err != nil {
		return err
	}
	conn, err := packet.Listen(iface, packet.Raw, syscall.ETH_P_ALL, nil)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	frame := cdpFrame(n.core.mac, n.core.name, portName(2), n.core.ip.Addr())
	for {
		if _, err := conn.WriteTo(frame, &packet.Addr{HardwareAddr: net.HardwareAddr(frame[:6])}); err != nil && !errors.Is(err, syscall.ENETDOWN) {
			slog.Warn("couldn't announce the switch", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(2 * time.Second): // a real one waits for a minute
		}
	}
}

// cdpFrame is an Ethernet frame without a VLAN tag.
func cdpFrame(from net.HardwareAddr, name, port string, at netip.Addr) []byte {
	field := func(kind uint16, value []byte) []byte {
		b := binary.BigEndian.AppendUint16(nil, kind)
		b = binary.BigEndian.AppendUint16(b, uint16(4+len(value))) //nolint:gosec // short
		return append(b, value...)
	}
	addresses := append([]byte{0, 0, 0, 1, 1, 1, 0xcc, 0, 4}, at.AsSlice()...)
	body := slices.Concat(
		[]byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00}, // LLC and SNAP
		[]byte{2, 180, 0, 0}, // the version, how long it's good for, and no checksum
		field(0x0001, []byte(name)), field(0x0002, addresses), field(0x0003, []byte(port)),
		field(0x0004, []byte{0, 0, 0, 0x08}), // it's a switch
		field(0x0005, []byte("Example Switch OS 7.1")), field(0x0006, []byte("Example 24")), field(0x0016, addresses),
	)
	frame := slices.Concat([]byte{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, from, binary.BigEndian.AppendUint16(nil, uint16(len(body))), body) //nolint:gosec // short
	return frame
}
