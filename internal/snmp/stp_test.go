package snmp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func bridgeIDVal(priority uint16, mac string) snmptest.Value {
	var b [8]byte
	binary.BigEndian.PutUint16(b[:2], priority)
	copy(b[2:], snmptest.MAC(mac).Raw)
	return snmptest.Bytes(b[:]...)
}

func basicSwitchView(ifaces map[uint32]string, bridgePorts map[uint32]uint32) *view {
	v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100_000))
	for ifIdx, name := range ifaces {
		v.Row(ifTable.entry.String(), oid.OID{ifIdx}.String(), columns{
			2: snmptest.Str(name),
			3: snmptest.Int(6),
			7: snmptest.Int(1),
			8: snmptest.Int(1),
		})
		v.Row(ifXTable.entry.String(), oid.OID{ifIdx}.String(), columns{
			1: snmptest.Str(name),
		})
	}
	for bp, ifIdx := range bridgePorts {
		v.Row(dot1dBasePortTable.entry.String(), oid.OID{bp}.String(), columns{
			2: snmptest.Int(int64(ifIdx)),
		})
	}
	return v
}

func stpPortState(rows *envelopev1.SnmpInterfacesRows, bridgePort uint32) envelopev1.StpPortState {
	for _, p := range rows.GetStpPorts() {
		if p.GetBridgePort() == bridgePort {
			return p.GetState()
		}
	}
	return envelopev1.StpPortState_STP_PORT_STATE_UNSPECIFIED
}

func stpPortStateByIfIndex(rows *envelopev1.SnmpInterfacesRows, ifIndex uint32) envelopev1.StpPortState {
	for _, p := range rows.GetStpPorts() {
		if p.IfIndex != nil && p.GetIfIndex() == ifIndex {
			return p.GetState()
		}
	}
	return envelopev1.StpPortState_STP_PORT_STATE_UNSPECIFIED
}

func countSTPRequests(reqs []snmptest.Request) int {
	// dot1dBaseBridgeAddress is omitted because readInterfaces asks it unconditionally for BaseMac;
	// STP only ever requests it bundled in the same GET as dot1dStp or extremeStpDomainTable scalars.
	prefixes := []oid.OID{
		dot1dStp.entry,
		ieee8021MstpTable.entry,
		ieee8021MstpPortTable.entry,
		stpxSpanningTreeType,
		stpxPVSTVlanTable.entry,
		extremeStpDomainTable.entry,
		extremeStpPortTable.entry,
		extremeStpVlanPortTable.entry,
	}
	n := 0
	for _, req := range reqs {
		if req.Context != "" {
			n++
			continue
		}
		for _, o := range req.OIDs {
			if slices.ContainsFunc(prefixes, func(p oid.OID) bool { return o.HasPrefix(p) }) {
				n++
				break
			}
		}
	}
	return n
}

// Triangle of three switches: sw-core (root), sw-office, sw-attic.
// sw-attic blocks its redundant link to sw-office.
func TestSTPTriangle(t *testing.T) {
	t.Parallel()
	const (
		macCore   = "02:00:5e:00:01:01"
		macOffice = "02:00:5e:00:01:02"
		macAttic  = "02:00:5e:00:01:03"
	)
	type spec struct {
		bridgeMAC string
		rootPort  int64
		topChange int64
		tcTicks   uint32
		ports     map[uint32]int64
	}
	switches := map[string]spec{
		"sw-core":   {bridgeMAC: macCore, rootPort: 0, topChange: 2, tcTicks: 60_000, ports: map[uint32]int64{1: 5, 2: 5}},
		"sw-office": {bridgeMAC: macOffice, rootPort: 1, topChange: 2, tcTicks: 60_000, ports: map[uint32]int64{1: 5, 2: 5}},
		"sw-attic":  {bridgeMAC: macAttic, rootPort: 1, topChange: 2, tcTicks: 60_000, ports: map[uint32]int64{1: 5, 2: 2}},
	}
	for name, sw := range switches {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := basicSwitchView(map[uint32]string{10: "Gi1/0/1", 20: "Gi1/0/2"}, map[uint32]uint32{1: 10, 2: 20})
				v.Set("1.3.6.1.2.1.17.1.1.0", snmptest.MAC(sw.bridgeMAC))
				v.Set("1.3.6.1.2.1.17.2.3.0", snmptest.Ticks(sw.tcTicks))
				v.Set("1.3.6.1.2.1.17.2.4.0", snmptest.Counter(uint32(sw.topChange)))
				v.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(4096, macCore))
				v.Set("1.3.6.1.2.1.17.2.7.0", snmptest.Int(sw.rootPort))
				v.Set("1.3.6.1.2.1.17.2.16.0", snmptest.Int(2)) // rstp
				for bp, st := range sw.ports {
					v.Row("1.3.6.1.2.1.17.2.15.1", oid.OID{bp}.String(), columns{3: snmptest.Int(st)})
				}
				chunk := readOne(t, testDevice(), testAgent(t, map[string]*view{"": v}), interfaces)
				if !chunk.GetHeader().GetComplete() {
					t.Fatalf("incomplete: %v", chunk.GetHeader().GetErrors())
				}
				rows := chunk.GetSnmpInterfaces()
				if !bytes.Equal(rows.GetStpBridgeMac(), snmptest.MAC(sw.bridgeMAC).Raw) {
					t.Errorf("bridge MAC = %x, want %x", rows.GetStpBridgeMac(), snmptest.MAC(sw.bridgeMAC).Raw)
				}
				if !bytes.Equal(rows.GetStpRootMac(), snmptest.MAC(macCore).Raw) || rows.GetStpRootPriority() != 4096 {
					t.Errorf("root = %x prio %d", rows.GetStpRootMac(), rows.GetStpRootPriority())
				}
				if rows.StpRootPort == nil || rows.GetStpRootPort() != uint32(sw.rootPort) {
					t.Errorf("root port = %v, want %d", rows.StpRootPort, sw.rootPort)
				}
				if rows.GetStpTopologyChanges() != uint32(sw.topChange) || rows.GetStpTimeSinceTopologyChange() != sw.tcTicks {
					t.Errorf("tc = %d ticks %d", rows.GetStpTopologyChanges(), rows.GetStpTimeSinceTopologyChange())
				}
				if rows.GetStpMultipleTrees() {
					t.Errorf("expected single tree, got multiple_trees=true")
				}
				wantP2 := envelopev1.StpPortState_STP_PORT_STATE_FORWARDING
				if name == "sw-attic" {
					wantP2 = envelopev1.StpPortState_STP_PORT_STATE_BLOCKING
				}
				if got := stpPortState(rows, 2); got != wantP2 {
					t.Errorf("port 2 state = %v, want %v", got, wantP2)
				}
			})
		})
	}
}

// A switch without spanning tree leaves all STP fields unset, completes cleanly, and is not re-asked for an hour.
func TestSTPWithoutSpanningTree(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := basicSwitchView(map[uint32]string{1: "Gi1/0/1"}, map[uint32]uint32{1: 1})
		a := testAgent(t, map[string]*view{"": v})
		s := open(t, testDevice(), a)
		chunk, _ := s.read(t.Context(), interfaces, standard{}, place{})
		if !chunk.GetHeader().GetComplete() {
			t.Fatalf("incomplete: %v", chunk.GetHeader().GetErrors())
		}
		rows := chunk.GetSnmpInterfaces()
		if rows.StpRootMac != nil || rows.StpRootPort != nil || len(rows.StpPorts) != 0 {
			t.Errorf("expected no STP data, got root=%x port=%v ports=%v", rows.StpRootMac, rows.StpRootPort, rows.StpPorts)
		}
		first := countSTPRequests(a.Requests())
		if first == 0 || first > 3 {
			t.Errorf("first poll STP requests = %d, want 1..3", first)
		}

		// Next 3 readings (15m, 30m, 45m): remembered absent for an hour -> 0 STP requests, not marked skipped.
		before := len(a.Requests())
		for range 3 {
			time.Sleep(15 * time.Minute)
			nextChunk, _ := s.read(t.Context(), interfaces, standard{}, place{})
			if nextChunk.GetSnmpInterfaces().GetStpSkipped() {
				t.Errorf("switch without STP must not set stp_skipped=true")
			}
		}
		if got := countSTPRequests(a.Requests()[before:]); got != 0 {
			t.Errorf("next 3 polls sent %d STP requests, want 0", got)
		}
	})
}

// Multiple spanning trees: standard MSTP, Cisco PVST+, and Extreme STP domains.
// Where states disagree, VLANs aren't covered, or other trees cannot be read, ports are UNKNOWN, never FORWARDING.
func TestSTPMultipleTrees(t *testing.T) {
	t.Parallel()
	const (
		macRoot   = "02:00:5e:00:02:01"
		macSwitch = "02:00:5e:00:02:02"
	)

	t.Run("IEEE8021-MSTP-MIB mixed and unanimous ports", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			v := basicSwitchView(map[uint32]string{10: "Gi1/0/1", 20: "Gi1/0/2", 30: "Gi1/0/3"}, map[uint32]uint32{1: 10, 2: 20, 3: 30})
			v.Set("1.3.6.1.2.1.17.1.1.0", snmptest.MAC(macSwitch))
			v.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(4096, macRoot))
			v.Set("1.3.6.1.2.1.17.2.7.0", snmptest.Int(1))
			v.Set("1.3.6.1.2.1.17.2.16.0", snmptest.Int(3)) // mstp
			v.Row("1.3.6.1.2.1.17.2.15.1", "1", columns{3: snmptest.Int(5)})
			v.Row("1.3.6.1.2.1.17.2.15.1", "2", columns{3: snmptest.Int(5)})
			v.Row("1.3.6.1.2.1.17.2.15.1", "3", columns{3: snmptest.Int(2)})
			v.Row("1.3.111.2.802.1.1.6.1.2.1", "1.1", columns{7: bridgeIDVal(4096, macRoot)})
			v.Row("1.3.111.2.802.1.1.6.1.4.1", "1.1.1", columns{5: snmptest.Int(4)})
			v.Row("1.3.111.2.802.1.1.6.1.4.1", "1.1.2", columns{5: snmptest.Int(5)})
			v.Row("1.3.111.2.802.1.1.6.1.4.1", "1.1.3", columns{5: snmptest.Int(5)})

			chunk := readOne(t, testDevice(), testAgent(t, map[string]*view{"": v}), interfaces)
			rows := chunk.GetSnmpInterfaces()
			if !rows.GetStpMultipleTrees() {
				t.Fatalf("expected stp_multiple_trees=true")
			}
			if got := stpPortState(rows, 1); got != envelopev1.StpPortState_STP_PORT_STATE_FORWARDING {
				t.Errorf("port 1 = %v, want FORWARDING", got)
			}
			if got := stpPortState(rows, 2); got != envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN {
				t.Errorf("port 2 = %v, want UNKNOWN (never FORWARDING)", got)
			}
			if got := stpPortState(rows, 3); got != envelopev1.StpPortState_STP_PORT_STATE_BLOCKING {
				t.Errorf("port 3 = %v, want BLOCKING", got)
			}
		})
	})

	t.Run("dot1dStpVersion MSTP without IEEE8021-MSTP-MIB says unknown", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			v := basicSwitchView(map[uint32]string{10: "Gi1/0/1"}, map[uint32]uint32{1: 10})
			v.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(4096, macRoot))
			v.Set("1.3.6.1.2.1.17.2.16.0", snmptest.Int(3)) // mstp, no IEEE8021-MSTP-MIB
			v.Row("1.3.6.1.2.1.17.2.15.1", "1", columns{3: snmptest.Int(5)})

			chunk := readOne(t, testDevice(), testAgent(t, map[string]*view{"": v}), interfaces)
			rows := chunk.GetSnmpInterfaces()
			if rows.GetStpMultipleTrees() {
				t.Errorf("must not claim stp_multiple_trees without MSTI proof")
			}
			if got := stpPortState(rows, 1); got != envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN {
				t.Errorf("port 1 = %v, want UNKNOWN", got)
			}
		})
	})

	t.Run("Cisco without mode or without VLAN list says unknown", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			v := basicSwitchView(map[uint32]string{10: "Gi1/0/1"}, map[uint32]uint32{1: 10})
			v.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(4096, macRoot))
			v.Row("1.3.6.1.2.1.17.2.15.1", "1", columns{3: snmptest.Int(5)})
			d := testDevice()
			d.Profile = ProfileCiscoIOS
			// No stpxSpanningTreeType -> unknown, and no multipleTrees claim without proof.
			chunk := readOne(t, d, testAgent(t, map[string]*view{"": v}), interfaces)
			if chunk.GetSnmpInterfaces().GetStpMultipleTrees() {
				t.Errorf("Cisco without mode must not claim stp_multiple_trees")
			}
			if got := stpPortState(chunk.GetSnmpInterfaces(), 1); got != envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN {
				t.Errorf("Cisco without mode: port 1 = %v, want UNKNOWN", got)
			}
			// Rapid-PVST+ mode set, but neither stpxPVSTVlanTable nor rows.Vlans -> unknown, no multipleTrees claim.
			v.Set("1.3.6.1.4.1.9.9.82.1.6.1.0", snmptest.Int(5))
			chunk2 := readOne(t, d, testAgent(t, map[string]*view{"": v}), interfaces)
			if chunk2.GetSnmpInterfaces().GetStpMultipleTrees() {
				t.Errorf("Cisco PVST+ without VLANs must not claim stp_multiple_trees")
			}
			if got := stpPortState(chunk2.GetSnmpInterfaces(), 1); got != envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN {
				t.Errorf("Cisco PVST+ without VLANs: port 1 = %v, want UNKNOWN", got)
			}
		})
	})

	t.Run("Cisco PVST+ contexts, >8 VLAN shortcut, and refused context memory", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			def := basicSwitchView(map[uint32]string{10: "Gi1/0/1", 20: "Gi1/0/2"}, map[uint32]uint32{1: 10, 2: 20})
			def.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(4096, macRoot))
			def.Set("1.3.6.1.2.1.17.2.7.0", snmptest.Int(1))
			def.Row("1.3.6.1.2.1.17.2.15.1", "1", columns{3: snmptest.Int(5)})
			def.Row("1.3.6.1.2.1.17.2.15.1", "2", columns{3: snmptest.Int(5)})
			def.Set("1.3.6.1.4.1.9.9.82.1.6.1.0", snmptest.Int(5))
			def.Row("1.3.6.1.4.1.9.9.82.1.2.2.1", "1", columns{2: snmptest.Int(1)})
			def.Row("1.3.6.1.4.1.9.9.82.1.2.2.1", "20", columns{2: snmptest.Int(1)})

			v20 := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100_000))
			v20.Row(dot1dBasePortTable.entry.String(), "1", columns{2: snmptest.Int(10)})
			v20.Row(dot1dBasePortTable.entry.String(), "2", columns{2: snmptest.Int(20)})
			v20.Row("1.3.6.1.2.1.17.2.15.1", "1", columns{3: snmptest.Int(5)})
			v20.Row("1.3.6.1.2.1.17.2.15.1", "2", columns{3: snmptest.Int(2)})

			d := testDevice()
			d.Profile = ProfileCiscoIOS
			chunk := readOne(t, d, testAgent(t, map[string]*view{"": def, "vlan-20": v20}), interfaces)
			rows := chunk.GetSnmpInterfaces()
			if !rows.GetStpMultipleTrees() {
				t.Fatalf("expected stp_multiple_trees=true")
			}
			if got := stpPortState(rows, 1); got != envelopev1.StpPortState_STP_PORT_STATE_FORWARDING {
				t.Errorf("port 1 = %v, want FORWARDING", got)
			}
			if got := stpPortState(rows, 2); got != envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN {
				t.Errorf("port 2 = %v, want UNKNOWN", got)
			}

			// Refused vlan-20 context is remembered and not asked again 15m later.
			a := testAgent(t, map[string]*view{"": def, "vlan-20": v20})
			a.SetFaults(snmptest.InContext("vlan-20", snmptest.Unauthorized()))
			s := open(t, d, a)
			c1, _ := s.read(t.Context(), interfaces, ciscoIOS{}, place{})
			if got := stpPortState(c1.GetSnmpInterfaces(), 1); got != envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN {
				t.Errorf("refused vlan-20: port 1 = %v, want UNKNOWN", got)
			}
			before := len(a.Requests())
			time.Sleep(15 * time.Minute)
			_, _ = s.read(t.Context(), interfaces, ciscoIOS{}, place{})
			for _, req := range a.Requests()[before:] {
				if req.Context == "vlan-20" {
					t.Errorf("refused vlan-20 context was asked again within an hour")
				}
			}
		})
	})

	t.Run("a Cisco VLAN without spanning tree goes through a blocked port", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			v := basicSwitchView(map[uint32]string{10: "Gi1/0/1", 20: "Gi1/0/2"}, map[uint32]uint32{1: 10, 2: 20})
			v.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(4096, macRoot))
			v.Set("1.3.6.1.2.1.17.2.7.0", snmptest.Int(1))
			v.Row("1.3.6.1.2.1.17.2.15.1", "1", columns{3: snmptest.Int(5)})
			v.Row("1.3.6.1.2.1.17.2.15.1", "2", columns{3: snmptest.Int(2)})
			v.Set("1.3.6.1.4.1.9.9.82.1.6.1.0", snmptest.Int(5))
			v.Row("1.3.6.1.4.1.9.9.82.1.2.2.1", "1", columns{2: snmptest.Int(1)})
			d := testDevice()
			d.Profile = ProfileCiscoIOS
			rows := readOne(t, d, testAgent(t, map[string]*view{"": v}), interfaces).GetSnmpInterfaces()
			if stpPortState(rows, 1) != envelopev1.StpPortState_STP_PORT_STATE_FORWARDING || stpPortState(rows, 2) != envelopev1.StpPortState_STP_PORT_STATE_BLOCKING {
				t.Fatalf("with one VLAN: %v, want forwarding and blocking", rows.GetStpPorts())
			}
			v.Row("1.3.6.1.4.1.9.9.82.1.2.2.1", "20", columns{2: snmptest.Int(2)}) // no spanning-tree vlan 20
			rows = readOne(t, d, testAgent(t, map[string]*view{"": v}), interfaces).GetSnmpInterfaces()
			for port := range uint32(2) {
				if got := stpPortState(rows, port+1); got != envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN {
					t.Errorf("port %d = %v, want UNKNOWN", port+1, got)
				}
			}
		})
	})

	t.Run("a Cisco without IOS is asked for its mode, which takes one request", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			const rapidPVST, mst = 5, 4
			read := func(enterprise uint32, mode int64) (rows *envelopev1.SnmpInterfacesRows, requests int) {
				ifaces, bps := map[uint32]string{}, map[uint32]uint32{}
				for i := uint32(1); i <= 48; i++ {
					ifaces[i], bps[i] = fmt.Sprintf("Ethernet1/%d", i), i
				}
				v := basicSwitchView(ifaces, bps)
				v.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(4096, macRoot))
				v.Set("1.3.6.1.2.1.17.2.7.0", snmptest.Int(1))
				for i := uint32(1); i <= 48; i++ {
					v.Row("1.3.6.1.2.1.17.2.15.1", fmt.Sprint(i), columns{3: snmptest.Int(5)})
				}
				v.Row("1.3.6.1.2.1.17.2.15.1", "2", columns{3: snmptest.Int(2)})
				if mode != 0 {
					v.Set("1.3.6.1.4.1.9.9.82.1.6.1.0", snmptest.Int(mode))
				}
				a := testAgent(t, map[string]*view{"": v})
				s := open(t, testDevice(), a)
				s.limits.enterprise = enterprise
				_, _ = s.read(t.Context(), interfaces, standard{}, place{}) // which also finds out what it doesn't have
				before := len(a.Requests())
				time.Sleep(15 * time.Minute)
				chunk, _ := s.read(t.Context(), interfaces, standard{}, place{})
				return chunk.GetSnmpInterfaces(), countSTPRequests(a.Requests()[before:])
			}
			const forwarding, blocking, unknown = envelopev1.StpPortState_STP_PORT_STATE_FORWARDING, envelopev1.StpPortState_STP_PORT_STATE_BLOCKING, envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN
			plain, usual := read(penExtreme+1, 0)
			if stpPortState(plain, 1) != forwarding || stpPortState(plain, 2) != blocking {
				t.Errorf("another maker's: %v and %v, want forwarding and blocking", stpPortState(plain, 1), stpPortState(plain, 2))
			}
			for name, test := range map[string]struct {
				mode     int64
				one, two envelopev1.StpPortState
			}{
				"with a tree for each VLAN":          {rapidPVST, unknown, unknown},
				"with MST, without its table":        {mst, unknown, unknown},
				"that doesn't say, as small ones do": {0, forwarding, blocking},
			} {
				rows, requests := read(penCisco, test.mode)
				if stpPortState(rows, 1) != test.one || stpPortState(rows, 2) != test.two || rows.GetStpMultipleTrees() {
					t.Errorf("%s: %v and %v, several trees: %v, want %v and %v without that", name, stpPortState(rows, 1), stpPortState(rows, 2), rows.GetStpMultipleTrees(), test.one, test.two)
				}
				if requests != usual+1 {
					t.Errorf("%s: %d requests, want one more than %d", name, requests, usual)
				}
			}
		})
	})

	t.Run("Extreme EXOS domains and VLAN coverage check", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			v := basicSwitchView(map[uint32]string{1001: "1:1", 1002: "1:2", 1003: "1:3"}, map[uint32]uint32{1: 1001, 2: 1002, 3: 1003})
			// VLAN 10 (ifIndex 1000010) on ports 1, 2, 3; VLAN 20 (ifIndex 1000020) on port 3 ONLY.
			v.Row(extremeVlanIfTable.entry.String(), "1000010", columns{2: snmptest.Str("Default"), 10: snmptest.Int(10)})
			v.Row(extremeVlanIfTable.entry.String(), "1000020", columns{2: snmptest.Str("Extra"), 10: snmptest.Int(20)})
			v.Row(dot1qVlanCurrentTable.entry.String(), "0.10", columns{4: snmptest.Bytes(0xe0), 5: snmptest.Bytes(0xe0)}) // bp 1,2,3
			v.Row(dot1qVlanCurrentTable.entry.String(), "0.20", columns{4: snmptest.Bytes(0x20), 5: snmptest.Bytes(0x00)}) // bp 3 only

			// Domain 1 (s0) disabled, domains 2 and 3 enabled.
			v.Row(extremeStpDomainTable.entry.String(), "1", columns{3: snmptest.Int(2), 9: bridgeIDVal(32768, macSwitch), 10: snmptest.Int(0)})
			v.Row(extremeStpDomainTable.entry.String(), "2", columns{3: snmptest.Int(1), 9: bridgeIDVal(4096, macRoot), 10: snmptest.Int(1001), 20: snmptest.Counter(2), 21: snmptest.Ticks(5000)})
			v.Row(extremeStpDomainTable.entry.String(), "3", columns{3: snmptest.Int(1), 9: bridgeIDVal(4096, macRoot), 10: snmptest.Int(1001)})
			v.Set(dot1dBaseBridgeAddress.String(), snmptest.MAC(macSwitch))

			// VLAN 10 is in domains 2 and 3; VLAN 20 is NOT in any enabled domain!
			v.Row(extremeStpVlanPortTable.entry.String(), "1000010.2", columns{2: snmptest.Int(1)})
			v.Row(extremeStpVlanPortTable.entry.String(), "1000010.3", columns{2: snmptest.Int(1)})

			// Port 1001 (VLAN 10 only): forwarding in both domains -> FORWARDING
			// Port 1002 (VLAN 10 only): forwarding in domain 2, blocking in domain 3 -> UNKNOWN
			// Port 1003 (VLAN 10 + ungoverned VLAN 20): blocking in both domains, but VLAN 20 isn't in any domain -> UNKNOWN!
			v.Row(extremeStpPortTable.entry.String(), "2.1001", columns{4: snmptest.Int(5)})
			v.Row(extremeStpPortTable.entry.String(), "3.1001", columns{4: snmptest.Int(5)})
			v.Row(extremeStpPortTable.entry.String(), "2.1002", columns{4: snmptest.Int(5)})
			v.Row(extremeStpPortTable.entry.String(), "3.1002", columns{4: snmptest.Int(2)})
			v.Row(extremeStpPortTable.entry.String(), "2.1003", columns{4: snmptest.Int(2)})
			v.Row(extremeStpPortTable.entry.String(), "3.1003", columns{4: snmptest.Int(2)})

			d := testDevice()
			d.Profile = ProfileExtremeEXOS
			chunk := readOne(t, d, testAgent(t, map[string]*view{"": v}), interfaces)
			rows := chunk.GetSnmpInterfaces()
			if !rows.GetStpMultipleTrees() {
				t.Fatalf("expected stp_multiple_trees=true")
			}
			if rows.GetStpRootIfIndex() != 1001 || rows.StpRootPort != nil {
				t.Errorf("rootIfIndex=%v rootPort=%v, want 1001 and nil", rows.StpRootIfIndex, rows.StpRootPort)
			}
			if got := stpPortStateByIfIndex(rows, 1001); got != envelopev1.StpPortState_STP_PORT_STATE_FORWARDING {
				t.Errorf("ifIndex 1001 = %v, want FORWARDING", got)
			}
			if got := stpPortStateByIfIndex(rows, 1002); got != envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN {
				t.Errorf("ifIndex 1002 = %v, want UNKNOWN", got)
			}
			if got := stpPortStateByIfIndex(rows, 1003); got != envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN {
				t.Errorf("ifIndex 1003 with ungoverned VLAN 20 = %v, want UNKNOWN", got)
			}

			// Now add VLAN 20 to domain 2 -> port 1003 has all VLANs covered and both domains block -> BLOCKING!
			v.Row(extremeStpVlanPortTable.entry.String(), "1000020.2", columns{2: snmptest.Int(1)})
			chunk2 := readOne(t, d, testAgent(t, map[string]*view{"": v}), interfaces)
			if got := stpPortStateByIfIndex(chunk2.GetSnmpInterfaces(), 1003); got != envelopev1.StpPortState_STP_PORT_STATE_BLOCKING {
				t.Errorf("ifIndex 1003 with all VLANs covered = %v, want BLOCKING", got)
			}

			// A VLAN whose port list couldn't be read (Ports == nil) and is not in any enabled
			// domain makes blocking and forwarding ports UNKNOWN.
			v.Row(extremeVlanIfTable.entry.String(), "1000030", columns{2: snmptest.Str("UnreadPorts"), 10: snmptest.Int(30)})
			chunk3 := readOne(t, d, testAgent(t, map[string]*view{"": v}), interfaces)
			if got := stpPortStateByIfIndex(chunk3.GetSnmpInterfaces(), 1003); got != envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN {
				t.Errorf("ifIndex 1003 with unread-port VLAN 30 = %v, want UNKNOWN", got)
			}
			if got := stpPortStateByIfIndex(chunk3.GetSnmpInterfaces(), 1001); got != envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN {
				t.Errorf("ifIndex 1001 with unread-port VLAN 30 = %v, want UNKNOWN", got)
			}
		})
	})

	t.Run("Extreme EXOS that doesn't show its domains says nothing", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			v := basicSwitchView(map[uint32]string{1001: "1:1", 1002: "1:2"}, map[uint32]uint32{1: 1001, 2: 1002})
			// BRIDGE-MIB has the domain s0 only. Whether another one is on, and which VLANs are in s0, isn't known.
			v.Set(dot1dBaseBridgeAddress.String(), snmptest.MAC(macSwitch))
			v.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(32768, macSwitch))
			v.Set("1.3.6.1.2.1.17.2.7.0", snmptest.Int(0))
			v.Row("1.3.6.1.2.1.17.2.15.1", "1", columns{3: snmptest.Int(5)})
			v.Row("1.3.6.1.2.1.17.2.15.1", "2", columns{3: snmptest.Int(2)})
			d := testDevice()
			d.Profile = ProfileExtremeEXOS
			chunk := readOne(t, d, testAgent(t, map[string]*view{"": v}), interfaces)
			rows := chunk.GetSnmpInterfaces()
			if !chunk.GetHeader().GetComplete() || len(rows.GetInterfaces()) != 2 {
				t.Fatalf("complete=%v interfaces=%d, want true and 2", chunk.GetHeader().GetComplete(), len(rows.GetInterfaces()))
			}
			if rows.StpRootMac != nil || len(rows.GetStpPorts()) != 0 || rows.GetStpSkipped() {
				t.Errorf("root=%x ports=%v skipped=%v, want nothing about spanning tree", rows.StpRootMac, rows.GetStpPorts(), rows.GetStpSkipped())
			}
		})
	})

	t.Run("Extreme EXOS skips disabled domains and caps above 4 enabled domains", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ifaces, bps := map[uint32]string{}, map[uint32]uint32{}
			egress := make([]byte, 48)
			for i := range egress {
				egress[i] = 0xff
			}
			for i := uint32(1); i <= 384; i++ {
				ifaces[1000+i], bps[i] = fmt.Sprintf("%d:%d", 1+(i-1)/48, 1+(i-1)%48), 1000+i
			}
			v := basicSwitchView(ifaces, bps)
			v.Row(extremeVlanIfTable.entry.String(), "1000001", columns{2: snmptest.Str("Default"), 10: snmptest.Int(1)})
			v.Row(dot1qVlanCurrentTable.entry.String(), "0.1", columns{4: snmptest.Bytes(egress...), 5: snmptest.Bytes(egress...)})
			v.Set(dot1dBaseBridgeAddress.String(), snmptest.MAC(macSwitch))
			// Domain 2 enabled; domains 1, 3, 4 disabled with 384 rows each in extremeStpPortTable.
			v.Row(extremeStpDomainTable.entry.String(), "1", columns{3: snmptest.Int(2)})
			v.Row(extremeStpDomainTable.entry.String(), "2", columns{3: snmptest.Int(1), 9: bridgeIDVal(4096, macRoot), 10: snmptest.Int(1001)})
			v.Row(extremeStpDomainTable.entry.String(), "3", columns{3: snmptest.Int(2)})
			v.Row(extremeStpDomainTable.entry.String(), "4", columns{3: snmptest.Int(2)})
			v.Row(extremeStpVlanPortTable.entry.String(), "1000001.2", columns{2: snmptest.Int(1)})
			for _, dom := range []uint32{1, 2, 3, 4} {
				for i := uint32(1); i <= 384; i++ {
					v.Row(extremeStpPortTable.entry.String(), fmt.Sprintf("%d.%d", dom, 1000+i), columns{4: snmptest.Int(5)})
				}
			}
			a := testAgent(t, map[string]*view{"": v})
			d := testDevice()
			d.Profile = ProfileExtremeEXOS
			s := open(t, d, a)
			chunk, _ := s.read(t.Context(), interfaces, extremeEXOS{}, place{})
			reqs := countSTPRequests(a.Requests())
			if len(chunk.GetSnmpInterfaces().GetStpPorts()) != 384 {
				t.Fatalf("got %d STP ports, want 384", len(chunk.GetSnmpInterfaces().GetStpPorts()))
			}
			if reqs > 22 {
				t.Errorf("1 enabled + 3 disabled domains took %d STP requests, want <= 22 (disabled domains must not be walked)", reqs)
			}

			// Now enable 5 domains (> maxExtremeSTPDomains = 4): must NOT walk extremeStpPortTable at all!
			for _, dom := range []string{"1", "3", "4", "5"} {
				v.Row(extremeStpDomainTable.entry.String(), dom, columns{3: snmptest.Int(1), 9: bridgeIDVal(4096, macRoot), 10: snmptest.Int(1001)})
			}
			a5 := testAgent(t, map[string]*view{"": v})
			s5 := open(t, d, a5)
			chunk5, _ := s5.read(t.Context(), interfaces, extremeEXOS{}, place{})
			rows5 := chunk5.GetSnmpInterfaces()
			if !rows5.GetStpMultipleTrees() {
				t.Errorf("5 enabled domains: expected stp_multiple_trees=true")
			}
			if got := stpPortStateByIfIndex(rows5, 1001); got != envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN {
				t.Errorf("5 enabled domains: ifIndex 1001 = %v, want UNKNOWN", got)
			}
			for _, req := range a5.Requests() {
				for _, o := range req.OIDs {
					if o.HasPrefix(extremeStpPortTable.entry) {
						t.Errorf("5 enabled domains must not walk extremeStpPortTable, got OID %s", o)
					}
				}
			}
		})
	})
}

// A cut-short STP table never makes the interfaces snapshot incomplete, and never emits half a table.
func TestSTPCutShortTable(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := basicSwitchView(map[uint32]string{10: "Gi1/0/1", 20: "Gi1/0/2", 30: "Gi1/0/3"}, map[uint32]uint32{1: 10, 2: 20, 3: 30})
		v.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(4096, "02:00:5e:00:03:01"))
		v.Set("1.3.6.1.2.1.17.2.7.0", snmptest.Int(1))
		v.Row("1.3.6.1.2.1.17.2.15.1", "1", columns{3: snmptest.Int(5)})
		v.Row("1.3.6.1.2.1.17.2.15.1", "2", columns{3: snmptest.Int(2)})
		v.Row("1.3.6.1.2.1.17.2.15.1", "3", columns{3: snmptest.Int(5)})

		d := testDevice()
		d.MaxRepetitions = 1
		full := readOne(t, d, testAgent(t, map[string]*view{"": v}), interfaces)
		if len(full.GetSnmpInterfaces().GetStpPorts()) != 3 {
			t.Fatalf("un-faulted STP ports = %d, want 3", len(full.GetSnmpInterfaces().GetStpPorts()))
		}

		a := testAgent(t, map[string]*view{"": v})
		a.SetFaults(func(r snmptest.Request, reply *snmptest.Reply) {
			if len(r.OIDs) > 0 && r.OIDs[0].HasPrefix(oid.MustParse("1.3.6.1.2.1.17.2.15.1.3")) {
				if len(r.OIDs[0]) > 11 {
					reply.ErrorStatus, reply.ErrorIndex = 5, 1
				} else if len(reply.Vars) > 1 {
					reply.Vars = reply.Vars[:1]
				}
			}
		})
		chunk := readOne(t, d, a, interfaces)
		if !chunk.GetHeader().GetComplete() {
			t.Fatalf("cut-short STP table broke interfaces snapshot: %v", chunk.GetHeader().GetErrors())
		}
		rows := chunk.GetSnmpInterfaces()
		if len(rows.GetInterfaces()) != 3 {
			t.Fatalf("interfaces = %d, want 3", len(rows.GetInterfaces()))
		}
		if len(rows.GetStpPorts()) != 0 || rows.StpRootMac != nil {
			t.Errorf("cut-short STP table emitted partial data: root=%x ports=%v", rows.StpRootMac, rows.StpPorts)
		}
	})
}

// A stack maps non-matching bridge ports across members (e.g., bridge port 49 -> ifIndex 2001).
func TestSTPStack(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := basicSwitchView(
			map[uint32]string{1001: "Gi1/0/1", 1002: "Gi1/0/2", 2001: "Gi2/0/1", 2002: "Gi2/0/2"},
			map[uint32]uint32{1: 1001, 2: 1002, 49: 2001, 50: 2002},
		)
		v.Set("1.3.6.1.2.1.17.1.1.0", snmptest.MAC("02:00:5e:00:04:02"))
		v.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(4096, "02:00:5e:00:04:01"))
		v.Set("1.3.6.1.2.1.17.2.7.0", snmptest.Int(49))
		v.Row("1.3.6.1.2.1.17.2.15.1", "1", columns{3: snmptest.Int(5)})
		v.Row("1.3.6.1.2.1.17.2.15.1", "2", columns{3: snmptest.Int(5)})
		v.Row("1.3.6.1.2.1.17.2.15.1", "49", columns{3: snmptest.Int(5)})
		v.Row("1.3.6.1.2.1.17.2.15.1", "50", columns{3: snmptest.Int(2)})

		chunk := readOne(t, testDevice(), testAgent(t, map[string]*view{"": v}), interfaces)
		if !chunk.GetHeader().GetComplete() {
			t.Fatalf("incomplete: %v", chunk.GetHeader().GetErrors())
		}
		rows := chunk.GetSnmpInterfaces()
		if rows.GetStpRootPort() != 49 {
			t.Errorf("root port = %d, want 49", rows.GetStpRootPort())
		}
		if got := stpPortState(rows, 49); got != envelopev1.StpPortState_STP_PORT_STATE_FORWARDING {
			t.Errorf("bridge port 49 = %v, want FORWARDING", got)
		}
		if got := stpPortState(rows, 50); got != envelopev1.StpPortState_STP_PORT_STATE_BLOCKING {
			t.Errorf("bridge port 50 = %v, want BLOCKING", got)
		}
		if !slices.ContainsFunc(rows.GetBridgePorts(), func(b *envelopev1.BridgePortRow) bool { return b.BridgePort == 49 && b.IfIndex == 2001 }) {
			t.Errorf("bridge_ports missing 49->2001: %v", rows.GetBridgePorts())
		}
	})
}

// A switch whose MAC table takes longer than 15 seconds is only asked for spanning tree once an hour.
func TestSTPSlowFDBThrottle(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := basicSwitchView(map[uint32]string{10: "Gi1/0/1"}, map[uint32]uint32{1: 10})
		v.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(4096, "02:00:5e:00:05:01"))
		v.Set("1.3.6.1.2.1.17.2.7.0", snmptest.Int(1))
		v.Row("1.3.6.1.2.1.17.2.15.1", "1", columns{3: snmptest.Int(5)})
		for i := range 20 {
			v.Row(dot1dTpFdbTable.entry.String(), fmt.Sprintf("2.0.94.0.5.%d", i+1), columns{2: snmptest.Int(1), 3: snmptest.Int(3)})
		}
		a := testAgent(t, map[string]*view{"": v})
		d := testDevice()
		d.MaxRepetitions = 1
		s := open(t, d, a)
		// Slow FDB read (> 15s) sets limits.fdbSlow.
		a.SetFaults(snmptest.Slow(500 * time.Millisecond))
		if err := s.collect(t.Context(), fdb, standard{}, func(*envelopev1.SnapshotChunk) {}); err != nil {
			t.Fatal(err)
		}
		if !s.limits.fdbSlow {
			t.Fatalf("expected fdbSlow=true after >15s FDB read")
		}
		a.SetFaults()
		// First interfaces read asks for STP.
		c1, _ := s.read(t.Context(), interfaces, standard{}, place{})
		if len(c1.GetSnmpInterfaces().GetStpPorts()) != 1 || c1.GetSnmpInterfaces().GetStpSkipped() {
			t.Fatalf("first read got %d STP ports (skipped=%v), want 1 and false", len(c1.GetSnmpInterfaces().GetStpPorts()), c1.GetSnmpInterfaces().GetStpSkipped())
		}
		// 15 minutes later: skipped (0 STP requests) and marked stp_skipped=true.
		before := len(a.Requests())
		time.Sleep(15 * time.Minute)
		c2, _ := s.read(t.Context(), interfaces, standard{}, place{})
		if got := countSTPRequests(a.Requests()[before:]); got != 0 {
			t.Errorf("15m after slow FDB, STP sent %d requests, want 0", got)
		}
		if len(c2.GetSnmpInterfaces().GetStpPorts()) != 0 || !c2.GetSnmpInterfaces().GetStpSkipped() {
			t.Errorf("expected no STP ports and stp_skipped=true when throttled, got ports=%d skipped=%v", len(c2.GetSnmpInterfaces().GetStpPorts()), c2.GetSnmpInterfaces().GetStpSkipped())
		}
		// 1 hour later: asked again.
		time.Sleep(50 * time.Minute)
		c3, _ := s.read(t.Context(), interfaces, standard{}, place{})
		if len(c3.GetSnmpInterfaces().GetStpPorts()) != 1 || c3.GetSnmpInterfaces().GetStpSkipped() {
			t.Errorf("after 1h, got %d STP ports (skipped=%v), want 1 and false", len(c3.GetSnmpInterfaces().GetStpPorts()), c3.GetSnmpInterfaces().GetStpSkipped())
		}
	})
}

// If reading the interfaces is hard for a switch, it's asked for spanning tree once. For an hour, what it said stands. After
// that nothing is said about it, until a reading isn't hard any more.
func TestSTPOfASwitchThatHasAHardTime(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		names := map[uint32]string{}
		for i := range uint32(12) {
			names[10+i] = fmt.Sprintf("Gi1/0/%d", 1+i)
		}
		v := basicSwitchView(names, map[uint32]uint32{1: 10})
		v.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(4096, "02:00:5e:00:05:01"))
		v.Set("1.3.6.1.2.1.17.2.7.0", snmptest.Int(1))
		v.Row("1.3.6.1.2.1.17.2.15.1", "1", columns{3: snmptest.Int(5)})
		a := testAgent(t, map[string]*view{"": v})
		slow := func(req snmptest.Request, r *snmptest.Reply) {
			if req.OIDs[0].HasPrefix(ifTable.entry) {
				r.Delay += time.Second
			}
		}
		a.SetFaults(snmptest.AtMost(1), slow)
		s := open(t, testDevice(), a)
		for i, want := range []struct {
			ports         int
			asks, skipped bool
		}{
			{1, true, false}, {0, false, true}, {0, false, true}, {0, false, true}, // for an hour
			{0, false, false}, {0, false, false}, // it isn't left out this time, it's left alone
			{1, true, false}, // the first one that isn't hard
		} {
			if i == 6 {
				a.SetFaults()
			}
			before := len(a.Requests())
			chunk, _ := s.read(t.Context(), interfaces, standard{}, place{})
			if hard := i < 6; s.limits.strained != hard {
				t.Fatalf("reading %d: hard is %v, want %v", i, s.limits.strained, hard)
			}
			rows := chunk.GetSnmpInterfaces()
			if asked := countSTPRequests(a.Requests()[before:]) > 0; !chunk.GetHeader().GetComplete() || len(rows.GetStpPorts()) != want.ports || asked != want.asks || rows.GetStpSkipped() != want.skipped {
				t.Errorf("reading %d: complete=%v ports=%d asked=%v skipped=%v, want true, %d, %v and %v", i, chunk.GetHeader().GetComplete(), len(rows.GetStpPorts()), asked, rows.GetStpSkipped(), want.ports, want.asks, want.skipped)
			}
			time.Sleep(16 * time.Minute)
		}
	})
}

// After a restart, what a slow switch said before doesn't stand any more: its ports have started anew.
func TestSTPAfterARestart(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := basicSwitchView(map[uint32]string{10: "Gi1/0/1"}, map[uint32]uint32{1: 10})
		v.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(4096, "02:00:5e:00:05:01"))
		v.Row("1.3.6.1.2.1.17.2.15.1", "1", columns{3: snmptest.Int(5)})
		s := open(t, testDevice(), testAgent(t, map[string]*view{"": v}))
		read := func() *envelopev1.SnmpInterfacesRows {
			s.limits.fdbSlow = true
			chunk, _ := s.read(t.Context(), interfaces, standard{}, place{})
			return chunk.GetSnmpInterfaces()
		}
		if rows := read(); len(rows.GetStpPorts()) != 1 {
			t.Fatalf("the first reading has %v", rows.GetStpPorts())
		}
		time.Sleep(15 * time.Minute)
		if rows := read(); !rows.GetStpSkipped() {
			t.Fatal("a slow switch was asked again after 15 minutes")
		}
		s.limits.uptime, s.limits.uptimeAt = 200_000, time.Now()
		if r := s.reading(t.Context(), place{}); r.stillUp(r.scalars(system, sysUpTime)[0]) {
			t.Fatal("it doesn't notice the restart")
		}
		if rows := read(); len(rows.GetStpPorts()) != 1 || rows.GetStpSkipped() {
			t.Errorf("after a restart: ports %v, left out: %v, want it asked", rows.GetStpPorts(), rows.GetStpSkipped())
		}
	})
}

// How many requests it takes, with 25 rows in each.
func TestSTPRequestCounts(t *testing.T) {
	t.Parallel()

	t.Run("no STP (standard)", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			v := basicSwitchView(map[uint32]string{1: "Gi1/0/1"}, map[uint32]uint32{1: 1})
			a := testAgent(t, map[string]*view{"": v})
			s := open(t, testDevice(), a)
			_, _ = s.read(t.Context(), interfaces, standard{}, place{})
			first := countSTPRequests(a.Requests())
			before := len(a.Requests())
			time.Sleep(15 * time.Minute)
			_, _ = s.read(t.Context(), interfaces, standard{}, place{})
			next := countSTPRequests(a.Requests()[before:])
			t.Logf("standard no-STP: first=%d next15m=%d", first, next)
			if first > 3 || next != 0 {
				t.Errorf("standard no-STP: first=%d next=%d, want <=3 and 0", first, next)
			}
		})
	})

	t.Run("EXOS no STP tables", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			v := basicSwitchView(map[uint32]string{1001: "1:1"}, map[uint32]uint32{1: 1001})
			a := testAgent(t, map[string]*view{"": v})
			d := testDevice()
			d.Profile = ProfileExtremeEXOS
			s := open(t, d, a)
			_, _ = s.read(t.Context(), interfaces, extremeEXOS{}, place{})
			first := countSTPRequests(a.Requests())
			before := len(a.Requests())
			for range 3 {
				time.Sleep(15 * time.Minute)
				_, _ = s.read(t.Context(), interfaces, extremeEXOS{}, place{})
			}
			next3 := countSTPRequests(a.Requests()[before:])
			t.Logf("EXOS no-STP-tables: first=%d next3=%d", first, next3)
			if first > 1 || next3 != 0 {
				t.Errorf("EXOS no-STP-tables: first=%d next3=%d, want <=1 and 0", first, next3)
			}
		})
	})

	t.Run("EXOS STP off", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			v := basicSwitchView(map[uint32]string{1001: "1:1"}, map[uint32]uint32{1: 1001})
			v.Row(extremeStpDomainTable.entry.String(), "1", columns{3: snmptest.Int(2)}) // disabled
			a := testAgent(t, map[string]*view{"": v})
			d := testDevice()
			d.Profile = ProfileExtremeEXOS
			s := open(t, d, a)
			_, _ = s.read(t.Context(), interfaces, extremeEXOS{}, place{})
			first := countSTPRequests(a.Requests())
			before := len(a.Requests())
			for range 3 {
				time.Sleep(15 * time.Minute)
				_, _ = s.read(t.Context(), interfaces, extremeEXOS{}, place{})
			}
			next3 := countSTPRequests(a.Requests()[before:])
			t.Logf("EXOS STP-off: first=%d next3=%d", first, next3)
			if first > 3 || next3 != 0 {
				t.Errorf("EXOS STP-off: first=%d next3=%d, want <=3 and 0", first, next3)
			}
		})
	})

	t.Run("48 ports single tree", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ifaces, bps := map[uint32]string{}, map[uint32]uint32{}
			for i := uint32(1); i <= 48; i++ {
				ifaces[i], bps[i] = fmt.Sprintf("Gi1/0/%d", i), i
			}
			v := basicSwitchView(ifaces, bps)
			v.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(4096, "02:00:5e:00:06:01"))
			v.Set("1.3.6.1.2.1.17.2.7.0", snmptest.Int(1))
			for i := uint32(1); i <= 48; i++ {
				v.Row("1.3.6.1.2.1.17.2.15.1", fmt.Sprint(i), columns{3: snmptest.Int(5)})
			}
			a := testAgent(t, map[string]*view{"": v})
			s := open(t, testDevice(), a)
			_, _ = s.read(t.Context(), interfaces, standard{}, place{})
			first := countSTPRequests(a.Requests())
			before := len(a.Requests())
			time.Sleep(15 * time.Minute)
			_, _ = s.read(t.Context(), interfaces, standard{}, place{})
			steady := countSTPRequests(a.Requests()[before:])
			t.Logf("48-port single tree: first=%d steady=%d", first, steady)
			if first > 6 || steady > 5 {
				t.Errorf("48-port single tree: first=%d steady=%d", first, steady)
			}
		})
	})

	t.Run("Extreme 8x48 stack 1 domain", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ifaces, bps := map[uint32]string{}, map[uint32]uint32{}
			egress := make([]byte, 48)
			for i := range egress {
				egress[i] = 0xff
			}
			for i := uint32(1); i <= 384; i++ {
				ifaces[1000+i], bps[i] = fmt.Sprintf("%d:%d", 1+(i-1)/48, 1+(i-1)%48), 1000+i
			}
			v := basicSwitchView(ifaces, bps)
			v.Row(extremeVlanIfTable.entry.String(), "1000001", columns{2: snmptest.Str("Default"), 10: snmptest.Int(1)})
			v.Row(dot1qVlanCurrentTable.entry.String(), "0.1", columns{4: snmptest.Bytes(egress...), 5: snmptest.Bytes(egress...)})
			v.Set(dot1dBaseBridgeAddress.String(), snmptest.MAC("02:00:5e:00:07:02"))
			v.Row(extremeStpDomainTable.entry.String(), "1", columns{3: snmptest.Int(1), 9: bridgeIDVal(4096, "02:00:5e:00:07:01"), 10: snmptest.Int(1001)})
			v.Row(extremeStpVlanPortTable.entry.String(), "1000001.1", columns{2: snmptest.Int(1)})
			for i := uint32(1); i <= 384; i++ {
				v.Row(extremeStpPortTable.entry.String(), fmt.Sprintf("1.%d", 1000+i), columns{4: snmptest.Int(5)})
			}
			a := testAgent(t, map[string]*view{"": v})
			d := testDevice()
			d.Profile = ProfileExtremeEXOS
			s := open(t, d, a)
			chunk, _ := s.read(t.Context(), interfaces, extremeEXOS{}, place{})
			reqs := countSTPRequests(a.Requests())
			t.Logf("Extreme 8x48 stack (1 domain): stp_requests=%d stp_ports=%d", reqs, len(chunk.GetSnmpInterfaces().GetStpPorts()))
			if len(chunk.GetSnmpInterfaces().GetStpPorts()) != 384 {
				t.Fatalf("got %d STP ports, want 384", len(chunk.GetSnmpInterfaces().GetStpPorts()))
			}
			if reqs > 22 {
				t.Errorf("Extreme 8x48 stack 1 domain took %d STP requests, want <= 22", reqs)
			}
		})
	})

	t.Run("Extreme 8x48 stack 2 domains", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ifaces, bps := map[uint32]string{}, map[uint32]uint32{}
			egress := make([]byte, 48)
			for i := range egress {
				egress[i] = 0xff
			}
			for i := uint32(1); i <= 384; i++ {
				ifaces[1000+i], bps[i] = fmt.Sprintf("%d:%d", 1+(i-1)/48, 1+(i-1)%48), 1000+i
			}
			v := basicSwitchView(ifaces, bps)
			v.Row(extremeVlanIfTable.entry.String(), "1000001", columns{2: snmptest.Str("Default"), 10: snmptest.Int(1)})
			v.Row(dot1qVlanCurrentTable.entry.String(), "0.1", columns{4: snmptest.Bytes(egress...), 5: snmptest.Bytes(egress...)})
			v.Set(dot1dBaseBridgeAddress.String(), snmptest.MAC("02:00:5e:00:07:02"))
			v.Row(extremeStpDomainTable.entry.String(), "1", columns{3: snmptest.Int(1), 9: bridgeIDVal(4096, "02:00:5e:00:07:01"), 10: snmptest.Int(1001)})
			v.Row(extremeStpDomainTable.entry.String(), "2", columns{3: snmptest.Int(1), 9: bridgeIDVal(4096, "02:00:5e:00:07:01"), 10: snmptest.Int(1001)})
			v.Row(extremeStpVlanPortTable.entry.String(), "1000001.1", columns{2: snmptest.Int(1)})
			v.Row(extremeStpVlanPortTable.entry.String(), "1000001.2", columns{2: snmptest.Int(1)})
			for i := uint32(1); i <= 384; i++ {
				v.Row(extremeStpPortTable.entry.String(), fmt.Sprintf("1.%d", 1000+i), columns{4: snmptest.Int(5)})
				v.Row(extremeStpPortTable.entry.String(), fmt.Sprintf("2.%d", 1000+i), columns{4: snmptest.Int(5)})
			}
			a := testAgent(t, map[string]*view{"": v})
			d := testDevice()
			d.Profile = ProfileExtremeEXOS
			s := open(t, d, a)
			chunk, _ := s.read(t.Context(), interfaces, extremeEXOS{}, place{})
			reqs := countSTPRequests(a.Requests())
			t.Logf("Extreme 8x48 stack (2 domains): stp_requests=%d stp_ports=%d", reqs, len(chunk.GetSnmpInterfaces().GetStpPorts()))
			if len(chunk.GetSnmpInterfaces().GetStpPorts()) != 384 {
				t.Fatalf("got %d STP ports, want 384", len(chunk.GetSnmpInterfaces().GetStpPorts()))
			}
			if reqs > 40 {
				t.Errorf("Extreme 8x48 stack 2 domains took %d STP requests, want <= 40 (~35)", reqs)
			}
		})
	})

	t.Run("Cisco 200 VLANs 48 ports skips stpxPVSTVlanTable", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ifaces, bps := map[uint32]string{}, map[uint32]uint32{}
			for i := uint32(1); i <= 48; i++ {
				ifaces[i], bps[i] = fmt.Sprintf("Gi1/0/%d", i), i
			}
			v := basicSwitchView(ifaces, bps)
			for vlan := uint32(1); vlan <= 200; vlan++ {
				v.Row(vtpVlanTable.entry.String(), fmt.Sprintf("1.%d", vlan), columns{2: snmptest.Int(1), 3: snmptest.Int(1), 4: snmptest.Str(fmt.Sprintf("v%d", vlan))})
				v.Row(stpxPVSTVlanTable.entry.String(), fmt.Sprint(vlan), columns{2: snmptest.Int(1)})
			}
			v.Set("1.3.6.1.2.1.17.2.5.0", bridgeIDVal(4096, "02:00:5e:00:08:01"))
			v.Set("1.3.6.1.2.1.17.2.7.0", snmptest.Int(1))
			v.Set("1.3.6.1.4.1.9.9.82.1.6.1.0", snmptest.Int(5))
			for i := uint32(1); i <= 48; i++ {
				v.Row("1.3.6.1.2.1.17.2.15.1", fmt.Sprint(i), columns{3: snmptest.Int(5)})
			}
			a := testAgent(t, map[string]*view{"": v})
			d := testDevice()
			d.Profile = ProfileCiscoIOS
			s := open(t, d, a)
			chunk, _ := s.read(t.Context(), interfaces, ciscoIOS{}, place{})
			reqs := countSTPRequests(a.Requests())
			t.Logf("Cisco 200 VLANs 48 ports: stp_requests=%d", reqs)
			for _, req := range a.Requests() {
				for _, o := range req.OIDs {
					if o.HasPrefix(stpxPVSTVlanTable.entry) {
						t.Errorf("stpxPVSTVlanTable should be skipped when rows.Vlans already has >8 VLANs")
					}
				}
			}
			if got := stpPortState(chunk.GetSnmpInterfaces(), 1); got != envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN {
				t.Errorf("port 1 = %v, want UNKNOWN", got)
			}
			if reqs > 6 {
				t.Errorf("Cisco 200 VLANs took %d STP requests, want <= 6", reqs)
			}
		})
	})
}
