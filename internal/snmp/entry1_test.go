package snmp

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

func entry1Row(v *view, t table, index string, c columns) { v.Row(t.entry.String(), index, c) }

const entry1Ethernet = 6

func readWithSystem(t *testing.T, v *view, m envelopev1.Method) (*envelopev1.SnapshotChunk, *limits) {
	t.Helper()
	agent := testAgent(t, map[string]*view{"": v})
	dev := testDevice()
	l := newLimits(0)
	s, err := openSession(t.Context(), &dev, l, noGuard, nil, 0, dialAgent(agent))
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	s.read(t.Context(), envelopev1.Method_METHOD_SNMP_SYSTEM, standard{}, place{})
	chunk, _ := s.read(t.Context(), m, standard{}, place{})
	return chunk, l
}

func TestEntry1JunosASCIIPortList(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// Juniper (enterprise 2636): ASCII decimal port lists must be rejected, not parsed as bitmasks.
		junos := snmptest.NewView().
			Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.2636.1.1.1.2.63")).
			Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(junos, ifTable, "1", columns{2: snmptest.Str("ge-0/0/0"), 3: snmptest.Int(entry1Ethernet)})
		entry1Row(junos, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
		entry1Row(junos, dot1qVlanStaticTable, "10", columns{1: snmptest.Str("corp"), 2: snmptest.Str("0,4097,4099"), 4: snmptest.Str("3")})
		entry1Row(junos, dot1qVlanStaticTable, "20", columns{1: snmptest.Str("bin"), 2: snmptest.Bytes(0x80, 0x00), 4: snmptest.Bytes(0x80, 0x00)})

		chunk, _ := readWithSystem(t, junos, envelopev1.Method_METHOD_SNMP_INTERFACES)
		vlans := chunk.GetSnmpInterfaces().GetVlans()
		if len(vlans) != 2 {
			t.Fatalf("got %d VLANs, want 2: %v", len(vlans), vlans)
		}
		if vlans[0].VlanId != 10 || vlans[0].Ports != nil {
			t.Errorf("VLAN 10 ASCII list was parsed as ports: %v", vlans[0])
		}
		if vlans[1].VlanId != 20 || vlans[1].Ports == nil || !slices.Equal(vlans[1].Ports.EgressBridgePorts, []uint32{1}) {
			t.Errorf("VLAN 20 binary bitmask on Juniper failed: %v", vlans[1])
		}

		// Non-Juniper with the exact same bytes ("1,2" = 0x31 0x2c 0x32) must still decode as a binary PortList.
		other := snmptest.NewView().
			Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.41112.1.1")).
			Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(other, ifTable, "1", columns{2: snmptest.Str("p1"), 3: snmptest.Int(entry1Ethernet)})
		entry1Row(other, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
		entry1Row(other, dot1qVlanStaticTable, "10", columns{1: snmptest.Str("corp"), 2: snmptest.Str("1,2"), 4: snmptest.Str("1,2")})

		chunk, _ = readWithSystem(t, other, envelopev1.Method_METHOD_SNMP_INTERFACES)
		vlans = chunk.GetSnmpInterfaces().GetVlans()
		if len(vlans) != 1 || vlans[0].Ports == nil || len(vlans[0].Ports.EgressBridgePorts) == 0 {
			t.Errorf("non-Juniper binary PortList matching ASCII digits/comma was wrongly rejected: %v", vlans)
		}
	})
}

func TestEntry1FortiSwitchSequentialFDB(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// Sequential dot1dTpFdbTable: 1-element index, MAC in col 1, port in col 2 (including 32769 trunk), status in col 3.
		mac1 := []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
		mac2 := []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x02}
		v := snmptest.NewView().
			Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.12356.106.1.1")).
			Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(v, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
		entry1Row(v, dot1dTpFdbTable, "1", columns{1: snmptest.Bytes(mac1...), 2: snmptest.Int(1), 3: snmptest.Int(3)})
		entry1Row(v, dot1dTpFdbTable, "2", columns{1: snmptest.Bytes(mac2...), 2: snmptest.Int(32769), 3: snmptest.Int(3)})

		chunk, _ := readWithSystem(t, v, envelopev1.Method_METHOD_SNMP_FDB)
		entries := chunk.GetSnmpFdb().GetEntries()
		if len(entries) != 2 {
			t.Fatalf("got %d entries, want 2: %v", len(entries), entries)
		}
		if !bytes.Equal(entries[0].Mac, mac1) || entries[0].GetBridgePort() != 1 || entries[0].GetStatus() != envelopev1.FdbStatus_FDB_STATUS_LEARNED {
			t.Errorf("entry 0: %v", entries[0])
		}
		if !bytes.Equal(entries[1].Mac, mac2) || entries[1].GetBridgePort() != 32769 {
			t.Errorf("entry 1 (trunk 32769 stays untouched): %v", entries[1])
		}

		// Mixed table: MAC-indexed rows + stray 1-element row must never mix, and col 1 must not be walked.
		mixed := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(mixed, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
		entry1Row(mixed, dot1dTpFdbTable, "0.0.94.0.83.1", columns{2: snmptest.Int(1), 3: snmptest.Int(3)})
		entry1Row(mixed, dot1dTpFdbTable, "99", columns{1: snmptest.Bytes(mac2...), 2: snmptest.Int(1), 3: snmptest.Int(3)})
		chunk, _ = readWithSystem(t, mixed, envelopev1.Method_METHOD_SNMP_FDB)
		if got := chunk.GetSnmpFdb().GetEntries(); len(got) != 1 || !bytes.Equal(got[0].Mac, mac1) {
			t.Errorf("mixed FDB should keep only MAC-indexed row: %v", got)
		}
	})
}

func TestEntry1PVID4095(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(v, ifTable, "1", columns{2: snmptest.Str("p1"), 3: snmptest.Int(entry1Ethernet)})
		entry1Row(v, ifTable, "2", columns{2: snmptest.Str("p2"), 3: snmptest.Int(entry1Ethernet)})
		entry1Row(v, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
		entry1Row(v, dot1dBasePortTable, "2", columns{2: snmptest.Int(2)})
		entry1Row(v, dot1qPortVlanTable, "1", columns{1: snmptest.Int(10)})
		entry1Row(v, dot1qPortVlanTable, "2", columns{1: snmptest.Int(4095)})
		entry1Row(v, dot1qVlanStaticTable, "10", columns{1: snmptest.Str("v10"), 2: snmptest.Bytes(0xc0), 4: snmptest.Bytes(0x80)})

		chunk, _ := readWithSystem(t, v, envelopev1.Method_METHOD_SNMP_INTERFACES)
		for _, e := range chunk.GetHeader().GetErrors() {
			if e.Code == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER {
				t.Errorf("PVID 4095 produced BAD_ANSWER: %v", e)
			}
		}
		bp := chunk.GetSnmpInterfaces().GetBridgePorts()
		if len(bp) != 2 || bp[0].GetPvid() != 10 || bp[1].Pvid != nil {
			t.Errorf("bridge ports: %v", bp)
		}
	})
}

func TestEntry1SpacedMACs(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		want1 := []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
		want2 := []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x02}

		v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(v, lldpRemTable, "0.1.1", columns{
			4: snmptest.Int(4), 5: snmptest.Str("00 00 5e 00 53 01"),
			6: snmptest.Int(3), 7: snmptest.Str("00 00 5e 00 53 02 "),
			9: snmptest.Str("peer-1"),
		})
		// Invalid spaced MAC must still be rejected.
		entry1Row(v, lldpRemTable, "0.2.1", columns{
			4: snmptest.Int(4), 5: snmptest.Str("00  00 5e 00 53 01"),
			6: snmptest.Int(5), 7: snmptest.Str("eth1"),
		})
		chunk, _ := readWithSystem(t, v, envelopev1.Method_METHOD_SNMP_LLDP)
		ns := chunk.GetSnmpLldp().GetNeighbors()
		if len(ns) != 1 || !bytes.Equal(ns[0].GetSystem().GetChassisId().GetValue(), want1) || !bytes.Equal(ns[0].GetSystem().GetPortId().GetValue(), want2) {
			t.Fatalf("LLDP spaced MACs: got %v", ns)
		}

		// Spaced MAC in ifTable col 6 and ARP cache.
		v2 := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(v2, ifTable, "1", columns{2: snmptest.Str("p1"), 3: snmptest.Int(entry1Ethernet), 6: snmptest.Str("00 00 5e 00 53 01")})
		entry1Row(v2, ipNetToMediaTable, "1.192.0.2.5", columns{2: snmptest.Str("00 00 5e 00 53 02"), 4: snmptest.Int(3)})
		ifChunk, _ := readWithSystem(t, v2, envelopev1.Method_METHOD_SNMP_INTERFACES)
		if got := ifChunk.GetSnmpInterfaces().GetInterfaces(); len(got) != 1 || !bytes.Equal(got[0].Mac, want1) {
			t.Errorf("ifPhysAddress spaced MAC: %v", got)
		}
		nChunk, _ := readWithSystem(t, v2, envelopev1.Method_METHOD_SNMP_NEIGHBORS)
		if got := nChunk.GetSnmpNeighbors().GetEntries(); len(got) != 1 || !bytes.Equal(got[0].Mac, want2) {
			t.Errorf("ARP spaced MAC: %v", got)
		}
	})
}

func TestEntry1FortiGateIPv6(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// FortiGate (enterprise 12356): 2.<8×uint16>.<ifIndex>
		// 2001:db8::1 = 8193.3512.0.0.0.0.0.1
		// fe80::1     = 65152.0.0.0.0.0.0.1
		fg := snmptest.NewView().
			Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.12356.101.1.15001")).
			Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(fg, ipAddressTable, "2.8193.3512.0.0.0.0.0.1.107", columns{3: snmptest.Int(107), 4: snmptest.Int(1)})
		entry1Row(fg, ipAddressTable, "2.65152.0.0.0.0.0.0.1.85", columns{3: snmptest.Int(85), 4: snmptest.Int(1)})
		// Truncated 8-byte IPv6 OID (all sub-IDs <= 0xff) must be rejected even on Fortinet.
		entry1Row(fg, ipAddressTable, "2.254.128.0.0.0.0.0.1", columns{3: snmptest.Int(85), 4: snmptest.Int(1)})

		chunk, _ := readWithSystem(t, fg, envelopev1.Method_METHOD_SNMP_ADDRESSES)
		addrs := chunk.GetSnmpAddresses().GetAddresses()
		if len(addrs) != 2 {
			t.Fatalf("FortiGate IPv6: got %d addresses, want 2: %v", len(addrs), addrs)
		}
		got0, _ := netip.AddrFromSlice(addrs[0].Ip)
		got1, _ := netip.AddrFromSlice(addrs[1].Ip)
		if got0 != netip.MustParseAddr("2001:db8::1") || addrs[0].IfIndex != 107 {
			t.Errorf("addr 0: %s on %d", got0, addrs[0].IfIndex)
		}
		if got1 != netip.MustParseAddr("fe80::1") || addrs[1].IfIndex != 85 {
			t.Errorf("addr 1: %s on %d", got1, addrs[1].IfIndex)
		}

		// Non-Fortinet with the exact same 8×uint16 OID must NOT decode it.
		other := snmptest.NewView().
			Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.9.1.1")).
			Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(other, ipAddressTable, "2.8193.3512.0.0.0.0.0.1.107", columns{3: snmptest.Int(107), 4: snmptest.Int(1)})
		chunk, _ = readWithSystem(t, other, envelopev1.Method_METHOD_SNMP_ADDRESSES)
		if len(chunk.GetSnmpAddresses().GetAddresses()) != 0 {
			t.Errorf("non-Fortinet decoded 8×uint16 IPv6: %v", chunk.GetSnmpAddresses().GetAddresses())
		}
	})
}

func TestEntry1IEEEQBridgeVLANsAndAbsenceCache(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// Switch with IEEE8021-Q-BRIDGE-MIB only (no legacy dot1q VLAN tables).
		v := snmptest.NewView().
			Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.47196.4.1.1.1")).
			Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(v, ifTable, "1", columns{2: snmptest.Str("1/1/1"), 3: snmptest.Int(entry1Ethernet)})
		entry1Row(v, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
		// Current: col 4 = FdbId, col 5 = Egress, col 6 = Untagged (index: timeMark.compId.vlanId)
		entry1Row(v, ieee8021QBridgeVlanCurrentTable, "0.1.10", columns{4: snmptest.Int(100), 5: snmptest.Bytes(0x80), 6: snmptest.Bytes(0x80)})
		// Static: col 3 = Name, col 4 = Egress, col 6 = Untagged (index: compId.vlanId)
		entry1Row(v, ieee8021QBridgeVlanStaticTable, "1.10", columns{3: snmptest.Str("users"), 4: snmptest.Bytes(0x80), 6: snmptest.Bytes(0x80)})
		entry1Row(v, ieee8021QBridgeVlanStaticTable, "1.20", columns{3: snmptest.Str("voice"), 4: snmptest.Bytes(0x80), 6: snmptest.Bytes(0x00)})
		entry1Row(v, dot1qTpFdbTable, "100.0.0.94.0.83.1", columns{2: snmptest.Int(1), 3: snmptest.Int(3)})

		ifChunk, _ := readWithSystem(t, v, envelopev1.Method_METHOD_SNMP_INTERFACES)
		vlans := ifChunk.GetSnmpInterfaces().GetVlans()
		if len(vlans) != 2 || vlans[0].VlanId != 10 || vlans[0].GetName() != "users" || vlans[0].Ports == nil || !slices.Equal(vlans[0].Ports.UntaggedBridgePorts, []uint32{1}) {
			t.Fatalf("IEEE VLANs: %v", vlans)
		}
		fdbChunk, _ := readWithSystem(t, v, envelopev1.Method_METHOD_SNMP_FDB)
		if fv := fdbChunk.GetSnmpFdb().GetVlans(); len(fv) != 1 || fv[0].FdbId != 100 || fv[0].VlanId != 10 {
			t.Fatalf("IEEE FDB VLAN map (col 4): %v", fv)
		}

		// Multi-component IEEE table must not merge across components.
		multi := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(multi, ifTable, "1", columns{2: snmptest.Str("p1"), 3: snmptest.Int(entry1Ethernet)})
		entry1Row(multi, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
		entry1Row(multi, ieee8021QBridgeVlanStaticTable, "1.10", columns{3: snmptest.Str("a"), 4: snmptest.Bytes(0x80), 6: snmptest.Bytes(0x80)})
		entry1Row(multi, ieee8021QBridgeVlanStaticTable, "2.10", columns{3: snmptest.Str("b"), 4: snmptest.Bytes(0x80), 6: snmptest.Bytes(0x80)})
		mChunk, _ := readWithSystem(t, multi, envelopev1.Method_METHOD_SNMP_INTERFACES)
		if len(mChunk.GetSnmpInterfaces().GetVlans()) != 0 {
			t.Errorf("multi-component IEEE VLANs should be rejected: %v", mChunk.GetSnmpInterfaces().GetVlans())
		}

		// Absence cache: switch without any VLAN tables caches IEEE absence so subsequent polls don't re-probe it.
		bare := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(bare, ifTable, "1", columns{2: snmptest.Str("p1"), 3: snmptest.Int(entry1Ethernet)})
		entry1Row(bare, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
		entry1Row(bare, dot1qTpFdbTable, "10.0.0.94.0.83.1", columns{2: snmptest.Int(1), 3: snmptest.Int(3)})
		agent := testAgent(t, map[string]*view{"": bare})
		dev := testDevice()
		l := newLimits(0)
		s, err := openSession(t.Context(), &dev, l, noGuard, nil, 0, dialAgent(agent))
		if err != nil {
			t.Fatal(err)
		}
		defer s.close()
		s.read(t.Context(), envelopev1.Method_METHOD_SNMP_INTERFACES, standard{}, place{})
		s.read(t.Context(), envelopev1.Method_METHOD_SNMP_FDB, standard{}, place{})
		if !l.noIEEEVLANs() || !l.noIEEEFDBVLANs() {
			t.Fatalf("expected IEEE absence to be cached: vlans=%t fdb=%t", l.noIEEEVLANs(), l.noIEEEFDBVLANs())
		}
		// Second poll should make fewer requests because IEEE tables are skipped.
		before := len(agent.Requests())
		s.read(t.Context(), envelopev1.Method_METHOD_SNMP_INTERFACES, standard{}, place{})
		second := len(agent.Requests()) - before
		l.forget()
		before2 := len(agent.Requests())
		s.read(t.Context(), envelopev1.Method_METHOD_SNMP_INTERFACES, standard{}, place{})
		uncached := len(agent.Requests()) - before2
		if second >= uncached {
			t.Errorf("cached second interfaces poll used %d requests, uncached used %d; expected fewer", second, uncached)
		}
	})
}

func TestEntry1CDPOnCiscoNonIOSAndEmptyCacheSkip(t *testing.T) {
	t.Parallel()
	// Cisco enterprise 9 on ProfileStandard gets CDP; non-Cisco does not.
	if m := methodsFor(ProfileStandard, penCisco); !slices.Contains(m, envelopev1.Method_METHOD_SNMP_CDP) {
		t.Errorf("Cisco standard profile missing CDP: %v", m)
	}
	if m := methodsFor(ProfileStandard, penJuniper); slices.Contains(m, envelopev1.Method_METHOD_SNMP_CDP) {
		t.Errorf("non-Cisco standard profile unexpectedly includes CDP: %v", m)
	}
	if pen := enterpriseOf(oid.MustParse("1.3.6.1.4.1.9.12.3.1.3.1234")); pen != penCisco {
		t.Errorf("enterpriseOf Cisco NX-OS = %d, want %d", pen, penCisco)
	}

	// Empty cdpCacheTable with populated cdpInterfaceTable must skip cdpInterfaceTable and report UNSUPPORTED.
	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(v, cdpInterfaceTable, "1", columns{6: snmptest.Str("Ethernet1/1")})
		agent := testAgent(t, map[string]*view{"": v})
		dev := testDevice()
		s, err := openSession(t.Context(), &dev, newLimits(0), noGuard, nil, 0, dialAgent(agent))
		if err != nil {
			t.Fatal(err)
		}
		defer s.close()
		chunk, _ := s.read(t.Context(), envelopev1.Method_METHOD_SNMP_CDP, standard{}, place{})
		if len(chunk.GetSnmpCdp().GetLocalPorts()) != 0 {
			t.Errorf("empty CDP cache still walked cdpInterfaceTable: %v", chunk.GetSnmpCdp().GetLocalPorts())
		}
		if !slices.ContainsFunc(chunk.GetHeader().GetErrors(), isMissing(envelopev1.Method_METHOD_SNMP_CDP)) {
			t.Errorf("empty CDP cache should report UNSUPPORTED cdpCacheTable: %v", chunk.GetHeader().GetErrors())
		}
		// 1 GetBulk(cdpCacheTable col 6) = 1 request (no cdpInterfaceTable walk).
		if reqs := len(agent.Requests()); reqs != 1 {
			t.Errorf("empty CDP cache sent %d SNMP requests, want 1", reqs)
		}
	})

	// End-to-end Poller with ProfileAuto on a Cisco non-IOS (enterprise 9) switch must actually schedule and read CDP.
	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().
			Set("1.3.6.1.2.1.1.1.0", snmptest.Str("Cisco NX-OS(tm) n3000")).
			Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.9.12.3.1.3.1234")).
			Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(v, ifTable, "1", columns{2: snmptest.Str("Ethernet1/1"), 3: snmptest.Int(entry1Ethernet)})
		entry1Row(v, cdpCacheTable, "1.1", columns{6: snmptest.Str("peer-nx"), 7: snmptest.Str("Ethernet1/2")})
		agent := testAgent(t, map[string]*view{"": v})
		agent.SetFaults(running(booted(time.Now().Add(-time.Second)))) // time passes between its tables
		dev := testDevice()
		dev.Profile = ProfileAuto

		var gotCDP *envelopev1.SnmpCdpRows
		done := make(chan struct{})
		poller, err := NewPoller(Options{
			Guard: noGuard,
			Report: func(r Result) {
				if cdp := r.Snapshot.GetSnmpCdp(); cdp != nil && gotCDP == nil {
					gotCDP = cdp
					close(done)
				}
			},
			dial: dialAgent(agent),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := poller.Apply(Config{Version: 1, Devices: []Device{dev}}); err != nil {
			t.Fatal(err)
		}
		<-done
		poller.Stop()
		if len(gotCDP.GetNeighbors()) != 1 || gotCDP.GetNeighbors()[0].GetSystem().GetDeviceId() != "peer-nx" {
			t.Fatalf("Cisco NX-OS Poller CDP neighbors: got %v", gotCDP.GetNeighbors())
		}
	})
}

func TestEntry1JunosBitmapAndRefusedUntaggedCell(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// 1. 8-port Juniper switch sending valid 1-byte binary PortLists: 0x30 ('0' = ports 3,4) and 0x33 ('3' = ports 3,4,7,8).
		binJunos := snmptest.NewView().
			Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.2636.1.1.1.2.63")).
			Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		for i := 1; i <= 8; i++ {
			entry1Row(binJunos, ifTable, string(rune('0'+i)), columns{2: snmptest.Str("ge-0/0/" + string(rune('0'+i))), 3: snmptest.Int(entry1Ethernet)})
			entry1Row(binJunos, dot1dBasePortTable, string(rune('0'+i)), columns{2: snmptest.Int(int64(i))})
		}
		entry1Row(binJunos, dot1qVlanCurrentTable, "0.10", columns{4: snmptest.Bytes(0xb0), 5: snmptest.Bytes(0x30)})
		entry1Row(binJunos, dot1qVlanCurrentTable, "0.20", columns{4: snmptest.Bytes(0x33), 5: snmptest.Bytes(0x33)})

		chunk, _ := readWithSystem(t, binJunos, envelopev1.Method_METHOD_SNMP_INTERFACES)
		vlans := chunk.GetSnmpInterfaces().GetVlans()
		if len(vlans) != 2 {
			t.Fatalf("binary Junos VLANs: got %d, want 2: %v", len(vlans), vlans)
		}
		if vlans[0].VlanId != 10 || vlans[0].Ports == nil || !slices.Equal(vlans[0].Ports.EgressBridgePorts, []uint32{1, 3, 4}) || !slices.Equal(vlans[0].Ports.UntaggedBridgePorts, []uint32{3, 4}) {
			t.Errorf("VLAN 10 0x30 bitmap on Juniper: %v", vlans[0])
		}
		if vlans[1].VlanId != 20 || vlans[1].Ports == nil || !slices.Equal(vlans[1].Ports.EgressBridgePorts, []uint32{3, 4, 7, 8}) || !slices.Equal(vlans[1].Ports.UntaggedBridgePorts, []uint32{3, 4, 7, 8}) {
			t.Errorf("VLAN 20 0x33 bitmap on Juniper: %v", vlans[1])
		}

		// 2. Column with multi-byte all-digits ASCII ("4097" alongside "3") on Juniper -> whole column is ASCII, both rejected.
		multiASCII := snmptest.NewView().
			Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.2636.1.1.1.2.63")).
			Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(multiASCII, ifTable, "1", columns{2: snmptest.Str("ge-0/0/0"), 3: snmptest.Int(entry1Ethernet)})
		entry1Row(multiASCII, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
		entry1Row(multiASCII, dot1qVlanStaticTable, "10", columns{1: snmptest.Str("a"), 2: snmptest.Str("4097"), 4: snmptest.Str("4097")})
		entry1Row(multiASCII, dot1qVlanStaticTable, "20", columns{1: snmptest.Str("b"), 2: snmptest.Str("3"), 4: snmptest.Str("3")})
		chunk, _ = readWithSystem(t, multiASCII, envelopev1.Method_METHOD_SNMP_INTERFACES)
		for _, v := range chunk.GetSnmpInterfaces().GetVlans() {
			if v.Ports != nil {
				t.Errorf("multi-byte ASCII column VLAN %d should have nil Ports, got %v", v.VlanId, v.Ports)
			}
		}

		// 3. Refused/bad untagged cell must leave VLAN's Ports nil, NEVER making untagged ports tagged (both legacy and IEEE).
		badUntagged := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(badUntagged, ifTable, "1", columns{2: snmptest.Str("p1"), 3: snmptest.Int(entry1Ethernet)})
		entry1Row(badUntagged, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
		entry1Row(badUntagged, dot1qVlanCurrentTable, "0.10", columns{4: snmptest.Bytes(0xb0), 5: snmptest.Int(99)}) // wrong ASN.1 type on untagged
		entry1Row(badUntagged, dot1qVlanStaticTable, "10", columns{1: snmptest.Str("v10")})
		chunk, _ = readWithSystem(t, badUntagged, envelopev1.Method_METHOD_SNMP_INTERFACES)
		if got := chunk.GetSnmpInterfaces().GetVlans(); len(got) != 1 || got[0].Ports != nil {
			t.Errorf("legacy bad untagged cell must leave Ports nil, got %v", got)
		}

		badIEEE := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(badIEEE, ifTable, "1", columns{2: snmptest.Str("p1"), 3: snmptest.Int(entry1Ethernet)})
		entry1Row(badIEEE, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
		entry1Row(badIEEE, ieee8021QBridgeVlanCurrentTable, "0.1.10", columns{5: snmptest.Bytes(0xb0), 6: snmptest.Int(99)})
		entry1Row(badIEEE, ieee8021QBridgeVlanStaticTable, "1.10", columns{3: snmptest.Str("v10")})
		chunk, _ = readWithSystem(t, badIEEE, envelopev1.Method_METHOD_SNMP_INTERFACES)
		if got := chunk.GetSnmpInterfaces().GetVlans(); len(got) != 1 || got[0].Ports != nil {
			t.Errorf("IEEE bad untagged cell must leave Ports nil, got %v", got)
		}
	})
}

func TestEntry1CiscoIOSKeepsFullCDPWalk(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(v, cdpInterfaceTable, "1", columns{6: snmptest.Str("GigabitEthernet0/1")})
		agent := testAgent(t, map[string]*view{"": v})
		dev := testDevice()
		s, err := openSession(t.Context(), &dev, newLimits(0), noGuard, nil, 0, dialAgent(agent))
		if err != nil {
			t.Fatal(err)
		}
		defer s.close()
		chunk, _ := s.read(t.Context(), envelopev1.Method_METHOD_SNMP_CDP, ciscoIOS{}, place{})
		lp := chunk.GetSnmpCdp().GetLocalPorts()
		if len(lp) != 1 || lp[0].LocalIfIndex != 1 || lp[0].GetName() != "GigabitEthernet0/1" {
			t.Fatalf("ciscoIOS with empty cdpCacheTable should still walk cdpInterfaceTable: got %v", lp)
		}
	})
}

func TestEntry1EnterpriseReplacementAndRestartInvalidation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// 1. Restart detected by stillUp clears remembered IEEE absence caches.
		v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(500))
		entry1Row(v, ifTable, "1", columns{2: snmptest.Str("p1"), 3: snmptest.Int(entry1Ethernet)})
		entry1Row(v, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
		entry1Row(v, dot1qTpFdbTable, "10.0.0.94.0.83.1", columns{2: snmptest.Int(1), 3: snmptest.Int(3)})
		agent := testAgent(t, map[string]*view{"": v})
		dev := testDevice()
		l := newLimits(0)
		s, err := openSession(t.Context(), &dev, l, noGuard, nil, 0, dialAgent(agent))
		if err != nil {
			t.Fatal(err)
		}
		defer s.close()
		s.read(t.Context(), envelopev1.Method_METHOD_SNMP_INTERFACES, standard{}, place{})
		s.read(t.Context(), envelopev1.Method_METHOD_SNMP_FDB, standard{}, place{})
		if !l.noIEEEVLANs() || !l.noIEEEFDBVLANs() {
			t.Fatalf("expected IEEE absence cached before restart")
		}
		// Simulate device reboot: sysUpTime drops below previous reading.
		v.Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(10))
		_, r := s.read(t.Context(), envelopev1.Method_METHOD_SNMP_FDB, standard{}, place{})
		if !errors.Is(r.stopped, errRestarted) {
			t.Fatalf("expected errRestarted, got %v", r.stopped)
		}
		if l.noIEEEVLANs() || l.noIEEEFDBVLANs() {
			t.Errorf("restart must clear IEEE absence caches: vlans=%t fdb=%t", l.noIEEEVLANs(), l.noIEEEFDBVLANs())
		}

		// 2. Device replaced at the same address: Cisco NX-OS (enterprise 9) -> non-enterprise OID (0).
		// Must clear enterprise to 0, drop CDP job, and forget IEEE absence caches.
		sysView := snmptest.NewView().
			Set("1.3.6.1.2.1.1.1.0", snmptest.Str("Cisco NX-OS(tm) n3000")).
			Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.9.12.3.1.3.1234")).
			Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		entry1Row(sysView, ifTable, "1", columns{2: snmptest.Str("Ethernet1/1"), 3: snmptest.Int(entry1Ethernet)})
		entry1Row(sysView, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
		entry1Row(sysView, dot1qTpFdbTable, "10.0.0.94.0.83.1", columns{2: snmptest.Int(1), 3: snmptest.Int(3)})
		ag2 := testAgent(t, map[string]*view{"": sysView})
		// Its clock goes on. One that stands still looks like a restart once time passes between its tables.
		ag2.SetFaults(running(booted(time.Now().Add(-time.Second))))
		d2 := testDevice()
		d2.Profile = ProfileAuto
		// Poll SYSTEM every 5 minutes (less than rarely=1h) so the replacement happens on a normal
		// scheduled poll without PollNow's explicit forget(), proving learn() itself invalidates caches.
		d2.Intervals = map[envelopev1.Method]time.Duration{
			envelopev1.Method_METHOD_SNMP_SYSTEM: 5 * time.Minute,
		}

		var replaced atomic.Bool
		gotFirstCycle := make(chan struct{})
		gotNewSys := make(chan struct{}) // the first SYSTEM that began after the replacement
		sawFDB, sawNewSys := false, false
		poller, err := NewPoller(Options{
			Guard: noGuard,
			Report: func(r Result) {
				switch r.Snapshot.GetHeader().GetMethod() {
				case envelopev1.Method_METHOD_SNMP_SYSTEM:
					if replaced.Load() && !sawNewSys {
						sawNewSys = true
						close(gotNewSys)
					}
				case envelopev1.Method_METHOD_SNMP_FDB:
					if !sawFDB {
						sawFDB = true
						close(gotFirstCycle)
					}
				}
			},
			dial: dialAgent(ag2),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := poller.Apply(Config{Version: 1, Devices: []Device{d2}}); err != nil {
			t.Fatal(err)
		}
		<-gotFirstCycle
		synctest.Wait()
		poller.mu.Lock()
		pd := poller.devices[d2.ID]
		poller.mu.Unlock()
		pd.mu.Lock()
		hadCDP := pd.jobs[envelopev1.Method_METHOD_SNMP_CDP] != nil
		hadEnt := pd.enterprise
		hadCache := pd.limits.noIEEEVLANs() && pd.limits.noIEEEFDBVLANs()
		pd.mu.Unlock()
		if !hadCDP || hadEnt != penCisco || !hadCache {
			poller.Stop()
			t.Fatalf("before replacement: cdp=%t ent=%d cache=%t", hadCDP, hadEnt, hadCache)
		}

		// Replace device with a non-enterprise sysObjectID (enterprise = 0) and wait for scheduled SYSTEM poll.
		sysView.Set("1.3.6.1.2.1.1.1.0", snmptest.Str("Generic Switch")).
			Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.2.1.1"))
		replaced.Store(true)
		<-gotNewSys
		synctest.Wait()
		pd.mu.Lock()
		afterCDP := pd.jobs[envelopev1.Method_METHOD_SNMP_CDP] != nil
		afterEnt := pd.enterprise
		afterLimitsEnt := pd.limits.enterprise
		afterCache := pd.limits.noIEEEVLANs() || pd.limits.noIEEEFDBVLANs()
		pd.mu.Unlock()
		poller.Stop()
		if afterEnt != 0 || afterLimitsEnt != 0 || afterCDP || afterCache {
			t.Errorf("after replacement to non-enterprise: ent=%d limitsEnt=%d cdp=%t cacheStillSet=%t", afterEnt, afterLimitsEnt, afterCDP, afterCache)
		}
	})
}

func TestEntry1IEEERefusedOrTimeoutIsMinorAndCached(t *testing.T) {
	t.Parallel()
	ieeePrefix := oid.MustParse("1.3.111")
	countIEEE := func(reqs []snmptest.Request) int {
		n := 0
		for _, req := range reqs {
			for _, o := range req.OIDs {
				if o.HasPrefix(ieeePrefix) {
					n++
				}
			}
		}
		return n
	}
	for _, tc := range []struct {
		name        string
		fault       snmptest.Fault
		maxIEEEReqs int
	}{
		{"NoAccess", snmptest.ErrorUnder("1.3.111", 6), 2}, // GetBulk + single-row fallback
		{"Timeout", snmptest.SilentUnder("1.3.111"), 2},    // capped at 2 tries
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(50000))
				entry1Row(v, ifTable, "1", columns{2: snmptest.Str("p1"), 3: snmptest.Int(entry1Ethernet), 9: snmptest.Ticks(1000)})
				entry1Row(v, dot3StatsTable, "1", columns{19: snmptest.Int(3)}) // fullDuplex
				entry1Row(v, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
				entry1Row(v, dot1qTpFdbTable, "10.0.0.94.0.83.1", columns{2: snmptest.Int(1), 3: snmptest.Int(3)})

				agent := testAgent(t, map[string]*view{"": v})
				agent.SetFaults(tc.fault)
				dev := testDevice()
				l := newLimits(0)
				s, err := openSession(t.Context(), &dev, l, noGuard, nil, 0, dialAgent(agent))
				if err != nil {
					t.Fatal(err)
				}
				defer s.close()

				checkExtras := func(when string, chunk *envelopev1.SnapshotChunk) {
					t.Helper()
					if !chunk.GetHeader().GetComplete() {
						t.Errorf("%s: interfaces snapshot not complete on IEEE %s: %v", when, tc.name, chunk.GetHeader().GetErrors())
					}
					if l.strained {
						t.Errorf("%s: IEEE %s must not mark device strained", when, tc.name)
					}
					if chunk.GetSnmpInterfaces().UpTime == nil {
						t.Errorf("%s: uptime/last-change extra was skipped on IEEE %s", when, tc.name)
					}
					ifaces := chunk.GetSnmpInterfaces().GetInterfaces()
					if len(ifaces) != 1 || ifaces[0].LastChange == nil || ifaces[0].Duplex == nil {
						t.Errorf("%s: last change or duplex was skipped on IEEE %s: %v", when, tc.name, ifaces)
					}
				}

				ifChunk, _ := s.read(t.Context(), envelopev1.Method_METHOD_SNMP_INTERFACES, standard{}, place{})
				checkExtras("t=0", ifChunk)
				if got := countIEEE(agent.Requests()); got == 0 || got > tc.maxIEEEReqs {
					t.Errorf("t=0 interfaces sent %d requests to 1.3.111, want 1..%d", got, tc.maxIEEEReqs)
				}
				if !l.noIEEEVLANs() || !l.noIEEEFDBVLANs() {
					t.Errorf("expected both IEEE absence caches set after interfaces %s: vlans=%t fdb=%t", tc.name, l.noIEEEVLANs(), l.noIEEEFDBVLANs())
				}

				// FDB right after interfaces must send ZERO requests to 1.3.111.
				beforeFDB := len(agent.Requests())
				fdbChunk, _ := s.read(t.Context(), envelopev1.Method_METHOD_SNMP_FDB, standard{}, place{})
				if !fdbChunk.GetHeader().GetComplete() || len(fdbChunk.GetSnmpFdb().GetEntries()) != 1 {
					t.Errorf("t=0 fdb failed on IEEE %s: complete=%t entries=%d", tc.name, fdbChunk.GetHeader().GetComplete(), len(fdbChunk.GetSnmpFdb().GetEntries()))
				}
				if got := countIEEE(agent.Requests()[beforeFDB:]); got != 0 {
					t.Errorf("t=0 fdb sent %d requests to 1.3.111 after interfaces refusal/timeout, want 0", got)
				}

				// Second poll within the hour sends zero requests under 1.3.111.
				beforeWithin := len(agent.Requests())
				s.read(t.Context(), envelopev1.Method_METHOD_SNMP_INTERFACES, standard{}, place{})
				s.read(t.Context(), envelopev1.Method_METHOD_SNMP_FDB, standard{}, place{})
				if got := countIEEE(agent.Requests()[beforeWithin:]); got != 0 {
					t.Errorf("within-hour poll sent %d requests to 1.3.111, want 0", got)
				}

				// After 60 minutes (cache expired): re-probe happens once (<=maxIEEEReqs), still not
				// strained, last change and duplex still collected, and FDB still sends 0 IEEE requests.
				time.Sleep(61 * time.Minute)
				beforeHour := len(agent.Requests())
				ifChunk60, _ := s.read(t.Context(), envelopev1.Method_METHOD_SNMP_INTERFACES, standard{}, place{})
				checkExtras("t=61m", ifChunk60)
				if got := countIEEE(agent.Requests()[beforeHour:]); got == 0 || got > tc.maxIEEEReqs {
					t.Errorf("t=61m interfaces sent %d requests to 1.3.111, want 1..%d", got, tc.maxIEEEReqs)
				}
				beforeFDB60 := len(agent.Requests())
				s.read(t.Context(), envelopev1.Method_METHOD_SNMP_FDB, standard{}, place{})
				if got := countIEEE(agent.Requests()[beforeFDB60:]); got != 0 {
					t.Errorf("t=61m fdb sent %d requests to 1.3.111 after interfaces re-probe, want 0", got)
				}
			})
		})
	}
}

func TestEntry1IEEEEmptyCol4KeepsVLANListOverThreeHours(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().
			Set("1.3.6.1.2.1.1.1.0", snmptest.Str("IEEE VLAN Switch")).
			Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.47196.4.1.1.1")).
			Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(50000))
		entry1Row(v, ifTable, "1", columns{2: snmptest.Str("p1"), 3: snmptest.Int(entry1Ethernet)})
		entry1Row(v, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
		// IEEE VLANs present in current cols 5/6 and static cols 3/4/6, but col 4 (FDB-to-VLAN map) is cleanly empty.
		entry1Row(v, ieee8021QBridgeVlanCurrentTable, "0.1.10", columns{5: snmptest.Bytes(0x80), 6: snmptest.Bytes(0x80)})
		entry1Row(v, ieee8021QBridgeVlanStaticTable, "1.10", columns{3: snmptest.Str("users"), 4: snmptest.Bytes(0x80), 6: snmptest.Bytes(0x80)})
		entry1Row(v, dot1qTpFdbTable, "10.0.0.94.0.83.1", columns{2: snmptest.Int(1), 3: snmptest.Int(3)})

		agent := testAgent(t, map[string]*view{"": v})
		agent.SetFaults(running(booted(time.Now().Add(-500 * time.Second))))
		dev := testDevice()
		dev.Profile = ProfileAuto

		var ifPolls, withVLANs int
		poller, err := NewPoller(Options{
			Guard: noGuard,
			Report: func(r Result) {
				if rows := r.Snapshot.GetSnmpInterfaces(); rows != nil {
					ifPolls++
					if len(rows.GetVlans()) == 1 && rows.GetVlans()[0].GetVlanId() == 10 {
						withVLANs++
					}
				}
			},
			dial: dialAgent(agent),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := poller.Apply(Config{Version: 1, Devices: []Device{dev}}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3*time.Hour + 5*time.Minute)
		poller.Stop()
		if ifPolls < 12 {
			t.Fatalf("expected at least 12 interface polls over 3h, got %d", ifPolls)
		}
		if withVLANs != ifPolls {
			t.Errorf("IEEE VLAN list present in %d of %d interface polls over 3h (clean empty col 4 poisoned noIEEEVLANsAt)", withVLANs, ifPolls)
		}
	})
}

func TestEntry1FortiGateNineSubIDsAndComponentZero(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		fg := snmptest.NewView().
			Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.12356.101.1.15001")).
			Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
		// ipAddressTable: 9 sub-IDs accepted ONLY when trailing sub-ID == col 3 ifIndex.
		entry1Row(fg, ipAddressTable, "2.8193.3512.0.0.0.0.0.1.107", columns{3: snmptest.Int(107), 4: snmptest.Int(1)})
		entry1Row(fg, ipAddressTable, "2.8193.3512.0.0.0.0.0.2.999", columns{3: snmptest.Int(107), 4: snmptest.Int(1)}) // mismatch!
		// ipNetToPhysicalTable: 9 sub-IDs after kindIPv6 (e.g. length-prefixed 2.8.<8×uint16>) MUST be rejected; 8 sub-IDs accepted.
		mac1 := []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
		mac2 := []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x02}
		entry1Row(fg, ipNetToPhysicalTable, "107.2.8.8193.3512.0.0.0.0.0.1", columns{4: snmptest.Bytes(mac1...), 6: snmptest.Int(3)})
		entry1Row(fg, ipNetToPhysicalTable, "107.2.8193.3512.0.0.0.0.0.5", columns{4: snmptest.Bytes(mac2...), 6: snmptest.Int(3)})

		addrChunk, _ := readWithSystem(t, fg, envelopev1.Method_METHOD_SNMP_ADDRESSES)
		addrs := addrChunk.GetSnmpAddresses().GetAddresses()
		if len(addrs) != 1 {
			t.Fatalf("FortiGate ipAddressTable: got %d addresses, want 1 (mismatching 9th sub-ID rejected): %v", len(addrs), addrs)
		}
		if got, _ := netip.AddrFromSlice(addrs[0].Ip); got != netip.MustParseAddr("2001:db8::1") {
			t.Errorf("FortiGate ipAddressTable addr: %s", got)
		}

		nChunk, _ := readWithSystem(t, fg, envelopev1.Method_METHOD_SNMP_NEIGHBORS)
		entries := nChunk.GetSnmpNeighbors().GetEntries()
		if len(entries) != 1 {
			t.Fatalf("FortiGate ipNetToPhysicalTable: got %d entries, want 1 (9 sub-IDs rejected): %v", len(entries), entries)
		}
		if got, _ := netip.AddrFromSlice(entries[0].Ip); got != netip.MustParseAddr("2001:db8::5") {
			t.Errorf("FortiGate ipNetToPhysicalTable addr: %s", got)
		}

		// IEEE component 0 alone AND component 0 + component 1 must both be rejected.
		for _, tc := range []struct {
			name string
			rows [][2]string
		}{
			{"component 0 alone", [][2]string{{"0.10", "zero"}}},
			{"component 0 and 1 mixed", [][2]string{{"0.10", "zero"}, {"1.20", "one"}}},
		} {
			v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100))
			entry1Row(v, ifTable, "1", columns{2: snmptest.Str("p1"), 3: snmptest.Int(entry1Ethernet)})
			entry1Row(v, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
			for _, r := range tc.rows {
				entry1Row(v, ieee8021QBridgeVlanStaticTable, r[0], columns{3: snmptest.Str(r[1]), 4: snmptest.Bytes(0x80), 6: snmptest.Bytes(0x80)})
			}
			chunk, _ := readWithSystem(t, v, envelopev1.Method_METHOD_SNMP_INTERFACES)
			if len(chunk.GetSnmpInterfaces().GetVlans()) != 0 {
				t.Errorf("%s: expected 0 VLANs, got %v", tc.name, chunk.GetSnmpInterfaces().GetVlans())
			}
		}
	})
}
