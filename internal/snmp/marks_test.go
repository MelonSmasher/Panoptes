package snmp

import (
	"strings"
	"testing"
	"testing/synctest"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Some switches keep an old row of a table that starts with a time next to the new one. That's not the end of the
// table, and the new one is what counts. Some switches do this with all of their tables.
func TestOldRowsNextToNewOnes(t *testing.T) {
	t.Parallel()
	row := func(v *view, t table, index string, c columns) { v.Row(t.entry.String(), index, c) }
	for name, test := range map[string]struct {
		method envelopev1.Method
		serve  func(*view)
		want   string
	}{
		"ports of VLANs": {interfaces, func(v *view) {
			row(v, dot1dBasePortTable, "1", columns{2: snmptest.Int(1)})
			row(v, dot1qVlanCurrentTable, "2828.1", columns{4: snmptest.Bytes(0x10), 5: snmptest.Bytes(0x10)})
			row(v, dot1qVlanCurrentTable, "2831.1", columns{4: snmptest.Bytes(0xf0), 5: snmptest.Bytes(0xe0)})
			row(v, dot1qVlanCurrentTable, "2837.20", columns{4: snmptest.Bytes(0x10), 5: snmptest.Bytes(0)})
			row(v, dot1qVlanCurrentTable, "160691385.30", columns{4: snmptest.Bytes(0x30), 5: snmptest.Bytes(0x10)})
		}, `bridge_ports:
bridge_port=1 if_index=1
vlans:
vlan_id=1 ports={egress_bridge_ports=[1 2 3 4] untagged_bridge_ports=[1 2 3]}
vlan_id=20 ports={egress_bridge_ports=[4]}
vlan_id=30 ports={egress_bridge_ports=[3 4] untagged_bridge_ports=[4]}`},
		"one tick apart, long after the start": {fdb, func(v *view) {
			row(v, dot1qTpFdbTable, "3.2.0.94.0.0.10", columns{2: snmptest.Int(1)})
			row(v, dot1qVlanCurrentTable, "2828.1", columns{3: snmptest.Gauge(9)})
			row(v, dot1qVlanCurrentTable, "2829.1", columns{3: snmptest.Gauge(1)})
			row(v, dot1qVlanCurrentTable, "2830.20", columns{3: snmptest.Gauge(3)})
		}, `entries:
mac=02:00:5e:00:00:0a fdb_id=3 bridge_port=1
vlans:
fdb_id=1 vlan_id=1
fdb_id=3 vlan_id=20
table=Q_BRIDGE`},
		"IEEE's table": {fdb, func(v *view) {
			row(v, dot1qTpFdbTable, "3.2.0.94.0.0.10", columns{2: snmptest.Int(1)})
			row(v, ieee8021QBridgeVlanCurrentTable, "50.1.1", columns{4: snmptest.Gauge(9)})
			row(v, ieee8021QBridgeVlanCurrentTable, "70.1.1", columns{4: snmptest.Gauge(1)})
			row(v, ieee8021QBridgeVlanCurrentTable, "90.1.20", columns{4: snmptest.Gauge(3)})
		}, `entries:
mac=02:00:5e:00:00:0a fdb_id=3 bridge_port=1
vlans:
fdb_id=1 vlan_id=1
fdb_id=3 vlan_id=20
table=Q_BRIDGE`},
		"neighbors": {lldp, func(v *view) {
			neighbor := func(at, port string) {
				row(v, lldpRemTable, at, columns{4: snmptest.Int(7), 5: snmptest.Str("c"), 6: snmptest.Int(7), 7: snmptest.Str(port)})
			}
			neighbor("500.1.1", "old")
			neighbor("700.1.1", "new")
			neighbor("900.2.1", "another")
			row(v, lldpRemManAddrTable, "500.1.1.1.4.192.0.2.10", columns{3: snmptest.Int(2), 4: snmptest.Int(5)})
			row(v, lldpRemManAddrTable, "700.1.1.1.4.192.0.2.10", columns{3: snmptest.Int(2), 4: snmptest.Int(6)})
			row(v, lldpRemManAddrTable, "900.2.1.1.4.192.0.2.11", columns{3: snmptest.Int(2), 4: snmptest.Int(7)})
		}, `neighbors:
local_port_num=1 remote_index=1 system={chassis_id={subtype=LOCAL value="c"} port_id={subtype=LOCAL value="new"} management_addresses=[{ip=192.0.2.10 if_index=6}]}
local_port_num=2 remote_index=1 system={chassis_id={subtype=LOCAL value="c"} port_id={subtype=LOCAL value="another"} management_addresses=[{ip=192.0.2.11 if_index=7}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
				test.serve(v)
				chunk := readOne(t, testDevice(), testAgent(t, map[string]*view{"": v}), test.method)
				if !chunk.Header.Complete {
					t.Errorf("it's incomplete")
				}
				var got []string
				for _, line := range strings.Split(strings.TrimSpace(text(chunk)), "\n")[1:] {
					if line = strings.TrimSpace(line); !strings.HasPrefix(line, "up_time") && !strings.HasPrefix(line, "!") {
						got = append(got, line)
					}
				}
				if diff := cmp.Diff(strings.Split(test.want, "\n"), got); diff != "" {
					t.Errorf("(-want +got):\n%s", diff)
				}
			})
		})
	}
}

// The standard has a device repeat all rows for every hundredth of a second since it started. That must not cost
// more than it did: for some devices it would be millions of rows.
func TestTableThatRepeatsItself(t *testing.T) {
	t.Parallel()
	const vlans = 30
	column := dot1qVlanCurrentTable.entry.String() + ".3"
	for name, test := range map[string]struct {
		first, step uint32
		requests    int // for this column, at most
	}{
		"from 0, as the standard says": {0, 1, 2},
		"from 1":                       {1, 1, 2},
		"from later on":                {5000, 1, 8},
		"only when something changes":  {5000, 700, 8},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
				v.Row(dot1qTpFdbTable.entry.String(), "3.2.0.94.0.0.10", columns{2: snmptest.Int(1)})
				a := testAgent(t, map[string]*view{"": v})
				a.SetFaults(snmptest.Endless(column, func(n uint32) oid.OID {
					return oid.OID{test.first + n/vlans*test.step, 1 + n%vlans}
				}, func(n uint32) snmptest.Value { return snmptest.Gauge(1 + n%vlans) }))
				chunk := readOne(t, testDevice(), a, fdb)
				if n := len(chunk.GetSnmpFdb().Vlans); n != vlans || !chunk.Header.Complete {
					t.Errorf("%d VLANs, with %v", n, chunk.Header.Errors)
				}
				asked := 0
				for _, r := range a.Requests() {
					if len(r.OIDs) == 1 && r.OIDs[0].HasPrefix(oid.MustParse(column)) {
						asked++
					}
				}
				if asked > test.requests {
					t.Errorf("it took %d requests, want at most %d", asked, test.requests)
				}
			})
		})
	}
}
