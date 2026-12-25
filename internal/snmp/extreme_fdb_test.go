package snmp

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// EXOS has a forwarding table of its own, by address and VLAN. Its MIB says that ExtremeWare is the only one with
// the older table, which is numbered. Both say which VLAN an address is in, and BRIDGE-MIB's doesn't.
func TestExtremeForwardingTables(t *testing.T) {
	t.Parallel()
	row := func(v *view, t table, index string, c columns) { v.Row(t.entry.String(), index, c) }
	standard := func(v *view) {
		row(v, dot1qTpFdbTable, "30.2.0.94.0.0.10", columns{2: snmptest.Int(1), 3: snmptest.Int(3)})
	}
	exos := func(v *view) {
		row(v, extremeFdbMacExosFdbTable, "2.0.94.0.0.10.1000005", columns{3: snmptest.Int(1001), 4: snmptest.Int(3)})
		row(v, extremeFdbMacExosFdbTable, "2.0.94.0.0.10.1000006", columns{3: snmptest.Int(2001), 4: snmptest.Int(3)})
		row(v, extremeFdbMacExosFdbTable, "2.0.94.0.0.11.1000006", columns{3: snmptest.Int(1009), 4: snmptest.Int(5)})
		row(v, extremeFdbMacExosFdbTable, "2.0.94.0.0.300.1000006", columns{3: snmptest.Int(1001)})
	}
	older := func(v *view) {
		row(v, extremeFdbMacFdbTable, "1000005.1", columns{3: macB, 4: snmptest.Int(1001), 5: snmptest.Int(3)})
	}
	bridge := func(v *view) {
		row(v, dot1dTpFdbTable, "2.0.94.0.0.12", columns{2: snmptest.Int(1), 3: snmptest.Int(3)})
	}
	const wantBridge = `mac=02:00:5e:00:00:0c bridge_port=1 status=LEARNED
table=BRIDGE`
	const wantOlder = `mac=02:00:5e:00:00:0b vlan_id=30 bridge_port=1 status=LEARNED
table=EXTREME`
	for name, test := range map[string]struct {
		tables []func(*view)
		want   string
	}{
		"the standard one with VLANs first": {[]func(*view){standard, exos, older, bridge}, `mac=02:00:5e:00:00:0a fdb_id=30 bridge_port=1 status=LEARNED
table=Q_BRIDGE`},
		"then EXOS's own": {[]func(*view){exos, older, bridge}, `! code=BAD_ANSWER message="left out 1 values that make no sense" subject="extremeFdbMacExosFdbTable"
mac=02:00:5e:00:00:0a vlan_id=30 bridge_port=1 status=LEARNED
mac=02:00:5e:00:00:0a vlan_id=40 bridge_port=129 status=LEARNED
mac=02:00:5e:00:00:0b vlan_id=40 bridge_port=1009 status=MGMT
table=EXTREME`},
		"then the older one":             {[]func(*view){older, bridge}, wantOlder},
		"and the one without VLANs last": {[]func(*view){bridge}, wantBridge},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
				for port, ifIndex := range map[int]int64{1: 1001, 129: 2001} {
					row(v, dot1dBasePortTable, fmt.Sprint(port), columns{2: snmptest.Int(ifIndex)})
				}
				row(v, extremeVlanIfTable, "1000005", columns{10: snmptest.Int(30)})
				row(v, extremeVlanIfTable, "1000006", columns{10: snmptest.Int(40)})
				for _, add := range test.tables {
					add(v)
				}
				d := testDevice()
				d.Profile = ProfileExtremeEXOS
				got := text(readOne(t, d, testAgent(t, map[string]*view{"": v}), fdb))
				var lines []string
				for _, line := range strings.Split(got, "\n") {
					if line = strings.TrimSpace(line); strings.HasPrefix(line, "!") || strings.HasPrefix(line, "mac=") || strings.HasPrefix(line, "table=") {
						if !strings.Contains(line, "UNSUPPORTED") {
							lines = append(lines, line)
						}
					}
				}
				if diff := cmp.Diff(test.want, strings.Join(lines, "\n")); diff != "" {
					t.Errorf("(-want +got):\n%s", diff)
				}
			})
		})
	}
}

// The short look at a switch finds that table too.
func TestExtremeForwardingTableShows(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
		v.Row(dot1dBasePortTable.entry.String(), "1", columns{2: snmptest.Int(1001)})
		v.Row(extremeFdbMacExosFdbTable.entry.String(), "2.0.94.0.0.10.1000005", columns{3: snmptest.Int(1001)})
		if c := open(t, testDevice(), testAgent(t, map[string]*view{"": v})).look(t.Context(), fdb, place{}, ""); c.State != CheckOK {
			t.Errorf("got %+v", c)
		}
	})
}
