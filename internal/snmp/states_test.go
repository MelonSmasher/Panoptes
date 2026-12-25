package snmp

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// linuxRouter answers as net-snmp 5.9.5.2 on Linux did about neighbors in every state of the kernel. It
// leaves out those that failed and those without ARP, and calls permanent ones reachable.
func linuxRouter() *snmptest.View {
	v := snmptest.NewView().Set(sysUpTime.String(), snmptest.Ticks(100_000))
	for _, n := range []struct {
		host, kind, state int64
		mac               snmptest.Value
	}{
		{10, 4, 1, snmptest.MAC("02:00:5e:00:00:10")}, // permanent
		{11, 3, 1, snmptest.MAC("02:00:5e:00:00:11")}, // reachable
		{12, 3, 2, snmptest.MAC("02:00:5e:00:00:12")}, // stale
		{13, 3, 3, snmptest.MAC("02:00:5e:00:00:13")}, // delay
		{14, 3, 4, snmptest.MAC("02:00:5e:00:00:14")}, // probe
		{16, 2, 7, snmptest.Str("")},                  // incomplete
		{18, 2, 6, snmptest.Str("")},                  // none
	} {
		v.Row(ipNetToPhysicalTable.entry.String(), fmt.Sprintf("3.1.4.192.0.2.%d", n.host), snmptest.Columns{4: n.mac, 6: snmptest.Int(n.kind), 7: snmptest.Int(n.state)})
		if n.host < 16 {
			v.Row(ipNetToMediaTable.entry.String(), fmt.Sprintf("3.192.0.2.%d", n.host), snmptest.Columns{2: n.mac, 4: snmptest.Int(n.kind)})
		}
	}
	return v.Row(ipNetToPhysicalTable.entry.String(), "3.2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.16", snmptest.Columns{4: snmptest.MAC("02:00:5e:00:00:40"), 6: snmptest.Int(3), 7: snmptest.Int(2)})
}

func TestStatesOfNeighbors(t *testing.T) {
	t.Parallel()
	newer, older := ipNetToPhysicalTable.entry.String(), ipNetToMediaTable.entry.String()
	const all = "10 static reachable, 11 dynamic reachable, 12 dynamic stale, 13 dynamic delay, 14 dynamic probe, 2001:db8::10 dynamic stale"
	const none = "10 static -, 11 dynamic -, 12 dynamic -, 13 dynamic -, 14 dynamic -, 2001:db8::10 dynamic -"
	for name, tt := range map[string]struct {
		change func(*snmptest.View)
		faults []snmptest.Fault
		want   string
		errors string
	}{
		"net-snmp":           {want: all},
		"without the column": {change: func(v *snmptest.View) { v.Delete(newer + ".7") }, want: none},
		"without the newer table": {change: func(v *snmptest.View) { v.Delete(newer) },
			want: strings.TrimSuffix(none, ", 2001:db8::10 dynamic -")},
		"only the newer table": {change: func(v *snmptest.View) { v.Delete(older) }, want: all},
		// Something went wrong with the column, and the entries are as good as without it.
		"an error": {faults: []snmptest.Fault{snmptest.ErrorUnder(newer+".7", snmptest.GenErr)}, want: none, errors: "BAD_ANSWER:ipNetToPhysicalTable"},
		"silence":  {faults: []snmptest.Fault{snmptest.SilentUnder(newer + ".7")}, want: none, errors: "TIMEOUT:ipNetToPhysicalTable"},
		// Of another MAC address, on another interface, or without an answer, it isn't about this entry.
		"about something else": {change: func(v *snmptest.View) {
			v.Set(newer+".4.3.1.4.192.0.2.11", snmptest.MAC("02:00:5e:00:00:99"))
			v.DeleteRow(newer, "3.1.4.192.0.2.12").Row(newer, "4.1.4.192.0.2.12", snmptest.Columns{4: snmptest.MAC("02:00:5e:00:00:12"), 6: snmptest.Int(3), 7: snmptest.Int(1)})
			v.Set(newer+".7.3.1.4.192.0.2.13", snmptest.Int(6))
		}, want: strings.NewReplacer("11 dynamic reachable", "11 dynamic -", "12 dynamic stale", "12 dynamic -", "13 dynamic delay", "13 dynamic -").Replace(all)},
		// Nobody is there, although there's a MAC address.
		"void": {change: func(v *snmptest.View) {
			v.Set(newer+".7.3.1.4.192.0.2.11", snmptest.Int(5)).Set(newer+".7.3.1.4.192.0.2.12", snmptest.Int(7)).Set(newer+".7.3.2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.16", snmptest.Int(5))
		}, want: "10 static reachable, 13 dynamic delay, 14 dynamic probe"},
		"all of them void": {change: func(v *snmptest.View) {
			for _, x := range v.Vars() {
				if x.OID.HasPrefix(ipNetToPhysicalTable.entry.Append(7)) {
					v.Set(x.OID.String(), snmptest.Int(5))
				}
			}
		}},
		"nonsense": {change: func(v *snmptest.View) {
			v.Set(newer+".7.3.1.4.192.0.2.11", snmptest.Int(8)).Set(newer+".7.3.1.4.192.0.2.12", snmptest.Str("x")).Set(newer+".7.3.1.4.192.0.2.13", snmptest.Int(0))
		}, want: strings.NewReplacer("11 dynamic reachable", "11 dynamic -", "12 dynamic stale", "12 dynamic -", "13 dynamic delay", "13 dynamic -").Replace(all), errors: "BAD_ANSWER:ipNetToPhysicalTable"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				view := linuxRouter()
				if tt.change != nil {
					tt.change(view)
				}
				a := testAgent(t, map[string]*snmptest.View{"": view})
				a.SetFaults(tt.faults...)
				chunk := readOne(t, testDevice(), a, neighbors)
				var got []string
				for _, e := range chunk.GetSnmpNeighbors().Entries {
					kind, state := strings.ToLower(strings.TrimPrefix(e.GetType().String(), "ROUTER_NEIGHBOR_TYPE_")), "-"
					if e.State != nil {
						state = strings.ToLower(strings.TrimPrefix(e.GetState().String(), "ROUTER_NEIGHBOR_STATE_"))
					}
					host := strings.TrimPrefix(net.IP(e.Ip).String(), "192.0.2.")
					got = append(got, host+" "+kind+" "+state)
				}
				if diff := cmp.Diff(tt.want, strings.Join(got, ", ")); diff != "" {
					t.Errorf("(-want +got):\n%s", diff)
				}
				if !chunk.Header.Complete || errorsOf(chunk) != tt.errors {
					t.Errorf("complete is %v, with %q, want %q", chunk.Header.Complete, errorsOf(chunk), tt.errors)
				}
			})
		})
	}
}
