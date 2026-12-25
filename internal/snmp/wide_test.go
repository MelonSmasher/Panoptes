package snmp

import (
	"fmt"
	"testing"
	"testing/synctest"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// A stack can have 256 bytes for each list of ports, and then 25 of them don't fit into an answer. That says nothing
// about its forwarding table, which would take ten times as many requests with as few rows in each.
func TestOneWideColumn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const vlans, hosts = 40, 600
		v := snmptest.NewView().Set("1.3.6.1.2.1.1.1.0", snmptest.Str("ExtremeXOS (Stack) version 30.9.8.7 30.9.8.7 by release-manager")).Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))
		v.Row(ifTable.entry.String(), "1001", columns{3: snmptest.Int(typeEthernet)})
		v.Row(dot1dBasePortTable.entry.String(), "1", columns{2: snmptest.Int(1001)})
		list := make([]byte, 256)
		list[0] = 0x80
		for i := range vlans {
			v.Row(dot1qVlanStaticTable.entry.String(), fmt.Sprint(i+1), columns{1: snmptest.Str("made up"), 2: snmptest.Bytes(list...), 4: snmptest.Bytes(list...)})
		}
		for i := range hosts {
			v.Row(extremeFdbMacExosFdbTable.entry.String(), fmt.Sprintf("2.0.94.0.%d.%d.1000005", i/256, i%256), columns{3: snmptest.Int(1001), 4: snmptest.Int(3)})
		}
		a := snmptest.New(t, snmptest.Options{Community: testCommunity, Contexts: map[string]*view{"": v}, MaxMessage: 60_000})
		refused := 0
		a.SetFaults(func(req snmptest.Request, r *snmptest.Reply) {
			size := 0
			for _, one := range r.Vars {
				size += 25 + len(one.Value.Raw)
			}
			if req.PDU == snmptest.GetBulk && size > 1400 {
				r.ErrorStatus, r.Vars = snmptest.TooBig, nil
				refused++
			}
		})
		s := open(t, testDevice(), a)
		if chunk, _ := s.read(t.Context(), interfaces, extremeEXOS{}, place{}); len(chunk.GetSnmpInterfaces().Vlans) != vlans || !chunk.Header.Complete {
			t.Errorf("%d VLANs, %v", len(chunk.GetSnmpInterfaces().Vlans), chunk.Header)
		}
		before := len(a.Requests())
		if chunk, _ := s.read(t.Context(), fdb, extremeEXOS{}, place{}); len(chunk.GetSnmpFdb().Entries) != hosts || !chunk.Header.Complete {
			t.Errorf("%d hosts, %v", len(chunk.GetSnmpFdb().Entries), chunk.Header)
		}
		if n := len(a.Requests()) - before; n > 2*hosts/DefaultMaxRepetitions+20 {
			t.Errorf("the forwarding table took %d requests", n)
		}
		// It's known the next time.
		before, refused = refused, 0
		s.read(t.Context(), interfaces, extremeEXOS{}, place{})
		if refused != 0 || before == 0 {
			t.Errorf("it was too big %d times, and then %d times again", before, refused)
		}
	})
}
