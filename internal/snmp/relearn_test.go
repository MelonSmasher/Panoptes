package snmp

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// What a device can answer with at once is tried again every day, with one request for a small table. If that
// doesn't work, it goes on with what does.
func TestRelearnsGently(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		fault  snmptest.Fault
		larger int  // requests for more than it can answer, on the second day
		better bool // whether it can answer them by then
	}{
		"says nothing":     {fault: snmptest.SilentOver(7), larger: 1},
		"says so":          {fault: snmptest.TooBigOver(7), larger: 1},
		"has got better":   {fault: snmptest.SilentOver(7), better: true},
		"never had to ask": {fault: snmptest.SilentOver(100), better: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 0)
				d := b.add("switch", "access-switch")
				b.agents["switch"].SetFaults(test.fault)
				b.apply(1, d)
				time.Sleep(relearn - time.Minute)
				if test.better {
					b.agents["switch"].SetFaults()
				}
				before := len(b.agents["switch"].Requests())
				b.taken()
				time.Sleep(time.Hour)
				larger, most := 0, 0
				for _, req := range b.agents["switch"].Requests()[before:] {
					most = max(most, req.MaxRepetitions)
					if req.PDU == snmptest.GetBulk && req.MaxRepetitions > 7 {
						if larger++; !req.OIDs[0].HasPrefix(ifTable.entry) && !test.better {
							t.Errorf("it's asked for %d rows of %v", req.MaxRepetitions, req.OIDs[0])
						}
					}
				}
				if !test.better && larger != test.larger {
					t.Errorf("it's asked for too much %d times", larger)
				}
				if test.better && (most != DefaultMaxRepetitions || larger < 2) {
					t.Errorf("it's asked for more %d times, and for %d rows at most", larger, most)
				}
				for _, r := range b.taken() {
					if !r.Snapshot.Header.Complete {
						t.Errorf("got %v", r.Snapshot.Header)
					}
				}
			})
		})
	}
}
