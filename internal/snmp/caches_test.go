package snmp

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A switch that doesn't route has its gateway in one of the five tables of neighbors, and nothing in the others.
// Those are only looked at again every hour, or when somebody wants to know, or once it has restarted.
func TestCachesItNeverHad(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100_000_000))
		v.Row(ipNetToMediaTable.entry.String(), "7.192.0.2.1", columns{2: macA, 4: snmptest.Int(3)})
		a := testAgent(t, map[string]*view{"": v})
		s := open(t, testDevice(), a)
		asked := 0
		read := func(entries int, want ...table) {
			t.Helper()
			chunk, _ := s.read(t.Context(), neighbors, standard{}, place{})
			if got := chunk.GetSnmpNeighbors().Entries; len(got) != entries || !chunk.Header.Complete {
				t.Errorf("%d entries, want %d: %v", len(got), entries, chunk)
			}
			var got []string
			for _, req := range a.Requests()[asked:] {
				for _, c := range []cache{cacheNetToMedia, cacheAT, cacheNetToPhysical, cacheCisco, cacheIPv6} {
					if req.OIDs[0].HasPrefix(c.table.entry) && !slices.Contains(got, c.table.name) {
						got = append(got, c.table.name)
					}
				}
			}
			asked = len(a.Requests())
			var names []string
			for _, w := range want {
				names = append(names, w.name)
			}
			same(t, got, names...)
		}
		all := []table{ipNetToMediaTable, ipNetToPhysicalTable, cInetNetToMediaTable, ipv6NetToMediaTable}
		read(1, all...)
		time.Sleep(5 * time.Minute)
		read(1, ipNetToMediaTable)

		// It starts to route IPv6.
		routes := v.Clone()
		routes.Row(ipNetToPhysicalTable.entry.String(), "7.2.16."+indexed(hostA), columns{4: macB})
		a.SetViews(map[string]*view{"": routes})
		time.Sleep(rarely - 6*time.Minute)
		read(1, ipNetToMediaTable)
		time.Sleep(2 * time.Minute)
		read(2, ipNetToMediaTable, ipNetToPhysicalTable)

		// What has had something can be empty for a while.
		a.SetViews(map[string]*view{"": v})
		time.Sleep(5 * time.Minute)
		read(1, all...)
		time.Sleep(5 * time.Minute)
		read(1, ipNetToMediaTable, ipNetToPhysicalTable)

		s.limits.forget()
		read(1, all...)

		// A device that has nothing at all is read less often anyway, and then everything is. The first time, that's the
		// table that had something, and the oldest one, which is only looked at if there's nothing in that.
		a.SetViews(map[string]*view{"": snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1))})
		for range 2 {
			time.Sleep(5 * time.Minute)
			chunk, _ := s.read(t.Context(), neighbors, standard{}, place{})
			if !slices.ContainsFunc(chunk.Header.Errors, isMissing(envelopev1.Method_METHOD_SNMP_NEIGHBORS)) {
				t.Errorf("got %v", chunk.Header.Errors)
			}
		}
		if n := len(a.Requests()) - asked; n != 2+5 {
			t.Errorf("it was asked %d times", n)
		}
	})
}

// A table that couldn't be read isn't one that the device never had.
func TestCachesItCouldNotSay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100_000_000))
		v.Row(ipNetToMediaTable.entry.String(), "7.192.0.2.1", columns{2: macA})
		v.Row(ipNetToPhysicalTable.entry.String(), "7.2.16."+indexed(hostA), columns{4: macB})
		a := testAgent(t, map[string]*view{"": v})
		a.SetFaults(snmptest.ErrorUnder(ipNetToPhysicalTable.entry.String(), snmptest.GenErr))
		s := open(t, testDevice(), a)
		if chunk, _ := s.read(t.Context(), neighbors, standard{}, place{}); chunk.Header.Complete {
			t.Errorf("it's complete: %v", chunk)
		}
		a.SetFaults()
		if chunk, _ := s.read(t.Context(), neighbors, standard{}, place{}); len(chunk.GetSnmpNeighbors().Entries) != 2 {
			t.Errorf("then %v", chunk)
		}
	})
}
