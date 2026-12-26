//go:build integration

package ingest

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// What answers at the address of a switch that's read over SNMPv2c says its name before its ports, and those say whose it is. A router
// still has the switch's MAC address there, so its approval stands. Another one's name doesn't get onto its page, and its own new one does.
func TestIntegrationANameWaitsForThePorts(t *testing.T) {
	t.Parallel()
	l := newOldLab(t)
	const at = "192.0.2.40"
	page := func(what, want string) {
		t.Helper()
		if got := l.page(); got != want {
			t.Errorf("%s: its page says %q, want %q", what, got, want)
		}
	}
	waiting := func(what, want string) {
		t.Helper()
		l.want(t, what, `SELECT count(*) AS a FROM infrastructure_snapshots WHERE pending`, want)
	}
	// seen has a router list whoever has the address.
	seen := func() {
		l.exec(t, `UPDATE bindings SET sources = '[{"method": "snmp_neighbors", "reporter": "r"}]' WHERE closed_at IS NULL`)
	}
	l.stands(at, "attic", 1)
	l.press(at)
	l.exec(t, `UPDATE infrastructure_snmp SET address_approved_at = now() - interval '1 day'`)
	l.reads()
	page("at first", "attic with 3 ports of 11")

	seen()
	l.plugs(at, "loft", 1, "", "", at)
	l.reads()
	page("somebody has given it another name", "loft with 3 ports of 11")
	waiting("nothing waits any more", "0")

	// A virtual machine has made-up MAC addresses, which say nothing about whose they are. So its name goes on waiting.
	seen()
	v := snmptest.NewView()
	v.Set("1.3.6.1.2.1.1.1.0", snmptest.Str("Example Host 2")).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.32473.1.9")).Set("1.3.6.1.2.1.1.5.0", snmptest.Str("machine"))
	v.Row("1.3.6.1.2.1.2.2.1", "1", snmptest.Columns{
		1: snmptest.Int(1), 2: snmptest.Str("eth0"), 3: snmptest.Int(6), 4: snmptest.Int(1500), 5: snmptest.Gauge(1_000_000_000), 6: snmptest.Bytes(2, 0, 0x5e, 0, 0x53, 1), 7: snmptest.Int(1), 8: snmptest.Int(1),
	})
	its := l.agents[at]
	l.agents[at] = snmptest.New(t, snmptest.Options{Community: l.community, Contexts: map[string]*snmptest.View{"": v}})
	l.reads()
	page("a virtual machine answers", "loft with 3 ports of 11")
	waiting("its name waits", "1")
	l.agents[at] = its
	l.reads()
	page("the switch is back", "loft with 3 ports of 11")
	waiting("nothing waits any more", "0")

	seen()
	l.plugs(at, "stranger", 2, "", "", at)
	l.reads()
	page("other hardware answers", "loft with 3 ports of 11")
	waiting("nothing is left of that", "0")
	l.writesConfig()
	if n := l.asks(); n != 0 {
		t.Errorf("other hardware is there, and the eye has a login for %d", n)
	}

	// It's a replacement.
	l.stands(at, "stranger", 2)
	l.press(at)
	l.reads()
	page("somebody has pressed for that one", "stranger with 3 ports of 12")
}
