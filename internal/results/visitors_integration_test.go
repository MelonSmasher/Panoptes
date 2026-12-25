//go:build integration

package results

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Nobody is scanned in a network for visitors but its own gear and what somebody knows, whoever's device it is, and that's
// decided for each address when the job is made.
func TestIntegrationVisitorsAreNotScanned(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	jobs := func(what string, want ...string) {
		t.Helper()
		w.clean()
		var got []string
		for _, j := range w.issue() {
			for _, x := range append(j.GetTargets(), j.GetNearTargets()...) {
				ip, _ := netip.AddrFromSlice(x.GetIp())
				got = append(got, fmt.Sprintf("%s %s", j.GetDeviceId(), ip))
			}
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			t.Errorf("%s: jobs for %q, want %q", what, got, want)
		}
	}
	state := func(what, device string, want State) {
		t.Helper()
		list, err := Scans(t.Context(), dbtest.AppOf(w.pool), "acme", "", w.now)
		if err != nil || len(list) != 0 {
			t.Fatalf("no device: %v, %v", list, err)
		}
		list, err = Scans(t.Context(), dbtest.AppOf(w.pool), "acme", identity.DeviceID(device), w.now)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 || list[0].State != want {
			t.Errorf("%s: %+v, want state %d", what, list, want)
		}
	}
	for _, id := range []string{"gateway", "guest", "laptop", "phone", "switch", "tv"} {
		w.device(id)
	}
	w.bind("guest", "lan", "203.0.113.20")
	w.bind("tv", "lan", "203.0.113.21")
	w.bind("gateway", "lan", "203.0.113.1")
	w.bind("switch", "lan", "203.0.113.2")
	// One of ours, which also has its address in the office.
	w.bind("laptop", "lan", "203.0.113.30")
	w.bind("laptop", "lan", "192.0.2.30")
	// Its IPv6 address is in no network that anybody has marked. It was last seen among the visitors.
	w.bind("phone", "lan", "2001:db8:50::7")
	w.exec(`UPDATE bindings SET visitor_network_id = 'v1' WHERE device_id = 'phone'`)
	w.exec(`UPDATE devices SET known = true WHERE device_id = 'tv'`)
	w.exec(`UPDATE devices SET kind = 'infrastructure' WHERE device_id = 'gateway'`)
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan') ON CONFLICT DO NOTHING`)
	w.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'sw', 'sw', '203.0.113.2', 'hq', 'lan')`)
	w.exec(`INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, marked_at) VALUES ('acme', 'v1', 'lan', '203.0.113.0/24', now())`)

	jobs("in a network for visitors", "gateway 203.0.113.1", "laptop 192.0.2.30", "switch 203.0.113.2", "tv 203.0.113.21")
	jobs("and a minute later")
	state("the guest", "guest", Visiting)
	state("the phone", "phone", Visiting)
	if err := w.request("guest"); err != nil {
		t.Fatal(err)
	}
	jobs("although somebody asks for it")
	w.clean()
	w.want("and nobody wakes it up every minute", `SELECT due_at::text FROM enrichment_schedule WHERE device_id = 'guest'`, "infinity")

	w.exec(`UPDATE visitor_networks SET scan = true`)
	jobs("once visitors are to be scanned there", "guest 203.0.113.20", "phone 2001:db8:50::7")

	// Whoever is due while the network is marked again isn't scanned, and is again without the mark.
	w.exec(`UPDATE visitor_networks SET scan = false`)
	w.exec(`UPDATE enrichment_schedule SET due_at = $1, job_id = NULL, issued_at = NULL, asked_at = NULL WHERE device_id IN ('guest', 'phone', 'laptop')`, w.now)
	jobs("with the mark again", "laptop 192.0.2.30")

	// Nobody knows which network these addresses are in: one from before the mark, and one on an interface that the office
	// shares with the guests. That's no reason to scan a visitor there, or whoever could be one. It is for one of ours.
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'mix4', 'hq', 'lan', $1, 'attached', '10.70.1.0/24', 'vlan70'), ('acme', 'mix4g', 'hq', 'lan', $1, 'attached', '203.0.113.0/24', 'vlan70'), ('acme', 'mix6', 'hq', 'lan', $1, 'attached', '2001:db8:70::/64', 'vlan70')`, w.eye())
	for id, ip := range map[string]string{"old": "2001:db8:99::7", "mixed": "2001:db8:70::7", "untold": "2001:db8:70::8", "ours": "2001:db8:70::9"} {
		w.device(id)
		w.bind(id, "lan", ip)
	}
	w.exec(`UPDATE devices SET visitor_since = $1 WHERE device_id IN ('old', 'mixed')`, w.now)
	w.exec(`UPDATE devices SET untold = true WHERE device_id = 'untold'`)
	jobs("where nobody knows the network", "ours 2001:db8:70::9")
	state("the one from before the mark", "old", Visiting)
	w.exec(`UPDATE devices SET untold = false WHERE device_id = 'untold'`)
	jobs("once it's known that it's one of ours", "untold 2001:db8:70::8")

	// Once a visitor is hidden, nothing of it stays in the schedule. One of ours can come back.
	w.exec(`UPDATE devices SET visitor_since = $1, status = 'retired' WHERE device_id = 'guest'`, w.now)
	w.exec(`UPDATE devices SET status = 'retired' WHERE device_id = 'laptop'`)
	w.clean()
	w.want("whose rows stay once they're hidden", `SELECT string_agg(DISTINCT device_id, ' ' ORDER BY device_id) FROM enrichment_schedule WHERE device_id IN ('guest', 'laptop')`, "laptop")
	w.exec(`UPDATE devices SET visitor_since = NULL, status = 'active'`)
	w.exec(`DELETE FROM bindings WHERE device_id IN ('old', 'mixed')`)
	w.exec(`UPDATE visitor_networks SET removed_at = now()`)
	jobs("without the mark", "guest 203.0.113.20", "phone 2001:db8:50::7")
}
