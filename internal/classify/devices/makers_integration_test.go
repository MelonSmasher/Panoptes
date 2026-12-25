//go:build integration

package devices

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// probably returns who probably made a device and why, and whether that was news for the index.
func (w *world) probably(id string) string {
	w.t.Helper()
	w.exec(`DELETE FROM outbox`)
	w.work()
	rows, _ := w.pool.Query(w.ctx, `SELECT m.mac::text || ' ' || p.maker || ' ' || p.because FROM probable_makers p JOIN device_macs m USING (org_id, device_id, mac) WHERE p.org_id = 'acme' AND p.device_id = $1 ORDER BY 1`, id)
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		w.t.Fatal(err)
	}
	if w.count(`SELECT count(*) FROM outbox WHERE subject LIKE '%' || $1 || '%'`, id) > 0 {
		list = append(list, "indexed")
	}
	return strings.Join(list, "; ")
}

func TestIntegrationProbableMaker(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	// A block of a maker of network gear, with the bit set, and a phone that has one by chance.
	near := func(mac identity.MAC, n int) string {
		w.exec(`UPDATE device_macs SET mac = $1::text::macaddr WHERE mac = $2::text::macaddr`, mac.String(), macOf(n).String())
		w.exec(`UPDATE bindings SET mac = $1::text::macaddr WHERE mac = $2::text::macaddr`, mac.String(), macOf(n).String())
		return mac.String()
	}
	w.device("gateway", 1, "")
	w.device("phone", 2, "")
	w.device("container", 3, "")
	gateway := near(identity.MAC{0x02, 0x00, 0x0c, 0, 0x53, 1}, 1) // 00:00:0c is Cisco's
	near(identity.MAC{0x02, 0x00, 0x0c, 0, 0x53, 2}, 2)
	near(identity.MAC{0x02, 0x42, 0xac, 0x11, 0, 2}, 3)
	w.exec(`UPDATE devices SET randomized = true`)
	for _, id := range []string{"gateway", "phone", "container"} {
		if got := w.probably(id); strings.Contains(got, "Cisco") {
			t.Errorf("by its address alone, the %s has %s", id, got)
		}
	}

	upnp := func(manufacturer string) *enrichv1.Service {
		return &enrichv1.Service{Port: 1900, Protocol: "upnp", Upnp: &enrichv1.Upnp{Manufacturer: manufacturer}}
	}
	w.service("gateway", 1, upnp("Cisco\x00 Systems"))
	want := gateway + ` Cisco Systems upnp.manufacturer "Cisco\x00 Systems"; indexed`
	if got := w.probably("gateway"); got != want {
		t.Errorf("the gateway has %s, want %s", got, want)
	}
	w.exec(`INSERT INTO classify_queue (org_id, device_id, baseline) VALUES ('acme', 'gateway', false)`)
	if got := w.probably("gateway"); got != strings.TrimSuffix(want, "; indexed") {
		t.Errorf("another look at the same gives %s", got)
	}
	if n := w.count(`SELECT count(*) FROM device_macs WHERE vendor <> ''`); n != 0 {
		t.Errorf("%d addresses count as registered", n)
	}
	w.service("gateway", 1, upnp("Somebody else"))
	if got := w.probably("gateway"); got != "indexed" {
		t.Errorf("once it says something else, it has %s", got)
	}

	// Another of its addresses is registered to them, and then it's another device's.
	w.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', '00:00:0c:00:53:09', 'gateway', 'Cisco Systems')`)
	if got, want := w.probably("gateway"), gateway+` Cisco Systems vendor "Cisco Systems"; indexed`; got != want {
		t.Errorf("with another address of theirs, it has %s, want %s", got, want)
	}
	w.merge("gateway", "phone")
	if got := w.probably("phone"); strings.Count(got, `vendor "Cisco Systems"`) != 2 {
		t.Errorf("after they were merged, it has %s", got)
	}
}

// Being an eye's gateway says what an unknown device is, and speaks for its maker. It's gone as soon as that is.
func TestIntegrationDefaultGateway(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'office', 'East', 'lan')`)
	w.device("gateway", 1, "")
	w.device("thief", 2, "")
	w.exec(`UPDATE device_macs SET mac = '02:00:0c:00:53:01' WHERE device_id = 'gateway'`)
	w.want("gateway", "unknown")
	w.exec(`INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at, device_id) VALUES ('acme', 'east', 'eth0', '192.0.2.1', '02:00:0c:00:53:01', $1, 'gateway')`, w.now)
	w.queued("gateway")
	if got := w.probably("gateway"); got != "02:00:0c:00:53:01 Cisco Systems gateway; indexed" {
		t.Errorf("it's made by %q", got)
	}
	w.want("gateway", "router")
	w.exec(`UPDATE eye_gateways SET next_mac = '02:00:5e:00:00:02', next_since = $1, said_at = $1`, w.now)
	w.queued()
	w.want("thief", "unknown")
	w.exec(`DELETE FROM eye_gateways`)
	w.queued("gateway")
	if got := w.probably("gateway"); got != "indexed" {
		t.Errorf("once it's no gateway any more, it's made by %q", got)
	}
	w.want("gateway", "unknown")
}
