//go:build integration

package api

import (
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

// A router's cache keeps who has left, so that's not the same as being there. A device's page, an address's, a range's and what a
// search finds all say the same about that.
func TestIntegrationOnlyARouterRemembers(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	f.viewer()
	b := f.as("acme-viewer")
	ago := func(d time.Duration) time.Time { return noon.Add(-d) }
	wanted, byIP := map[string]time.Time{}, map[string]string{}
	same := func(where, id string, got *timestamppb.Timestamp) {
		t.Helper()
		if want := wanted[id]; (got == nil) != want.IsZero() || got != nil && !got.AsTime().Equal(want) {
			t.Errorf("%s: %s is only remembered since %v, want %v", where, id, got.AsTime(), want)
		}
	}
	for name, tt := range map[string]struct {
		ip                         string
		eye, presence, swtch, name time.Time // who noticed it last, if anybody
		router                     time.Time
		reached                    time.Time // when the router had just reached it, if that says so
		constant                   bool      // it says so of everybody
		stale                      bool
		listed                     bool // by a router that says whom it reaches
		kind                       string
		want                       time.Time
	}{
		"an eye saw it hours ago":               {ip: "192.0.2.20", eye: ago(3 * time.Hour), router: noon, want: ago(3 * time.Hour)},
		"an eye saw it a while ago":             {ip: "192.0.2.21", eye: ago(50 * time.Minute), router: noon},
		"it announced something since":          {ip: "192.0.2.22", eye: ago(3 * time.Hour), presence: ago(5 * time.Minute), router: noon},
		"it announced something back then":      {ip: "192.0.2.23", eye: ago(3 * time.Hour), presence: ago(2 * time.Hour), router: noon, want: ago(2 * time.Hour)},
		"a switch has it":                       {ip: "192.0.2.24", eye: ago(3 * time.Hour), swtch: noon, router: noon},
		"only its name has been looked up":      {ip: "192.0.2.25", eye: ago(3 * time.Hour), name: noon, router: noon, want: ago(3 * time.Hour)},
		"only routers have ever known it":       {ip: "192.0.2.26", router: noon},
		"a router reached it hours ago":         {ip: "192.0.2.30", router: noon, reached: ago(5 * time.Hour), want: ago(5 * time.Hour)},
		"a router has just reached it":          {ip: "192.0.2.31", router: noon, reached: noon},
		"after an eye had seen it":              {ip: "192.0.2.32", eye: ago(9 * time.Hour), router: noon, reached: ago(5 * time.Hour), want: ago(5 * time.Hour)},
		"a router that says so of everybody":    {ip: "192.0.2.33", eye: ago(9 * time.Hour), router: noon, reached: noon, constant: true, want: ago(9 * time.Hour)},
		"it's gone since":                       {ip: "192.0.2.34", router: noon, reached: ago(30 * time.Hour), stale: true, want: ago(30 * time.Hour)},
		"it's gone, and there never was a sign": {ip: "192.0.2.35", router: noon, listed: true, stale: true, want: daysAgo(3)},
		"the router has forgotten it too":       {ip: "192.0.2.27", eye: ago(3 * time.Hour), router: ago(3 * time.Hour)},
		"no router knows it":                    {ip: "192.0.2.28", eye: ago(3 * time.Hour)},
		"it's polled, so that says it's there":  {ip: "192.0.2.29", eye: ago(3 * time.Hour), router: noon, kind: "infrastructure"},
	} {
		id := "d-" + tt.ip[len("192.0.2."):]
		f.device("acme", id, "active")
		f.bind("acme", id, "lan", tt.ip, daysAgo(3), "", time.Time{})
		if tt.kind != "" {
			f.exec(`UPDATE devices SET kind = $2 WHERE device_id = $1`, id, tt.kind)
		}
		f.exec(`UPDATE bindings SET sources = (SELECT coalesce(jsonb_agg(jsonb_build_object('method', m, 'reporter', 'x', 'first', at, 'last', at)), '[]')
			FROM (VALUES ('arp', $2::timestamptz), ('mdns_name', $3), ('snmp_neighbors', $4)) v (m, at) WHERE at > '2000-01-01') WHERE device_id = $1`, id, tt.eye, tt.name, tt.router)
		f.exec(`INSERT INTO device_macs (org_id, device_id, mac, presence) SELECT 'acme', $1, ('00:00:5e:00:53:' || right($2, 2))::macaddr, jsonb_build_array(jsonb_build_object('space', 'lan', 'sources',
			(SELECT coalesce(jsonb_agg(jsonb_build_object('method', m, 'reporter', 'x', 'first', at, 'last', at)), '[]') FROM (VALUES ('mdns', $3::timestamptz), ('snmp_fdb', $4)) v (m, at) WHERE at > '2000-01-01')))`,
			id, tt.ip, tt.presence, tt.swtch)
		if tt.listed {
			f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) SELECT 'acme', $1, $1, '203.0.113.250', site_id, 'lan' FROM devices WHERE device_id = $2`, "r-"+id, id)
			f.exec(`INSERT INTO router_states (org_id, infrastructure_device_id, told_from, told_until, shown) VALUES ('acme', $1, $2, $3, true)`, "r-"+id, daysAgo(3), noon)
			f.exec(`UPDATE bindings SET mac = ('00:00:5e:00:53:' || right($2, 2))::macaddr WHERE device_id = $1`, id, tt.ip)
			f.exec(`INSERT INTO router_listings (org_id, listing_id, infrastructure_device_id, address_space_id, ip, mac, first_at, poll_interval, stated_from) VALUES ('acme', $1, $1, 'lan', $2::text::inet, ('00:00:5e:00:53:' || right($2, 2))::macaddr, $3, '5 minutes', $3)`, "r-"+id, tt.ip, daysAgo(3))
		}
		if !tt.reached.IsZero() {
			f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) SELECT 'acme', $1, $1, $3::text::inet, site_id, 'lan' FROM devices WHERE device_id = $2`, "r-"+id, id, "203.0.113."+tt.ip[len("192.0.2."):])
			f.exec(`INSERT INTO router_states (org_id, infrastructure_device_id, told_from, told_until, shown) VALUES ('acme', $1, $2, $3, $4)`, "r-"+id, daysAgo(3), noon, !tt.constant)
			f.exec(`INSERT INTO router_reached (org_id, infrastructure_device_id, address_space_id, ip, mac, first_at, last_at) VALUES ('acme', $1, 'lan', $2::text::inet, ('00:00:5e:00:53:' || right($2, 2))::macaddr, $3, $3)`, "r-"+id, tt.ip, tt.reached)
		}
		if tt.stale {
			f.exec(`UPDATE bindings SET closed_at = $2, close_reason = 'absent', relevant_until = $2::timestamptz + interval '8 days' WHERE device_id = $1`, id, noon)
			f.exec(`UPDATE devices SET status = 'stale', last_seen = $2 WHERE device_id = $1`, id, noon)
		}
		device, err := b.devices().GetDevice(t.Context(), connect.NewRequest(&apiv1.GetDeviceRequest{DeviceId: id}))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := device.Msg.GetDevice().GetRememberedSince(); (got == nil) != tt.want.IsZero() || got != nil && !got.AsTime().Equal(tt.want) {
			t.Errorf("%s: its page says it's only remembered since %v, want %v", name, got.AsTime(), tt.want)
		}
		x.store(searchable("acme", id, 0, func(d *indexer.Device) {
			d.Bindings = []indexer.Binding{has(indexer.Ref{ID: "lan", Name: "LAN"}, tt.ip, true)}
		}))
		if wanted[id], byIP[tt.ip] = tt.want, id; tt.stale {
			wanted[id] = time.Time{} // it's gone, so nobody says that it may be there
		}
		holders, err := b.addresses().ListAddressHolders(t.Context(), connect.NewRequest(&apiv1.ListAddressHoldersRequest{Ip: tt.ip, AddressSpaceId: "lan"}))
		if err != nil || len(holders.Msg.GetHolders()) != 1 {
			t.Fatalf("%s: %v, %v", name, holders, err)
		}
		if got := holders.Msg.GetHolders()[0].GetRememberedSince(); !tt.stale && ((got == nil) != tt.want.IsZero() || got != nil && !got.AsTime().Equal(tt.want)) {
			t.Errorf("%s: the address's page says it's only remembered since %v, want %v", name, got.AsTime(), tt.want)
		}
	}

	found, _ := b.find(&apiv1.SearchRequest{Query: "net:192.0.2.0/24"})
	if len(found.GetHits()) != len(wanted) {
		t.Errorf("the search has %d of %d", len(found.GetHits()), len(wanted))
	}
	for _, h := range found.GetHits() {
		same("the search", h.GetDeviceId(), h.GetRememberedSince())
	}
	f.ranged("acme", "servers", "lan", "192.0.2.0/26", "eth0")
	listed := 0
	for _, a := range call(t, b.addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "servers"}).GetStretches() {
		if id := byIP[a.GetFirst()]; id != "" {
			listed++
			same("the range", id, a.GetRememberedSince())
		}
	}
	if listed != len(wanted) {
		t.Errorf("the range has %d of %d", listed, len(wanted))
	}
}

// Two devices have the same MAC address, each in an address space of its own. A router that had just reached the one
// spoke for the other as well.
func TestIntegrationARouterSpeaksForItsOwnNetwork(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.viewer()
	b := f.as("acme-viewer")
	const mac = "00:00:5e:00:53:77"
	ago := func(d time.Duration) time.Time { return noon.Add(-d) }
	f.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'clone', 'Clone') ON CONFLICT DO NOTHING`)
	reached := map[string]time.Time{"here": ago(5 * time.Hour), "there": noon}
	for id, space := range map[string]string{"here": "lan", "there": "clone"} {
		f.device("acme", id, "active")
		f.bind("acme", id, space, "192.0.2.77", daysAgo(3), "", time.Time{})
		f.exec(`UPDATE bindings SET sources = jsonb_build_array(jsonb_build_object('method', 'snmp_neighbors', 'reporter', 'x', 'first', $2::timestamptz, 'last', $2::timestamptz)) WHERE device_id = $1`, id, noon)
		// The one that had it first has it everywhere else.
		owns := space
		if id == "here" {
			owns = ""
		}
		f.exec(`INSERT INTO device_macs (org_id, device_id, mac, address_space_id) VALUES ('acme', $1, $2::text::macaddr, $3)`, id, mac, owns)
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) SELECT 'acme', $1, $1, '203.0.113.7', site_id, $3 FROM devices WHERE device_id = $2`, "r-"+id, id, space)
		f.exec(`INSERT INTO router_states (org_id, infrastructure_device_id, told_from, told_until, shown) VALUES ('acme', $1, $2, $3, true)`, "r-"+id, daysAgo(3), noon)
		f.exec(`INSERT INTO router_reached (org_id, infrastructure_device_id, address_space_id, ip, mac, first_at, last_at) VALUES ('acme', $1, $2, '192.0.2.77', $3::text::macaddr, $4, $4)`, "r-"+id, space, mac, reached[id])
	}
	for id, want := range map[string]time.Time{"here": reached["here"], "there": {}} {
		device, err := b.devices().GetDevice(t.Context(), connect.NewRequest(&apiv1.GetDeviceRequest{DeviceId: id}))
		if err != nil {
			t.Fatal(err)
		}
		if got := device.Msg.GetDevice().GetRememberedSince(); (got == nil) != want.IsZero() || got != nil && !got.AsTime().Equal(want) {
			t.Errorf("%s: only remembered since %v, want %v", id, got.AsTime(), want)
		}
	}
}
