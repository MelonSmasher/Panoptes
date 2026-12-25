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
		kind                       string
		want                       time.Time
	}{
		"an eye saw it hours ago":              {ip: "192.0.2.20", eye: ago(3 * time.Hour), router: noon, want: ago(3 * time.Hour)},
		"an eye saw it a while ago":            {ip: "192.0.2.21", eye: ago(50 * time.Minute), router: noon},
		"it announced something since":         {ip: "192.0.2.22", eye: ago(3 * time.Hour), presence: ago(5 * time.Minute), router: noon},
		"it announced something back then":     {ip: "192.0.2.23", eye: ago(3 * time.Hour), presence: ago(2 * time.Hour), router: noon, want: ago(2 * time.Hour)},
		"a switch has it":                      {ip: "192.0.2.24", eye: ago(3 * time.Hour), swtch: noon, router: noon},
		"only its name has been looked up":     {ip: "192.0.2.25", eye: ago(3 * time.Hour), name: noon, router: noon, want: ago(3 * time.Hour)},
		"only routers have ever known it":      {ip: "192.0.2.26", router: noon},
		"the router has forgotten it too":      {ip: "192.0.2.27", eye: ago(3 * time.Hour), router: ago(3 * time.Hour)},
		"no router knows it":                   {ip: "192.0.2.28", eye: ago(3 * time.Hour)},
		"it's polled, so that says it's there": {ip: "192.0.2.29", eye: ago(3 * time.Hour), router: noon, kind: "infrastructure"},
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
		wanted[id], byIP[tt.ip] = tt.want, id
		holders, err := b.addresses().ListAddressHolders(t.Context(), connect.NewRequest(&apiv1.ListAddressHoldersRequest{Ip: tt.ip, AddressSpaceId: "lan"}))
		if err != nil || len(holders.Msg.GetHolders()) != 1 {
			t.Fatalf("%s: %v, %v", name, holders, err)
		}
		if got := holders.Msg.GetHolders()[0].GetRememberedSince(); (got == nil) != tt.want.IsZero() || got != nil && !got.AsTime().Equal(tt.want) {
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
	f.ranged("acme", "servers", "lan", "192.0.2.0/27", "eth0")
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
