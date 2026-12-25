//go:build integration

package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationHiddenDevices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.viewer()
	add := func(org, id, status, mac, name, ip string, hidden time.Time) {
		f.device(org, id, status)
		f.exec(`UPDATE devices SET status_at = $3, randomized = $4 WHERE org_id = $1 AND device_id = $2`, org, id, hidden, strings.HasPrefix(mac, "da"))
		if mac != "" {
			f.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ($1, $2, $3, CASE WHEN $4 THEN '' ELSE 'Example Systems' END)`, org, mac, id, strings.HasPrefix(mac, "da"))
		}
		if name != "" {
			f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ($1, $2, 'dhcp', $3, $4, $4)`, org, id, name, noon)
		}
		if ip != "" {
			f.bind(org, id, "lan", ip, noon.Add(-48*time.Hour), "retired", noon)
		}
	}
	day := 24 * time.Hour
	add("acme", "phone", "retired", "da:a1:19:91:3f:a2", "iPhone", "192.0.2.10", noon.Add(-day))
	add("acme", "other", "retired", "da:a1:19:00:53:07", "iPhone", "192.0.2.11", noon.Add(-2*day))
	add("acme", "press", "retired", "00:00:5e:00:53:08", "print-shop.example.test", "198.51.100.10", noon.Add(-3*day))
	add("acme", "bare", "retired", "", "", "2001:db8::7", noon.Add(-4*day))
	add("acme", "here", "active", "da:a1:19:00:53:09", "iPhone", "192.0.2.12", noon)
	add("acme", "quiet", "stale", "da:a1:19:00:53:0a", "iPhone", "192.0.2.13", noon)
	add("other", "foreign", "retired", "da:a1:19:91:3f:a2", "iPhone", "192.0.2.10", noon)
	b := f.as("acme-viewer")
	ask := func(req *apiv1.ListHiddenDevicesRequest) (*apiv1.ListHiddenDevicesResponse, string) {
		t.Helper()
		resp := call(t, b.devices().ListHiddenDevices, req)
		var ids []string
		for _, d := range resp.GetDevices() {
			ids = append(ids, d.GetDevice().GetId())
		}
		return resp, strings.Join(ids, " ")
	}
	for search, want := range map[string]string{
		"": "phone other press bare", "iphone": "phone other", "SHOP": "press", "iphone ·91:3f:a2": "phone", "·91:3f:a2": "phone", "91-3F-A2": "phone", "da:a1:19": "phone other", "00005e005308": "press",
		"192.0.2.10": "phone", "192.0.2": "phone other", "192.0.2.": "phone other", "198.51": "press", "2001:db8::7": "bare", "192.0.2.12": "", "nobody": "", "%": "", "iphone 198.51": "",
	} {
		if resp, ids := ask(&apiv1.ListHiddenDevicesRequest{Search: search}); ids != want || resp.GetTotal() != uint64(len(strings.Fields(want))) {
			t.Errorf("%q finds %q, %d in all; want %q", search, ids, resp.GetTotal(), want)
		}
	}
	resp, _ := ask(&apiv1.ListHiddenDevicesRequest{})
	got := func(d *apiv1.HiddenDevice) string {
		return fmt.Sprintf("%s, %s %s, %v, at %s in %s, seen %s, hidden %s", d.GetDevice().GetName(), d.GetMac(), d.GetVendor(), d.GetRandomized(), d.GetLastIp(), d.GetAddressSpace().GetName(),
			noon.Sub(d.GetLastSeenAt().AsTime()), noon.Sub(d.GetHiddenAt().AsTime()))
	}
	for i, want := range []string{
		"iPhone ·91:3f:a2, da:a1:19:91:3f:a2 , true, at 192.0.2.10 in acme LAN, seen 0s, hidden 24h0m0s",
		"iPhone ·00:53:07, da:a1:19:00:53:07 , true, at 192.0.2.11 in acme LAN, seen 0s, hidden 48h0m0s",
		"print-shop.example.test, 00:00:5e:00:53:08 Example Systems, false, at 198.51.100.10 in acme LAN, seen 0s, hidden 72h0m0s",
		"2001:db8::7,  , false, at 2001:db8::7 in acme LAN, seen 0s, hidden 96h0m0s",
	} {
		if d := got(resp.GetDevices()[i]); d != want {
			t.Errorf("it says\n%s\nwant\n%s", d, want)
		}
	}
	if resp, ids := ask(&apiv1.ListHiddenDevicesRequest{PageSize: 3, Page: 2}); ids != "bare" || resp.GetLastPage() != 2 || resp.GetTotal() != 4 {
		t.Errorf("the second page has %q, of %d on %d", ids, resp.GetTotal(), resp.GetLastPage())
	}
	f.exec(`UPDATE devices SET visitor_since = $1 WHERE org_id = 'acme' AND device_id IN ('phone', 'other')`, noon.Add(-5*day))
	yes, no := true, false
	for _, c := range []struct {
		visitors *bool
		search   string
		want     string
		visiting uint64
	}{{&yes, "", "phone other", 2}, {&no, "", "press bare", 2}, {nil, "", "phone other press bare", 2}, {&yes, "91:3f:a2", "phone", 1}, {&no, "91:3f:a2", "", 1}, {&yes, "shop", "", 0}} {
		if resp, ids := ask(&apiv1.ListHiddenDevicesRequest{Visitors: c.visitors, Search: c.search}); ids != c.want || resp.GetTotal() != uint64(len(strings.Fields(c.want))) || resp.GetVisitors() != c.visiting {
			t.Errorf("visitors %v, %q: %q, %d in all, %d visitors", c.visitors, c.search, ids, resp.GetTotal(), resp.GetVisitors())
		}
	}
	// Somebody has chosen its type since, so it's no visitor any more, as on its own page.
	f.exec(`INSERT INTO device_type_choices (org_id, device_id, type, chosen_by, chosen_at) SELECT 'acme', 'phone', 'printer', min(user_id), $1 FROM users WHERE org_id = 'acme'`, noon)
	if resp, ids := ask(&apiv1.ListHiddenDevicesRequest{Visitors: &yes}); ids != "other" || resp.GetVisitors() != 1 || resp.GetDevices()[0].GetVisitor() != true {
		t.Errorf("the visitors are %q, %d in all", ids, resp.GetVisitors())
	}
	if resp, ids := ask(&apiv1.ListHiddenDevicesRequest{Visitors: &no}); ids != "phone press bare" || resp.GetTotal() != 3 || resp.GetDevices()[0].GetVisitor() {
		t.Errorf("the others are %q, %d in all", ids, resp.GetTotal())
	}
	refused(t, "a page that's too long", b.devices().ListHiddenDevices, &apiv1.ListHiddenDevicesRequest{PageSize: 101}, connect.CodeInvalidArgument, "at most 100")
	refused(t, "too many words", b.devices().ListHiddenDevices, &apiv1.ListHiddenDevicesRequest{Search: "a b c d e f"}, connect.CodeInvalidArgument, "the most is 5")

	// Its page says so, and since when.
	d := call(t, b.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: "phone"}).GetDevice()
	if d.GetStatus() != apiv1.Status_STATUS_RETIRED || !d.GetHiddenAt().AsTime().Equal(noon.Add(-day)) {
		t.Errorf("the page says %s since %s", d.GetStatus(), d.GetHiddenAt().AsTime())
	}
	if d := call(t, b.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: "quiet"}).GetDevice(); d.GetHiddenAt() != nil {
		t.Errorf("one that isn't hidden is so since %s", d.GetHiddenAt().AsTime())
	}
}

// In a network with visitors, most devices are hidden after a few years.
func TestIntegrationManyHiddenDevices(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	f := newFixtureOn(t, db.App)
	f.networks()
	f.viewer()
	const devices = 100_000
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || i, 1, 'mac', 'retired', $2::timestamptz - i * interval '1 minute', true, 'hq', $2, $2, $2, $2 FROM generate_series(0, $1::integer - 1) i`, devices, noon)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) SELECT 'acme', ('da:a1:19:' || to_hex(i / 65536) || ':' || to_hex(i / 256 % 256) || ':' || to_hex(i % 256))::macaddr, 'd' || i FROM generate_series(0, $1::integer - 1) i`, devices)
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) SELECT 'acme', 'd' || i, 'dhcp', 'iPhone', $2, $2 FROM generate_series(0, $1::integer - 1) i`, devices, noon)
	f.exec(`UPDATE devices SET visitor_since = $1 WHERE org_id = 'acme'`, noon)
	f.exec(`INSERT INTO device_type_choices (org_id, device_id, type, chosen_by, chosen_at) SELECT 'acme', 'd' || i, 'printer', (SELECT min(user_id) FROM users WHERE org_id = 'acme'), $1 FROM generate_series(0, 1999) i`, noon)
	analyze(t, db)
	b := f.as("acme-viewer")
	for _, search := range []string{"", "iphone", "iphone ·01:86:9f", "192.0.2"} {
		var took []time.Duration
		for range 3 {
			start := time.Now()
			call(t, b.devices().ListHiddenDevices, &apiv1.ListHiddenDevicesRequest{Search: search})
			took = append(took, time.Since(start))
		}
		t.Logf("%q takes %s", search, slices.Min(took))
		if best := slices.Min(took); best > 5*time.Second {
			t.Errorf("%q takes %s", search, best)
		}
	}
}
