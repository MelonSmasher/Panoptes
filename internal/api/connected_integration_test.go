//go:build integration

package api

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	gocmp "github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// campus has the switch core and access points of several makers on it:
//   - Attic (0/2) is polled and says what it is, but not who's there. Barn is connected to it over Wi-Fi.
//   - Dome is polled, and knows its devices itself: on a radio, and on a port that may be one.
//   - loft (0/5) isn't polled. It announces the MAC of its radio, which it doesn't use on the network.
//   - On 0/6 are two of them, so there's a small switch in between.
func (f *fixture) campus() {
	f.t.Helper()
	f.networks()
	mac := func(n int) string { return fmt.Sprintf("02:00:5e:00:00:%02x", n) }
	for i, id := range []string{"core-dev", "attic-dev", "dome-dev", "barn", "loft", "phone", "tablet", "laptop", "watch", "camera", "early", "tv", "printer", "guest"} {
		f.device("acme", id, "active")
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, mac(i), id)
	}
	f.exec(`UPDATE devices SET kind = 'infrastructure' WHERE device_id LIKE '%-dev'`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id) VALUES
		('acme', 'core', 'Core', '192.0.2.1', 'hq', 'lan', 'east', 'core-dev'), ('acme', 'attic', 'Attic', '192.0.2.2', 'hq', 'lan', 'east', 'attic-dev'),
		('acme', 'dome', 'Dome', '192.0.2.3', 'hq', 'lan', 'east', 'dome-dev')`)
	f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, forwarding_at) VALUES ('acme', 'core', $1, $1), ('acme', 'dome', $1, $1)`, noon)
	f.exec(`INSERT INTO infrastructure_vlans (org_id, infrastructure_device_id, vlan, name) VALUES ('acme', 'core', 30, 'guests')`)
	for id, typ := range map[string]string{"core-dev": "switch", "attic-dev": "WAP", "dome-dev": "WAP", "barn": "WAP"} {
		f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1, $2, 0.9, 'x', '[]', 1, $3)`, id, typ, noon)
	}
	f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical) VALUES
		('acme', 'core', '0/2', 2, 6, true), ('acme', 'core', '0/5', 5, 6, true), ('acme', 'core', '0/6', 6, 6, true), ('acme', 'dome', 'ath0', 1, 71, false), ('acme', 'dome', 'eth1', 2, 6, true)`)
	f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen, current, remote_device_id) VALUES
		('acme', 'core', '0/2', 'lldp', 'a', '', NULL, 'AP-1a2b', '{bridge,wlan_access_point}', '{}', $1::timestamptz - interval '3 days', $1, true, 'attic'),
		('acme', 'core', '0/5', 'lldp', 'l', '', '02:00:5e:00:0f:ff', 'ap-loft', '{bridge,wlan_access_point}', '{192.0.2.15}', $1::timestamptz - interval '3 days', $1, true, NULL),
		('acme', 'core', '0/6', 'lldp', 'x', '', NULL, 'ap-x', '{wlan_access_point}', '{}', $1, $1, true, NULL), ('acme', 'core', '0/6', 'lldp', 'y', '', NULL, 'ap-y', '{wlan_access_point}', '{}', $1, $1, true, NULL)`, noon)
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'loft', 'lan', '192.0.2.15', $1::text::macaddr, 'loft', 1, $2, $2, $2, '1 minute')`, mac(4), noon)
	at := func(n int, on, port string, since, last time.Duration, current bool) {
		f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('acme', $1::text::macaddr, 30, $2, $2 || '-dev', $3, $4, $5, $6)`,
			mac(n), on, port, noon.Add(-since), noon.Add(-last), current)
	}
	was := func(n int, port string, since, last time.Duration) {
		f.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason)
			VALUES ('acme', $1::text::macaddr, 30, 'core', 'core-dev', $2, $3, $4, $4, 'moved')`, mac(n), port, noon.Add(-since), noon.Add(-last))
	}
	const day = 24 * time.Hour
	at(3, "core", "0/2", 2*day, 0, true) // Barn
	at(4, "core", "0/5", 2*day, 0, true) // loft itself
	at(5, "core", "0/2", time.Hour, time.Hour, true)
	at(6, "core", "0/2", 2*time.Hour, time.Hour+time.Minute, false) // the tablet left, and nobody has seen it since
	was(7, "0/2", 5*time.Hour, 3*time.Hour)                         // the laptop went to Dome, twice
	was(7, "0/2", 9*time.Hour, 8*time.Hour)
	at(7, "dome", "ath0", 3*time.Hour, 0, true)
	was(8, "0/2", 6*time.Hour, 4*time.Hour) // the watch went to loft
	at(8, "core", "0/5", 4*time.Hour, 0, true)
	at(9, "core", "0/2", 20*day, 8*day, false) // too long ago
	f.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason)
		VALUES ('acme', $1::text::macaddr, 30, 'core', 'core-dev', '0/2', $2, $3, $4, 'retired')`, mac(14), noon.Add(-2*day-time.Hour), noon.Add(-2*day), noon.Add(-day)) // a visitor, who's hidden a day later
	was(10, "0/2", 6*day, 5*day)                   // before there was an access point on that port
	at(11, "dome", "eth1", 5*time.Hour, 0, true)   // the TV
	at(12, "core", "0/6", time.Hour, 0, true)      // the printer
	at(13, "core", "0/2", 30*time.Minute, 0, true) // the guest
}

// behindText is what a device is connected through, in a few words.
func behindText(b *apiv1.Behind) string {
	if b == nil {
		return "nothing"
	}
	text := b.GetDevice().GetId() + "/" + b.GetDevice().GetName()
	for _, w := range []struct {
		is   bool
		word string
	}{{b.GetAccessPoint(), "AP"}, {b.GetTellsNobody(), "silent"}, {b.GetNotRead(), "not read"}} {
		if w.is {
			text += ", " + w.word
		}
	}
	for _, o := range b.GetOtherAccessPoints() {
		text += ", or " + o.GetId()
	}
	return text
}

func TestIntegrationWhoIsOnAnAccessPoint(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.campus()
	list := func(id string) (*apiv1.ListConnectedResponse, error) {
		resp, err := f.as("acme-member").devices().ListConnected(t.Context(), connect.NewRequest(&apiv1.ListConnectedRequest{DeviceId: id}))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}
	for id, want := range map[string]string{
		"attic-dev": `on Core 0/2 at 12:00, or barn
			now guest at 0/2 since 11:30 seen 12:00
			now phone at 0/2 since 11:00 seen 12:00
			now barn at 0/2 since 12:00 seen 12:00
			left tablet at 0/2 since 10:00 seen 10:59
			left laptop at 0/2 since 07:00 seen 09:00, now on ath0 through nothing
			left watch at 0/2 since 06:00 seen 08:00, now on 0/5 through loft/ap-loft, AP, not read
			left  at 0/2 since 11:00 seen 12:00`,
		"loft": `on Core 0/5 at 12:00
			now watch at 0/5 since 08:00 seen 12:00`,
		"dome-dev": `on Dome ath0 at 12:00, its own
			on Dome eth1 at 12:00, its own
			now laptop at ath0 on a radio since 09:00 seen 12:00
			now tv at eth1 since 07:00 seen 12:00`,
		"barn": ``,
	} {
		resp, err := list(id)
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		clock := func(at interface{ AsTime() time.Time }) string { return at.AsTime().Format("15:04") }
		var got []string
		for _, p := range resp.GetPlaces() {
			line := fmt.Sprintf("on %s %s at %s", p.GetPort().GetDevice().GetName(), p.GetPort().GetPort(), clock(p.GetReadAt()))
			if p.GetItsOwn() {
				line += ", its own"
			}
			for _, o := range p.GetOtherAccessPoints() {
				line += ", or " + o.GetId()
			}
			got = append(got, line)
		}
		for i, all := range [][]*apiv1.ListConnectedResponse_Connected{resp.GetNow(), resp.GetLately()} {
			for _, c := range all {
				line := fmt.Sprintf("%s %s at %s", []string{"now", "left"}[i], c.GetDevice().GetId(), c.GetPort().GetPort())
				if c.GetOnRadio() {
					line += " on a radio"
				}
				line += fmt.Sprintf(" since %s seen %s", clock(c.GetSince()), clock(c.GetLastSeenAt()))
				if c.GetNowOn() != nil {
					line += ", now on " + c.GetNowOn().GetPort() + " through " + behindText(c.GetNowBehind())
				}
				if c.GetVlan() != 30 {
					t.Errorf("%s: %s is in VLAN %d", id, c.GetDevice().GetId(), c.GetVlan())
				}
				got = append(got, line)
			}
		}
		if int(resp.GetNowCount()) != len(resp.GetNow()) || int(resp.GetLatelyCount()) != len(resp.GetLately()) {
			t.Errorf("%s: it says that there are %d, and were %d", id, resp.GetNowCount(), resp.GetLatelyCount())
		}
		var lines []string
		for _, l := range strings.Split(want, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				lines = append(lines, l)
			}
		}
		if diff := gocmp.Diff(lines, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", id, diff)
		}
	}
	_, err := list("phone")
	wantCode(t, err, connect.CodeFailedPrecondition, "a phone")
	_, err = list("core-dev")
	wantCode(t, err, connect.CodeFailedPrecondition, "a switch")
	_, err = list("nobody")
	wantCode(t, err, connect.CodeNotFound, "a device that doesn't exist")

	// What the device's own page says.
	b := f.as("acme-member")
	for id, want := range map[string]string{
		"phone": "attic-dev/Attic, AP, silent, or barn", "watch": "loft/ap-loft, AP, not read", "loft": "nothing, an access point", "barn": "attic-dev/Attic, AP, silent, an access point",
		"laptop": "nothing, on an access point, on its radio", "tv": "nothing, on an access point", "printer": "nothing, several", "attic-dev": "an access point", "core-dev": "",
	} {
		d, err := b.device(id)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, l := range d.GetLocations() {
			if l.GetTo() != nil {
				continue
			}
			got = append(got, behindText(l.GetBehind()))
			for _, w := range []struct {
				is   bool
				word string
			}{{l.GetSeveralOnPort(), "several"}, {l.GetOnAccessPoint(), "on an access point"}, {l.GetOnRadio(), "on its radio"}} {
				if w.is {
					got = append(got, w.word)
				}
			}
		}
		if d.GetAccessPoint() {
			got = append(got, "an access point")
		}
		if text := strings.Join(got, ", "); text != want {
			t.Errorf("%s: got %q, want %q", id, text, want)
		}
	}

	// People can say what the Wi-Fi of a VLAN is called. That only goes for what's behind an access point, at that site.
	if _, err := f.pool.Exec(t.Context(), `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'annex', 'Annex', 'lan')`); err != nil {
		t.Fatal(err)
	}
	set := f.as("acme-admin").settings()
	wifi := func(id string) (names []string) {
		d, err := b.device(id)
		if err != nil {
			t.Fatal(err)
		}
		return d.GetLocations()[0].GetWifiNames()
	}
	call(t, set.AddWifiName, &apiv1.AddWifiNameRequest{SiteId: "annex", Vlan: 30, Name: "Annex"})
	call(t, set.AddWifiName, &apiv1.AddWifiNameRequest{SiteId: "hq", Vlan: 31, Name: "Staff"})
	if got := wifi("phone"); got != nil {
		t.Errorf("without a name for its VLAN here, the phone's Wi-Fi is %q", got)
	}
	call(t, set.AddWifiName, &apiv1.AddWifiNameRequest{SiteId: "hq", Vlan: 30, Name: " Guests "})
	call(t, set.AddWifiName, &apiv1.AddWifiNameRequest{SiteId: "hq", Vlan: 30, Name: "Attic guests"})
	for id, want := range map[string][]string{"phone": {"Attic guests", "Guests"}, "tv": {"Attic guests", "Guests"}, "printer": {"Attic guests", "Guests"}, "loft": nil} {
		if got := wifi(id); !slices.Equal(got, want) {
			t.Errorf("the Wi-Fi of %s is %q, want %q", id, got, want)
		}
	}
	if resp, err := list("attic-dev"); err != nil || len(resp.GetNow()[0].GetWifiNames()) != 2 || len(resp.GetLately()[0].GetWifiNames()) != 2 {
		t.Errorf("the access point's list has no names of Wi-Fi: %v", err)
	}
	// What sign-ins say stands apart from that, also if it's the same.
	f.exec(`INSERT INTO wifi_learned (org_id, site_id, vlan, name) VALUES ('acme', 'hq', 30, 'Guests'), ('acme', 'annex', 30, 'Elsewhere'), ('other', 'hq', 30, 'Not theirs')`)
	d, err := b.device("phone")
	if err != nil || !slices.Equal(d.GetLocations()[0].GetLearnedWifiNames(), []string{"Guests"}) || len(d.GetLocations()[0].GetWifiNames()) != 2 {
		t.Errorf("the phone is at %v: %v", d.GetLocations(), err)
	}
	if resp, err := list("attic-dev"); err != nil || !slices.Equal(resp.GetNow()[0].GetLearnedWifiNames(), []string{"Guests"}) {
		t.Errorf("the access point's list has no names from sign-ins: %v", err)
	}

	// A crowd is counted, and only the first of it are listed.
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
		SELECT 'acme', ('02:00:5e:01:' || lpad(to_hex(n / 256), 2, '0') || ':' || lpad(to_hex(n % 256), 2, '0'))::macaddr, 30, 'core', 'core-dev', '0/2', $1, $1, true FROM generate_series(1, 500) n`, noon)
	if resp, err := list("attic-dev"); err != nil || len(resp.GetNow()) != maxConnected || resp.GetNowCount() != 503 {
		t.Errorf("of a crowd, %d of %d are listed: %v", len(resp.GetNow()), resp.GetNowCount(), err)
	}
}

// What was read under another record of the same switch is that switch's, under the name that it has now.
func TestIntegrationWhoWasOnAnAccessPointOfTheSameSwitch(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.campus()
	f.device("acme", "scale", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '02:00:5e:00:00:70', 'scale')`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, out_of_service_at, same_as) VALUES ('acme', 'before', 'Before', '192.0.2.1', 'hq', 'lan', $1, 'core')`, noon)
	f.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason)
		VALUES ('acme', '02:00:5e:00:00:70', 30, 'before', 'core-dev', '0/2', $1, $2, $2, 'moved')`, noon.Add(-5*time.Hour), noon.Add(-4*time.Hour))
	for _, c := range call(t, f.as("acme-admin").devices().ListConnected, &apiv1.ListConnectedRequest{DeviceId: "attic-dev"}).GetLately() {
		if c.GetDevice().GetId() == "scale" {
			if p := c.GetPort(); p.GetDevice().GetId() != "core-dev" || p.GetDevice().GetName() != "Core" || p.GetPort() != "0/2" {
				t.Errorf("it was on %v, want 0/2 of Core", p)
			}
			return
		}
	}
	t.Error("whoever was there under the other record is missing")
}

// A move says between which access points it was, by who was on the ports then. That also goes for events that didn't
// know it, and for an access point that was plugged in elsewhere with everybody who's on it.
func TestIntegrationTimelineOfRoaming(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.campus()
	f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current, remote_device_id)
		VALUES ('acme', 'core', '0/9', 'lldp', 'a', '', 'AP-1a2b', '{bridge,wlan_access_point}', $1::timestamptz - interval '9 days', $1::timestamptz - interval '3 days', false, 'attic')`, noon)
	place := func(port string) *eventsv1.Location {
		device := "core-dev"
		if port == "ath0" {
			device = "dome-dev"
		}
		return &eventsv1.Location{SwitchDeviceId: device, Port: port, Vlan: proto.Uint32(30)}
	}
	for i, m := range []struct {
		ago      time.Duration
		from, to string
		roamed   bool
		want     string
	}{
		{time.Hour, "0/2", "0/5", false, "roamed from Attic to ap-loft"},
		{2 * time.Hour, "0/5", "ath0", true, "roamed from ap-loft to Dome"},
		{3 * time.Hour, "0/2", "0/7", false, "from Attic"},
		{4 * time.Hour, "0/6", "0/2", true, "roamed to Attic"},
		{4*24*time.Hour + time.Hour, "0/2", "0/9", false, "to Attic"},
		{3 * 24 * time.Hour, "0/9", "0/2", false, "roamed from Attic to Attic"},
	} {
		ev := &eventsv1.Event{OrgId: "acme", EventId: fmt.Sprint("e", i), DeviceId: proto.String("phone"), OccurredAt: at(m.ago),
			Detail: &eventsv1.Event_DeviceMoved{DeviceMoved: &eventsv1.DeviceMoved{From: place(m.from), To: place(m.to), Roamed: m.roamed}}}
		f.event(ev)
		resp, err := f.as("acme-member").devices().ListTimeline(t.Context(), connect.NewRequest(&apiv1.ListTimelineRequest{DeviceId: "phone"}))
		if err != nil {
			t.Fatal(err)
		}
		j := slices.IndexFunc(resp.Msg.GetEntries(), func(e *apiv1.TimelineEntry) bool {
			return e.GetMoved() != nil && e.GetAt().AsTime().Equal(ev.GetOccurredAt().AsTime())
		})
		if j < 0 {
			t.Fatalf("the move %v ago isn't there", m.ago)
		}
		moved := resp.Msg.GetEntries()[j].GetMoved()
		var got []string
		if moved.GetRoamed() {
			got = append(got, "roamed")
		}
		for word, ap := range map[string]*apiv1.Named{"from ": moved.GetFromAccessPoint(), "to ": moved.GetToAccessPoint()} {
			if ap != nil {
				got = append(got, word+ap.GetName())
			}
		}
		slices.SortFunc(got, func(a, b string) int {
			return cmp.Compare(strings.Index("roamed from to", a[:2]), strings.Index("roamed from to", b[:2]))
		})
		if text := strings.Join(got, " "); text != m.want {
			t.Errorf("%v ago, from %s to %s: %q, want %q", m.ago, m.from, m.to, text, m.want)
		}
	}
}
