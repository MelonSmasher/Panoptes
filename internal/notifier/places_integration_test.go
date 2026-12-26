//go:build integration

package notifier

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
)

// switches adds two at hq, "core" and "attic". Port 0/7 of core is labeled.
func (w *world) switches(t testing.TB) {
	t.Helper()
	w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', unnest(ARRAY['sw1', 'sw2']), 1, 'infrastructure', 'active', now(), false, 'hq', now(), now(), now()`)
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES
		('acme', 'i1', 'core', '192.0.2.251', 'hq', 'lan', 'sw1'), ('acme', 'i2', 'attic', '192.0.2.252', 'hq', 'lan', 'sw2')`)
	w.exec(t, `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, alias) VALUES
		('acme', 'i1', '0/7', 7, 6, true, 'Lobby <!here>'), ('acme', 'i2', '0/1', 1, 6, true, '')`)
	w.exec(t, `INSERT INTO infrastructure_vlans (org_id, infrastructure_device_id, vlan, name) VALUES ('acme', 'i1', 30, 'guests')`)
}

func on(device, port string, vlan uint32) *eventsv1.Location {
	l := &eventsv1.Location{SwitchDeviceId: device, Port: port}
	if vlan != 0 {
		l.Vlan = proto.Uint32(vlan)
	}
	return l
}

func moved(from, to *eventsv1.Location, roamed bool) func(*eventsv1.Event) {
	return func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_DeviceMoved{DeviceMoved: &eventsv1.DeviceMoved{From: from, To: to, Roamed: roamed}}
	}
}

func newOn(at *eventsv1.Location) func(*eventsv1.Event) {
	return func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_DeviceNewOnPort{DeviceNewOnPort: &eventsv1.DeviceNewOnPort{Location: at}}
	}
}

func switchOn(at *eventsv1.Location, byCrowd bool, was string) func(*eventsv1.Event) {
	return func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_SwitchOnPort{SwitchOnPort: &eventsv1.SwitchOnPort{Location: at, ByCrowd: byCrowd, WasType: was}}
	}
}

func TestIntegrationWhatAlertsAboutASwitchOnAPortSay(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.switches(t)
	n := w.notifier(t, nil)
	w.exec(t, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current) VALUES
		('acme', 'i1', '0/7', 'lldp', 'a', '1', 'sw-under-the-desk', '{bridge}', now(), now(), true), ('acme', 'i1', '0/7', 'lldp', 'b', '1', 'a-phone', '{bridge,telephone}', now(), now(), true)`)
	w.exec(t, `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, twin_device, twin_port) VALUES
		('acme', 'i1', 'lag1', 8, 161, false, 'i2', 'lag2'), ('acme', 'i2', 'lag2', 8, 161, false, 'i1', 'lag1')`)
	w.exec(t, `UPDATE infrastructure_interfaces SET lag = 'lag2' WHERE infrastructure_device_id = 'i2' AND name = '0/1'`)
	w.exec(t, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current)
		VALUES ('acme', 'i2', '0/1', 'lldp', 'c', '2', 'sw-on-the-shelf', '{bridge}', now(), now(), true)`)
	todo := "What to do: nothing, if somebody has put it there on purpose. If not, find out who, and what's connected to it: those devices are only somewhere behind this port"
	for _, tt := range []struct {
		event *eventsv1.Event
		says  []string
	}{
		{w.event("sw1", switchOn(on("sw1", "lag1", 0), false, "")), []string{
			"A switch is on port lag1 of core now", "It calls itself: sw-on-the-shelf", todo,
		}},
		{w.event("sw1", switchOn(on("sw1", "0/7", 0), false, "general purpose")), []string{
			"A switch is on port 0/7 of core now, where a computer was", "It calls itself: sw-under-the-desk", "Port: port 0/7 of core, labeled Lobby <!here>", todo,
		}},
		{w.event("sw2", switchOn(on("sw2", "0/1", 0), true, "")), []string{
			"Something with many devices is on port 0/1 of attic now", "What it is: it doesn't say. Most likely it's a switch that nobody reads", "Port: port 0/1 of attic", todo,
		}},
		{w.event("sw1", func(ev *eventsv1.Event) {
			switchOn(on("sw1", "0/7", 0), false, "")(ev)
			ev.GetSwitchOnPort().Computer = true
		}), []string{"A computer that forwards for others is on port 0/7 of core now", "How that's known: it announces itself with the address of a computer that's known. Anybody can do that", todo}},
		{w.event("sw1", func(ev *eventsv1.Event) {
			switchOn(on("sw1", "0/7", 0), false, "printer")(ev)
			ev.GetSwitchOnPort().LeadsToDeviceId = "sw2"
		}), []string{
			"The switch attic seems to be on port 0/7 of core now, where a printer was", "How that's known: it says so there, or its address was seen there. Anybody can say that, and the switch itself doesn't confirm it",
			"What to do: nothing, if somebody has put a cable there. If not, look at what's plugged in: somebody may be pretending to be that switch. As long as it looks like this, nobody hears of the devices on this port",
		}},
	} {
		got, _, err := n.describe(t.Context(), dbtest.AppOf(w.pool), tt.event, triggerOf(tt.event))
		if err != nil {
			t.Fatal(err)
		}
		text := (&alert.Alert{ID: got.ID, Type: alert.Single, Title: got.Title, Event: got}).Plain(0)
		for _, line := range tt.says {
			if !slices.Contains(strings.Split(text, "\n"), line) {
				t.Errorf("it doesn't say %q:\n%s", line, text)
			}
		}
	}
}

func TestIntegrationWhatAlertsAboutPlacesSay(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.switches(t)
	n := w.notifier(t, nil)
	lobby, attic := on("sw1", "0/7", 30), on("sw2", "0/1", 0)
	rest := []string{"IP address: 192.0.2.7", "IP address: 2001:db8::7", "MAC address: 00:00:5e:00:53:07, Example Systems", "Site: Main Office"}
	const (
		lobbyJSON = `{"switch":{"id":"sw1","name":"core"},"port":"0/7","port_label":"Lobby \u003c!here\u003e","vlan":30,"vlan_name":"guests"}`
		atticJSON = `{"switch":{"id":"sw2","name":"attic"},"port":"0/1"}`
	)
	for _, tt := range []struct {
		what    string
		event   *eventsv1.Event
		says    []string // what's between the title and the addresses
		details string
	}{
		{
			"a move", w.event("printer", moved(attic, lobby, false)),
			[]string{
				"Device moved: Front Desk Printer is now on port 0/7 of core", "Device: Front Desk Printer", "Before: port 0/1 of attic",
				"Now: port 0/7 of core, labeled Lobby <!here>, in VLAN 30, guests",
			},
			`{"from":` + atticJSON + `,"roamed":false,"to":` + lobbyJSON + `}`,
		},
		{
			"a phone's walk", w.event("printer", moved(nil, attic, true)),
			[]string{
				"Device moved: Front Desk Printer is now on port 0/1 of attic", "Device: Front Desk Printer", "Now: port 0/1 of attic",
				"Wireless: probably, because there's an access point on both ports",
			},
			`{"roamed":true,"to":` + atticJSON + `}`,
		},
		{
			"another VLAN", w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeviceVlanChanged{DeviceVlanChanged: &eventsv1.DeviceVlanChanged{From: on("sw1", "0/7", 10), To: lobby}}
			}),
			[]string{
				"VLAN changed: Front Desk Printer is now in VLAN 30, guests", "Device: Front Desk Printer", "Old VLAN: VLAN 10", "New VLAN: VLAN 30, guests",
				"Plugged into: port 0/7 of core",
			},
			`{"from":` + strings.Replace(lobbyJSON, `"vlan":30,"vlan_name":"guests"`, `"vlan":10`, 1) + `,"to":` + lobbyJSON + `}`,
		},
		{
			"another VLAN, somewhere behind a port", w.event("printer", func(ev *eventsv1.Event) {
				to := proto.CloneOf(lobby)
				to.SomewhereBehind = true
				ev.Detail = &eventsv1.Event_DeviceVlanChanged{DeviceVlanChanged: &eventsv1.DeviceVlanChanged{To: to}}
			}),
			[]string{
				"VLAN changed: Front Desk Printer is now in VLAN 30, guests", "Device: Front Desk Printer", "New VLAN: VLAN 30, guests",
				"Somewhere behind: port 0/7 of core",
			},
			`{"to":` + strings.TrimSuffix(lobbyJSON, "}") + `,"somewhere_behind":true}}`,
		},
		{
			"somebody new on a switch that's gone", w.event("printer", newOn(on("sw9", "0/3", 0))),
			[]string{"New on a port: Front Desk Printer is on port 0/3 of sw9", "Device: Front Desk Printer", "Plugged into: port 0/3 of sw9"},
			`{"to":{"switch":{"id":"sw9","name":"sw9"},"port":"0/3"}}`,
		},
	} {
		got, _, err := n.describe(t.Context(), dbtest.AppOf(w.pool), tt.event, triggerOf(tt.event))
		if err != nil {
			t.Errorf("%s: %v", tt.what, err)
			continue
		}
		a := &alert.Alert{ID: got.ID, Type: alert.Single, Title: got.Title, Event: got}
		text, _, _ := strings.Cut(a.Plain(0), "\nWhen: ")
		lines := slices.DeleteFunc(strings.Split(text, "\n"), func(s string) bool { return s == "" })
		if want := slices.Concat(tt.says, rest); !slices.Equal(lines, want) {
			t.Errorf("%s says\n  %s\nwant\n  %s", tt.what, strings.Join(lines, "\n  "), strings.Join(want, "\n  "))
		}
		if raw, err := json.Marshal(got.Details); err != nil || string(raw) != tt.details {
			t.Errorf("%s has the details %s, %v\nwant %s", tt.what, raw, err, tt.details)
		}
	}
}

func TestIntegrationWhoHearsAboutPlaces(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.switches(t)
	n := w.notifier(t, &outside{})
	a, b := w.hook(t, "a"), w.hook(t, "b")
	core := []channel.Port{{SwitchID: "sw1"}}
	for trigger, subs := range map[alert.Trigger][]channel.Subscription{
		alert.MACMoved: {{ChannelID: a.ID, AllSites: true}, {ChannelID: b.ID, AllSites: true, Roaming: true, Randomized: channel.AsOthers}},
		alert.NewOnPort: {
			{ChannelID: a.ID, AllSites: true, Ports: []channel.Port{{SwitchID: "sw1", Name: "0/7"}}},
			{ChannelID: b.ID, AllSites: true, Ports: core, Randomized: channel.InDigest},
		},
	} {
		if err := w.store.Subscribe(t.Context(), "acme", trigger, subs); err != nil {
			t.Fatal(err)
		}
	}
	c := w.hook(t, "c")
	if err := w.store.Subscribe(t.Context(), "acme", alert.SwitchOnPort, []channel.Subscription{{ChannelID: a.ID, AllSites: true}, {ChannelID: c.ID, AllSites: true}}); err != nil {
		t.Fatal(err)
	}
	core7, core8, attic := on("sw1", "0/7", 0), on("sw1", "0/8", 0), on("sw2", "0/1", 0)
	baseline := w.event("printer", newOn(core7))
	baseline.Baseline = true
	for _, tt := range []struct {
		what  string
		event *eventsv1.Event
		want  []string // channels, and "digest" for those that get it in one
	}{
		{"a move", w.event("printer", moved(attic, core7, false)), []string{"a alert", "b alert"}},
		{"a walk to another access point", w.event("printer", moved(attic, core7, true)), []string{"b alert"}},
		{"a phone's walk", w.event("phone", moved(attic, core7, true)), []string{"b alert"}},
		{"a phone that's plugged in elsewhere", w.event("phone", moved(attic, core7, false)), []string{"a randomized", "b alert"}},
		{"somebody new on a port that both watch", w.event("printer", newOn(core7)), []string{"a alert", "b alert"}},
		{"a random address there", w.event("phone", newOn(core7)), []string{"a alert", "b randomized"}},
		{"somebody new on another port of the switch", w.event("printer", newOn(core8)), []string{"b alert"}},
		{"somebody new on another switch", w.event("printer", newOn(attic)), nil},
		{"a switch on a port that somebody watches", w.event("sw1", switchOn(core7, false, "")), []string{"a alert", "b alert", "c alert"}},
		{"a switch on another port of that", w.event("sw1", switchOn(core8, true, "")), []string{"a alert", "b alert", "c alert"}},
		{"a switch where nobody watches", w.event("sw2", switchOn(attic, false, "")), []string{"a alert", "c alert"}},
		{"who was there from the start", baseline, []string{"a baseline", "b baseline"}},
	} {
		handle(t, n, tt.event, tt.event)
		w.want(t, tt.what, fmt.Sprintf(`
			SELECT c.name, 'alert' AS how FROM alert_deliveries d JOIN notification_channels c USING (org_id, channel_id) WHERE d.alert_id = '%[1]s'
			UNION ALL SELECT c.name, i.reason FROM alert_digest_items i JOIN notification_channels c USING (org_id, channel_id) WHERE i.event_id = '%[1]s'
			ORDER BY 1`, tt.event.GetEventId()), tt.want...)
	}
}

// Alerts call a polled device what it's called in the settings, or else what it calls itself, unless somebody
// has named it on its own page.
func TestIntegrationWhatPolledDevicesAreCalled(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.switches(t)
	n := w.notifier(t, nil)
	w.exec(t, `INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at) VALUES ('acme', 'i1', 'sw-example-1', now())`)
	w.exec(t, `INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'sw1', 'dhcp', 'udhcp', now(), now()), ('acme', 'sw2', 'user', 'Under the roof', now(), now())`)
	found, err := n.devices(t.Context(), dbtest.AppOf(w.pool), "acme", []string{"sw1", "sw2"})
	if err != nil {
		t.Fatal(err)
	}
	if one, two := found["sw1"].Name, found["sw2"].Name; one != "core" || two != "Under the roof" {
		t.Errorf("they're called %q and %q", one, two)
	}
}

// Fifty phones that all call themselves iPhone can be told apart in an alert. Which name changed into which stays as
// the device said it.
func TestIntegrationPhonesOfTheSameName(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	n := w.notifier(t, nil)
	w.exec(t, `INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'phone', 'dhcp', 'iPhone', now(), now())`)
	found, err := n.devices(t.Context(), dbtest.AppOf(w.pool), "acme", []string{"phone", "printer"})
	if err != nil {
		t.Fatal(err)
	}
	if one, two := found["phone"].Name, found["printer"].Name; one != "iPhone ·00:53:08" || two != "Front Desk Printer" {
		t.Errorf("they're called %q and %q", one, two)
	}
}

// Whoever only wants to hear of some sites hears of the switches there that nobody reads, and of no others.
func TestIntegrationASwitchThatNobodyReadsAtASite(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.switches(t) // at hq
	n := w.notifier(t, &outside{})
	hq, lab := w.hook(t, "hq"), w.hook(t, "lab")
	if err := w.store.Subscribe(t.Context(), "acme", alert.EyeOffline, []channel.Subscription{{ChannelID: hq.ID, Sites: []string{"hq"}}, {ChannelID: lab.ID, Sites: []string{"lab"}}}); err != nil {
		t.Fatal(err)
	}
	handle(t, n, w.event("", func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_SwitchUnread{SwitchUnread: &eventsv1.SwitchUnread{InfrastructureDeviceId: "i1", Name: "core", EyeId: "east", EyeName: "East", Why: "a test", Help: "nothing", Since: ev.GetOccurredAt()}}
	}), w.event("", func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_SwitchReadAgain{SwitchReadAgain: &eventsv1.SwitchReadAgain{InfrastructureDeviceId: "i1", Name: "core"}}
	}))
	w.want(t, "who hears of it", `SELECT c.name, a.content -> 'event' -> 'site' ->> 'name' AS site, count(*) FROM alert_deliveries d JOIN alerts a USING (org_id, alert_id)
		JOIN notification_channels c USING (org_id, channel_id) WHERE d.org_id = 'acme' GROUP BY 1, 2`, "hq Main Office 2")
}
