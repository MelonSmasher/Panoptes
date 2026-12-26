//go:build integration

package api

import (
	"log/slog"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/classify/devices"
)

// Somebody in the network answers DHCP, and has an eye send everything through them. After a week, that's the eye's gateway, and people
// see a router. No login goes there by itself, until somebody ticks it. An access point that says itself what it is gets one at once.
func TestIntegrationAStrangeGatewayGetsNoLogin(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.ranged("acme", "r", "lan", "10.0.0.0/24", "eth0")
	const rogue = "10.0.0.66"
	y.there(1, "10.0.0.1", false)
	y.there(66, rogue, false)
	y.there(7, "10.0.0.7", false)
	for _, n := range []string{"01", "42", "07"} {
		y.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', ('00:00:5e:00:' || $1::text || ':01')::macaddr, 'dev-' || ('x' || $1)::bit(8)::int, '')`, n)
	}
	y.exec(`INSERT INTO device_announcements (org_id, mac, address_space_id, kind, name, said, heard_at) VALUES ('acme', '00:00:5e:00:07:01', 'lan', 'dhcp', '', '{"hostname": "U7-Example"}', now())`)
	says := func(last byte) {
		t.Helper()
		y.clock.advance(50 * time.Minute)
		y.mustHear("acme", "east", beat(y.east.applied(), func(h *eyev1.Heartbeat) {
			h.DefaultGateways = []*eyev1.DefaultGateway{{Interface: "eth0", Ip: []byte{10, 0, 0, last}, Mac: []byte{0, 0, 0x5e, 0, last, 1}}}
			h.HostAddresses = []*eyev1.HostAddress{{Interface: "eth0", Ip: []byte{10, 0, 0, 250}, PrefixLength: 24, Up: true}}
		}))
	}
	says(1)
	for range 8 * 24 * 60 / 50 { // more than a week
		says(66)
	}
	if device := y.one(`SELECT coalesce(mac::text, '-') || ' ' || coalesce(device_id, '-') FROM eye_gateways WHERE ip = '10.0.0.66'`); device != "00:00:5e:00:42:01 dev-66" {
		t.Fatalf("after a week, the gateway is %q", device)
	}
	if _, err := devices.NewEngine(y.pool, slog.New(slog.DiscardHandler)).Step(t.Context(), 50); err != nil {
		t.Fatal(err)
	}
	if typ := y.one(`SELECT type FROM device_types WHERE device_id = 'dev-66'`); typ != "router" {
		t.Errorf("for people, it's %q", typ)
	}
	y.again() // the session is over by now
	y.there(66, rogue, false)
	y.there(7, "10.0.0.7", false)
	y.answers(rogue, engineNo(66))
	y.answers("10.0.0.7", engineNo(7))
	if g := y.gear(rogue); sure(g) || g.GetState() != apiv1.GearState_GEAR_STATE_WAITS || g.GetWhy() == "" {
		t.Errorf("the strange gateway is listed as %v", g)
	}
	y.press(y.list()) // as it's ticked, which begins reading in this network
	y.tend()
	y.tries("after a week", "10.0.0.7")
	y.press(y.list(), rogue)
	y.tend()
	y.tries("once somebody has ticked it", rogue, "10.0.0.7")
}
