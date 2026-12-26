//go:build integration

package api

import (
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// An access point has moved, and an eye sees its MAC address at a new address. Within the same hour, a computer has that address too, and it's the
// one that answers. While both are there, no login goes there. If the computer goes, it does an hour later, and if the access point goes, it never does.
func TestIntegrationAComputerWhereGearTurnsUp(t *testing.T) {
	t.Parallel()
	const at = "10.0.0.9"
	for _, first := range []string{"the computer", "the access point"} {
		for _, stays := range []string{"both", "the computer", "the access point"} {
			t.Run(first+" is first, and "+stays+" stays", func(t *testing.T) {
				t.Parallel()
				y := newYard(t)
				y.first()
				y.clock.advance(3 * time.Hour)
				y.failed()
				computer := func() {
					y.exec(`UPDATE bindings SET last_observed = $1 WHERE host(ip) = $2 AND closed_at IS NULL`, y.clock.now(), at)
				}
				if first == "the computer" {
					y.there(9, at, false)
					y.clock.advance(10 * time.Minute)
					y.shows(at)
				} else {
					y.shows(at)
					y.clock.advance(10 * time.Minute)
					y.there(9, at, false)
				}
				last := y.clock.now()
				if first == "the computer" {
					last = last.Add(-10 * time.Minute)
				}
				y.answers(at, engineNo(9))
				y.tend()
				y.tries("both are there")
				if g := y.gear(at); g.GetState() != apiv1.GearState_GEAR_STATE_WAITS || g.GetWhy() != twoHere || g.GetNextTryAt() == nil {
					t.Errorf("the list says %v", g)
				}
				if q := y.questions(); slices.ContainsFunc(q, func(cause string) bool { return strings.Contains(cause, "waits") }) {
					t.Errorf("people are asked %q", q)
				}

				var after time.Duration
				for range 18 { // three hours
					y.clock.advance(10 * time.Minute)
					engine := engineNo(9)
					if stays != "the access point" {
						computer()
					} else {
						engine = engineNo(21) // it has made up another one since
					}
					if stays != "the computer" {
						y.shows(at)
					}
					y.failed()
					y.answers(at, engine)
					y.tend()
					if len(y.tried()) > 0 {
						after = y.clock.now().Sub(last)
						break
					}
				}
				switch {
				case stays != "the access point" && after != 0:
					t.Errorf("after %v, the login goes there", after)
				case stays == "the access point" && (after < time.Hour || after > 80*time.Minute):
					t.Errorf("the login goes there %v after the computer was seen last, want about an hour", after)
				}
			})
		}
	}
}

// A switch has two MAC addresses at its new address, and only one of them is known to be its own. So it looks like two for good. The engine that answers
// is the one that has signed for the switch before, so it's asked at once. If that ID is made from the address, a computer there can have the same.
func TestIntegrationASwitchThatLooksLikeTwo(t *testing.T) {
	t.Parallel()
	const at, ofIt = "10.0.0.9", "\x80\x00\x7e\xd9\x01\x0a\x00\x00\x09"
	for name, test := range map[string]struct {
		signed, answers string
		tried           bool
	}{
		"the engine that has signed":       {engineNo(1), engineNo(1), true},
		"another one":                      {engineNo(1), engineNo(9), false},
		"one that's made from the address": {ofIt, ofIt, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			y.first()
			y.exec(`UPDATE infrastructure_hardware SET engine_id = $1`, []byte(test.signed))
			y.clock.advance(3 * time.Hour)
			y.there(9, at, false)
			tried := false
			for range 6 { // both are seen all the time
				y.clock.advance(20 * time.Minute)
				y.exec(`UPDATE bindings SET last_observed = $1 WHERE host(ip) = $2 AND closed_at IS NULL`, y.clock.now(), at)
				y.shows(at)
				y.failed()
				y.answers(at, test.answers)
				y.tend()
				tried = tried || len(y.tried()) > 0
			}
			if tried != test.tried {
				t.Errorf("it's tried: %v, want %v: %v", tried, test.tried, y.gear(at))
			}
		})
	}
}

// A computer is where a switch was seen that's read over SNMPv2c by itself. A community string can be read by whoever gets it, so it only goes to the MAC address
// of the switch, and never to that of a computer that has the address.
func TestIntegrationNoCommunityStringForAComputerThere(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	p.there("31", extreme+"31", "switch", true)
	p.save(true)
	p.is("it's found", "10.0.0.31")
	p.clock.advance(time.Minute)
	p.answers("31", "sw-31", "S31")
	p.exec(`UPDATE infrastructure_devices SET device_id = 'there-31'`)
	p.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) SELECT org_id, infrastructure_device_id, '1', 1, 6, true, $1::text::macaddr FROM infrastructure_devices`, extreme+"31")
	p.is("it's read", "10.0.0.31")

	p.clock.advance(time.Hour)
	p.silentNow("31")
	p.exec(`DELETE FROM bindings`)
	p.exec(`DELETE FROM eye_neighbors`)
	p.exec(`INSERT INTO interface_sightings (org_id, mac, address_space_id, ip, first_at, last_at) VALUES ('acme', $1::text::macaddr, 'lan', '10.0.0.51', $2, $2)`, extreme+"31", p.clock.now())
	p.there("51", unheard+"51", "", false)
	p.exec(`UPDATE bindings SET last_observed = $1`, p.clock.now())
	p.is("a computer has the address too", "10.0.0.31")
	says := func(what string) {
		t.Helper()
		for _, g := range call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network}).GetGear() {
			if slices.Contains(g.GetIpAddresses(), "10.0.0.51") {
				if g.GetWhy() != twoHere {
					t.Errorf("%s: the list says %q", what, g.GetWhy())
				}
				return
			}
		}
		t.Errorf("%s: it isn't in the list", what)
	}
	says("a computer has the address too")
	p.clock.advance(2 * time.Hour)
	p.silentNow("31")
	p.exec(`UPDATE interface_sightings SET last_at = $1`, p.clock.now())
	p.is("nobody has seen the computer for two hours, and it can still be there", "10.0.0.31")
	p.b = p.as("acme-admin")
	says("two hours later")
	p.exec(`DELETE FROM bindings`)
	p.is("only the switch is there", "10.0.0.31", "10.0.0.51")
}
