//go:build integration

package api

import (
	"strings"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// asked says that the eye has gone through the whole network, and asked for the engine of each address.
func (y *yard) asked() {
	y.t.Helper()
	y.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, address_space_id, cidr, since, last_started_at, last_completed_at, last_ok, last_error, first_ok_started_at, first_ok_completed_at, last_ok_started_at, last_ok_completed_at)
		VALUES ('acme', 'east', 'engine_discovery', 'range', $1, 'lan', '10.0.0.0/24', $2, $2, $2, true, '', $2, $2, $2, $2)`, y.id, y.clock.now())
}

// An access point that a controller manages doesn't answer. The list says so, nobody gets a message about it, and nothing is sent to it. A
// switch that doesn't answer is still a question. As soon as the access point answers, it gets the login like any other, and if it falls
// silent after that, it isn't just known any more.
func TestIntegrationKnownAndNotRead(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	y.there(2, "10.0.0.2", true)
	y.exec(`UPDATE device_types SET type = 'switch', network_type = 'switch' WHERE device_id = 'dev-2'`)
	const ap, usual = "10.0.0.1", "it hasn't answered over SNMPv3, as is usual for an access point with a controller"
	y.state("nobody has asked it", ap, apiv1.GearState_GEAR_STATE_WAITS, "nobody has asked it yet")
	y.asked()
	y.state("it hasn't answered", ap, apiv1.GearState_GEAR_STATE_KNOWN, usual)
	if g := y.gear(ap); g.GetKey() != "" || g.GetTicked() || g.GetGroup() != apiv1.GearGroup_GEAR_GROUP_NOT_NOW || g.GetHelp() != "" {
		t.Errorf("there's something to do about it: %v", g)
	}
	y.state("a switch hasn't answered", "10.0.0.2", apiv1.GearState_GEAR_STATE_UNREACHABLE, "it hasn't answered over SNMPv3")

	y.press(y.list())
	y.tend()
	y.tries("neither of them answers")
	var about string
	if err := y.pool.QueryRow(t.Context(), `SELECT coalesce(string_agg(cause || ' ' || about, ', '), '') FROM gear_told`).Scan(&about); err != nil || about != "waits 00:00:5e:00:02:01" {
		t.Errorf("people are told about %q, want the switch alone: %v", about, err)
	}

	y.answers(ap, engineNo(1))
	y.tend()
	y.tries("it answers", ap)
	y.state("it answers", ap, apiv1.GearState_GEAR_STATE_TRYING, "")
	y.ends(ap, "silent")
	y.clock.advance(answersCount + time.Hour)
	y.state("it did answer once", ap, apiv1.GearState_GEAR_STATE_UNREACHABLE, "it hasn't answered over SNMPv3")
}

// A network that sends its community string by itself asks its access points with that, exactly as before. Those that don't answer aren't
// said to fail, and they're asked again when they would have been.
func TestIntegrationKnownAfterTheCommunityString(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	at := p.there("51", extreme+"51", "WAP", true)
	gear := func() *apiv1.Gear {
		t.Helper()
		for _, g := range call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network}).GetGear() {
			if g.GetIpAddresses()[0] == at {
				return g
			}
		}
		return nil
	}
	p.save(true)
	if s := gear().GetState(); s == apiv1.GearState_GEAR_STATE_KNOWN {
		t.Error("nobody has asked it with the community string, and it's said not to answer")
	}
	p.is("it has its turn", at)
	p.clock.advance(6 * time.Minute)
	p.silentNow("51")
	p.is("it doesn't answer")
	if g := gear(); g.GetState() != apiv1.GearState_GEAR_STATE_KNOWN || !strings.HasPrefix(g.GetWhy(), "it hasn't answered the community string of its network, as is usual for an access point") || g.GetNextTryAt() == nil || g.GetTriedAt() == nil || g.GetV2C().GetCannot() != "" {
		t.Errorf("the list says %v", g)
	}
	p.clock.advance(23 * time.Hour)
	p.is("less than a day later")
	p.clock.advance(2 * time.Hour)
	if g := gear(); g.GetState() != apiv1.GearState_GEAR_STATE_WAITS || !strings.Contains(g.GetWhy(), "its turn is soon") {
		t.Errorf("it's about to be asked again, and the list says %v", g)
	}
	p.is("a day later", at)
}
