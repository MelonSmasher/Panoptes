//go:build integration

package api

import (
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// A login is paused for new gear, because five have turned it down. Whoever has signed with it goes on, and so does what somebody has pressed for. If
// somebody has changed the login since, that was about the old one, and says nothing for the new one: the pause holds.
func TestIntegrationAPauseHoldsForAChangedLogin(t *testing.T) {
	t.Parallel()
	const read, tried, pressed = "it's read, and has moved", "it has signed once, and isn't read yet", "somebody has pressed for it, and it has moved"
	for _, tt := range []struct {
		who, since string
		goes       bool
	}{
		{read, "", true}, {read, "changed", false},
		{tried, "", true}, {tried, "changed", false},
		{pressed, "", true}, {pressed, "changed", false}, {pressed, "changed, and somebody has pressed again", true},
	} {
		t.Run(tt.who+"; the login is "+tt.since, func(t *testing.T) {
			t.Parallel()
			y := newYard(t)
			at := "10.0.0.7"
			if tt.who == tried {
				at = "10.0.0.20"
				y.press(y.list()) // so that gear is read there by itself
				y.there(20, at, true)
				y.answers(at, engineNo(20))
				y.tend()
				y.tries("before", at)
				y.exec(`UPDATE gear_tries SET answered_at = $1`, y.clock.now())
				y.ends(at, "other") // it has made up another engine
			} else {
				y.first()
			}
			if tt.who == read {
				y.exec(`UPDATE infrastructure_devices SET device_id = 'dev-1'`)
				y.exec(`UPDATE infrastructure_state SET addresses_at = NULL`) // or it's known that this isn't one of its own
				y.exec(`UPDATE infrastructure_snmp SET engine_id = $1`, []byte(engineNo(1)))
				y.exec(`DELETE FROM gear_choices`)
			}
			y.clock.advance(time.Minute)
			if tt.since != "" {
				other := longV3()
				other.GetUser().AuthPassphrase += ", and another one"
				call(t, y.s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: y.login, Name: "Gear", Access: other})
			}
			y.clock.advance(3 * time.Hour)
			if tt.who == pressed && tt.goes && tt.since != "" {
				y.exec(`UPDATE gear_choices SET chosen_at = $1`, y.clock.now())
			}
			y.exec(`INSERT INTO gear_pauses (org_id, management_network_id, login_id, since, until, times, refused_by) VALUES ('acme', $1, $2, $3, $4, 1, 5)`, y.id, y.login, y.clock.now(), y.clock.now().Add(time.Hour))
			if tt.who != tried {
				y.there(1, at, true)
			}
			y.answers(at, engineNo(21))
			y.tend()
			if tt.goes {
				y.tries("during the pause", at)
			} else {
				y.tries("during the pause")
			}
			if t.Failed() {
				t.Logf("the list says %v", y.gear(at))
			}
		})
	}
}
