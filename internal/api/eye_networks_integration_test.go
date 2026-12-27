//go:build integration

package api

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// What an eye says about its networks is kept, as it was said last. It's elsewhere if it's in none of them and others are around it.
func TestIntegrationWhetherAnEyeIsInItsNetworks(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	eye := f.enrolled("acme", "east")
	call(t, f.as("acme-admin").settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "198.51.100.1"}) // which gives it a config
	const own, another, notKnown = eyev1.NetworkCheckState_NETWORK_CHECK_STATE_OWN, eyev1.NetworkCheckState_NETWORK_CHECK_STATE_ANOTHER, eyev1.NetworkCheckState_NETWORK_CHECK_STATE_NOT_KNOWN
	check := func(id string, state eyev1.NetworkCheckState, members uint32) *eyev1.NetworkCheck {
		return &eyev1.NetworkCheck{NetworkId: id, Interface: "eth0", State: state, MembersThere: members, Since: timestamppb.New(f.clock.now()),
			Gateways: []*enrollv1.KnownNetwork_Neighbor{{Ip: []byte{192, 0, 2, 1}, Mac: []byte{0, 0, 0x5e, 0, 0x53, 1}}, {Ip: []byte{1}, Mac: []byte{2}}}}
	}
	says := func(all ...*eyev1.NetworkCheck) {
		t.Helper()
		f.clock.advance(time.Minute)
		f.mustHear("acme", "east", beat(eye.applied(), func(h *eyev1.Heartbeat) { h.Networks = all }))
	}
	known := func(what string, elsewhere bool, want ...string) {
		t.Helper()
		rows, _ := f.pool.Query(t.Context(), `SELECT concat_ws(' ', network_id, interface, state, members_there, jsonb_array_length(gateways), extract(epoch FROM since)::bigint - $1::bigint)
			FROM eye_network_reports WHERE org_id = 'acme' AND eye_id = 'east' ORDER BY network_id`, noon.Unix())
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if diff := cmp.Diff(append([]string{}, want...), got); err != nil || diff != "" {
			t.Errorf("%s (-want +got), %v:\n%s", what, err, diff)
		}
		if is, err := mayuse.IsElsewhere(t.Context(), f.pool, "acme", "east"); err != nil || is != elsewhere {
			t.Errorf("%s: it's elsewhere: %v, %v", what, is, err)
		}
	}
	known("before it says anything", false)
	says(check("a", own, 5), check("b", notKnown, 0), check("a", another, 0), check("", own, 1), check("c", eyev1.NetworkCheckState_NETWORK_CHECK_STATE_UNSPECIFIED, 1), check("d\x00", own, 1))
	known("at first", false, "a eth0 own 5 1 0", "b eth0 not_known 0 1 0")
	says(check("a", own, 5), check("b", another, 0))
	known("strangers at one of two", false, "a eth0 own 5 1 0", "b eth0 another 0 1 60")
	says(check("a", notKnown, 1), check("b", another, 0))
	known("strangers, and nothing that proves where it is", true, "a eth0 not_known 1 1 120", "b eth0 another 0 1 60")
	says(check("a", own, 4))
	known("home again, and one network less", false, "a eth0 own 4 1 180")
	// A heartbeat alone must never grant the server permission to retire an unknown network.
	recognized := func(want bool) {
		t.Helper()
		var got bool
		if err := f.pool.QueryRow(t.Context(), `SELECT recognized FROM eye_network_reports WHERE org_id = 'acme' AND eye_id = 'east' AND network_id = 'a'`).Scan(&got); err != nil || got != want {
			t.Fatalf("recognized = %v, want %v: %v", got, want, err)
		}
	}
	recognized(false)
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface)
		VALUES ('acme', 'a', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'eth0')`)
	f.exec(`INSERT INTO eye_networks (org_id, range_id, eye_id, cidr, since, told) VALUES ('acme', 'a', 'east', '192.0.2.0/24', now(), 'sent')`)
	says(check("a", own, 3))
	known("same state with a later report", false, "a eth0 own 3 1 180")
	recognized(true)
	f.exec(`DELETE FROM ranges WHERE org_id = 'acme' AND range_id = 'a'`)
	next := check("a", notKnown, 0)
	next.Since = timestamppb.New(f.clock.now().Add(time.Hour))
	says(next)
	known("future time limited to receipt", false, "a eth0 not_known 0 1 360")
	recognized(true)
	says()
	known("once it has forgotten them", false)
	says(check("a", another, 0))
	call(t, f.as("acme-admin").eyes().RevokeEye, &apiv1.RevokeEyeRequest{EyeId: "east"})
	known("once it's been shut out", false)
}

func TestIntegrationPendingTryHeldElsewhere(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	y.press(y.list())
	check := func(away bool) {
		t.Helper()
		list, err := mayuse.Tries(t.Context(), y.pool, "acme", "east")
		if err != nil || len(list) != 1 {
			t.Fatalf("reading pending checks: %d, %v", len(list), err)
		}
		if list[0].Elsewhere != away || (mayuse.MayTry(list[0]) == mayuse.AnotherNetwork) != away {
			t.Fatalf("wrong network decision for pending check, away = %t", away)
		}
	}
	check(false)
	y.exec(`INSERT INTO eye_network_reports (org_id, eye_id, network_id, interface, state, since, members_there)
		VALUES ('acme', 'east', 'office', 'eth0', 'another', now(), 0)`)
	check(true)
	y.exec(`UPDATE eye_network_reports SET state = 'own' WHERE org_id = 'acme' AND eye_id = 'east'`)
	check(false)
}

func TestIntegrationNoCommunityElsewhere(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	p.there("31", extreme+"31", "", false)
	p.exec(`INSERT INTO eye_network_reports (org_id, eye_id, network_id, interface, state, since, members_there)
		VALUES ('acme', 'east', 'office', 'eth0', 'another', now(), 0)`)
	p.save(true)
	p.is("no check on a different network")
}
