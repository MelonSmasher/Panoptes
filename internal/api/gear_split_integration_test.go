//go:build integration

package api

import (
	"fmt"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
)

// stackOf makes the device ap-1 a stack of these units, and part is what ingest writes down when only some are left.
func (y *yard) stackOf(units ...int) {
	y.t.Helper()
	serials, ports := unitsOf(units...)
	y.exec(`UPDATE infrastructure_hardware SET serial_numbers = $1::text::text[], port_macs = $2::text::macaddr[]`, serials, ports)
}

func unitsOf(units ...int) (serials, ports string) {
	var s, p []string
	for _, u := range units {
		s, p = append(s, fmt.Sprintf("SN%d", u)), append(p, strings.Trim(macs(u), "{}"))
	}
	return "{" + strings.Join(s, ",") + "}", "{" + strings.Join(p, ",") + "}"
}

func (y *yard) leaves(units ...int) {
	y.t.Helper()
	serials, ports := unitsOf(units...)
	y.exec(`UPDATE infrastructure_hardware SET part_since = $1, part_serials = $2::text::text[], part_ports = $3::text::macaddr[]`, y.clock.now(), serials, ports)
	y.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = $1`, y.clock.now())
}

// round is a full round of the discovery message that has just begun.
func (y *yard) round() {
	y.t.Helper()
	now := y.clock.now()
	y.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, address_space_id, cidr, since, last_started_at, last_completed_at, last_ok, first_ok_started_at, first_ok_completed_at, last_ok_started_at, last_ok_completed_at)
		VALUES ('acme', 'east', 'engine_discovery', 'range', $1, 'lan', '10.0.0.0/24', $2, $2, $2, true, $2, $2, $2, $2)
		ON CONFLICT (org_id, eye_id, method, target_kind, target) DO UPDATE SET last_ok_started_at = EXCLUDED.last_ok_started_at, last_ok_completed_at = EXCLUDED.last_ok_completed_at`, y.id, now)
}

func newStack(t *testing.T) *yard {
	t.Helper()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	y.press(y.list())
	y.says(1, "10.0.0.1", "10.0.0.1")
	y.tend()
	y.stackOf(1, 2, 3, 4)
	return y
}

func TestIntegrationAFormerStackMACOnlyCallsForReview(t *testing.T) {
	t.Parallel()
	y := newStack(t)
	y.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, interfaces_at, addresses_at)
		SELECT org_id, infrastructure_device_id, $1, $1, $1 FROM infrastructure_devices`, y.clock.now())
	y.shows("10.0.0.9")
	y.shows("10.0.0.8") // only before the change
	y.shows("10.0.0.6") // an address of the stack
	y.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index)
		SELECT org_id, infrastructure_device_id, address_space_id, '10.0.0.6', 1 FROM infrastructure_devices`)
	y.clock.advance(time.Hour)
	y.exec(`INSERT INTO infrastructure_former_macs (org_id, infrastructure_device_id, mac, gone_at)
		SELECT org_id, infrastructure_device_id, '00:00:5e:00:10:01', $1 FROM infrastructure_devices`, y.clock.now())
	y.clock.advance(time.Hour)
	y.shows("10.0.0.9")
	y.answers("10.0.0.9", engineNo(9))
	y.shows("10.0.0.7") // only after the change
	y.shows("10.0.0.6")
	y.tend()
	y.tries("a former MAC doesn't make a candidate")
	g := y.gear("10.0.0.9")
	if g.GetState() != apiv1.GearState_GEAR_STATE_LEFT_ALONE || !g.GetNeedsPerson() || g.GetWhy() == "" ||
		g.GetRecord() != nil || g.GetKey() != "" || g.GetScheduled() || g.GetV2C() != nil {
		t.Errorf("expected only a sighting for review, got %v", g)
	}
	for _, ip := range []string{"10.0.0.7", "10.0.0.8"} {
		if g := y.gear(ip); len(g.GetIpAddresses()) != 0 {
			t.Errorf("a sighting only on one side of the change is listed: %v", g)
		}
	}
	if g := y.gear("10.0.0.6"); g.GetNeedsPerson() {
		t.Errorf("the stack's own address needs review: %v", g)
	}
	y.exec(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x', 'lan', '10.0.0.9/32')`)
	if g := y.gear("10.0.0.9"); len(g.GetIpAddresses()) != 0 {
		t.Errorf("the excluded sighting is still listed: %v", g)
	}
	y.exec(`DELETE FROM exclusions WHERE exclusion_id = 'x'`)
	y.clock.advance(24 * time.Hour)
	if g := y.gear("10.0.0.9"); len(g.GetIpAddresses()) != 0 {
		t.Errorf("the old sighting is still listed: %v", g)
	}
}

// Less than half of a stack answers at its address. That part is read on at once, with the same login. Only who has the
// history waits, for a full round of the discovery message.
func TestIntegrationASplitStackIsReadOn(t *testing.T) {
	t.Parallel()
	y := newStack(t)
	y.clock.advance(time.Hour)
	y.leaves(1)
	y.tend()
	y.read("the part is read on", "ap-1 10.0.0.1 displaced", "ap-1 (part) 10.0.0.1")
	if d := y.east.config().GetInfrastructureDevices(); len(d) != 1 || d[0].GetFirstLook() || d[0].GetCredentials().GetUser().GetName() != "gear" {
		t.Fatalf("the eye reads %v", d)
	}
	if why := y.gear("10.0.0.1").GetWhy(); !strings.Contains(why, "being looked for") {
		t.Errorf("the page says %q", why)
	}
	// It has signed as this engine, so the MAC addresses that it lists are its own from the first reading on.
	if e := y.one(`SELECT coalesce(convert_from(substr(h.engine_id, 6), 'UTF8'), 'nobody') FROM infrastructure_hardware h JOIN infrastructure_devices d USING (org_id, infrastructure_device_id) WHERE d.name = 'ap-1 (part)'`); e != "gear-1" {
		t.Errorf("the part has signed as %s", e)
	}
	y.clock.advance(3 * time.Hour)
	y.tend()
	y.read("hours don't decide", "ap-1 10.0.0.1 displaced", "ap-1 (part) 10.0.0.1")
	y.round()
	y.tend()
	y.read("the round has only just gone out", "ap-1 10.0.0.1 displaced", "ap-1 (part) 10.0.0.1")
	y.clock.advance(time.Hour)
	y.tend()
	y.read("a round only finds what's switched on", "ap-1 10.0.0.1 displaced", "ap-1 (part) 10.0.0.1")
	y.clock.advance(24 * time.Hour)
	y.tend()
	y.read("nobody else has turned up", "ap-1 10.0.0.1", "ap-1 (part) 10.0.0.1 by nobody")
	if d := y.east.config().GetInfrastructureDevices(); len(d) != 1 || d[0].GetCredentials() == nil {
		t.Errorf("then the eye reads %v", d)
	}
}

// The larger part is somewhere else: it has the history, and the other one stays a device of its own.
func TestIntegrationTheLargerPartHasTheHistory(t *testing.T) {
	t.Parallel()
	y := newStack(t)
	y.clock.advance(time.Hour)
	y.leaves(1)
	y.tend()
	y.there(2, "10.0.0.2", true)
	y.answers("10.0.0.2", engineNo(2))
	y.tend()
	y.tries("the other part", "10.0.0.2")
	y.says(2, "10.0.0.2", "10.0.0.2")
	serials, ports := unitsOf(2, 3, 4)
	y.exec(`UPDATE gear_tries SET serial_numbers = $1::text::text[], port_macs = $2::text::macaddr[] WHERE ip = '10.0.0.2'`, serials, ports)
	y.tend()
	y.read("three of four are elsewhere, and it's too early", "ap-1 10.0.0.1 displaced", "ap-1 (part) 10.0.0.1")
	y.clock.advance(25 * time.Hour)
	y.tend()
	y.read("a day later", "ap-1 10.0.0.2", "ap-1 (part) 10.0.0.1")
}

// The larger part is somewhere else, and hasn't answered with a signature. An eye sees the stack's MAC address there, and no
// neighbor says anything. It's found by that, and the smaller part doesn't get the history as long as it isn't clear.
func TestIntegrationTheLargerPartIsFoundByItsMAC(t *testing.T) {
	t.Parallel()
	y := newStack(t)
	y.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) SELECT org_id, infrastructure_device_id, '2/1', 1, 6, true, '00:00:5e:00:10:01' FROM infrastructure_devices`)
	y.clock.advance(time.Hour)
	y.leaves(1)
	y.tend()
	y.clock.advance(3 * time.Hour)
	y.round()
	y.clock.advance(25 * time.Hour)
	y.shows("10.0.0.2")
	y.tend()
	y.read("the stack's MAC address is elsewhere", "ap-1 10.0.0.1 displaced", "ap-1 (part) 10.0.0.1")
	y.answers("10.0.0.2", engineNo(2))
	y.tend()
	y.tries("it answers there", "10.0.0.2")
	y.says(2, "10.0.0.2", "10.0.0.2")
	serials, ports := unitsOf(2, 3, 4)
	y.exec(`UPDATE gear_tries SET serial_numbers = $1::text::text[], port_macs = $2::text::macaddr[] WHERE ip = '10.0.0.2'`, serials, ports)
	y.clock.advance(time.Hour)
	y.round()
	y.clock.advance(time.Hour)
	y.shows("10.0.0.2")
	y.tend()
	y.read("the larger part goes on", "ap-1 10.0.0.2", "ap-1 (part) 10.0.0.1")
}

// If no round can be made, nobody knows whether a larger part is somewhere else. The part is read on without the history.
func TestIntegrationASplitWithoutARound(t *testing.T) {
	t.Parallel()
	y := newStack(t)
	y.clock.advance(time.Hour)
	y.leaves(1)
	y.tend()
	y.clock.advance(47 * time.Hour)
	y.tend()
	y.read("before two days are over", "ap-1 10.0.0.1 displaced", "ap-1 (part) 10.0.0.1")
	y.clock.advance(2 * time.Hour)
	y.tend()
	y.read("after two days", "ap-1 10.0.0.1 displaced", "ap-1 (part) 10.0.0.1")
}

// One of three is at the old address, and only its ports are known, because its interfaces are read first. The two others
// come back elsewhere. The one here doesn't get the history because it has more ports than there are switches elsewhere,
// and all of it is read in the end.
func TestIntegrationPartsAreCountedAlike(t *testing.T) {
	t.Parallel()
	y := newStack(t)
	y.stackOf(1, 2, 3)
	y.clock.advance(time.Hour)
	y.leaves(3)
	y.exec(`UPDATE infrastructure_hardware SET part_serials = '{}'`)
	y.tend()
	y.clock.advance(5 * time.Hour)
	y.there(2, "10.0.0.2", true)
	y.answers("10.0.0.2", engineNo(1))
	y.tend()
	y.says(2, "10.0.0.2", "10.0.0.2")
	serials, ports := unitsOf(1, 2)
	y.exec(`UPDATE gear_tries SET serial_numbers = $1::text::text[], port_macs = $2::text::macaddr[] WHERE ip = '10.0.0.2'`, serials, ports)
	y.round()
	for range 15 {
		y.clock.advance(time.Hour)
		y.tend()
	}
	y.read("for a day, nothing is decided", "ap-1 10.0.0.1 displaced", "ap-1 (part) 10.0.0.1")
	y.exec(`UPDATE infrastructure_hardware h SET serial_numbers = '{SN3}' FROM infrastructure_devices d WHERE d.infrastructure_device_id = h.infrastructure_device_id AND d.name = 'ap-1 (part)'`)
	for range 10 {
		y.clock.advance(time.Hour)
		y.tend()
	}
	y.read("two of three have the history", "ap-1 10.0.0.2", "ap-1 (part) 10.0.0.1")
	if d := y.east.config().GetInfrastructureDevices(); len(d) != 2 {
		t.Errorf("the eye reads %d", len(d))
	}
}

// Whatever has gone wrong before: what's read because of a network is never left without an eye.
func TestIntegrationNothingIsLeftWithoutAnEye(t *testing.T) {
	t.Parallel()
	y := newStack(t)
	y.exec(`UPDATE infrastructure_devices SET poller_eye_id = NULL`)
	y.tend()
	y.read("it's read again", "ap-1 10.0.0.1")
	if d := y.east.config().GetInfrastructureDevices(); len(d) != 1 || d[0].GetCredentials() == nil {
		t.Errorf("the eye reads %v", d)
	}
}

// The eye's round has left out an address where somebody is, because its host couldn't get there. That can be the larger
// part, so the round doesn't count as a full one.
func TestIntegrationARoundThatLeavesSomebodyOut(t *testing.T) {
	t.Parallel()
	y := newStack(t)
	y.clock.advance(time.Hour)
	y.leaves(1)
	y.tend()
	y.there(7, "10.0.0.7", false)
	run := func(id, skipped string) {
		now := y.clock.now()
		y.exec(`INSERT INTO collection_runs (org_id, snapshot_id, eye_id, method, target_kind, target, address_space_id, cidr, started_at, completed_at, received_at, counted_from, counted_until, config_version, rows, complete, skipped)
			VALUES ('acme', $1, 'east', 'engine_discovery', 'range', $2, 'lan', '10.0.0.0/24', $3, $3, $3, $3, $3, 1, 0, true, $4::text::cidr[])`, id, y.id, now, skipped)
	}
	y.clock.advance(3 * time.Hour)
	y.round()
	run("r1", "{10.0.0.7/32}")
	y.clock.advance(25 * time.Hour)
	y.tend()
	y.read("somebody wasn't asked", "ap-1 10.0.0.1 displaced", "ap-1 (part) 10.0.0.1")
	y.round()
	run("r2", "{}")
	y.clock.advance(time.Hour)
	y.tend()
	y.read("everybody was", "ap-1 10.0.0.1", "ap-1 (part) 10.0.0.1 by nobody")
}

// The round has skipped an address where somebody is, and has asked everybody all the same: that's the eye's own host, or one
// that a look had asked a moment before. An eye that says so has made a full round.
func TestIntegrationARoundThatHasAskedEverybody(t *testing.T) {
	t.Parallel()
	y := newStack(t)
	y.clock.advance(time.Hour)
	y.leaves(1)
	y.tend()
	y.there(7, "10.0.0.7", false)
	run := func(id string, all bool) {
		now := y.clock.now()
		y.exec(`INSERT INTO collection_runs (org_id, snapshot_id, eye_id, method, target_kind, target, address_space_id, cidr, started_at, completed_at, received_at, counted_from, counted_until, config_version, rows, complete, skipped, asked_all)
			VALUES ('acme', $1, 'east', 'engine_discovery', 'range', $2, 'lan', '10.0.0.0/24', $3, $3, $3, $3, $3, 1, 0, true, '{10.0.0.7/32}', $4)`, id, y.id, now, all)
	}
	y.clock.advance(3 * time.Hour)
	y.round()
	run("r1", false)
	y.clock.advance(25 * time.Hour)
	y.tend()
	y.read("not everybody was asked", "ap-1 10.0.0.1 displaced", "ap-1 (part) 10.0.0.1")
	y.round()
	run("r2", true)
	y.clock.advance(time.Hour)
	y.tend()
	y.read("everybody was who could be", "ap-1 10.0.0.1", "ap-1 (part) 10.0.0.1 by nobody")
}

// Somebody shows the MAC address of a stack that has split, and answers nothing. Who has the history waits for that as long
// as for a part, and not for good. If it was looked who that is, it doesn't wait at all.
func TestIntegrationAMACAloneHoldsNothingUpForGood(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		what  string
		tried bool
		hours time.Duration
	}{{"nobody has looked", false, 49}, {"somebody has", true, 26}} {
		y := newStack(t)
		y.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) SELECT org_id, infrastructure_device_id, '2/1', 1, 6, true, '00:00:5e:00:10:01' FROM infrastructure_devices`)
		y.clock.advance(time.Hour)
		y.leaves(1)
		y.tend()
		y.clock.advance(3 * time.Hour)
		y.shows("10.0.0.9")
		y.round()
		left := test.hours - 3
		if test.tried {
			y.answers("10.0.0.9", engineNo(9))
			y.tend()
			y.ends("10.0.0.9", "refused")
		} else {
			y.clock.advance(25 * time.Hour)
			y.shows("10.0.0.9")
			y.tend()
			y.read(test.what+", after a day", "ap-1 10.0.0.1 displaced", "ap-1 (part) 10.0.0.1")
			left -= 25
		}
		y.clock.advance(left * time.Hour)
		y.shows("10.0.0.9")
		y.tend()
		y.read(test.what, "ap-1 10.0.0.1", "ap-1 (part) 10.0.0.1 by nobody")
	}
}

// Whoever never wants a stack asked for what could restart it doesn't want that of a part either. That it's asked anyway was
// about the whole stack, and took a password, so the part begins without it.
func TestIntegrationAPartIsAskedAsCarefullyAsItsStack(t *testing.T) {
	t.Parallel()
	for said, want := range map[string]enrollv1.CarefulNeighbors{
		"never": enrollv1.CarefulNeighbors_CAREFUL_NEIGHBORS_NEVER, "anyway": enrollv1.CarefulNeighbors_CAREFUL_NEIGHBORS_UNSPECIFIED,
	} {
		y := newStack(t)
		y.exec(`UPDATE infrastructure_snmp SET careful_neighbors = $1`, said)
		y.clock.advance(time.Hour)
		y.leaves(1)
		y.tend()
		y.read("the part is read on", "ap-1 10.0.0.1 displaced", "ap-1 (part) 10.0.0.1")
		if d := y.east.config().GetInfrastructureDevices(); len(d) != 1 || d[0].GetCarefulNeighbors() != want {
			t.Errorf("the stack was asked %s, and the eye reads %v, want %v", said, d, want)
		}
	}
}
