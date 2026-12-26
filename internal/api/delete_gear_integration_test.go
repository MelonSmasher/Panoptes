//go:build integration

package api

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

// deletes has an administrator delete a device for good, as its page does.
func (y *yard) deletes(id string) error {
	y.t.Helper()
	p := call(y.t, y.admin.devices().PreviewDeletion, &apiv1.PreviewDeletionRequest{DeviceId: id})
	_, err := y.admin.devices().DeleteDevice(y.t.Context(), connect.NewRequest(&apiv1.DeleteDeviceRequest{DeviceId: id, PartIds: p.GetPartIds(), OwnershipRevision: p.GetOwnershipRevision()}))
	return err
}

// said is what people have said about gear, by what it's about, and what they have deleted, by its first MAC address, or by where it was.
func (y *yard) said(what string, all ...string) {
	y.t.Helper()
	want := strings.Join(all, ", ")
	var got string
	if err := y.pool.QueryRow(y.t.Context(), `SELECT coalesce(string_agg(about || ' ' || wanted, ', ' ORDER BY about), '') FROM (SELECT about, wanted FROM gear_choices UNION ALL SELECT coalesce(macs[1]::text, addresses[1], 'an engine'), 'deleted' FROM deleted_gear) x`).Scan(&got); err != nil || got != want {
		y.t.Errorf("%s: somebody has said %q (%v), want %q", what, got, err, want)
	}
}

// goesOn lets hours pass in which the device with a number is there and answers, as if nothing had been.
func (y *yard) goesOn(n int, ip string) {
	y.t.Helper()
	for range 4 {
		y.clock.advance(time.Hour)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
		y.tend()
	}
}

// written gives an eye a config with what's so now.
func (f *fixture) written(eye string) {
	f.t.Helper()
	if err := pgx.BeginFunc(f.t.Context(), f.pool, func(tx pgx.Tx) error {
		_, err := f.srv.cfg.Configs.Write(f.t.Context(), tx, "acme", eye, 0)
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
}

// inBackup reads what the settings have about a device, as a backup does, and returns what puts it back.
func (f *fixture) inBackup(id string) (restore func()) {
	f.t.Helper()
	type row struct{ table, text string }
	var all []row
	for _, table := range []string{"infrastructure_devices", "infrastructure_snmp", "infrastructure_interfaces", "infrastructure_hardware", "infrastructure_addresses", "infrastructure_state"} {
		rows, _ := f.pool.Query(f.t.Context(), `SELECT to_jsonb(t)::text FROM `+table+` t WHERE t.infrastructure_device_id = $1`, id)
		texts, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			f.t.Fatal(err)
		}
		for _, text := range texts {
			all = append(all, row{table, text})
		}
	}
	return func() {
		f.t.Helper()
		for _, r := range all {
			f.exec(`INSERT INTO `+r.table+` SELECT * FROM jsonb_populate_record(NULL::`+r.table+`, $1::text::jsonb)`, r.text)
		}
	}
}

// gets says whether an eye's config has a login for something in the settings.
func (y *yard) gets(what, id string, want bool) {
	y.t.Helper()
	y.written("east")
	if got := slices.ContainsFunc(y.east.config().GetInfrastructureDevices(), func(d *enrollv1.InfrastructureDevice) bool {
		return d.GetInfrastructureDeviceId() == id && d.GetCredentials() != nil
	}); got != want {
		y.t.Errorf("%s: its eye has a login for it: %t, want %t", what, got, want)
	}
}

func pressedYard(t *testing.T) *yard {
	t.Helper()
	y := newYard(t)
	y.exec(`INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, now())`)
	y.there(17, "10.0.0.1", true)
	y.there(18, "10.0.0.2", true)
	for _, n := range []int{17, 18, 3, 4, 5, 6} {
		y.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, 'mac', 'active', now(), false, now(), now(), now()) ON CONFLICT DO NOTHING`, fmt.Sprintf("dev-%d", n))
		y.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1, $2)`, fmt.Sprintf("00:00:5e:00:%02x:01", n), fmt.Sprintf("dev-%d", n))
	}
	y.answers("10.0.0.1", engineNo(17))
	y.answers("10.0.0.2", engineNo(18))
	y.press(y.list())
	y.tries("after the press", "10.0.0.1", "10.0.0.2")
	return y
}

// Somebody deletes a switch while a login is being tried on it. The eye loses the login at once, an answer that comes later changes nothing, and
// it isn't tried again, though the switch is still there and answers. The other one is read as ever.
func TestIntegrationASwitchIsDeletedWhileALoginIsTried(t *testing.T) {
	t.Parallel()
	for name, before := range map[string]func(y *yard){
		"it hasn't answered":          func(*yard) {},
		"it has answered":             func(y *yard) { y.says(17, "10.0.0.1", "10.0.0.1") },
		"it isn't clear what it is":   func(y *yard) { y.says(17, "10.0.0.1", "10.0.0.1"); y.ends("10.0.0.1", "unclear") },
		"it has turned it down":       func(y *yard) { y.ends("10.0.0.1", "refused") },
		"nobody knew its MAC address": func(y *yard) { y.exec(`UPDATE gear_tries SET mac = NULL WHERE ip = '10.0.0.1'`) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := pressedYard(t)
			before(y)
			if err := y.deletes("dev-17"); err != nil {
				t.Fatal(err)
			}
			y.tries("right after it was deleted", "10.0.0.2")
			y.said("after that", "00:00:5e:00:11:01 deleted, 00:00:5e:00:12:01 read")
			var left string
			if err := y.pool.QueryRow(t.Context(), `SELECT state || ' ' || system_name || cardinality(serial_numbers) || cardinality(port_macs) || cardinality(own_addresses) || length(engine_id) || why FROM gear_tries WHERE ip = '10.0.0.1'`).Scan(&left); err != nil || !strings.HasSuffix(left, " 0000") || strings.HasPrefix(left, "trying") {
				t.Errorf("of the try, there's %q (%v)", left, err)
			}
			y.says(17, "10.0.0.1", "10.0.0.1") // the answer was on its way
			y.says(18, "10.0.0.2", "10.0.0.2")
			y.tend()
			y.read("after the answers", "ap-18 10.0.0.2")
			y.goesOn(17, "10.0.0.1")
			y.tries("hours later")
			y.read("hours later", "ap-18 10.0.0.2")
			y.state("hours later", "10.0.0.1", apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")
			if g := y.gear("10.0.0.1"); g.GetTicked() || g.GetKey() == "" || g.GetHelp() != "tick it to have it read after all" {
				t.Errorf("in the list, it's ticked: %t, key: %q, help: %q", g.GetTicked(), g.GetKey(), g.GetHelp())
			}
			// Whoever wants it all the same still can, and says who they are again after so long.
			y.admin = y.as("acme-admin")
			y.s = y.admin.infrastructure()
			y.press(y.list(), "10.0.0.1")
			y.tries("once somebody has ticked it", "10.0.0.1")
			y.said("once somebody has ticked it", "00:00:5e:00:11:01 read, 00:00:5e:00:12:01 read")
			y.says(17, "10.0.0.1", "10.0.0.1")
			y.tend()
			y.read("once it has answered", "ap-17 10.0.0.1", "ap-18 10.0.0.2")
		})
	}
}

// Once a login has worked, the device is in the settings, though nobody has linked the two yet. It has to be removed there first.
func TestIntegrationASwitchThatWasJustAdmitted(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.tend()
	y.read("once it has answered", "ap-17 10.0.0.1")
	if !call(t, y.admin.devices().PreviewDeletion, &apiv1.PreviewDeletionRequest{DeviceId: "dev-17"}).GetInSettings() {
		t.Error("the page doesn't say that it's in the settings")
	}
	if err := y.deletes("dev-17"); connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "Remove it there first") {
		t.Errorf("deleting it: %v", err)
	}
	y.said("nothing has changed", "00:00:5e:00:11:01 read, 00:00:5e:00:12:01 read")

	var id string
	if err := y.pool.QueryRow(t.Context(), `SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	if err := y.deletes("dev-17"); err != nil {
		t.Fatal(err)
	}
	y.goesOn(17, "10.0.0.1")
	y.read("after both")
	y.tries("after both") // nobody has answered at the other one for hours
}

// It doesn't matter who had a switch read. Whoever removes it from the settings doesn't want it back within a minute.
func TestIntegrationASwitchSetByHandIsRemoved(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.there(3, "10.0.0.3", true)
	id := call(t, y.s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.3"), Access: v3("reader")}).GetDevice().GetInfrastructureDeviceId()
	y.exec(`INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, hand_over, hand_over_at, state, made_at)
		VALUES ('acme', 'over', $1, 'lan', '10.0.0.3', '00:00:5e:00:03:01', 'east', $2, now(), 'x', true, $3, now(), 'trying', $4)`, y.id, y.login, id, y.clock.now())
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	y.tries("right after it was removed", "10.0.0.1", "10.0.0.2")
	y.said("after that", "00:00:5e:00:03:01 deleted, 00:00:5e:00:11:01 read, 00:00:5e:00:12:01 read")
	if err := y.deletes("dev-3"); err != nil {
		t.Fatal(err)
	}
	y.goesOn(3, "10.0.0.3")
	y.read("hours later")
	if _, ok := y.tried()["10.0.0.3"]; ok {
		t.Error("a login is tried on it again")
	}
}

// Something else has the address of a switch that's displaced or out of service. Only the switch is left alone, also if it had its address so long ago
// that only the history knows.
func TestIntegrationASwitchWhoseAddressIsTakenIsRemoved(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		column string
		moved  bool
	}{"displaced": {"displaced_at", false}, "out of service": {"out_of_service_at", false}, "out of service for months": {"out_of_service_at", true}} {
		t.Run(name, func(t *testing.T) { t.Parallel(); aTakenAddress(t, c.column, c.moved) })
	}
}

func aTakenAddress(t *testing.T, column string, moved bool) {
	y := pressedYard(t)
	y.there(4, "10.0.0.4", true)
	y.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id, by_network, ` + column + `) VALUES ('acme', 'old', 'Old', '10.0.0.4', 'hq', 'lan', 'dev-4', true, now())`)
	y.clock.advance(time.Minute)
	y.there(5, "10.0.0.4", true)
	if moved {
		y.exec(`INSERT INTO binding_history (org_id, binding_id, address_space_id, ip, mac, earlier_macs, device_id, opened_at, closed_at, close_reason, last_observed, sources, lookups)
			SELECT org_id, binding_id, address_space_id, ip, mac, '{}', device_id, opened_at, closed_at, close_reason, last_observed, '[]', '[]' FROM bindings WHERE device_id = 'dev-4'`)
		y.exec(`DELETE FROM bindings WHERE device_id = 'dev-4'`)
	}
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: "old"})
	y.said("after that", "00:00:5e:00:04:01 deleted, 00:00:5e:00:11:01 read, 00:00:5e:00:12:01 read")
}

// A laptop in a management network is no gear, and nothing is said about it.
func TestIntegrationALaptopIsNothingToLeaveAlone(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.there(6, "10.0.0.6", false)
	if err := y.deletes("dev-6"); err != nil {
		t.Fatal(err)
	}
	y.said("after a laptop was deleted", "00:00:5e:00:11:01 read, 00:00:5e:00:12:01 read")
	y.tries("the others go on", "10.0.0.1", "10.0.0.2")
}

// isOff says that nobody sees the device with a number any more.
func (y *yard) isOff(n int) {
	y.t.Helper()
	y.exec(`UPDATE bindings SET closed_at = $2, close_reason = 'absent', relevant_until = $2 WHERE closed_at IS NULL AND device_id = $1`, fmt.Sprintf("dev-%d", n), y.clock.now())
}

// noMAC says that no eye sees who has the device's addresses, because a router is in between.
func (y *yard) noMAC(n int) {
	y.t.Helper()
	y.exec(`UPDATE bindings SET mac = NULL WHERE device_id = $1`, fmt.Sprintf("dev-%d", n))
}

// Whatever state a switch was in when somebody deleted it, no login goes to it once it's there again.
func TestIntegrationADeletedSwitchComesBack(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		before func(y *yard)
		ip     string
	}{
		"it was off":                               {func(y *yard) { y.isOff(17) }, "10.0.0.1"},
		"it was off, and comes back elsewhere":     {func(y *yard) { y.isOff(17) }, "10.0.0.9"},
		"it was off, and nobody knew its MAC then": {func(y *yard) { y.exec(`UPDATE gear_tries SET mac = NULL WHERE ip = '10.0.0.1'`); y.isOff(17) }, "10.0.0.1"},
		"the network was changed, and reads nothing for now": {func(y *yard) {
			y.exec(`UPDATE management_networks SET reads_since = NULL, widened_at = $1`, y.clock.now())
		}, "10.0.0.1"},
		"another network was made later": {func(y *yard) {
			y.exec(`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id) VALUES ('acme', 'far', 'lan', '10.9.0.0/24', 'hq')`)
			y.exec(`DELETE FROM gear_tries`)
			y.exec(`DELETE FROM management_networks WHERE management_network_id <> 'far'`)
		}, "10.0.0.1"},
		"a login was never tried on it, and it was never asked": {func(y *yard) {
			y.exec(`DELETE FROM gear_tries WHERE ip = '10.0.0.1'`)
			y.exec(`DELETE FROM gear_choices WHERE ip = '10.0.0.1'`)
			y.exec(`DELETE FROM engine_answers WHERE ip = '10.0.0.1'`)
		}, "10.0.0.1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := pressedYard(t)
			c.before(y)
			if err := y.deletes("dev-17"); err != nil {
				t.Fatal(err)
			}
			y.again()
			if y.one(`SELECT count(*)::text FROM management_networks WHERE cidr = '10.0.0.0/24'`) == "0" {
				y.id = call(t, y.s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: y.settings("10.0.0.0/24")}).GetNetwork().GetManagementNetworkId()
			}
			y.clock.advance(5 * time.Minute)
			y.there(17, c.ip, true)
			y.answers(c.ip, engineNo(17))
			y.there(18, "10.0.0.2", true)
			y.answers("10.0.0.2", engineNo(18))
			y.state("before anybody presses", c.ip, apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")
			y.again()
			y.press(y.list()) // as it's ticked
			y.tend()
			if _, ok := y.tried()[c.ip]; ok {
				t.Error("a login is on its way to it again")
			}
			if _, ok := y.tried()["10.0.0.2"]; !ok {
				t.Error("the other one isn't read any more")
			}
			y.press(y.list(), c.ip)
			if _, ok := y.tried()[c.ip]; !ok {
				t.Error("it isn't tried after somebody has ticked it")
			}
		})
	}
}

// Nobody can know everything. If a login has gone to a deleted switch after all, its answer says who it is. It's not admitted, and nothing goes there again.
func TestIntegrationADeletedSwitchThatSlipsThrough(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.says(18, "10.0.0.2", "10.0.0.2")
	y.tend()
	id := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	y.clock.advance(time.Hour)

	// It has another engine now, at another address, and an eye that sees no MAC address there.
	y.there(17, "10.0.0.9", true)
	y.noMAC(17)
	y.answers("10.0.0.9", engineNo(9))
	y.tend()
	if _, ok := y.tried()["10.0.0.9"]; !ok {
		t.Fatal("nobody can know who that is, and it isn't tried")
	}
	y.says(17, "10.0.0.9", "10.0.0.9")
	y.tend()
	y.read("after its answer", "ap-18 10.0.0.2")
	y.tries("after its answer")
	y.state("after its answer", "10.0.0.9", apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")
	for range 3 {
		y.clock.advance(time.Hour)
		y.answers("10.0.0.9", engineNo(9))
		y.tend()
		y.tries("hours later")
	}
	if left := y.one(`SELECT string_agg(system_name || cardinality(serial_numbers) || cardinality(port_macs) || cardinality(own_addresses) || length(engine_id), ',') FROM gear_tries WHERE ip = '10.0.0.9'`); left != "0000" {
		t.Errorf("of the try, there's %q", left)
	}

	y.again()
	y.press(y.list(), "10.0.0.9")
	y.says(17, "10.0.0.9", "10.0.0.9")
	y.tend()
	y.read("once somebody has ticked it", "ap-17 10.0.0.9", "ap-18 10.0.0.2")
	y.said("nothing is left of that", "00:00:5e:00:12:01 read, 10.0.0.9 read")
}

// A switch is taken out of the settings while a login is being tried on it at another address, or right after one was. All of that ends, and its eye
// has none of it any more. A try that slips through all the same isn't in any eye's config.
func TestIntegrationEveryTryOnARemovedSwitchEnds(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]string{
		"by its MAC address":              `mac = '00:00:5e:00:11:01'`,
		"it shows its MAC address there":  `mac = '00:00:5e:00:11:01', trace_of = $1`,
		"it looks like it":                `mac = NULL, engine_id = 'z', state = 'unclear', answered_at = made_at, ended_at = made_at, looks_like = $1, put_away = false`,
		"it has just ended":               `mac = '00:00:5e:00:11:01', state = 'refused', ended_at = made_at, put_away = false`,
		"a hand-over that has just ended": `mac = NULL, engine_id = 'z', hand_over = $1, hand_over_at = made_at, state = 'other', ended_at = made_at, put_away = false`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := pressedYard(t)
			y.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
			west := y.enrolled("acme", "west")
			y.exec(`UPDATE eye_keys SET approved = true WHERE eye_id = 'west'`)
			y.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'west', 'eth0', '10.0.0.251', 24, true, false, now())`)
			y.exec(`INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', $1, 'west')`, y.id)
			y.says(17, "10.0.0.1", "10.0.0.1")
			y.tend()
			id := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)
			y.exec(`INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at)
				SELECT 'acme', 'other', $1, 'lan', '10.0.0.9', 'west', $2, entered_at, 'x', false, 'trying', $3 FROM snmp_logins WHERE login_id = $2`, y.id, y.login, y.clock.now())
			y.exec(`UPDATE gear_tries SET `+change+` WHERE try_id = 'other' AND $1 <> ''`, id)
			// Write initial configs so both east (poller) and west (the other try's eye) have known versions.
			y.written("west")
			wasEast, wasWest := y.east.config().GetVersion(), west.config().GetVersion()
			call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
			y.tries("right after it was removed", "10.0.0.2")
			if y.east.config().GetVersion() == wasEast {
				t.Error("the poller eye wasn't told")
			}
			if west.config().GetVersion() == wasWest {
				t.Error("the other eye running the try wasn't told")
			}
			if got := y.one(`SELECT (state NOT IN ('trying', 'unclear') AND put_away)::text FROM gear_tries WHERE try_id = 'other'`); got != "true" {
				t.Error("the try goes on, or its eye is told again")
			}
			// Re-open the try on west and call Configs.Write BEFORE y.tend() to prove addTries (mayuse.Tries) withholds it directly.
			y.exec(`UPDATE gear_tries SET state = 'trying', answered_at = NULL, ended_at = NULL, mac = '00:00:5e:00:11:01', trace_of = NULL, hand_over = NULL, hand_over_at = NULL, looks_like = NULL WHERE try_id = 'other'`)
			y.written("west")
			for _, d := range west.config().GetInfrastructureDevices() {
				if d.GetInfrastructureDeviceId() == "other" && d.GetCredentials() != nil {
					t.Errorf("Configs.Write sent a login for deleted try 'other' before tend")
				}
			}
			y.tend()
			if got := y.one(`SELECT state || ' ' || why FROM gear_tries WHERE try_id = 'other'`); got != "dropped it looks like one that somebody has deleted" {
				t.Errorf("one that goes on all the same: %q", got)
			}
			y.read("after all that")
		})
	}
}

// A switch with several addresses, in two address spaces. Only its interfaces say so, and the second network's login doesn't go there either.
func TestIntegrationADeletedSwitchInAnotherNetwork(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.tend()
	id := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)
	y.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', $1, 'vlan7', 7, 53, false, '00:00:5e:00:07:01')`, id)
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	second := y.settings("10.7.0.0/24")
	second.AddressSpaceId = "lab"
	y.exec(`UPDATE eyes SET routed_address_space_id = 'lab' WHERE org_id = 'acme'`)
	y.id = call(t, y.s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: second}).GetNetwork().GetManagementNetworkId()
	for n, ip := range map[int]string{7: "10.7.0.1", 8: "10.7.0.2"} { // the first one is its other interface
		y.there(n, ip, true)
		y.exec(`UPDATE bindings SET address_space_id = 'lab' WHERE host(ip) = $1`, ip)
		y.answers(ip, engineNo(n))
		y.exec(`UPDATE engine_answers SET address_space_id = 'lab' WHERE host(ip) = $1`, ip)
	}
	y.state("in the other network", "10.7.0.1", apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")
	if g := y.gear("10.7.0.2"); g.GetState() == apiv1.GearState_GEAR_STATE_NOT_WANTED || g.GetKey() == "" {
		t.Errorf("another device there is %v", g)
	}
}

// Two devices have the address of a switch when somebody removes it. It's known by its MAC address, so whoever has the address later is read.
func TestIntegrationAContestedSwitchIsRemoved(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.says(18, "10.0.0.2", "10.0.0.2")
	y.tend()
	y.exec(`UPDATE infrastructure_devices SET device_id = 'dev-17' WHERE name = 'ap-17'`)
	y.exec(`UPDATE bindings SET contested = true WHERE device_id = 'dev-17' AND closed_at IS NULL`)
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)})
	y.said("after that", "00:00:5e:00:11:01 deleted, 00:00:5e:00:12:01 read")
	y.clock.advance(time.Hour)
	y.exec(`UPDATE bindings SET contested = false WHERE device_id = 'dev-17' AND closed_at IS NULL`)
	y.there(5, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(17)) // the engine comes along with the configuration, and so does its name
	y.tend()
	if _, ok := y.tried()["10.0.0.1"]; !ok {
		t.Errorf("the new one isn't tried: %v", y.gear("10.0.0.1"))
	}
	y.says(5, "10.0.0.1", "10.0.0.1")
	y.exec(`UPDATE gear_tries SET system_name = 'ap-17' WHERE state = 'trying'`)
	y.tend()
	y.read("the new one has a history of its own", "ap-17 10.0.0.1", "ap-18 10.0.0.2")
	if y.one(`SELECT coalesce(device_id, '') FROM infrastructure_devices WHERE name = 'ap-17'`) == "dev-17" {
		t.Error("it goes on with the history of the old one")
	}
	y.said("the old one is still deleted", "00:00:5e:00:11:01 deleted, 00:00:5e:00:12:01 read")
}

// isDeleted is what gear_deleted says of something at an address with one MAC address, and with these ports.
func (y *yard) isDeleted(org, mac, ports string) bool {
	y.t.Helper()
	return y.one(`SELECT count(*)::text FROM gear_deleted($1, 'lan', '10.0.0.99', nullif($2, '')::macaddr, NULL, $3::text::macaddr[], '{}')`, org, mac, ports) != "0"
}

// Whatever isn't the hardware's own, or isn't its own any more, makes nobody else a deleted device.
func TestIntegrationWhichMACsSayWhoWasDeleted(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.tend()
	id := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)
	for i, mac := range []string{"00:00:5e:00:01:07", "00:00:0c:07:ac:05", "02:42:0a:00:00:01", "00:00:5e:00:20:01"} {
		y.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', $1, $2, $3, 6, true, $4)`, id, fmt.Sprint("if", i), i+1, mac)
	}
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	for what, c := range map[string]struct {
		org, mac, ports string
		want            bool
	}{
		"its own":                                   {"acme", "00:00:5e:00:11:01", "{}", true},
		"that of an interface":                      {"acme", "00:00:5e:00:20:01", "{}", true},
		"most of its ports":                         {"acme", "", "{00:00:5e:00:11:01,00:00:5e:00:11:02,00:00:5e:00:11:03}", true},
		"one card in another switch":                {"acme", "", "{00:00:5e:00:20:01,00:00:5e:00:21:01,00:00:5e:00:21:02,00:00:5e:00:21:03}", false},
		"a VRRP address":                            {"acme", "00:00:5e:00:01:07", "{00:00:5e:00:01:07}", false},
		"an HSRP address":                           {"acme", "00:00:0c:07:ac:05", "{}", false},
		"one that software has made up":             {"acme", "02:42:0a:00:00:01", "{02:42:0a:00:00:01}", false},
		"the same hardware in another organization": {"other", "00:00:5e:00:11:01", macs(17), false},
	} {
		if got := y.isDeleted(c.org, c.mac, c.ports); got != c.want {
			t.Errorf("%s: deleted is %t, want %t", what, got, c.want)
		}
	}
	// The card is in a switch that's in the settings now.
	y.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'core', 'Core', '10.0.0.40', 'hq', 'lan')`)
	y.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', 'core', '1/1', 1, 6, true, '00:00:5e:00:20:01')`)
	if y.isDeleted("acme", "00:00:5e:00:20:01", "{}") {
		t.Error("a switch is taken for a deleted one because of a card")
	}
}

// Deleting the last network isn't a choice to have the switch read again.
func TestIntegrationDeletedGearSurvivesTheLastNetwork(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	if err := y.deletes("dev-17"); err != nil {
		t.Fatal(err)
	}
	y.again()
	other := call(t, y.s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: y.settings("10.9.0.0/24")}).GetNetwork().GetManagementNetworkId()
	call(t, y.s.DeleteManagementNetwork, &apiv1.DeleteManagementNetworkRequest{ManagementNetworkId: y.id})
	y.said("with one network left", "00:00:5e:00:11:01 deleted")
	j := deletion.Journal{Dir: t.TempDir()}
	if err := j.SyncGear(t.Context(), y.pool, "acme"); err != nil {
		t.Fatal(err)
	}
	call(t, y.s.DeleteManagementNetwork, &apiv1.DeleteManagementNetworkRequest{ManagementNetworkId: other})
	y.said("without any", "00:00:5e:00:11:01 deleted")
	if err := j.SyncGear(t.Context(), y.pool, "acme"); err != nil {
		t.Fatal(err)
	}
	y.exec(`DELETE FROM deleted_gear`)
	if err := j.RestoreGear(t.Context(), y.pool, "acme"); err != nil {
		t.Fatal(err)
	}
	y.said("restoring the backup", "00:00:5e:00:11:01 deleted")
	if err := y.deletes("dev-18"); err != nil {
		t.Fatal(err)
	}
	y.said("of one that's deleted then", "00:00:5e:00:11:01 deleted")
}

// Somebody removes a switch from the settings, and merges its device with another one later. That one isn't deleted because of that. If somebody
// deletes both as one, both are.
func TestIntegrationADeletedSwitchIsMerged(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.tend()
	y.exec(`UPDATE infrastructure_devices SET device_id = 'dev-17' WHERE name = 'ap-17'`)
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: y.one(`SELECT infrastructure_device_id FROM infrastructure_devices`)})
	y.exec(`UPDATE devices SET status = 'merged', merged_into = 'dev-18' WHERE device_id = 'dev-17'`)
	y.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'dev-17', 'dev-18', now())`)
	y.exec(`UPDATE device_macs SET device_id = 'dev-18' WHERE device_id = 'dev-17'`)
	if !y.isDeleted("acme", "00:00:5e:00:11:01", "{}") || y.isDeleted("acme", "00:00:5e:00:12:01", "{}") {
		t.Error("merging has changed what's deleted")
	}
	// This one was already deleted once, when only its engine was known.
	second := func() {
		y.exec(`INSERT INTO deleted_gear (org_id, deleted_gear_id, macs, engine_ids, addresses, deleted_at, deleted_by) VALUES ('acme', 'second', '{}', ARRAY[$1::bytea], '{}', $2, 'admin')`, []byte(engineNo(18)), y.clock.now())
	}
	second()
	if err := y.deletes("dev-18"); err != nil {
		t.Fatal(err)
	}
	if !y.isDeleted("acme", "00:00:5e:00:11:01", "{}") || !y.isDeleted("acme", "00:00:5e:00:12:01", "{}") || !y.isDeleted("acme", "", macs(17)) {
		t.Error("not both are deleted")
	}
	if rows := y.one(`SELECT count(*)::text FROM deleted_gear`); rows != "1" {
		t.Errorf("there are %s rows about one device", rows)
	}
	// An older backup has both. Whoever chooses it again after that has chosen all of it.
	j := deletion.Journal{Dir: t.TempDir()}
	if err := j.SyncGear(t.Context(), y.pool, "acme"); err != nil {
		t.Fatal(err)
	}
	second()
	if err := j.RestoreGear(t.Context(), y.pool, "acme"); err != nil {
		t.Fatal(err)
	}
	if ids := y.one(`SELECT string_agg(deleted_gear_id, ',') FROM deleted_gear`); ids == "" || strings.Contains(ids, "second") {
		t.Errorf("after a restore, there are the deletions %q", ids)
	}
}

// People were asked what it is. That's over, and nothing of it stays there either.
func TestIntegrationWhatWasAskedAboutADeletedSwitch(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	for _, about := range []string{"00:00:5e:00:11:01", "10.0.0.1", "00:00:5e:00:12:01", "10.0.0.2"} {
		y.exec(`INSERT INTO gear_told (org_id, management_network_id, cause, about, told_at) VALUES ('acme', $1, 'unclear', $2, now())`, y.id, about)
	}
	if err := y.deletes("dev-17"); err != nil {
		t.Fatal(err)
	}
	if left := y.one(`SELECT string_agg(about, ' ' ORDER BY about) FROM gear_told`); left != "00:00:5e:00:12:01 10.0.0.2" {
		t.Errorf("what's left of the questions is about %s", left)
	}
}

// Nobody knows a MAC address of it. Then its address is all there is.
func TestIntegrationADeletedSwitchWithoutAMAC(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.exec(`UPDATE gear_tries SET mac = NULL WHERE ip = '10.0.0.1'`)
	y.exec(`UPDATE gear_choices SET about = '10.0.0.1', mac = NULL WHERE ip = '10.0.0.1'`)
	y.noMAC(17)
	y.exec(`DELETE FROM device_macs WHERE device_id = 'dev-17'`)
	if err := y.deletes("dev-17"); err != nil {
		t.Fatal(err)
	}
	y.tries("right after it was deleted", "10.0.0.2")
	y.said("after that", "00:00:5e:00:12:01 read, lan 10.0.0.1 deleted")
	y.there(17, "10.0.0.1", true)
	y.noMAC(17)
	y.answers("10.0.0.1", engineNo(17))
	y.tend()
	y.tries("when it's back", "10.0.0.2")
	y.state("when it's back", "10.0.0.1", apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")
}

// It was admitted, and isn't linked to its device yet. If nobody sees it at that moment, or it's looked for, it's in the settings all the same.
func TestIntegrationASwitchThatWasAdmittedAndIsGone(t *testing.T) {
	t.Parallel()
	for name, gone := range map[string]func(y *yard){
		"nobody sees it": func(y *yard) { y.clock.advance(time.Minute); y.isOff(17) },
		"that's in the history": func(y *yard) {
			y.clock.advance(time.Minute)
			y.isOff(17)
			y.exec(`INSERT INTO binding_history (org_id, binding_id, address_space_id, ip, mac, earlier_macs, device_id, opened_at, closed_at, close_reason, last_observed, sources, lookups)
				SELECT org_id, binding_id, address_space_id, ip, mac, '{}', device_id, opened_at, closed_at, close_reason, last_observed, '[]', '[]' FROM bindings WHERE device_id = 'dev-17'`)
			y.exec(`DELETE FROM bindings WHERE device_id = 'dev-17'`)
		},
		"it's looked for": func(y *yard) { y.exec(`UPDATE infrastructure_devices SET displaced_at = $1`, y.clock.now()) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := pressedYard(t)
			y.says(17, "10.0.0.1", "10.0.0.1")
			y.tend()
			var created time.Time
			if err := y.pool.QueryRow(t.Context(), `SELECT created_at FROM infrastructure_devices WHERE name = 'ap-17'`).Scan(&created); err != nil {
				t.Fatal(err)
			}
			y.clock.advance(created.Sub(y.clock.now()))
			y.again()
			gone(y)
			if err := y.deletes("dev-17"); connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "Remove it there first") {
				t.Errorf("deleting it: %v", err)
			}
		})
	}
}

// Deletion and the list have to mean the same by gear.
func TestTheSameTypesAreGear(t *testing.T) {
	t.Parallel()
	if got, want := slices.Sorted(slices.Values(deletion.GearTypes)), slices.Sorted(maps.Keys(gearTypes)); !slices.Equal(got, want) {
		t.Errorf("deletion takes %q for gear, and the list %q", got, want)
	}
}

// A 2-member stack with only its master's MAC is deleted; when the master fails and the second member answers with a new MAC
// and engine, leftAlone catches it by its chassis serial number. Conversely, a single known MAC moved into a 48-port switch
// with another engine and no shared serial does not block that switch.
func TestIntegrationDeletedStackWithAnotherMaster(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.tend()
	id := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)
	y.exec(`UPDATE infrastructure_hardware SET serial_numbers = '{SN-M1,SN-M2}', port_macs = '{00:00:5e:00:11:01}' WHERE infrastructure_device_id = $1`, id)
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	if got := y.one(`SELECT array_to_string(serial_numbers, ',') FROM deleted_gear WHERE serial_numbers @> '{SN-M1,SN-M2}'`); got == "" {
		t.Fatal("its serial numbers aren't noted")
	}
	// Master fails; member 2 answers at 10.0.0.9 with a brand-new MAC and engine, carrying SN-M2.
	y.clock.advance(time.Hour)
	y.there(19, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(19))
	y.tend()
	if _, ok := y.tried()["10.0.0.9"]; !ok {
		t.Fatal("new master wasn't tried before its serial was known")
	}
	y.says(19, "10.0.0.9", "10.0.0.9")
	y.exec(`UPDATE gear_tries SET serial_numbers = '{SN-M2}', port_macs = '{00:00:5e:00:13:01}' WHERE ip = '10.0.0.9' AND state = 'trying'`)
	y.tend()
	y.read("stack with new master isn't admitted")
	y.state("stack with new master is left alone", "10.0.0.9", apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")

	// A single known MAC against a 48-port switch with another engine and different serial doesn't match.
	y.exec(`DELETE FROM deleted_gear`)
	y.exec(`INSERT INTO deleted_gear (org_id, deleted_gear_id, macs, engine_ids, serial_numbers, addresses, deleted_at, deleted_by)
		VALUES ('acme', 'one-mac', '{00:00:5e:00:aa:01}', ARRAY[$1::bytea], '{SN-OLD}', '{}', now(), 'admin')`, []byte(engineNo(70)))
	var ports []string
	for i := 1; i <= 48; i++ {
		if i == 1 {
			ports = append(ports, "00:00:5e:00:aa:01")
		} else {
			ports = append(ports, fmt.Sprintf("00:00:5e:00:bb:%02x", i))
		}
	}
	portArr := "{" + strings.Join(ports, ",") + "}"
	if got := y.one(`SELECT count(*)::text FROM gear_deleted('acme', 'lan', '10.0.0.50', '00:00:5e:00:bb:02', $1::bytea, $2::text::macaddr[], '{SN-OTHER}')`, []byte(engineNo(71)), portArr); got != "0" {
		t.Errorf("1 known MAC falsely matched 48-port switch with different engine and serial: %s", got)
	}
	if got := y.one(`SELECT count(*)::text FROM gear_deleted('acme', 'lan', '10.0.0.50', '00:00:5e:00:bb:02', $1::bytea, $2::text::macaddr[], '{SN-OTHER}')`, []byte(engineNo(70)), portArr); got != "1" {
		t.Errorf("1 known MAC + matching engine should match 48-port switch: %s", got)
	}
}

// A deleted switch turning up at the address of an already-read by_network switch has its login withheld by mayuse.Facts
// (by current MAC only), and an out-of-service or displaced switch listing that MAC does not count as a holder.
func TestIntegrationDeletedSwitchAtAlreadyReadAddress(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.says(18, "10.0.0.2", "10.0.0.2")
	y.tend()
	id17 := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)
	id18 := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-18'`)
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id17})

	// Deleted ap-17's MAC turns up at ap-18's address (10.0.0.2).
	y.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1 WHERE ip = '10.0.0.2' AND closed_at IS NULL`, y.clock.now())
	y.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
		VALUES ('acme', 'b-swap', 'lan', '10.0.0.2', '00:00:5e:00:11:01', 'dev-17', 1, $1, $1, $1, '15 minutes', '[{"method":"arp_sweep"}]')`, y.clock.now())
	y.gets("a deleted switch has its address", id18, false)
	y.state("a deleted switch has its address", "10.0.0.2", apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")
	if g := y.gear("10.0.0.2"); g.GetRecord().GetId() != id18 || g.GetKey() == "" || g.GetTicked() {
		t.Errorf("nobody can tick it: %v", g)
	}
	// It has a card of the deleted one, and says so itself. That's its own now.
	y.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', $1, '7/1', 71, 6, true, '00:00:5e:00:11:01')`, id18)
	y.gets("it has a card of a deleted switch", id18, true)
	y.state("it has a card of a deleted switch", "10.0.0.2", apiv1.GearState_GEAR_STATE_READ, "")
	y.exec(`DELETE FROM infrastructure_interfaces WHERE name = '7/1'`)
	// An out-of-service or displaced switch listing 00:00:5e:00:11:01 does not count as a holder.
	for name, col := range map[string]string{"out of service": "out_of_service_at", "displaced": "displaced_at"} {
		y.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, ` + col + `) VALUES ('acme', 'old', 'Old', '10.0.0.80', 'hq', 'lan', now())`)
		y.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', 'old', '1/1', 1, 6, true, '00:00:5e:00:11:01')`)
		if !y.isDeleted("acme", "00:00:5e:00:11:01", "{}") {
			t.Errorf("%s holder falsely suppressed gear_deleted", name)
		}
		y.exec(`DELETE FROM infrastructure_devices WHERE infrastructure_device_id = 'old'`)
	}
}

// Old hardware rows of another switch do not strip MACs/engines/serials from a deleted switch, while its current hardware/interfaces do.
func TestIntegrationOldHardwareOfOthersAndActiveOfOthers(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.tend()
	id17 := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)
	y.exec(`UPDATE infrastructure_hardware SET serial_numbers = '{SN-REUSED}' WHERE infrastructure_device_id = $1`, id17)

	// "Core" had this exact hardware a month ago, then got new hardware yesterday.
	y.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'core', 'Core', '10.0.0.40', 'hq', 'lan')`)
	y.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id) VALUES
		('acme', 'core', now() - interval '30 days', now() - interval '20 days', '{SN-REUSED}', '{00:00:5e:00:11:01,00:00:5e:00:11:02,00:00:5e:00:11:03}', $1),
		('acme', 'core', now() - interval '1 day', now(), '{SN-NEW-CORE}', '{00:00:5e:00:cc:01,00:00:5e:00:cc:02}', $2)`, []byte(engineNo(17)), []byte(engineNo(99)))
	// Core's CURRENT interface also shares one MAC (00:00:5e:00:cc:01) that ap-17 happens to list: ofOthers must exclude that one.
	y.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES
		('acme', 'core', '1/1', 1, 6, true, '00:00:5e:00:cc:01'),
		('acme', $1, '1/9', 9, 6, true, '00:00:5e:00:cc:01')`, id17)

	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id17})
	if !y.isDeleted("acme", "00:00:5e:00:11:01", "{}") {
		t.Error("old hardware row of Core stripped reused switch's MAC")
	}
	if got := y.one(`SELECT ('SN-REUSED' = ANY (serial_numbers))::text FROM deleted_gear`); got != "true" {
		t.Error("old hardware row of Core stripped reused switch's serial")
	}
	if got := y.one(`SELECT cardinality(engine_ids)::text FROM deleted_gear`); got != "1" {
		t.Errorf("old hardware row of Core stripped reused switch's engine: %s", got)
	}
	if got := y.one(`SELECT ('00:00:5e:00:cc:01'::macaddr = ANY (macs))::text FROM deleted_gear`); got != "false" {
		t.Error("ofOthers failed to exclude Core's current interface MAC")
	}
}

// Neither an unrelated IP tick nor a hand-over of another switch bypasses deleted_gear. A bare-address deleted switch with a known engine
// does not block a successor answering with a different engine.
func TestIntegrationNoBypassFromUnrelatedTickOrHandOver(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.tend()
	id17 := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id17})

	// 1. An unrelated IP-only 'read' choice at 10.0.0.9 after deletion never bypasses deleted_gear for ap-17.
	y.clock.advance(time.Minute)
	y.exec(`INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, engine_id, wanted, chosen_at, chosen_by)
		VALUES ('acme', $1, '10.0.0.9', '10.0.0.9', NULL, $2, 'read', $3, 'acme-admin')`, y.id, []byte(engineNo(55)), y.clock.now())
	y.there(17, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(17))
	y.tend()
	if _, ok := y.tried()["10.0.0.9"]; ok {
		t.Error("unrelated IP tick let a login go to deleted ap-17")
	}
	y.state("unrelated IP tick leaves ap-17 deleted", "10.0.0.9", apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")

	// 2. Hand-over of manual switch Y at 10.0.0.9 stops when deleted ap-17 is actually at 10.0.0.9.
	y.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, by_network, hand_over_at)
		VALUES ('acme', 'manual-y', 'Manual Y', '10.0.0.9', 'hq', 'lan', 'east', false, $1)`, y.clock.now())
	y.exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol)
		VALUES ('acme', 'manual-y', 'x', 'v3', 'manual', 'sha256', 'aes128')`)
	y.tend()
	if _, ok := y.tried()["10.0.0.9"]; ok {
		t.Error("hand-over of manual Y sent a network login to deleted ap-17")
	}
	if g := y.gear("10.0.0.9"); !strings.Contains(g.GetWhy(), "it looks like one that somebody has deleted") {
		t.Errorf("hand-over didn't stop with deleted reason: state=%v why=%q", g.GetState(), g.GetWhy())
	}

	// 3. Bare-address deleted row with an engine does NOT block a successor answering with another engine.
	y.exec(`DELETE FROM deleted_gear`)
	y.exec(`INSERT INTO deleted_gear (org_id, deleted_gear_id, macs, engine_ids, serial_numbers, addresses, deleted_at, deleted_by)
		VALUES ('acme', 'bare', '{}', ARRAY[$1::bytea], '{}', '{lan 10.0.0.60}', now(), 'admin')`, []byte(engineNo(60)))
	if got := y.one(`SELECT count(*)::text FROM gear_deleted('acme', 'lan', '10.0.0.60', NULL, $1::bytea, '{}', '{}')`, []byte(engineNo(61))); got != "0" {
		t.Errorf("bare address falsely blocked successor with different engine: %s", got)
	}
	if got := y.one(`SELECT count(*)::text FROM gear_deleted('acme', 'lan', '10.0.0.60', NULL, NULL, '{}', '{}')`); got != "1" {
		t.Errorf("bare address should match while successor's engine isn't known: %s", got)
	}
	if got := y.one(`SELECT count(*)::text FROM gear_deleted('acme', 'lan', '10.0.0.60', NULL, $1::bytea, '{}', '{}')`, []byte(engineNo(60))); got != "1" {
		t.Errorf("bare address should match same engine: %s", got)
	}
}

// Made-up LAA MACs never match another switch's tries/choices/ports across the org, only count with their address space and address,
// months-old former addresses never delete another switch's 'leave' choice, and proxy-ARP / shared device_macs are excluded.
func TestIntegrationMadeUpMACFormerAddressAndProxyARP(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	// V1 (10.0.0.10) and switch V2 (10.0.0.11, in another address space) share made-up LAA MAC 02:00:00:00:00:01 in device_macs/bindings.
	const laa = "02:00:00:00:00:01"
	for id, at := range map[string][2]string{"v1": {"lan", "10.0.0.10"}, "v2": {"lab", "10.0.0.11"}} {
		y.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
			VALUES ('acme', $1, 1, 'mac', 'active', now(), false, 'hq', now(), now(), now(), now())`, id)
		y.exec(`INSERT INTO device_macs (org_id, mac, device_id, address_space_id) VALUES ('acme', $1, $2, $3)`, laa, id, at[0])
		y.exec(`INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at)
			VALUES ('acme', $1, 'WAP', 'WAP', 0.85, 'r', '{}', 1, now())`, id)
		y.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
			VALUES ('acme', $1, $2, $3, $4, $5, 1, now(), now(), now(), '15 minutes', '[]')`, "b-"+id, at[0], at[1], laa, id)
	}
	// V2 has an active try with burned-in port_macs and a 'read' choice.
	y.exec(`INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at, port_macs)
		SELECT 'acme', 'try-v2', $1, 'lab', '10.0.0.11', $2, 'east', $3, entered_at, $4, true, 'trying', now(), '{00:00:5e:00:dd:01,00:00:5e:00:dd:02}' FROM snmp_logins WHERE login_id = $3`,
		y.id, laa, y.login, []byte(engineNo(82)))
	y.exec(`INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by)
		VALUES ('acme', $1, '10.0.0.11', '10.0.0.11', NULL, 'read', now(), 'acme-admin')`, y.id)
	// V1 also had a months-old former address 10.0.0.88 where switch S has an address-only 'leave' choice.
	y.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, closed_at, close_reason, last_bound, last_observed, source_interval, sources, relevant_until)
		VALUES ('acme', 'b-v1-old', 'lan', '10.0.0.88', $1, 'v1', 1, now() - interval '90 days', now() - interval '60 days', 'absent', now() - interval '60 days', now() - interval '60 days', '15 minutes', '[]', now() - interval '60 days')`, laa)
	y.exec(`INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by)
		VALUES ('acme', $1, '10.0.0.88', '10.0.0.88', NULL, 'leave', now(), 'acme-admin')`, y.id)

	if err := y.deletes("v1"); err != nil {
		t.Fatal(err)
	}
	// V2's try and choice stay intact, V2's burned-in ports aren't in deleted_gear, and S's 'leave' at 10.0.0.88 stays intact.
	if got := y.one(`SELECT state FROM gear_tries WHERE try_id = 'try-v2'`); got != "trying" {
		t.Errorf("deleting V1 killed V2's try: %q", got)
	}
	if got := y.one(`SELECT count(*)::text FROM gear_choices WHERE about = '10.0.0.88' AND wanted = 'leave'`); got != "1" {
		t.Error("deleting V1 erased S's 'leave' choice at V1's months-old former address")
	}
	if y.isDeleted("acme", "00:00:5e:00:dd:01", "{}") {
		t.Error("deleting V1 copied V2's burned-in port into deleted_gear")
	}
	// V1's row matches (10.0.0.10, laa), NOT a real switch with a burned-in MAC at 10.0.0.10, and NOT V2 at 10.0.0.11.
	if got := y.one(`SELECT count(*)::text FROM gear_deleted('acme', 'lan', '10.0.0.10', $1::macaddr, NULL, '{}', '{}')`, laa); got != "1" {
		t.Errorf("V1 at (10.0.0.10, LAA) should be deleted: %s", got)
	}
	if got := y.one(`SELECT count(*)::text FROM gear_deleted('acme', 'lan', '10.0.0.10', '00:00:5e:00:ee:01', NULL, '{}', '{}')`); got != "0" {
		t.Errorf("real switch at 10.0.0.10 falsely blocked by deleted LAA switch: %s", got)
	}
	if got := y.one(`SELECT count(*)::text FROM gear_deleted('acme', 'lab', '10.0.0.11', $1::macaddr, NULL, '{}', '{}')`, laa); got != "0" {
		t.Errorf("V2 at (10.0.0.11, LAA) falsely blocked by deleted V1: %s", got)
	}

	// Proxy-ARP responder MAC and shared device_macs owned by another surviving device are excluded from deleted_gear.macs.
	y.exec(`INSERT INTO responders (org_id, address_space_id, mac, kind, eye_id, target, since, last_seen) VALUES ('acme', 'lan', '00:00:5e:00:f1:01', 'proxy_arp', 'east', 'eth0', now(), now())`)
	y.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'shared-a', 1, 'mac', 'active', now(), false, 'hq', now(), now(), now(), now()),
		       ('acme', 'shared-b', 1, 'mac', 'active', now(), false, 'hq', now(), now(), now(), now())`)
	y.exec(`INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at)
		VALUES ('acme', 'shared-a', 'WAP', 'WAP', 0.85, 'r', '{}', 1, now())`)
	y.exec(`INSERT INTO device_macs (org_id, mac, device_id, address_space_id) VALUES
		('acme', '00:00:5e:00:f1:01', 'shared-a', 'lan'),
		('acme', '00:00:5e:00:f2:01', 'shared-a', 'lan'),
		('acme', '00:00:5e:00:f2:01', 'shared-b', 'lab'),
		('acme', '00:00:5e:00:f3:01', 'shared-a', 'lan')`)
	if err := y.deletes("shared-a"); err != nil {
		t.Fatal(err)
	}
	if y.isDeleted("acme", "00:00:5e:00:f1:01", "{}") {
		t.Error("proxy-ARP responder MAC was recorded in deleted_gear")
	}
	if y.isDeleted("acme", "00:00:5e:00:f2:01", "{}") {
		t.Error("MAC shared with surviving device in another space was recorded in deleted_gear")
	}
	if !y.isDeleted("acme", "00:00:5e:00:f3:01", "{}") {
		t.Error("shared-a's own MAC wasn't recorded in deleted_gear")
	}
}

// At an address showing a live switch's MAC (trace_of), markDeleted still checks the answering engine, leftAlone never adds
// the live switch's MAC into deleted_gear, and a dropped answered try counts as in vain so it isn't retried every 5 minutes.
func TestIntegrationTracedAddressDeletedSwitch(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.says(18, "10.0.0.2", "10.0.0.2")
	y.tend()
	id17 := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)
	id18 := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-18'`)
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id17})

	// Deleted ap-17 answers at 10.0.0.9 showing live ap-18's MAC (00:00:5e:00:12:01, trace_of = id18) with ap-17's own engine.
	y.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', $1, '0/1', 1, 6, true, '00:00:5e:00:12:01')`, id18)
	y.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', $1, 'lan', '10.0.0.2', 1)`, id18)
	y.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, interfaces_at, addresses_at) VALUES ('acme', $1, $2, $2, $2)`, id18, y.clock.now())
	y.exec(`INSERT INTO interface_sightings (org_id, mac, address_space_id, ip, first_at, last_at) VALUES ('acme', '00:00:5e:00:12:01', 'lan', '10.0.0.9', $1, $1)`, y.clock.now())
	y.answers("10.0.0.9", engineNo(17))
	y.tend()
	if _, ok := y.tried()["10.0.0.9"]; ok {
		t.Error("traced address with deleted switch's engine got a login")
	}
	y.state("traced address with deleted engine", "10.0.0.9", apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")

	// Now deleted ap-17 answers with a brand-new engine at 10.0.0.9 (still showing ap-18's MAC). It slips through once, leftAlone catches it
	// by ports without adding ap-18's MAC, and the next round counts that dropped answered try as in vain (no 5-minute retry loop).
	y.answers("10.0.0.9", engineNo(77))
	y.exec(`INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, trace_of, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at)
		SELECT 'acme', 'traced-slip', $1, 'lan', '10.0.0.9', '00:00:5e:00:12:01', $2, 'east', $3, entered_at, $4, false, 'trying', $5
		FROM snmp_logins WHERE login_id = $3`, y.id, id18, y.login, []byte(engineNo(77)), y.clock.now())
	y.says(17, "10.0.0.9", "10.0.0.9")
	y.tend()
	if s := y.one(`SELECT state || ' ' || why FROM gear_tries WHERE try_id = 'traced-slip'`); s != "dropped it looks like one that somebody has deleted" {
		t.Errorf("its answer: %s", s)
	}
	if y.isDeleted("acme", "00:00:5e:00:12:01", "{}") {
		t.Error("leftAlone added live switch ap-18's traced MAC into deleted_gear")
	}
	// Even if a different engine answered next, the dropped answered try counts as inVain for trace_of so no new login goes out.
	y.clock.advance(10 * time.Minute)
	y.answers("10.0.0.9", engineNo(78))
	y.tend()
	if _, ok := y.tried()["10.0.0.9"]; ok {
		t.Error("traced address kept retrying after an answered try was dropped")
	}
}

// Covers unlinked offline/out-of-service switch in LetGoOf, routed try port_macs without MAC, offline switch whose old IP was
// reassigned, split-stack part deletion, and scrubbing gear_tries with t.mac IS NOT NULL.
func TestIntegrationUnlinkedOfflineRoutedAndSplitStackDeleted(t *testing.T) {
	t.Parallel()
	// A switch can have an approved MAC before its first answer links the entry to a device.
	for _, holder := range []int{3, 5} {
		t.Run(fmt.Sprintf("approved MAC of 3, holder %d", holder), func(t *testing.T) {
			t.Parallel()
			y := pressedYard(t)
			y.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, created_at, by_network)
				VALUES ('acme', 'approved', 'Approved', '10.0.0.30', 'hq', 'lan', $1, true)`, y.clock.now())
			y.exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol, approved_macs)
				VALUES ('acme', 'approved', 'x', 'v2c', '', '', '', '{00:00:5e:00:03:01}')`)
			y.clock.advance(time.Minute)
			y.there(holder, "10.0.0.30", true)
			call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: "approved"})
			if !y.isDeleted("acme", "00:00:5e:00:03:01", "{}") || y.isDeleted("acme", "00:00:5e:00:05:01", "{}") {
				t.Error("the deletion should follow the approved switch, whoever holds the address now")
			}
		})
	}
	y := pressedYard(t)
	// 1. Unlinked (device_id IS NULL) switch taken out of service after its binding closed, then deleted in settings -> MAC still recorded!
	const sw = "never-read"
	since := y.clock.now()
	y.clock.advance(time.Minute)
	y.there(3, "10.0.0.30", true)
	y.clock.advance(time.Minute)
	y.isOff(3)
	y.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, created_at, out_of_service_at) VALUES ('acme', $1, 'Never read', '10.0.0.30', 'hq', 'lan', $2, $3)`, sw, since, y.clock.now())
	// Another one has the address since. It's not the one that somebody deletes.
	y.clock.advance(time.Minute)
	y.there(5, "10.0.0.30", true)
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: sw})
	if !y.isDeleted("acme", "00:00:5e:00:03:01", "{}") {
		t.Error("unlinked out-of-service switch with closed binding lost its MAC in deleted_gear")
	}
	if y.isDeleted("acme", "00:00:5e:00:05:01", "{}") {
		t.Error("whoever has the address of an out-of-service switch now is taken for that one")
	}

	// 2. Routed try (t.mac IS NULL) that answered with port_macs before deletion records those port_macs.
	y.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'routed-1', 1, 'provisional', 'active', now(), false, 'hq', now(), now(), now(), now())`)
	y.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
		VALUES ('acme', 'b-r1', 'lan', '10.0.0.31', NULL, 'routed-1', 1, now(), now(), now(), '15 minutes', '[]')`)
	y.exec(`INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at, answered_at, system_name, port_macs)
		SELECT 'acme', 'try-r1', $1, 'lan', '10.0.0.31', NULL, 'east', $2, entered_at, $3, true, 'trying', now(), now(), 'r1', '{00:00:5e:00:31:01,00:00:5e:00:31:02}'
		FROM snmp_logins WHERE login_id = $2`, y.id, y.login, []byte(engineNo(31)))
	if err := y.deletes("routed-1"); err != nil {
		t.Fatal(err)
	}
	if !y.isDeleted("acme", "00:00:5e:00:31:01", "{}") {
		t.Error("routed switch's try port_macs were not recorded in deleted_gear")
	}

	// 3. Offline switch with a gear OUI whose old IP was reassigned to another device is still recognized as gear via pastAddresses.
	// 00:00:0c:... is Cisco Systems (network gear maker in OUI DB).
	y.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'off-sw', 1, 'mac', 'active', now(), false, 'hq', now(), now(), now(), now()),
		       ('acme', 'taker', 1, 'mac', 'active', now(), false, 'hq', now(), now(), now(), now())`)
	y.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:0c:00:44:01', 'off-sw'), ('acme', '00:00:5e:00:45:01', 'taker')`)
	y.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, closed_at, close_reason, last_bound, last_observed, source_interval, sources, relevant_until)
		VALUES ('acme', 'b-off', 'lan', '10.0.0.32', '00:00:0c:00:44:01', 'off-sw', 1, now() - interval '2 hours', now() - interval '1 hour', 'absent', now() - interval '1 hour', now() - interval '1 hour', '15 minutes', '[]', now() - interval '1 hour')`)
	y.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
		VALUES ('acme', 'b-taker', 'lan', '10.0.0.32', '00:00:5e:00:45:01', 'taker', 1, now(), now(), now(), '15 minutes', '[]')`)
	if err := y.deletes("off-sw"); err != nil {
		t.Fatal(err)
	}
	if !y.isDeleted("acme", "00:00:0c:00:44:01", "{}") {
		t.Error("offline gear-OUI switch whose old IP was reassigned wasn't recorded in deleted_gear")
	}

	// 4. Split stack part deleted: displaced parent with split_into = part does not strip part's MACs/engine/serials.
	y.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'part-a', 'Part A', '10.0.0.33', 'hq', 'lan')`)
	y.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, displaced_at, split_into) VALUES ('acme', 'parent-s', 'Parent S', '10.0.0.34', 'hq', 'lan', now(), 'part-a')`)
	y.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id) VALUES
		('acme', 'part-a', now(), now(), '{SN-PA}', '{00:00:5e:00:33:01,00:00:5e:00:33:02}', $1),
		('acme', 'parent-s', now(), now(), '{SN-PA}', '{00:00:5e:00:33:01,00:00:5e:00:33:02}', $1)`, []byte(engineNo(33)))
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: "part-a"})
	if !y.isDeleted("acme", "00:00:5e:00:33:01", "{}") {
		t.Error("displaced parent with split_into stripped split part's MACs")
	}

	// 5. gear_tries matched via port_macs (with t.mac IS NOT NULL not in device_macs) is still scrubbed on DeleteDevice.
	y.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'scrub-1', 1, 'mac', 'active', now(), false, 'hq', now(), now(), now(), now())`)
	y.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:5e:00:35:01', 'scrub-1')`)
	y.exec(`INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at, ended_at, system_name, serial_numbers, port_macs, own_addresses, why)
		SELECT 'acme', 'try-scrub', $1, 'lan', '10.0.0.35', '00:00:5e:00:35:99', 'east', $2, entered_at, $3, true, 'dropped', now(), now(), 'secret-sw', '{SN-SEC}', '{00:00:5e:00:35:01}', '{10.0.0.35}', 'some why'
		FROM snmp_logins WHERE login_id = $2`, y.id, y.login, []byte(engineNo(35)))
	if err := y.deletes("scrub-1"); err != nil {
		t.Fatal(err)
	}
	if left := y.one(`SELECT system_name || cardinality(serial_numbers) || cardinality(port_macs) || cardinality(own_addresses) || length(engine_id) || why FROM gear_tries WHERE try_id = 'try-scrub'`); left != "0000" {
		t.Errorf("gear_tries with t.mac not in device_macs wasn't scrubbed: %q", left)
	}
}

// A switch read by itself over SNMPv2c gets no community string after somebody deletes it (in settings or on its device
// page). Choosing it over SNMPv2c clears deleted_gear and reads it again.
func TestIntegrationDeletedSwitchOverV2C(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	p.exec(`INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, now()) ON CONFLICT (org_id) DO UPDATE SET by_hand = true`)
	p.there("21", extreme+"21", "switch", true)
	p.save(true)
	p.is("read by itself over SNMPv2c", "10.0.0.21")

	var id string
	if err := p.pool.QueryRow(t.Context(), `SELECT infrastructure_device_id FROM infrastructure_devices WHERE address = '10.0.0.21'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	call(t, p.b.infrastructure().DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	p.is("deleted in settings gets no community string by itself")

	list := call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network})
	var found *apiv1.Gear
	for _, g := range list.GetGear() {
		if slices.Contains(g.GetIpAddresses(), "10.0.0.21") {
			found = g
		}
	}
	if found == nil || found.GetState() != apiv1.GearState_GEAR_STATE_NOT_WANTED || !strings.Contains(found.GetWhy(), "deleted") || found.GetV2C() == nil {
		t.Fatalf("after deletion in settings, list has %v", found)
	}

	resp := call(t, p.b.infrastructure().ReadGearOverV2C, &apiv1.ReadGearOverV2CRequest{
		ManagementNetworkId: p.network,
		NetworkRevision:     list.GetNetworkRevision(),
		LoginId:             p.login,
		Choices: []*apiv1.ReadGearOverV2CRequest_Choice{{
			IpAddress: "10.0.0.21", Mac: extreme + "21", EyeId: "east",
		}},
	})
	if resp.GetReading() != 1 || len(resp.GetNotRead()) != 0 {
		t.Fatalf("ReadGearOverV2C on deleted switch: reading=%d notRead=%v", resp.GetReading(), resp.GetNotRead())
	}
	var left int
	if err := p.pool.QueryRow(t.Context(), `SELECT count(*) FROM deleted_gear WHERE org_id = 'acme'`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("deleted_gear after ReadGearOverV2C: %d, %v", left, err)
	}
	p.is("read again after choosing it over SNMPv2c", "10.0.0.21")

	// Also when a switch in the network is deleted on its device page before it's in settings.
	p.there("22", extreme+"22", "switch", false)
	p.exec(`INSERT INTO device_macs (org_id, mac, device_id, address_space_id) VALUES ('acme', $1, 'there-22', 'lan')`, extreme+"22")
	prev := call(t, p.b.devices().PreviewDeletion, &apiv1.PreviewDeletionRequest{DeviceId: "there-22"})
	call(t, p.b.devices().DeleteDevice, &apiv1.DeleteDeviceRequest{DeviceId: "there-22", PartIds: prev.GetPartIds(), OwnershipRevision: prev.GetOwnershipRevision()})
	// The switch turns up again in the network with the same MAC at a new address.
	p.there("23", extreme+"22", "switch", false)
	p.is("deleted on device page gets no community string by itself", "10.0.0.21")

	list = call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network})
	resp = call(t, p.b.infrastructure().ReadGearOverV2C, &apiv1.ReadGearOverV2CRequest{
		ManagementNetworkId: p.network,
		NetworkRevision:     list.GetNetworkRevision(),
		LoginId:             p.login,
		Choices: []*apiv1.ReadGearOverV2CRequest_Choice{{
			IpAddress: "10.0.0.23", Mac: extreme + "22", EyeId: "east",
		}},
	})
	if resp.GetReading() != 1 || len(resp.GetNotRead()) != 0 {
		t.Fatalf("ReadGearOverV2C after DeleteDevice: reading=%d notRead=%v", resp.GetReading(), resp.GetNotRead())
	}
	if err := p.pool.QueryRow(t.Context(), `SELECT count(*) FROM deleted_gear WHERE org_id = 'acme'`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("deleted_gear after second ReadGearOverV2C: %d, %v", left, err)
	}
	p.is("read again after second ReadGearOverV2C", "10.0.0.21", "10.0.0.23")

	// The first one is deleted once more, and turns up in another network that sends its community string by itself too.
	p.set.Cidr = "10.0.0.0/25"
	p.save(true)
	second := call(t, p.b.infrastructure().CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: &apiv1.ManagementNetworkSettings{
		Cidr: "10.0.0.128/25", AddressSpaceId: "lan", LoginIds: p.set.GetLoginIds(), EyeIds: []string{"east"}, ReadV2CByItself: true,
	}}).GetNetwork().GetManagementNetworkId()
	if err := p.pool.QueryRow(t.Context(), `SELECT infrastructure_device_id FROM infrastructure_devices WHERE address = '10.0.0.21'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	call(t, p.b.infrastructure().DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	p.exec(`UPDATE bindings SET ip = '10.0.0.151' WHERE ip = '10.0.0.21'`)
	p.exec(`UPDATE eye_neighbors SET addresses = '{10.0.0.151}' WHERE neighbor = 'there-21'`)
	p.is("in another network", "10.0.0.23")
	list = call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: second})
	resp = call(t, p.b.infrastructure().ReadGearOverV2C, &apiv1.ReadGearOverV2CRequest{
		ManagementNetworkId: second, NetworkRevision: list.GetNetworkRevision(), LoginId: p.login,
		Choices: []*apiv1.ReadGearOverV2CRequest_Choice{{IpAddress: "10.0.0.151", Mac: extreme + "21", EyeId: "east"}},
	})
	if resp.GetReading() != 1 {
		t.Fatalf("choosing it in the other network: %v", resp.GetNotRead())
	}
	p.is("once somebody has chosen it there", "10.0.0.151", "10.0.0.23")
}

// A backup from before somebody deleted a switch brings it back into the settings. The login of its network goes neither to its address nor to
// wherever it is by now, whether an eye sees its MAC address or not. Whoever wants it after all ticks it, like any other.
func TestIntegrationARestoreBringsADeletedSwitchBack(t *testing.T) {
	t.Parallel()
	for name, routed := range map[string]bool{"an eye sees its MAC address": false, "it's behind a router": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := pressedYard(t)
			there := func(ip string) {
				t.Helper()
				y.clock.advance(time.Minute)
				y.there(17, ip, true)
				if routed {
					y.noMAC(17)
				}
				y.answers(ip, engineNo(17))
			}
			y.says(17, "10.0.0.1", "10.0.0.1")
			y.says(18, "10.0.0.2", "10.0.0.2")
			y.tend()
			id := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)
			y.exec(`UPDATE infrastructure_devices SET device_id = 'dev-17' WHERE infrastructure_device_id = $1`, id)
			y.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', $1, '0/1', 1, 6, true, '00:00:5e:00:11:01')`, id)
			y.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', $1, 'lan', '10.0.0.1', 1)`, id)
			y.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, interfaces_at, addresses_at) VALUES ('acme', $1, $2, $2, $2)`, id, y.clock.now())
			there("10.0.0.1")
			y.gets("before it's deleted", id, true)
			restore := y.inBackup(id)
			call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
			y.clock.advance(time.Hour)
			j := deletion.Journal{Dir: t.TempDir()}
			if err := j.SyncGear(t.Context(), y.pool, "acme"); err != nil {
				t.Fatal(err)
			}
			y.exec(`DELETE FROM deleted_gear`)
			restore()
			if err := j.RestoreGear(t.Context(), y.pool, "acme"); err != nil {
				t.Fatal(err)
			}

			there("10.0.0.1")
			y.gets("after the restore", id, false)
			y.tend()
			y.state("after the restore", "10.0.0.1", apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")
			if g := y.gear("10.0.0.1"); g.GetRecord().GetId() != id || g.GetKey() == "" || g.GetTicked() || g.GetHelp() != "tick it to have it read after all" {
				t.Errorf("nobody can tick it: %v", g)
			}

			there("10.0.0.9")
			y.tend()
			y.tries("at another address")
			y.gets("at another address", id, false)
			y.state("at another address", "10.0.0.9", apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")
			if routed {
				// With another engine, nobody can know who it is until it has answered. What it says is that it's the one that was deleted.
				y.there(9, "10.0.0.9", true)
				y.noMAC(9)
				y.answers("10.0.0.9", engineNo(9))
				y.tend()
				y.tries("with another engine", "10.0.0.9")
				y.says(17, "10.0.0.9", "10.0.0.9")
				y.tend()
				y.tries("after its answer")
				y.gets("after its answer", id, false)
				if at := y.one(`SELECT host(address) FROM infrastructure_devices WHERE infrastructure_device_id = $1`, id); at != "10.0.0.1" {
					t.Errorf("it's read on at %s", at)
				}
			}

			y.isOff(9)
			y.exec(`DELETE FROM engine_answers WHERE ip = '10.0.0.9'`)
			there("10.0.0.1")
			// Ingest makes no device of the MAC address of something in the settings, and only notes where an eye has seen it.
			y.exec(`INSERT INTO interface_sightings (org_id, mac, address_space_id, ip, first_at, last_at) VALUES ('acme', '00:00:5e:00:11:01', 'lan', '10.0.0.8', $1, $1)`, y.clock.now())
			y.answers("10.0.0.8", engineNo(8))
			y.tend()
			y.tries("where only its MAC address was seen")
			y.state("where only its MAC address was seen", "10.0.0.8", apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")
			y.exec(`DELETE FROM interface_sightings`)
			y.exec(`DELETE FROM engine_answers WHERE ip = '10.0.0.8'`)

			y.again()
			y.press(y.list(), "10.0.0.1")
			y.gets("once somebody has ticked it", id, true)
			y.state("once somebody has ticked it", "10.0.0.1", apiv1.GearState_GEAR_STATE_READ, "")
			if n := y.one(`SELECT count(*)::text FROM deleted_gear`); n != "0" {
				t.Errorf("%s are still deleted", n)
			}
		})
	}
}

// Whoever replaces a switch often adds the new one at the same address while the old one is still there. That says nothing about the old one.
func TestIntegrationTheSuccessorOfADeletedSwitchIsAdded(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.tend()
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)})
	call(t, y.s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "New", "10.0.0.1"), Access: v3("reader")})
	y.clock.advance(time.Hour)
	y.there(5, "10.0.0.1", true)
	y.there(17, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(17))
	y.tend()
	if _, ok := y.tried()["10.0.0.9"]; ok {
		t.Error("the login goes to the old one, which nobody has ticked")
	}
	y.state("the old one", "10.0.0.9", apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")
}

// Somebody adds a deleted switch by hand again. Its network looks after it once somebody has pressed for that, knowing that it's this one.
func TestIntegrationADeletedSwitchIsHandedOver(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.tend()
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)})
	y.ends("10.0.0.2", "dropped") // that one has no part in this
	y.exec(`DELETE FROM engine_answers WHERE ip = '10.0.0.2'`)
	y.clock.advance(time.Minute)
	y.handsOver(v3("reader"), 17, 17)
	y.tries("nobody has read it yet")
	g := y.gear("10.0.0.17")
	if g.GetHandOverKey() == "" || g.GetWhy() != "it looks like one that somebody has deleted, so it's still read with its own" || !strings.HasPrefix(g.GetHelp(), "once it has been read with its own login") {
		t.Errorf("nobody has read it yet, and the list says %v", g)
	}

	hasRead := func(id string, n, engine int) {
		t.Helper()
		y.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id) VALUES ('acme', $1, $2, $2, ARRAY[$3::text], $4::text::macaddr[], $5)`,
			id, y.clock.now(), fmt.Sprintf("SN%d", n), macs(n), []byte(engineNo(engine)))
	}
	press := func(ip string) {
		t.Helper()
		y.clock.advance(time.Minute)
		y.again()
		call(t, y.s.ReadGear, &apiv1.ReadGearRequest{ManagementNetworkId: y.id, NetworkRevision: y.list().GetNetworkRevision(), HandOverKeys: []string{y.gear(ip).GetHandOverKey()}})
	}
	hasRead(g.GetRecord().GetId(), 17, 17)
	y.tend()
	y.tries("the press was from before anybody knew that")

	// This one has a copy of its configuration, and the deleted one is at its address for now. Whoever presses doesn't mean that.
	other := call(t, y.s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Other", "10.0.0.5"), Access: v3("reader")}).GetDevice().GetInfrastructureDeviceId()
	hasRead(other, 5, 17)
	y.there(17, "10.0.0.5", true)
	y.answers("10.0.0.5", engineNo(17))
	press("10.0.0.5")
	y.tries("the deleted one has the address of another")
	if !y.isDeleted("acme", "00:00:5e:00:11:01", "{}") {
		t.Error("it counts as wanted because somebody has pressed for another one")
	}
	y.exec(`UPDATE infrastructure_devices SET hand_over_at = NULL WHERE infrastructure_device_id = $1`, other)
	y.exec(`DELETE FROM engine_answers WHERE ip = '10.0.0.5'`)

	y.there(17, "10.0.0.17", true)
	press("10.0.0.17")
	y.tries("somebody has pressed for this one", "10.0.0.17")
	y.says(17, "10.0.0.17", "10.0.0.17")
	y.tend()
	y.read("once it has answered", "by hand 10.0.0.17 10.0.0.17")
	if n := y.one(`SELECT count(*)::text FROM deleted_gear`); n != "0" {
		t.Errorf("%s are still deleted", n)
	}
}

// The same as after any other restore, for a switch that's read over SNMPv2c. It gets the community string once somebody has chosen it again.
func TestIntegrationARestoredSwitchOverV2C(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	ip := p.there("21", extreme+"21", "switch", true)
	p.save(true)
	p.is("read by itself", ip)
	var id string
	if err := p.pool.QueryRow(t.Context(), `SELECT infrastructure_device_id FROM infrastructure_devices WHERE address = '10.0.0.21'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	restore := p.inBackup(id)
	call(t, p.b.infrastructure().DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	restore()
	p.written("east")
	p.is("after the restore")
	// It has another address by now, and an eye sees its MAC address there.
	p.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', $1, '1', 1, 6, true, $2)`, id, extreme+"21")
	p.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', $1, 'lan', '10.0.0.21', 1)`, id)
	p.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, interfaces_at, addresses_at) VALUES ('acme', $1, $2, $2, $2)`, id, p.clock.now().Add(-2*time.Hour))
	p.exec(`UPDATE infrastructure_snmp SET first_look = false`)
	p.exec(`INSERT INTO interface_sightings (org_id, mac, address_space_id, ip, first_at, last_at) VALUES ('acme', $1, 'lan', '10.0.0.29', $2, $2)`, extreme+"21", p.clock.now())
	p.silentNow("21")
	p.is("where only its MAC address was seen")
	p.exec(`DELETE FROM interface_sightings`)
	p.exec(`DELETE FROM infrastructure_unanswered_days`)
	list := call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network})
	i := slices.IndexFunc(list.GetGear(), func(g *apiv1.Gear) bool { return g.GetRecord().GetId() == id })
	if i < 0 || list.GetGear()[i].GetState() != apiv1.GearState_GEAR_STATE_NOT_WANTED || list.GetGear()[i].GetWhy() != "it looks like one that somebody has deleted" || list.GetGear()[i].GetV2C() == nil {
		t.Fatalf("after the restore, the list says %v", list.GetGear())
	}
	offer := list.GetGear()[i].GetV2C()
	resp := call(t, p.b.infrastructure().ReadGearOverV2C, &apiv1.ReadGearOverV2CRequest{
		ManagementNetworkId: p.network, NetworkRevision: list.GetNetworkRevision(), LoginId: p.login,
		Choices: []*apiv1.ReadGearOverV2CRequest_Choice{{IpAddress: ip, Mac: offer.GetMac(), EyeId: offer.GetEye().GetId(), Routed: offer.GetRouted()}},
	})
	if resp.GetReading() != 1 {
		t.Fatalf("choosing it again: %v", resp.GetNotRead())
	}
	p.is("once somebody has chosen it again", ip)
}

// Whoever replaces a broken switch deletes it, and gives the new one its configuration. The SNMPv3 engine comes along with that, so it doesn't say
// that it's the old one if both serial numbers are known, or if one of them says none and all of their ports are different. Until then, its other
// tables are waited for.
func TestIntegrationAReplacementWithTheOldConfiguration(t *testing.T) {
	t.Parallel()
	const none = `serial_numbers = '{}'`
	for name, k := range map[string]struct {
		old, says string // what's different from other switches about what the old one has said, and about what this one says
		read      bool
	}{
		"both say a serial number":                                     {read: true},
		"only the old one says one, and all ports are different":       {says: none, read: true},
		"only the new one says one, and all ports are different":       {old: none, read: true},
		"only the old one says one, and the new one only has one port": {says: none + `, port_macs = '{00:00:5e:00:05:01}'`},
		"neither says one, and all ports are different":                {old: none, says: none, read: true},
		"neither says one, and the new one only has one port":          {old: none, says: none + `, port_macs = '{00:00:5e:00:05:01}'`},
		"neither says one, and they have a port in common":             {old: none, says: none + `, port_macs = port_macs || '00:00:5e:00:11:02'::macaddr`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y := pressedYard(t)
			says := func(n int, but string) {
				t.Helper()
				y.says(n, "10.0.0.1", "10.0.0.1")
				if but != "" {
					y.exec(`UPDATE gear_tries SET ` + but + ` WHERE ip = '10.0.0.1' AND state = 'trying'`)
				}
				y.tend()
			}
			says(17, k.old)
			call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)})
			y.clock.advance(time.Hour)
			y.there(5, "10.0.0.1", true)
			y.answers("10.0.0.1", engineNo(17))
			y.tend()
			goesOn := func(what string) {
				t.Helper()
				if _, ok := y.tried()["10.0.0.1"]; !ok {
					t.Fatalf("%s: it isn't tried: %v", what, y.gear("10.0.0.1"))
				}
			}
			goesOn("nobody has seen this MAC address before")
			y.exec(`UPDATE gear_tries SET answered_at = $1, boots = 3, started_at = $1 WHERE ip = '10.0.0.1' AND state = 'trying'`, y.clock.now())
			y.tend()
			goesOn("only its engine is known so far")
			says(5, k.says)
			if !k.read {
				y.read("nothing says that it's another one")
				y.state("nothing says that it's another one", "10.0.0.1", apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")
				return
			}
			y.read("it's another one", "ap-5 10.0.0.1")
			for range 2 {
				y.gets("it's another one", y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-5'`), true)
				y.state("it's another one", "10.0.0.1", apiv1.GearState_GEAR_STATE_READ, "")
				y.clock.advance(time.Minute)
				y.tend()
			}
			if !y.isDeleted("acme", "00:00:5e:00:11:01", "{}") || y.isDeleted("acme", "00:00:5e:00:05:01", "{}") {
				t.Error("the old one isn't deleted any more, or the new one is")
			}
		})
	}
}

// A line card of a deleted switch is in one that's read. That one answers at another of its addresses, and is still the living one.
func TestIntegrationALivingSwitchHasAPartOfADeletedOne(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.says(18, "10.0.0.2", "10.0.0.2")
	y.tend()
	living := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-18'`)
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)})
	y.there(9, "10.0.0.22", true)
	y.answers("10.0.0.22", engineNo(18))
	y.tend()
	if _, ok := y.tried()["10.0.0.22"]; !ok {
		t.Fatalf("its other address isn't tried: %v", y.gear("10.0.0.22"))
	}
	y.says(18, "10.0.0.22", "10.0.0.2")
	y.exec(`UPDATE gear_tries SET port_macs = port_macs || '{00:00:5e:00:11:01,00:00:5e:00:11:02}'::macaddr[] WHERE ip = '10.0.0.22' AND state = 'trying'`)
	y.tend()
	if got := y.one(`SELECT string_agg(why, ', ') FROM gear_tries WHERE ip = '10.0.0.22'`); strings.Contains(got, "deleted") {
		t.Errorf("it's taken for the deleted one: %q", got)
	}
	y.gets("it goes on", living, true)
	if got := y.one(`SELECT array_to_string(macs, ',') || ' ' || array_to_string(serial_numbers, ',') || ' ' || cardinality(engine_ids) FROM deleted_gear`); got != "00:00:5e:00:11:03 SN17 1" {
		t.Errorf("of the deleted one, %q is left", got)
	}
}

// A manufacturer gives two switches the same serial number. Their ports and engines tell them apart.
func TestIntegrationChoosingOneOfTwoWithTheSameSerial(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.tend()
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)})
	y.says(18, "10.0.0.2", "10.0.0.2")
	y.exec(`UPDATE gear_tries SET serial_numbers = '{SN17}' WHERE ip = '10.0.0.2' AND state = 'trying'`)
	y.tend()
	y.read("another switch of the same model", "ap-18 10.0.0.2")
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-18'`)})
	if n := y.one(`SELECT count(*)::text FROM deleted_gear WHERE serial_numbers @> '{SN17}'`); n != "2" {
		t.Fatalf("got %s deletions with the same serial number, want 2", n)
	}
	y.clock.advance(time.Minute)
	y.answers("10.0.0.2", engineNo(18))
	y.again()
	y.press(y.list(), "10.0.0.2")
	y.state("the first one stays deleted", "10.0.0.1", apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")
	y.tries("only the chosen switch", "10.0.0.2")
	if n := y.one(`SELECT count(*)::text FROM gear_chosen_again`); n != "1" {
		t.Errorf("%s deletions were undone, want 1", n)
	}
}

func TestIntegrationDeletedHardwareAnswersOverV2C(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	p.there("21", extreme+"21", "switch", true)
	p.save(true)
	p.is("its first look", "10.0.0.21")
	p.answers("21", "stack", "S21")
	p.is("the stack is read", "10.0.0.21")
	var id string
	if err := p.pool.QueryRow(t.Context(), `SELECT infrastructure_device_id FROM infrastructure_devices WHERE address = '10.0.0.21'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	call(t, p.b.infrastructure().DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	// The master fails, and the next one has another MAC address.
	p.exec(`DELETE FROM bindings WHERE ip = '10.0.0.21'`)
	p.exec(`DELETE FROM eye_neighbors WHERE neighbor = 'there-21'`)
	p.there("36", extreme+"36", "switch", true)
	p.is("unrecognized master", "10.0.0.36")
	p.clock.advance(time.Minute)
	p.answers("36", "stack", "S21")
	p.is("the answer identifies it")
	p.clock.advance(time.Hour)
	p.is("still no community string")
	p.b = p.as("acme-admin")
	var learned bool
	if err := p.pool.QueryRow(t.Context(), `SELECT d.infrastructure_device_id = ANY(g.records) AND $1::macaddr = ANY(g.macs)
		FROM infrastructure_devices d JOIN deleted_gear g USING (org_id) WHERE d.address = '10.0.0.36'`, extreme+"36").Scan(&learned); err != nil || !learned {
		t.Fatalf("the new registration and MAC weren't remembered: %v", err)
	}
	list := call(t, p.b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: p.network})
	if !slices.ContainsFunc(list.GetGear(), func(g *apiv1.Gear) bool {
		return slices.Contains(g.GetIpAddresses(), "10.0.0.36") && g.GetState() == apiv1.GearState_GEAR_STATE_NOT_WANTED && g.GetV2C() != nil
	}) {
		t.Fatalf("the stack can't be chosen: %v", list.GetGear())
	}
	resp := call(t, p.b.infrastructure().ReadGearOverV2C, &apiv1.ReadGearOverV2CRequest{
		ManagementNetworkId: p.network, NetworkRevision: list.GetNetworkRevision(), LoginId: p.login,
		Choices: []*apiv1.ReadGearOverV2CRequest_Choice{{IpAddress: "10.0.0.36", Mac: extreme + "36", EyeId: "east"}},
	})
	if resp.GetReading() != 1 {
		t.Fatalf("choosing it again: %v", resp.GetNotRead())
	}
	p.is("chosen again", "10.0.0.36")
}

func TestIntegrationAnEarlierRegistrationIsRestored(t *testing.T) {
	t.Parallel()
	y := pressedYard(t)
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.tend()
	old := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)
	restore := y.inBackup(old)
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: old})
	y.clock.advance(time.Minute)
	y.answers("10.0.0.1", engineNo(17))
	y.again()
	y.press(y.list(), "10.0.0.1")
	if _, ok := y.tried()["10.0.0.1"]; !ok {
		t.Fatalf("the second registration didn't start: %v", y.gear("10.0.0.1"))
	}
	y.says(17, "10.0.0.1", "10.0.0.1")
	y.tend()
	next := y.one(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'ap-17'`)
	if old == next {
		t.Fatal("the second registration didn't get a new ID")
	}
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: next})
	j := deletion.Journal{Dir: t.TempDir()}
	if err := j.SyncGear(t.Context(), y.pool, "acme"); err != nil {
		t.Fatal(err)
	}
	y.exec(`DELETE FROM deleted_gear`)
	restore()
	y.noMAC(17)
	if err := j.RestoreGear(t.Context(), y.pool, "acme"); err != nil {
		t.Fatal(err)
	}
	y.gets("the restored registration behind a router", old, false)
	if got := y.one(`SELECT (records @> ARRAY[$1::text, $2::text])::text FROM deleted_gear`, old, next); got != "true" {
		t.Error("the earlier registration isn't remembered")
	}
	y.tend()
	y.state("the earlier registration", "10.0.0.1", apiv1.GearState_GEAR_STATE_NOT_WANTED, "it looks like one that somebody has deleted")
}
