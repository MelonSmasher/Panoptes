//go:build integration

package api

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// Another eye that asks at the old address of a device and gets no answer has looked there, like the one that reads it. It
// doesn't count if anybody answers, or while somebody else claims the address.
func TestIntegrationSilenceAtOneAddressIsALook(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	read := y.clock.now().Add(-49 * time.Hour)
	y.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, site_id, address_space_id, name, address, poller_eye_id, by_network) VALUES ('acme', 'core', 'hq', 'lan', 'core', '10.0.0.2', 'east', true)`)
	y.exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, port, version, username, auth_protocol, priv_protocol, credentials) VALUES ('acme', 'core', 161, 'v3', 'gear', 'sha256', 'aes128', 'x')`)
	y.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) VALUES ('acme', 'core', $1)`, read)
	is := func(what string, failed bool, days int) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), y.srv.pool, func(tx pgx.Tx) error {
			tend, err := infrastructureService{y.srv}.newTender(t.Context(), tx, "acme")
			if err != nil {
				return err
			}
			all, err := tend.known(t.Context())
			if err != nil {
				return err
			}
			if len(all) != 1 || all[0].Failed.After(read) != failed || all[0].Silent != days {
				t.Errorf("%s: %+v, want failed %v, and silent on %d days", what, all, failed, days)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	is("nobody has looked", false, 0)
	for _, back := range []time.Duration{0, 24 * time.Hour} {
		at := y.clock.now().Add(-back)
		y.exec(`INSERT INTO address_looks (org_id, address_space_id, ip, eye_id, day, looked_at, answered) VALUES ('acme', 'lan', '10.0.0.2', 'east', ($1::timestamptz AT TIME ZONE 'UTC')::date, $1, false)`, at)
	}
	y.exec(`INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at) VALUES ('acme', 'lan', '10.0.0.2', 'east', 'core', 1, $1, $1, $1)`, read.Add(-time.Hour))
	is("silent on two days", true, 2)
	for _, why := range []mayuse.Reason{mayuse.Excluded, mayuse.ExcludedOther} {
		y.exec(`UPDATE infrastructure_snmp SET withheld = $1, withheld_since = now()`, string(why))
		is("while nobody may look there: "+string(why), false, 0)
	}
	y.exec(`UPDATE infrastructure_snmp SET withheld = $1`, string(mayuse.NotLetIn)) // that's about the eye that reads it
	is("while its own eye isn't let in", true, 2)
	y.exec(`UPDATE infrastructure_snmp SET withheld = '', withheld_since = NULL`)
	y.exec(`UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = ''`)
	is("over SNMPv2c", false, 0)
	y.exec(`UPDATE infrastructure_snmp SET version = 'v3', username = 'gear', auth_protocol = 'sha256', priv_protocol = 'aes128'`)
	y.exec(`INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '10.0.0.2', 'infinity')`)
	is("in a contest", false, 0)
	y.exec(`UPDATE addresses SET contest_until = NULL`)
	y.exec(`UPDATE engine_answers SET answered_at = $1`, read.Add(time.Hour))
	is("somebody answers", false, 0)
}

// What no eye has asked yet waits, and isn't to blame for not answering. That's over once one has asked.
func TestIntegrationWhatNobodyHasAskedWaits(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.there(1, "10.0.0.1", true)
	now := y.clock.now()
	y.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, address_space_id, cidr, since, last_started_at, last_completed_at, last_ok, last_error, first_ok_started_at, first_ok_completed_at, last_ok_started_at, last_ok_completed_at)
		VALUES ('acme', 'east', 'engine_discovery', 'range', $1, 'lan', '10.0.0.0/24', $2, $2, $2, true, '', $2, $2, $2, $2)`, y.id, now)
	y.state("after a run", "10.0.0.1", apiv1.GearState_GEAR_STATE_UNREACHABLE, "hasn't answered")
	y.exec(`INSERT INTO engine_looks (org_id, management_network_id, eye_id, ip, since, kind, next_at) VALUES ('acme', $1, 'east', '10.0.0.1', $2, 'new', $2)`, y.id, now)
	y.state("nobody has asked it", "10.0.0.1", apiv1.GearState_GEAR_STATE_WAITS, "nobody has asked it yet")
	y.exec(`UPDATE management_networks SET reads_since = $1`, now)
	y.tend()
	told := func(what string, want int) {
		t.Helper()
		var n int
		if err := y.srv.pool.QueryRow(t.Context(), `SELECT count(*) FROM gear_told`).Scan(&n); err != nil || n != want {
			t.Errorf("%s: people were told %d times, want %d: %v", what, n, want, err)
		}
	}
	told("before it was asked", 0)
	for _, kind := range []string{"back", "gear"} {
		y.exec(`UPDATE engine_looks SET kind = $1`, kind)
		y.state("it's only "+kind+", and was asked before", "10.0.0.1", apiv1.GearState_GEAR_STATE_UNREACHABLE, "hasn't answered")
	}
	y.exec(`UPDATE engine_looks SET kind = 'new', times = 1`)
	y.state("it was asked", "10.0.0.1", apiv1.GearState_GEAR_STATE_UNREACHABLE, "hasn't answered")
	y.tend()
	told("after that", 1)
}
