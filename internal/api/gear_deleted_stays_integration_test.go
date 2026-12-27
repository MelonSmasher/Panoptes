//go:build integration

package api

import (
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

// retired17 is a switch that its network found, and that Panoptes has taken out of service itself since. Its MAC addresses aren't those of a
// virtual gateway, or nobody could know it by them.
func retired17(t *testing.T) (*yard, string) {
	t.Helper()
	y := newYard(t)
	const ip = "10.0.0.1"
	y.there(17, ip, true)
	y.answers(ip, engineNo(17))
	y.press(y.list())
	y.says(17, ip, ip)
	y.tend()
	y.read("before it went out", "ap-17 "+ip)
	id := retireForReturn(t, y.fixture)
	y.written("east") // the real decision tells its eye
	y.none("while it's out")
	return y, id
}

// none checks that no eye has a login for anything, and that nothing is read.
func (y *yard) none(what string) {
	y.t.Helper()
	if err := y.srv.checkReturns(y.t.Context()); err != nil {
		y.t.Fatal(what, err)
	}
	y.tend()
	for _, d := range y.east.config().GetInfrastructureDevices() {
		if d.GetCredentials() != nil {
			y.t.Errorf("%s: an eye has a login for %v, for a first look: %t", what, d.GetIp(), d.GetFirstLook())
		}
	}
	if n := y.one(`SELECT count(*)::text FROM infrastructure_devices WHERE out_of_service_at IS NULL`); n != "0" {
		y.t.Errorf("%s: %s are read", what, n)
	}
}

// A switch goes out of service by itself, somebody deletes it, and it answers again. It stays away, and nobody sends it a login: not at its old
// address, and not at another one.
func TestIntegrationDeletedGearDoesNotComeBack(t *testing.T) {
	t.Parallel()
	y, id := retired17(t)
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	for _, ip := range []string{"10.0.0.1", "10.0.0.2"} {
		y.clock.advance(time.Hour)
		y.there(17, ip, true)
		y.answers(ip, engineNo(17))
		y.none("deleted, and it answers at " + ip)
	}
	y.tellsReturns()
	if q := y.questions(); slices.Contains(q, "returned") {
		t.Errorf("people are told that it's back: %v", q)
	}
}

// Another switch gets the address of one that went out of service by itself, and is read there. Then somebody deletes the old one. The new one is
// read on, and the old one stays away.
func TestIntegrationDeletedGearIsNotItsSuccessor(t *testing.T) {
	t.Parallel()
	y, id := retired17(t)
	const ip = "10.0.0.1"
	y.there(18, ip, true)
	y.answers(ip, engineNo(18))
	y.tend()
	y.tries("another one is there", ip)
	y.says(18, ip, ip)
	y.tend()
	reads := func(what string) {
		t.Helper()
		y.tend()
		n := 0
		for _, d := range y.east.config().GetInfrastructureDevices() {
			if d.GetCredentials() != nil {
				n++
			}
		}
		if got := y.one(`SELECT coalesce(string_agg(name || ' ' || host(address), ','), '') FROM infrastructure_devices WHERE out_of_service_at IS NULL`); got != "ap-18 "+ip || n != 1 {
			t.Fatalf("%s: read is %q, and the eye has %d logins", what, got, n)
		}
	}
	reads("before anybody deletes anything")
	call(t, y.s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	reads("somebody has deleted the old one")
	y.clock.advance(time.Hour)
	y.there(17, "10.0.0.2", true)
	y.answers("10.0.0.2", engineNo(17))
	reads("the old one answers elsewhere")
}

// restored has the database as it is after a restore: somebody has deleted the switch since the backup, and it's there all the same, out of
// service by itself.
func restored(t *testing.T, f *fixture, id string) {
	t.Helper()
	if err := pgx.BeginFunc(t.Context(), f.pool, func(tx pgx.Tx) error {
		if _, err := (infrastructureService{f.srv}).newTender(t.Context(), tx, "acme"); err != nil { // for its locks
			return err
		}
		_, err := deletion.LetGoOf(t.Context(), tx, "acme", id, "", f.clock.now(), true)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var known bool
	if err := f.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM deleted_gear WHERE $1 = ANY (records)) AND (SELECT retired_after IS NOT NULL FROM infrastructure_devices WHERE infrastructure_device_id = $1)`, id).Scan(&known); err != nil || !known {
		t.Fatalf("that isn't as after a restore: %v", err)
	}
}

func TestIntegrationDeletedBeforeARestoreDoesNotComeBack(t *testing.T) {
	t.Parallel()
	t.Run("its network finds it", func(t *testing.T) {
		t.Parallel()
		y, id := retired17(t)
		restored(t, y.fixture, id)
		y.there(17, "10.0.0.1", true)
		y.answers("10.0.0.1", engineNo(17))
		y.none("before the restore has seen to it")
		if err := (deletion.Journal{}).RestoreGear(t.Context(), y.pool, "acme"); err != nil {
			t.Fatal(err)
		}
		if got := y.one(`SELECT (retired_after IS NULL AND out_of_service_at IS NOT NULL)::text FROM infrastructure_devices WHERE infrastructure_device_id = $1`, id); got != "true" {
			t.Error("the restore leaves it to come back by itself")
		}
		y.clock.advance(time.Hour)
		y.answers("10.0.0.1", engineNo(17))
		y.none("after it has")
	})
	t.Run("its eye is asking at the old address", func(t *testing.T) {
		f, east, id, _, _, _ := retirementFixture(t)
		for _, stmt := range onTheFloor {
			f.exec(stmt)
		}
		f.exec(`UPDATE infrastructure_devices SET out_of_service_at=now()-interval '2 days',retired_after=14 WHERE infrastructure_device_id=$1`, id)
		asked := func(what string, want bool) {
			t.Helper()
			if err := f.srv.checkReturns(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := slices.ContainsFunc(east.config().GetInfrastructureDevices(), func(d *enrollv1.InfrastructureDevice) bool { return d.GetFirstLook() }); got != want {
				t.Fatalf("%s: its eye has a login for it: %t, want %t", what, got, want)
			}
		}
		asked("nobody has deleted it", true)
		restored(t, f, id)
		// It has answered already, and it's surely the same.
		f.exec(`UPDATE gear_daily SET system_at=now(),interfaces_at=now(),serial_numbers=h.serial_numbers,port_macs=h.port_macs FROM infrastructure_hardware h WHERE h.infrastructure_device_id=gear_daily.infrastructure_device_id`)
		asked("somebody has", false)
		f.exec(`UPDATE gear_daily SET asked_at=asked_at-interval '25 hours'`)
		asked("a day later", false)
		var out bool
		if err := f.pool.QueryRow(t.Context(), `SELECT out_of_service_at IS NOT NULL AND poller_eye_id IS NULL FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id).Scan(&out); err != nil || !out {
			t.Errorf("a deleted switch is back: %v", err)
		}
	})
}
