//go:build integration

package api

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The evidence is simulated. The decision, locks, transactions, config
// sealing, removal and return are the ones used by the service. Each day
// begins with a new tender, with nothing retained outside the database.
func TestIntegrationRetirementMonth(t *testing.T) {
	f, east, gone, moved, live, _ := retirementFixture(t)
	f.exec(`UPDATE organizations SET gear_silent_weeks=2 WHERE org_id='acme'`)
	f.exec(`DELETE FROM infrastructure_silent_days`)
	f.exec(`UPDATE infrastructure_state SET read_here_at=NULL`)
	f.exec(`UPDATE infrastructure_snmp SET engine_id='engine' WHERE infrastructure_device_id=$1`, gone)
	f.exec(`INSERT INTO infrastructure_hardware(org_id,infrastructure_device_id,first_at,last_at,engine_id,serial_numbers,port_macs)
    VALUES('acme',$1,now()-interval '35 days',now()-interval '20 days','engine','{S1}','{00:00:5e:00:01:01}')`, gone)
	end := time.Now().UTC().Add(-5 * time.Minute)
	rng := rand.New(rand.NewPCG(30, 8)) // deterministic simulated outages
	gaps := map[int]bool{}
	for _, i := range rng.Perm(17)[:5] {
		gaps[12+i] = true
	}
	sawRetirement := false
	for day := 1; day <= 30; day++ {
		at := end.AddDate(0, 0, day-30)
		v := east.config().GetVersion()
		if day == 8 || day == 21 {
			addr := "192.0.2.15"
			if day == 21 {
				addr = "192.0.2.11"
			}
			f.exec(`UPDATE infrastructure_devices SET address=$2 WHERE infrastructure_device_id=$1`, moved, addr)
			if err := pgx.BeginFunc(t.Context(), f.pool, func(tx pgx.Tx) error {
				k, err := (infrastructureService{f.srv}).newTender(t.Context(), tx, "acme")
				if err != nil {
					return err
				}
				return k.tellPollers(t.Context(), tx, "acme", "east")
			}); err != nil {
				t.Fatal(err)
			}
			v = east.config().GetVersion()
		}
		if gaps[day] {
			f.exec(`UPDATE eye_heartbeats SET received_at=$1::timestamptz-interval '1 day'`, at)
		} else {
			f.exec(`UPDATE eye_heartbeats SET received_at=$1,eye_clock=$1,applied_config_version=$2,
            applied_config_sha256=(SELECT payload_sha256 FROM eye_configs WHERE eye_id='east' AND version=$2)`, at, v)
			f.exec(`UPDATE single_caught_up SET since=$1::timestamptz-interval '1 hour',seen=$1,drained_at=$1`, at)
			for i, id := range []string{gone, moved, live} {
				// The third device stays reachable. The second moves, then
				// its login fails while its address still answers.
				if id == live || id == moved && day < 9 || id == gone && day <= 10 {
					read := at.Add(-time.Duration(1+i) * time.Hour)
					f.exec(`UPDATE infrastructure_state SET answered_at=$2,read_here_at=$2 WHERE infrastructure_device_id=$1`, id, read)
					f.exec(`INSERT INTO infrastructure_sweep_replies(org_id,infrastructure_device_id,eye_id,probe,latest)
                    VALUES('acme',$1,'east',-1,$2) ON CONFLICT(org_id,infrastructure_device_id,eye_id,probe) DO UPDATE SET latest=$2`, id, read)
					continue
				}
				if id == gone && sawRetirement {
					continue
				}
				f.exec(`UPDATE infrastructure_contact SET swept_at=$2::timestamptz-interval '10 minutes',sweep_since=$2-interval '10 minutes',
                unanswered_at=$2-interval '25 minutes',timeout_version=$3,sweep_version=$3,sweep_eye_id='east',sweep_range_id='office',
                sweep_answered=$4,there_at=CASE WHEN $4 THEN $2-interval '10 minutes' END WHERE infrastructure_device_id=$1`, id, at, v, id == moved)
				f.exec(`INSERT INTO infrastructure_silent_days(org_id,infrastructure_device_id,day,at,reason)
                VALUES('acme',$1,($2::timestamptz AT TIME ZONE 'UTC')::date,$2-interval '25 minutes','sweep')`, id, at)
			}
		}
		if err := pgx.BeginFunc(t.Context(), f.pool, func(tx pgx.Tx) error {
			k, err := (infrastructureService{f.srv}).newTender(t.Context(), tx, "acme")
			if err != nil {
				return err
			}
			k.at = at
			return k.retire(t.Context(), nil)
		}); err != nil {
			t.Fatalf("day %d: %v", day, err)
		}
		var alive int
		if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FILTER(WHERE infrastructure_device_id<>$1),count(*) FILTER(WHERE infrastructure_device_id=$1)>0
      FROM infrastructure_devices WHERE out_of_service_at IS NOT NULL`, gone).Scan(&alive, &sawRetirement); err != nil || alive != 0 || sawRetirement != (day >= 29) {
			t.Fatalf("day %d: %d living switches retired, gone retired %t: %v", day, alive, sawRetirement, err)
		}
	}
	if len(east.config().GetInfrastructureDevices()) != 2 {
		t.Fatal("retired switch is still read")
	}
	if err := f.srv.checkReturns(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE gear_daily SET system_at=now(),interfaces_at=now(),serial_numbers='{S1}',port_macs='{00:00:5e:00:01:01}' WHERE infrastructure_device_id=$1 AND last_version IS NULL`, gone)
	if err := f.srv.checkReturns(t.Context()); err != nil {
		t.Fatal(err)
	}
	requireBack(t, f, gone, "Old switch", "192.0.2.10")
	if len(east.config().GetInfrastructureDevices()) != 3 {
		t.Fatal("returned switch isn't read")
	}
}
