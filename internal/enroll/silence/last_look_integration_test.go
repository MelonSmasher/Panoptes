//go:build integration

package silence

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationLastLook(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	app := dbtest.New(t).App
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := app.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO organizations (org_id,name,gear_silent_weeks) VALUES ('acme','Acme',0)`)
	exec(`INSERT INTO address_spaces (org_id,address_space_id,name) VALUES ('acme','lan','LAN')`)
	exec(`INSERT INTO sites (org_id,site_id,name,address_space_id) VALUES ('acme','hq','HQ','lan')`)
	exec(`INSERT INTO eyes (org_id,eye_id,site_id,name,routed_address_space_id) VALUES ('acme','east','hq','East','lan'),('acme','west','hq','West','lan')`)
	start := time.Date(2025, 2, 1, 12, 0, 0, 0, time.UTC)
	day := func(n int) time.Time { return start.AddDate(0, 0, n) }
	add := func(id, ip string, at time.Time) {
		t.Helper()
		exec(`INSERT INTO infrastructure_devices (org_id,infrastructure_device_id,name,address,site_id,address_space_id,poller_eye_id)
			VALUES ('acme',$1,$1,$2::text::inet,'hq','lan','east')`, id, ip)
		exec(`INSERT INTO infrastructure_snmp (org_id,infrastructure_device_id,credentials,version) VALUES ('acme',$1,'x','v2c')`, id)
		exec(`INSERT INTO infrastructure_contact (org_id,infrastructure_device_id) VALUES ('acme',$1)`, id)
		if !at.IsZero() {
			exec(`INSERT INTO infrastructure_state (org_id,infrastructure_device_id,answered_at,read_here_at) VALUES ('acme',$1,$2,$2)`, id, at)
		}
	}
	days := func(id string, from, to int, reason string) {
		t.Helper()
		exec(`INSERT INTO infrastructure_silent_days (org_id,infrastructure_device_id,day,at,reason)
			SELECT 'acme',$1,($2::timestamptz AT TIME ZONE 'UTC')::date+n,$2::timestamptz+n*interval '24 hours',$5
			FROM generate_series($3::integer,$4::integer) n`, id, start, from, to, reason)
	}
	check := func(what string, now time.Time, want ...string) {
		t.Helper()
		looks, err := LastLooks(ctx, app, "acme", now)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, l := range looks {
			if l.Question == "" && (l.LastDay == nil || l.LastDay.After(now)) {
				t.Fatalf("bad last day: %+v", l)
			}
			got = append(got, fmt.Sprintf("%s/%d/%s", l.ID, l.Days, l.Question))
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", what, got, want)
		}
	}
	add("core", "192.0.2.10", start)
	add("never", "192.0.2.11", time.Time{})
	days("never", 1, 16, "sweep")
	days("core", 1, 14, "sweep")
	check("off until enabled", day(14))
	exec(`UPDATE organizations SET gear_silent_weeks=2`)
	exec(`UPDATE infrastructure_silent_days SET at=at-interval '1 hour' WHERE infrastructure_device_id='core'`)
	check("fourteen days of evidence but one minute short", day(14).Add(-time.Minute))
	check("no attached range or witness", day(14), "core/14/nobody_nearby")
	exec(`INSERT INTO sites(org_id,site_id,name,address_space_id) VALUES('acme','remote','Remote','lan')`)
	exec(`INSERT INTO ranges(org_id,range_id,site_id,address_space_id,eye_id,kind,cidr,interface) VALUES('acme','office','hq','lan','east','attached','192.0.2.0/24','eth0')`)
	exec(`UPDATE infrastructure_devices SET site_id='remote' WHERE infrastructure_device_id='core'`)
	check("a lone switch across a cut on the same VLAN", day(14), "core/14/nobody_nearby")
	exec(`UPDATE infrastructure_devices SET site_id='hq' WHERE infrastructure_device_id='core'`)
	check("two weeks", day(14), "core/14/")
	exec(`INSERT INTO infrastructure_hardware (org_id,infrastructure_device_id,first_at,last_at,part_since) VALUES ('acme','core',$1,$1,$1)`, day(1))
	check("manual replacement still requires a decision", day(14), "core/14/")
	exec(`DELETE FROM infrastructure_hardware WHERE infrastructure_device_id='core'`)
	exec(`UPDATE organizations SET gear_silent_weeks=3`)
	check("longer setting", day(20))
	exec(`UPDATE organizations SET gear_silent_weeks=2`)
	for _, what := range []string{"refused_at", "there_at", "maybe_at", "other_at", "confirmed_at"} {
		exec("UPDATE infrastructure_contact SET "+what+"=$1 WHERE infrastructure_device_id='core'", day(14).Add(time.Minute))
		if what == "there_at" || what == "other_at" {
			check(what, day(15), "core/14/address_answers")
		} else {
			check(what, day(15))
		}
		exec("UPDATE infrastructure_contact SET " + what + "=NULL")
	}
	// One observation either side of midnight cannot establish two days.
	for _, tc := range []struct {
		gap    string
		counts bool
	}{
		{"4 hours", false}, {"4 hours 1 second", true}, {"26 hours", true}, {"26 hours 1 second", false},
	} {
		exec(`UPDATE infrastructure_silent_days SET reason='neighbor', at=$1 WHERE infrastructure_device_id='core' AND day=$2::date`, day(13).Add(9*time.Hour), day(13))
		exec(`UPDATE infrastructure_silent_days SET at=$1::timestamptz + $2::text::interval WHERE infrastructure_device_id='core' AND day=$3::date`, day(13).Add(9*time.Hour), tc.gap, day(14))
		if tc.counts {
			check(tc.gap, day(16), "core/14/")
		} else {
			check(tc.gap, day(16))
		}
	}
	exec(`UPDATE infrastructure_silent_days SET reason='sweep',at=(day+time '11:00') AT TIME ZONE 'UTC' WHERE infrastructure_device_id='core'`)
	exec(`INSERT INTO infrastructure_addresses (org_id,infrastructure_device_id,address_space_id,ip,if_index,prefix_length) VALUES ('acme','never','lan','192.0.2.10',1,24)`)
	exec(`INSERT INTO infrastructure_hardware (org_id,infrastructure_device_id,first_at,last_at,engine_id) VALUES ('acme','never',$1,$1,'another')`, day(14))
	exec(`UPDATE infrastructure_contact SET there_at=$1 WHERE infrastructure_device_id='core'`, day(15))
	check("a signed owner answers at this address", day(16), "core/14/")
	exec(`UPDATE infrastructure_contact SET there_at=NULL`)
	exec(`UPDATE infrastructure_contact SET confirmed_at=$1 WHERE infrastructure_device_id='core'`, day(3))
	check("stale days before confirmation", day(19))
	exec(`UPDATE infrastructure_contact SET confirmed_at=NULL`)
	exec(`DELETE FROM infrastructure_silent_days WHERE infrastructure_device_id='core' AND day=$1::date`, day(10))
	for _, reason := range []string{"neighbor", "interface"} {
		exec(`UPDATE infrastructure_silent_days SET reason=$1 WHERE infrastructure_device_id='core' AND day=$2::date`, reason, day(9))
		check("cut after "+reason, day(14))
		if reason == "neighbor" {
			days("core", 15, 15, "sweep")
		}
		check("the cut still costs a day after recovery", day(15))
	}
	days("core", 16, 16, "sweep")
	check("gaps preserve earlier evidence", day(16), "core/14/")
	for _, reason := range []string{"other_mac", "other_hardware", "no_approved_mac"} {
		exec(`UPDATE infrastructure_snmp SET withheld=$1 WHERE infrastructure_device_id='core'`, reason)
		check(reason, day(16), "core/14/login_withheld")
	}
	exec(`UPDATE infrastructure_snmp SET withheld='eye_not_let_in'`)
	check("a revoked eye is only a gap", day(16))
	exec(`UPDATE infrastructure_snmp SET withheld=''`)
	exec(`DELETE FROM infrastructure_silent_days WHERE infrastructure_device_id='core'`)
	exec(`UPDATE infrastructure_contact SET unanswered_at=$1,timeouts=ARRAY[$1::timestamptz] WHERE infrastructure_device_id='core'`, day(16))
	exec(`UPDATE infrastructure_contact SET there_at=$1 WHERE infrastructure_device_id='core'`, start.Add(time.Hour))
	check("first try since a correction", day(16))
	exec(`UPDATE infrastructure_contact SET timeouts=ARRAY[$1::timestamptz,$2::timestamptz] WHERE infrastructure_device_id='core'`, day(9), day(16))
	check("an answer shortly after the last reading was its own", day(16), "core/0/nobody_nearby")
	exec(`UPDATE infrastructure_contact SET there_at=NULL`)
	check("no recent try", day(18))
	days("core", 1, 3, "sweep")
	check("some recent proof", day(16))
	exec(`UPDATE infrastructure_contact SET unanswered_at=$1,timeouts=ARRAY[$1::timestamptz,$2::timestamptz] WHERE infrastructure_device_id='core'`, day(30), day(23))
	check("some proof long ago", day(30), "core/3/nobody_nearby")
	days("core", 4, 14, "sweep")
	add("second", "192.0.2.12", start.Add(30*time.Minute))
	days("second", 1, 14, "sweep")
	exec(`UPDATE organizations SET gear_silent_weeks=1`)
	check("same cut, even with a shorter setting", day(10))
	exec(`UPDATE infrastructure_devices SET poller_eye_id='west' WHERE infrastructure_device_id='second'`)
	check("a handover doesn't break the group after one week", day(8))
	check("a handover doesn't break the group after two weeks", day(15), "core/14/together", "second/14/together")
	exec(`UPDATE organizations SET gear_silent_weeks=2`)
	both := []string{"core/14/together", "second/14/together"}
	check("no proof from this eye", day(15), both...)
	add("other", "192.0.2.13", day(1))
	read := func(n int) {
		exec(`UPDATE infrastructure_state SET read_here_at=$1, answered_at=$1 WHERE infrastructure_device_id='other'`, day(n))
	}
	for n := 2; n <= 14; n++ {
		if n != 5 {
			read(n)
		}
	}
	check("a day is missing", day(15), both...)
	for n := 15; n <= 19; n++ {
		read(n)
	}
	check("a full fortnight from the same eye", day(20), "core/14/", "second/14/")
	exec(`INSERT INTO sites(org_id,site_id,name,address_space_id) VALUES('acme','annex','Annex','lan')`)
	exec(`UPDATE infrastructure_devices SET site_id='annex' WHERE infrastructure_device_id='other'`)
	check("an eye reaching another site proves nothing here", day(20), both...)
	exec(`UPDATE infrastructure_devices SET site_id='hq' WHERE infrastructure_device_id='other'`)
	exec(`UPDATE infrastructure_devices SET poller_eye_id='west' WHERE infrastructure_device_id='other'`)
	check("the witness changed eyes", day(20), both...)
	exec(`UPDATE infrastructure_devices SET poller_eye_id='east' WHERE infrastructure_device_id='other'`)
	read(20)
	check("reading again doesn't restore the old proof", day(20), both...)
	exec(`UPDATE infrastructure_devices SET out_of_service_at=$1 WHERE infrastructure_device_id='core'`, day(19))
	check("a manual stop stands", day(20), "second/14/together")
	exec(`UPDATE infrastructure_devices SET by_network=true,displaced_at=$1 WHERE infrastructure_device_id='second'`, day(1))
	check("pending displacement with the eye still assigned", day(20))
	exec(`UPDATE infrastructure_devices SET other_at=$1,split_into='other' WHERE infrastructure_device_id='second'`, day(1))
	check("a split with the old eye", day(20))
	exec(`UPDATE infrastructure_devices SET poller_eye_id=NULL WHERE infrastructure_device_id='second'`)
	check("a split without the old eye", day(20))
	exec(`UPDATE infrastructure_devices SET split_into=NULL,other_at=NULL WHERE infrastructure_device_id='second'`)
	exec(`UPDATE infrastructure_devices SET by_network=true, displaced_at=$1, poller_eye_id=NULL WHERE infrastructure_device_id='second'`, day(1))
	check("displacement is still uncertain", day(20))
	exec(`UPDATE infrastructure_devices SET other_at=$1 WHERE infrastructure_device_id='second'`, day(1))
	exec(`DELETE FROM infrastructure_silent_days WHERE infrastructure_device_id='second'`)
	days("second", 2, 15, "discovery")
	check("another device signed there and the old one is sought", day(20), "second/14/together")

	// Remember the group as ingest does on its regular pass, before either
	// member returns. No decision has been made yet.
	exec(`UPDATE organizations SET gear_silent_weeks=1`)
	for n, back := range []int{8, 16, 18} {
		exec("UPDATE infrastructure_devices SET out_of_service_at=now() WHERE name='second'")
		a, b := fmt.Sprintf("last%d", n), fmt.Sprintf("peer%d", n)
		first := day(40 + n*30)
		add(a, fmt.Sprintf("192.0.2.%d", 40+n*2), first)
		add(b, fmt.Sprintf("192.0.2.%d", 41+n*2), first.Add(5*time.Minute))
		days(a, 41+n*30, 47+n*30, "sweep")
		days(b, 41+n*30, 47+n*30, "sweep")
		if err := pgx.BeginFunc(ctx, app, func(tx pgx.Tx) error { return NoteSigns(ctx, tx, "acme", first.Add(3*time.Hour)) }); err != nil {
			t.Fatal(err)
		}
		at := first.AddDate(0, 0, back)
		if n == 2 {
			exec("DELETE FROM infrastructure_state WHERE infrastructure_device_id=$1", b)
		} else {
			exec("UPDATE infrastructure_state SET answered_at=$1,read_here_at=$1 WHERE infrastructure_device_id=$2", at, b)
		}
		if back < 14 {
			check("its peer returned in the first fortnight", at)
		} else {
			check("its peer returned or disappeared after two weeks", at, a+"/7/together")
		}
		exec("UPDATE infrastructure_state SET answered_at=$1,read_here_at=$1 WHERE infrastructure_device_id=$2", at, a)
		var still bool
		if err := app.QueryRow(ctx, "SELECT fell_together FROM infrastructure_state WHERE infrastructure_device_id=$1", a).Scan(&still); err != nil || still {
			t.Fatalf("own return: %t %v", still, err)
		}
	}
}
