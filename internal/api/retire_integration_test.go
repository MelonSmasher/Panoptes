//go:build integration

package api

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enroll/silence"
)

func retirementFixture(t *testing.T) (*fixture, *keyedEye, string, string, string, func(*eyev1.OutboxStatus)) {
	t.Parallel()
	return retirementSetup(t, newFixture(t, withKey(t), keepsSecrets(t), readsGear))
}

func readsGear(c *Config) { c.ReadsGear = true }

// onTheFloor is a management network that finds the switch called Spare again by itself.
var onTheFloor = []string{
	`INSERT INTO management_networks(org_id,management_network_id,site_id,address_space_id,cidr,asks,reads_since) VALUES('acme','floor','hq','lan','192.0.2.0/24',true,now())`,
	`INSERT INTO management_network_eyes(org_id,management_network_id,eye_id) VALUES('acme','floor','east')`,
	`INSERT INTO management_network_logins(org_id,management_network_id,login_id,place) SELECT 'acme','floor',login_id,0 FROM snmp_logins WHERE name='Floor'`,
	`UPDATE infrastructure_snmp s SET login_id=l.login_id,login_copy=s.credentials FROM snmp_logins l WHERE l.name='Floor' AND s.infrastructure_device_id=(SELECT infrastructure_device_id FROM infrastructure_devices WHERE name='Spare')`,
}

// retirementSetup has two switches that show no sign for longer than two weeks, and one that answers. more adds others like the first two.
func retirementSetup(t *testing.T, f *fixture, more ...func(add func(name, ip string, access *apiv1.SnmpAccess) string)) (*fixture, *keyedEye, string, string, string, func(*eyev1.OutboxStatus)) {
	t.Helper()
	f.networks()
	f.clock.advance(time.Since(f.clock.now()))
	east := f.enrolled("acme", "east")
	f.exec(`UPDATE eye_keys SET approved=true`)
	f.exec(`SELECT confirm_clock((now() AT TIME ZONE 'UTC')::date)`)
	f.exec(`INSERT INTO ranges (org_id,range_id,site_id,address_space_id,eye_id,kind,cidr,interface) VALUES ('acme','office','hq','lan','east','attached','192.0.2.0/24','eth0')`)
	f.exec(`INSERT INTO eye_addresses (org_id,eye_id,interface,ip,prefix_length,up,containers,since) VALUES ('acme','east','eth0','192.0.2.250',24,true,false,now()-interval '30 days')`)
	f.exec(`UPDATE organizations SET gear_silent_weeks=0`) // each test says when it goes on
	f.exec(`INSERT INTO owned_networks(org_id,cidr) VALUES('acme','192.0.2.0/24')`)
	s := f.as("acme-admin").infrastructure()
	call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Floor", Access: longV3()})
	made := 0
	addWith := func(name, ip string, hours int, access *apiv1.SnmpAccess) string {
		t.Helper()
		made++
		d := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", name, ip), Access: access}).GetDevice()
		id := d.GetInfrastructureDeviceId()
		// It has said what it's made of, and signed that if it can. Otherwise it couldn't come back, and so it doesn't go.
		f.exec(`INSERT INTO infrastructure_hardware(org_id,infrastructure_device_id,first_at,last_at,engine_id,serial_numbers,port_macs)
			SELECT 'acme',$1,now()-interval '60 days',now()-$2::int*interval '1 hour',CASE WHEN s.version='v3' THEN $3::bytea END,ARRAY[$4::text],ARRAY[$5::text::macaddr] FROM infrastructure_snmp s WHERE s.infrastructure_device_id=$1`,
			id, hours, engineOfOld(made), fmt.Sprintf("OLD%d", made), fmt.Sprintf("00:00:5e:00:7f:%02x", made))
		f.exec(`UPDATE infrastructure_snmp SET engine_id=$2 WHERE infrastructure_device_id=$1 AND version='v3'`, id, engineOfOld(made))
		f.exec(`INSERT INTO infrastructure_state (org_id,infrastructure_device_id,answered_at,read_here_at)
			SELECT 'acme',$1,at,at FROM (SELECT now()-$2::int*interval '1 hour' AS at) x`, id, hours)
		f.exec(`INSERT INTO infrastructure_silent_days(org_id,infrastructure_device_id,day,at,reason)
			SELECT 'acme',$1,(now() AT TIME ZONE 'UTC')::date-n,now()-n*interval '1 day','sweep' FROM generate_series(1,14)n`, id)
		return id
	}
	add := func(name, ip string, hours int) string { t.Helper(); return addWith(name, ip, hours, v3("reader")) }
	id := add("Old switch", "192.0.2.10", 400)
	spare := add("Spare", "192.0.2.11", 400)
	witness := add("Still here", "192.0.2.12", 1)
	for _, m := range more {
		m(func(name, ip string, access *apiv1.SnmpAccess) string { return addWith(name, ip, 400, access) })
	}
	version := east.config().GetVersion()
	f.exec(`INSERT INTO infrastructure_contact(org_id,infrastructure_device_id,unanswered_at,swept_at,sweep_range_id,sweep_eye_id,sweep_version,sweep_answered,timeout_version,sweep_since)
		SELECT org_id,infrastructure_device_id,now()-interval '25 minutes',now()-interval '10 minutes','office','east',$1,false,$1,now()-interval '10 minutes' FROM infrastructure_state`, version)
	f.exec(`INSERT INTO infrastructure_sweep_replies(org_id,infrastructure_device_id,eye_id,probe,latest)
       SELECT org_id,infrastructure_device_id,'east',-1,answered_at FROM infrastructure_state`)
	beat := func(o *eyev1.OutboxStatus) {
		t.Helper()
		raw, err := proto.Marshal(&eyev1.Heartbeat{Activity: eyev1.Activity_ACTIVITY_COLLECTING, Outbox: o})
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`INSERT INTO eye_heartbeats (org_id,eye_id,received_at,eye_clock,guard_state,applied_config_version,heartbeat,applied_config_sha256)
			VALUES('acme','east',now(),now(),'ok',$1,$2,(SELECT payload_sha256 FROM eye_configs WHERE org_id='acme' AND eye_id='east' AND version=$1)) ON CONFLICT(org_id,eye_id) DO UPDATE SET heartbeat=$2,eye_clock=now(),received_at=now()`, version, raw)
		f.exec(`INSERT INTO single_caught_up(singleton,since,seen,drained_at) VALUES(true,now()-interval '1 hour',now(),now()) ON CONFLICT(singleton) DO UPDATE SET seen=now(),drained_at=now()`)
	}
	beat(&eyev1.OutboxStatus{})
	return f, east, id, spare, witness, beat
}

// engineOfOld is the SNMPv3 engine of the switches of retirementSetup, in the order in which they're made.
func engineOfOld(n int) []byte {
	if n == 1 {
		return []byte("\x80\x00\x7e\xd9\x04example")
	}
	return fmt.Appendf(nil, "\x80\x00\x7e\xd9\x04old-%d", n)
}

func TestIntegrationRetireSilentGear(t *testing.T) {
	f, east, id, spare, witness, beat := retirementFixture(t)
	version := east.config().GetVersion()
	s := f.as("acme-admin").infrastructure()
	check := func(what string, want int) {
		t.Helper()
		if err := f.srv.retireGear(t.Context()); err != nil {
			t.Fatal(what, err)
		}
		var n int
		if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM infrastructure_devices WHERE out_of_service_at IS NOT NULL AND retired_after=14`).Scan(&n); err != nil || n != want {
			t.Fatalf("%s: got %d, want %d: %v", what, n, want, err)
		}
	}
	check("off", 0)
	f.exec(`UPDATE organizations SET gear_silent_weeks=2 WHERE org_id='acme'`)
	check("no witness throughout the outage", 0)
	f.exec(`UPDATE infrastructure_state SET read_here_days=datemultirange(daterange((now() AT TIME ZONE 'UTC')::date-14,(now() AT TIME ZONE 'UTC')::date,'[]')) WHERE infrastructure_device_id=$1`, witness)
	warning := func(want string) {
		t.Helper()
		for _, d := range call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices() {
			if d.GetInfrastructureDeviceId() != id {
				continue
			}
			got := strings.Join(d.GetWarnings(), " ")
			if want == "" && strings.Contains(got, "Panoptes can't tell") || want != "" && (!strings.Contains(got, want) || strings.Contains(got, "?")) {
				t.Errorf("got %q, want %q", got, want)
			}
			return
		}
		t.Fatal("switch missing")
	}
	for _, missing := range []string{"mac_not_seen", "not_seen_now", "reply"} {
		if missing == "reply" {
			f.exec("UPDATE infrastructure_contact SET there_at=now()")
		} else {
			f.exec("UPDATE infrastructure_snmp SET withheld=$1,withheld_since=now()", missing)
		}
		check("wait for the next sweep", 0)
		check("the same facts are not another sweep", 0)
		warning("")
		f.exec(`INSERT INTO collection_coverage(org_id,eye_id,method,target_kind,target,address_space_id,cidr,since,last_started_at,last_completed_at,last_ok,first_ok_started_at,first_ok_completed_at,last_ok_started_at,last_ok_completed_at)
			VALUES ('acme','east','arp_sweep','range','office','lan','192.0.2.0/24',now(),now(),now(),true,now(),now(),now(),now())`)
		if missing == "reply" {
			f.exec("UPDATE infrastructure_contact SET there_at=now()")
		}
		check("still unsettled after another sweep", 0)
		warning("Panoptes can't tell whether it's gone")
		if missing == "reply" {
			f.exec("UPDATE collection_coverage SET last_ok_started_at=now(),last_ok_completed_at=now()")
			check("the unexplained reply didn't repeat", 0)
			warning("")
		}
		f.exec("DELETE FROM collection_coverage")
		f.exec("UPDATE infrastructure_contact SET there_at=NULL")
		f.exec("UPDATE infrastructure_snmp SET withheld='',withheld_since=NULL")
		f.exec("UPDATE infrastructure_contact SET sweep_answered=true")
		check("the next check settled it", 0)
		warning("")
		f.exec("UPDATE infrastructure_contact SET sweep_answered=false")
	}
	for _, tc := range []struct{ name, block, undo string }{
		{"lost observations", "INSERT INTO collection_gaps(org_id,eye_id,message_id,reason,lost_from,lost_to,losses,received_at) VALUES('acme','east','lost','x',now()-interval '8 minutes',now()-interval '5 minutes','[]',now())", "DELETE FROM collection_gaps"},
		{"discarded answers", "UPDATE infrastructure_contact SET sweep_discarded=true,sweep_since=NULL", "UPDATE infrastructure_contact SET sweep_discarded=false,sweep_since=swept_at"},
		{"incomplete newer sweep", "UPDATE infrastructure_contact SET sweep_since=NULL", "UPDATE infrastructure_contact SET sweep_since=swept_at"},
		{"reading on the way", "UPDATE single_caught_up SET drained_at=now()-interval '30 seconds'", "UPDATE single_caught_up SET seen=now(),drained_at=now()"},
		{"former login", "UPDATE infrastructure_contact SET timeout_version=timeout_version-1", "UPDATE infrastructure_contact SET timeout_version=sweep_version"},
		{"newer config", "INSERT INTO eye_configs (org_id,eye_id,version,message_type,payload) VALUES ('acme','east',500,'x','y')", "DELETE FROM eye_configs WHERE version=500"},
		{"restored config", "UPDATE eye_heartbeats SET applied_config_sha256=sha256('other')", "UPDATE eye_heartbeats SET applied_config_sha256=(SELECT payload_sha256 FROM eye_configs WHERE eye_id='east' ORDER BY version DESC LIMIT 1)"},
		{"never answered ARP", "UPDATE infrastructure_sweep_replies SET probe=0", "UPDATE infrastructure_sweep_replies SET probe=-1"},
		{"no sweep allowed", "UPDATE ranges SET sweep_every=NULL", "UPDATE ranges SET sweep_every='30 minutes'"},
		{"stale sweep", "UPDATE infrastructure_contact SET swept_at=now()-interval '2 hours'", "UPDATE infrastructure_contact SET swept_at=now()-interval '10 minutes'"},
		{"somebody answered", "UPDATE infrastructure_contact SET sweep_answered=true", "UPDATE infrastructure_contact SET sweep_answered=false"},
		{"different assignment", "UPDATE infrastructure_contact SET sweep_version=0", "UPDATE infrastructure_contact SET sweep_version=(SELECT max(version) FROM eye_configs)"},
		{"no link", "DELETE FROM eye_addresses", "INSERT INTO eye_addresses (org_id,eye_id,interface,ip,prefix_length,up,containers,since) VALUES ('acme','east','eth0','192.0.2.250',24,true,false,now()-interval '30 days')"},
		{"delivery paused", "INSERT INTO eye_pauses (org_id,eye_id,paused_from,paused_until) VALUES ('acme','east',now()-interval '2 minutes',now()+interval '13 minutes')", "DELETE FROM eye_pauses"},
		{"offline", "UPDATE eye_heartbeats SET received_at=now()-interval '15 minutes'", "UPDATE eye_heartbeats SET received_at=now()"},
		{"late ingest", "UPDATE single_caught_up SET seen=now()-interval '1 hour'", "UPDATE single_caught_up SET seen=now()"},
		{"wrong clock", "UPDATE eye_heartbeats SET eye_clock=now()+interval '2 hours'", "UPDATE eye_heartbeats SET eye_clock=now()"},
		{"split stack", "UPDATE infrastructure_devices SET split_into='part'", "UPDATE infrastructure_devices SET split_into=NULL"},
		{"late reply", "UPDATE infrastructure_contact SET maybe_at=now()", "UPDATE infrastructure_contact SET maybe_at=NULL"},
	} {
		f.exec(tc.block)
		check(tc.name, 0)
		switch tc.name {
		case "discarded answers":
			warning("discard some replies")
		case "no sweep allowed":
			check("the explanation stays", 0)
			warning("nothing sweeps this address")
		case "never answered ARP":
			warning("there’s no earlier reply to this check")
		}
		f.exec(tc.undo)
		beat(&eyev1.OutboxStatus{})
	}
	f.exec(`UPDATE infrastructure_devices SET partner_id=$1 WHERE infrastructure_device_id<>$1`, witness)
	check("a partner answers", 0)
	f.exec(`UPDATE infrastructure_devices SET partner_id=NULL`)
	beat(&eyev1.OutboxStatus{Messages: 1, OldestAt: timestamppb.New(time.Now().Add(-time.Hour))})
	check("an earlier reading may still arrive", 0)
	beat(&eyev1.OutboxStatus{Messages: 1, OldestAt: timestamppb.New(time.Now().Add(-time.Minute))})
	check("a reply after the sweep is waiting", 0)
	if got := east.config().GetVersion(); got != version {
		t.Fatal("a gap rewrote the config", got)
	}
	beat(&eyev1.OutboxStatus{})
	f.clock.advance(24 * time.Hour)
	check("clock jump", 0)
	f.clock.advance(-24 * time.Hour)
	// This one lost its assignment when other hardware took its address.
	// Check the same group with and without it in a transaction we roll back.
	rollback := errors.New("abort before commit")
	if err := pgx.BeginFunc(t.Context(), f.pool, func(tx pgx.Tx) error {
		tender, err := (infrastructureService{f.srv}).newTender(t.Context(), tx, "acme")
		if err != nil {
			return err
		}
		if err := tx.QueryRow(t.Context(), "SELECT trusted_now()").Scan(&tender.at); err != nil {
			return err
		}
		if _, err := tx.Exec(t.Context(), "UPDATE ranges SET cidr='192.0.2.8/30'"); err != nil {
			return err
		}
		gone, questions, err := silence.FinalChecks(t.Context(), tx, "acme", tender.at, nil, tender.stuck("acme", tender.at))
		if err != nil {
			return err
		}
		if len(gone) != 1 || gone[0].ID != id || questions[spare] != silence.NoSweep {
			t.Fatalf("a broadcast address was checked: %v %v", gone, questions)
		}
		for _, stmt := range append([]string{
			"UPDATE ranges SET cidr='192.0.2.0/24'",
			"UPDATE infrastructure_devices SET by_network=true,displaced_at=now()-interval '3 minutes', other_at=now()-interval '15 minutes',poller_eye_id=NULL WHERE name='Spare'",
		}, onTheFloor...) {
			if _, err := tx.Exec(t.Context(), stmt); err != nil {
				return err
			}
		}
		gone, _, err = silence.FinalChecks(t.Context(), tx, "acme", tender.at, nil, tender.stuck("acme", tender.at))
		if err != nil {
			return err
		}
		if len(gone) != 1 || gone[0].ID != id {
			t.Fatalf("a sweep before displacement counted: %v", gone)
		}
		if _, err := tx.Exec(t.Context(), "UPDATE infrastructure_devices SET displaced_at=now()-interval '20 minutes' WHERE name='Spare'"); err != nil {
			return err
		}
		if _, err := tx.Exec(t.Context(), `UPDATE infrastructure_contact SET swept_at=now()-interval '10 minutes',sweep_since=now()-interval '10 minutes' WHERE infrastructure_device_id=$1`, spare); err != nil {
			return err
		}
		if err := tender.retire(t.Context(), nil); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(t.Context(), "SELECT count(*) FROM infrastructure_devices WHERE retired_after=14").Scan(&n); err != nil {
			return err
		}
		if n != 2 {
			t.Fatalf("inside the transaction, %d retired", n)
		}
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	if east.config().GetVersion() != version {
		t.Fatal("rollback left a new config behind")
	}
	// The second switch is due in ten minutes. Wait and send one digest.
	f.exec(`UPDATE infrastructure_state SET answered_at=now()-interval '14 days'+interval '10 minutes' WHERE infrastructure_device_id=$1`, spare)
	f.exec(`UPDATE infrastructure_sweep_replies SET latest=now()-interval '14 days'+interval '10 minutes' WHERE infrastructure_device_id=$1`, spare)
	check("another due soon", 0)
	f.exec(`UPDATE infrastructure_state SET answered_at=now()-interval '14 days'-interval '1 hour' WHERE infrastructure_device_id=$1`, spare)
	f.exec(`UPDATE infrastructure_contact SET confirmed_at=now()-interval '14 days'-interval '1 hour' WHERE infrastructure_device_id=$1`, spare)
	f.exec(`INSERT INTO infrastructure_silent_days(org_id,infrastructure_device_id,day,at,reason)
        VALUES('acme',$1,(now() AT TIME ZONE 'UTC')::date,now()-interval '5 minutes','sweep')`, spare)
	f.exec(`UPDATE infrastructure_devices SET by_network=true,displaced_at=now()-interval '20 minutes',other_at=now()-interval '15 minutes',poller_eye_id=NULL WHERE infrastructure_device_id=$1`, spare)
	f.exec(`UPDATE infrastructure_contact SET swept_at=now()-interval '4 minutes',sweep_since=now()-interval '4 minutes' WHERE infrastructure_device_id=$1`, spare)
	for _, stmt := range onTheFloor {
		f.exec(stmt)
	}
	check("two gone", 2)
	var days int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(DISTINCT u.day) FROM infrastructure_silent_days u JOIN infrastructure_contact c USING(org_id,infrastructure_device_id)
        WHERE u.infrastructure_device_id=$1 AND u.reason='sweep' AND u.at>c.confirmed_at+interval '2 hours'`, spare).Scan(&days); err != nil || days != 14 {
		t.Fatalf("displaced history: %d days, %v", days, err)
	}
	for _, d := range call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{OutOfService: true}).GetDevices() {
		if d.GetRetiredAfterDays() != 14 {
			t.Errorf("missing retirement reason: %d", d.GetRetiredAfterDays())
		}
	}
	check("one digest only", 2)
	if list := east.config().GetInfrastructureDevices(); len(list) != 1 || list[0].GetInfrastructureDeviceId() != witness {
		t.Fatalf("wrong config: %d devices", len(list))
	}
	var n, logged int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*),(SELECT count(*) FROM audit_log WHERE action='switch.out_of_service' AND actor_kind='nobody') FROM events WHERE type='gear.question'`).Scan(&n, &logged); err != nil || n != 1 || logged != 2 {
		t.Fatalf("got %d digests, %d audit rows: %v", n, logged, err)
	}
	f.exec(`INSERT INTO infrastructure_devices(org_id,infrastructure_device_id,name,address,site_id,address_space_id) VALUES('acme','new','Old switch','192.0.2.10','hq','lan')`)

	// What's at the address of the displaced one has turned down the login so far, and nobody sees its MAC address. Whoever deletes the old
	// one doesn't mean that.
	f.exec(`INSERT INTO gear_tries(org_id,try_id,management_network_id,address_space_id,ip,eye_id,login_id,login_entered_at,engine_id,pressed,state,made_at,ended_at,put_away)
		SELECT 'acme','successor','floor','lan','192.0.2.11','east',login_id,entered_at,'successor',false,'refused',now()-interval '2 days',now()-interval '2 days',true FROM snmp_logins WHERE name='Floor'`)
	call(t, s.DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: spare})
	var its, successors int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE $1 = ANY (engine_ids)),count(*) FILTER (WHERE 'successor'::bytea = ANY (engine_ids)) FROM deleted_gear`, engineOfOld(2)).Scan(&its, &successors); err != nil || its != 1 || successors != 0 {
		t.Fatalf("deleting it: %d are the old one, and %d the one that's there now: %v", its, successors, err)
	}
}

func TestRetirementWarning(t *testing.T) {
	if got := retirementWarning(silence.NoWayBack); !strings.Contains(got, "couldn't bring it back by itself") || strings.Count(got, ".") != 1 {
		t.Errorf("without a way back: %q", got)
	}
	for _, why := range []string{silence.FellSilentTogether, silence.NobodyNearby, silence.LoginWithheld, silence.AddressAnswers, silence.NoSweep, silence.NeverAnswered} {
		got := retirementWarning(why)
		if !strings.HasPrefix(got, "Panoptes can't tell whether it's gone, because ") || strings.Contains(got, "?") || strings.Count(got, ".") != 1 {
			t.Errorf("%s: %q", why, got)
		}
	}
}

func TestIntegrationRetirementRouted(t *testing.T) {
	f, _, _, _, witness, _ := retirementFixture(t)
	f.exec(`UPDATE organizations SET gear_silent_weeks=2 WHERE org_id='acme'`)
	f.exec(`UPDATE ranges SET kind='routed',interface=NULL,anchor='192.0.2.1',tcp_ports='{443}'`)
	f.exec(`INSERT INTO sites(org_id,site_id,name,address_space_id) VALUES('acme','other','Workshop','lan')`)
	f.exec(`UPDATE infrastructure_state SET read_here_days=datemultirange(daterange((now() AT TIME ZONE 'UTC')::date-14,(now() AT TIME ZONE 'UTC')::date,'[]')) WHERE infrastructure_device_id=$1`, witness)
	check := func(why string, n int) {
		t.Helper()
		if err := f.srv.retireGear(t.Context()); err != nil {
			t.Fatal(why, err)
		}
		var got int
		if err := f.pool.QueryRow(t.Context(), "SELECT count(*) FROM infrastructure_devices WHERE retired_after IS NOT NULL").Scan(&got); err != nil || got != n {
			t.Fatalf("%s: %d retired, want %d: %v", why, got, n, err)
		}
	}
	check("never answered these probes", 0)
	f.exec(`UPDATE infrastructure_sweep_replies SET probe=22`)
	check("no longer probing the port that answered", 0)
	f.exec(`UPDATE infrastructure_sweep_replies SET probe=443`)
	f.exec(`UPDATE infrastructure_devices SET site_id='other' WHERE infrastructure_device_id=$1`, witness)
	check("the only witness is at another site", 0)
	f.exec(`UPDATE infrastructure_devices SET site_id='hq' WHERE infrastructure_device_id=$1`, witness)
	check("the witness left and came back without new readings", 0)
	f.exec(`UPDATE infrastructure_state SET read_here_at=now()-interval '1 minute',read_here_days=datemultirange(daterange((now() AT TIME ZONE 'UTC')::date-14,(now() AT TIME ZONE 'UTC')::date,'[]')) WHERE infrastructure_device_id=$1`, witness)
	check("the same port, a witness here", 2)
	events := f.as("acme-admin").events()
	page := call(t, events.ListEvents, &apiv1.ListEventsRequest{SiteIds: []string{"hq"}, Types: []string{"gear.question"}})
	if len(page.GetEvents()) != 1 || page.GetEvents()[0].GetSite().GetId() != "hq" || page.GetEvents()[0].GetGearQuestion().GetWhy() != "after at least 14 days without a sign" {
		t.Fatalf("digest at this site: %v", page.GetEvents())
	}
	elsewhere := call(t, events.ListEvents, &apiv1.ListEventsRequest{SiteIds: []string{"other"}, Types: []string{"gear.question"}})
	if len(elsewhere.GetEvents()) != 0 {
		t.Fatalf("digest at another site: %v", elsewhere.GetEvents())
	}
}

func TestIntegrationRetirementReplacement(t *testing.T) {
	f, _, _, spare, witness, beat := retirementFixture(t)
	f.exec(`UPDATE organizations SET gear_silent_weeks=2 WHERE org_id='acme'`)
	for _, stmt := range onTheFloor {
		f.exec(stmt)
	}
	f.exec(`UPDATE infrastructure_devices SET by_network=true,displaced_at=now()-interval '20 minutes',other_at=now()-interval '15 minutes',poller_eye_id=NULL WHERE infrastructure_device_id=$1`, spare)
	f.exec(`UPDATE infrastructure_contact SET swept_at=now()-interval '4 minutes',sweep_since=now()-interval '4 minutes',sweep_answered=true WHERE infrastructure_device_id=$1`, spare)
	f.exec(`UPDATE infrastructure_devices SET address='192.0.2.11' WHERE infrastructure_device_id=$1`, witness)
	f.exec(`UPDATE infrastructure_state SET read_here_at=now()-interval '1 minute',answered_at=now()-interval '1 minute',read_here_days=datemultirange(daterange((now() AT TIME ZONE 'UTC')::date-14,(now() AT TIME ZONE 'UTC')::date,'[]')) WHERE infrastructure_device_id=$1`, witness)
	f.exec(`UPDATE infrastructure_snmp SET engine_id='engine' WHERE infrastructure_device_id=$1`, witness)
	f.exec(`INSERT INTO infrastructure_hardware(org_id,infrastructure_device_id,first_at,last_at,engine_id) VALUES('acme',$1,now()-interval '1 day',now()-interval '1 day','engine')`, witness)
	// The same assignment can get a new reading using an older engine record.
	// Only fresh evidence from the replacement explains a positive sweep.
	check := func(what string, want bool) {
		t.Helper()
		beat(&eyev1.OutboxStatus{})
		if err := pgx.BeginFunc(t.Context(), f.pool, func(tx pgx.Tx) error {
			k, err := (infrastructureService{f.srv}).newTender(t.Context(), tx, "acme")
			if err != nil {
				return err
			}
			if err := tx.QueryRow(t.Context(), "SELECT trusted_now()").Scan(&k.at); err != nil {
				return err
			}
			gone, questions, err := silence.FinalChecks(t.Context(), tx, "acme", k.at, nil, k.stuck("acme", k.at))
			if err != nil {
				return err
			}
			found := false
			for _, d := range gone {
				if d.ID == spare {
					found = true
				}
			}
			if found != want {
				t.Errorf("%s: got %v, questions %v", what, gone, questions)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	check("only a historical engine", false)
	f.exec(`UPDATE infrastructure_hardware SET last_at=now()-interval '90 seconds' WHERE infrastructure_device_id=$1`, witness)
	check("recent signed replacement", true)
	f.exec(`UPDATE infrastructure_contact SET sweep_answered=false WHERE infrastructure_device_id=$1`, spare)
	check("the displaced switch did not answer", true)
	f.exec(`INSERT INTO engine_answers(org_id,address_space_id,ip,eye_id,engine_id,boots,started_at,first_at,answered_at)
        VALUES('acme','lan','192.0.2.11','east','new master',1,now()-interval '1 day',now(),now())`)
	check("another engine answered after the miss", false)
	f.exec(`DELETE FROM engine_answers`)
	f.exec(`UPDATE infrastructure_contact SET sweep_answered=true WHERE infrastructure_device_id=$1`, spare)
	f.exec(`UPDATE infrastructure_snmp SET engine_id=NULL WHERE infrastructure_device_id=$1`, witness)
	check("a fresh unsigned reading is not proof", false)
}

func TestIntegrationRetirementOtherMAC(t *testing.T) {
	f, _, id, _, _, _ := retirementFixture(t)
	f.exec(`UPDATE organizations SET gear_silent_weeks=2 WHERE org_id='acme'`)
	f.exec(`UPDATE infrastructure_contact SET there_at=now(),sweep_answered=true WHERE infrastructure_device_id=$1`, id)
	f.device("acme", "printer", "active")
	f.bind("acme", "printer", "lan", "192.0.2.10", noon.Add(-time.Hour), "", time.Time{})
	f.exec(`UPDATE bindings SET last_confirmed_alive=now(),last_observed=now(),last_bound=now()`)
	f.exec(`INSERT INTO device_macs(org_id,device_id,mac) VALUES ('acme','printer','00:00:5e:00:53:01')`)
	looks, err := silence.LastLooks(t.Context(), f.pool, "acme", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range looks {
		if l.ID == id && l.Question == silence.FellSilentTogether {
			return
		}
	}
	t.Fatalf("the printer explains the address but cannot release the group: %v", looks)
}

func TestIntegrationRetirementOtherEye(t *testing.T) {
	f, _, _, _, witness, _ := retirementFixture(t)
	f.exec(`UPDATE organizations SET gear_silent_weeks=2 WHERE org_id='acme'`)
	f.exec(`UPDATE infrastructure_state SET read_here_days=datemultirange(daterange((now() AT TIME ZONE 'UTC')::date-14,(now() AT TIME ZONE 'UTC')::date,'[]')) WHERE infrastructure_device_id=$1`, witness)
	f.exec(`INSERT INTO eyes(org_id,eye_id,site_id,name,routed_address_space_id) VALUES('acme','west','hq','West','lan')`)
	f.enrolled("acme", "west")
	f.exec(`UPDATE eye_keys SET approved=true`)
	f.exec(`UPDATE ranges SET eye_id='west'`)
	f.exec(`INSERT INTO eye_addresses (org_id,eye_id,interface,ip,prefix_length,up,containers,since) VALUES ('acme','west','eth0','192.0.2.251',24,true,false,now()-interval '30 days')`)
	f.exec(`INSERT INTO eye_configs(org_id,eye_id,version,message_type,payload) VALUES('acme','west',17,'x','other')`)
	f.exec(`INSERT INTO eye_heartbeats(org_id,eye_id,received_at,eye_clock,guard_state,applied_config_version,heartbeat,applied_config_sha256)
        SELECT org_id,'west',received_at,eye_clock,guard_state,17,heartbeat,sha256('other') FROM eye_heartbeats WHERE eye_id='east'`)
	f.exec(`UPDATE infrastructure_contact SET sweep_eye_id='west',sweep_version=17`)
	check := func(what string, want int) {
		t.Helper()
		if err := f.srv.retireGear(t.Context()); err != nil {
			t.Fatal(err)
		}
		var got, questions int
		if err := f.pool.QueryRow(t.Context(), `SELECT count(retired_after),count(retirement_question) FROM infrastructure_devices`).Scan(&got, &questions); err != nil || got != want || questions != 0 {
			t.Fatalf("%s: %d retired, %d questions, %v", what, got, questions, err)
		}
	}
	f.exec(`UPDATE infrastructure_sweep_replies SET eye_id='west'`)
	f.exec(`UPDATE eye_heartbeats SET guard_state='failed' WHERE eye_id='east'`)
	check("the polling eye has a gap", 0)
	f.exec(`UPDATE eye_heartbeats SET guard_state='ok' WHERE eye_id='east'`)
	check("another attached eye can make the check", 2)
}

func TestIntegrationRetirementRoutedHandover(t *testing.T) {
	f, _, id, _, witness, _ := retirementFixture(t)
	f.exec(`UPDATE organizations SET gear_silent_weeks=2 WHERE org_id='acme'`)
	f.exec(`UPDATE infrastructure_state SET read_here_days=datemultirange(daterange((now() AT TIME ZONE 'UTC')::date-14,(now() AT TIME ZONE 'UTC')::date,'[]')) WHERE infrastructure_device_id=$1`, witness)
	f.exec(`INSERT INTO eyes(org_id,eye_id,site_id,name,routed_address_space_id) VALUES('acme','west','hq','West','lan')`)
	f.enrolled("acme", "west")
	f.exec(`UPDATE eye_keys SET approved=true`)
	f.exec(`UPDATE infrastructure_sweep_replies SET probe=443`)
	f.exec(`UPDATE ranges SET kind='routed',interface=NULL,anchor='192.0.2.1',tcp_ports='{443}',eye_id='west'`)
	f.exec(`UPDATE infrastructure_devices SET poller_eye_id='west' WHERE infrastructure_device_id IN ($1,$2)`, id, witness)
	f.exec(`UPDATE infrastructure_state SET read_here_at=now(),answered_at=now(), read_here_days=datemultirange(daterange((now() AT TIME ZONE 'UTC')::date-14,(now() AT TIME ZONE 'UTC')::date,'[]')) WHERE infrastructure_device_id=$1`, witness)
	f.exec(`INSERT INTO eye_configs(org_id,eye_id,version,message_type,payload) VALUES('acme','west',17,'x','other')`)
	f.exec(`INSERT INTO eye_heartbeats(org_id,eye_id,received_at,eye_clock,guard_state,applied_config_version,heartbeat,applied_config_sha256)
        SELECT org_id,'west',received_at,eye_clock,guard_state,17,heartbeat,sha256('other') FROM eye_heartbeats WHERE eye_id='east'`)
	f.exec(`UPDATE infrastructure_contact SET sweep_eye_id='west',sweep_version=17,timeout_version=17,unanswered_at=now()-interval '20 minutes',sweep_since=now()-interval '10 minutes',swept_at=now()-interval '10 minutes' WHERE infrastructure_device_id=$1`, id)
	check := func(what string, want bool) {
		t.Helper()
		if err := f.srv.retireGear(t.Context()); err != nil {
			t.Fatal(err)
		}
		var got bool
		if err := f.pool.QueryRow(t.Context(), `SELECT retired_after IS NOT NULL FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id).Scan(&got); err != nil || got != want {
			t.Fatalf("%s: retired %t, want %t: %v", what, got, want, err)
		}
	}
	check("only the old eye got a reply", false)
	if ids, err := silence.Changes(t.Context(), f.pool, "acme", time.Now(), infrastructureService{f.srv}.stuck("acme", time.Now())); err != nil || len(ids) != 0 {
		t.Fatalf("unchanged warnings would take the locks: %v %v", ids, err)
	}
	f.exec(`INSERT INTO infrastructure_sweep_replies(org_id,infrastructure_device_id,eye_id,probe,latest,while_read)
        SELECT org_id,infrastructure_device_id,'west',probe,latest+interval '2 days',latest FROM infrastructure_sweep_replies WHERE infrastructure_device_id=$1`, id)
	check("both eyes got replies before the login stopped working", true)
}

func TestIntegrationRetirementSmallerBatch(t *testing.T) {
	t.Parallel()
	base := dbtest.New(t)
	f, _, _, _, witness, _ := retirementSetup(t, newFixtureOn(t, base.App, withKey(t), keepsSecrets(t), readsGear))
	f.exec(`UPDATE organizations SET gear_silent_weeks=2 WHERE org_id='acme'`)
	f.exec(`UPDATE infrastructure_state SET read_here_days=datemultirange(daterange((now() AT TIME ZONE 'UTC')::date-14,(now() AT TIME ZONE 'UTC')::date,'[]')) WHERE infrastructure_device_id=$1`, witness)
	// Slow only the first locked check. The sequence survives rollback.
	_, err := base.Owner(t).Exec(t.Context(), `
	CREATE SEQUENCE public.check_number;
	GRANT USAGE ON SEQUENCE public.check_number TO panoptes_app;
	CREATE FUNCTION public.slow_once() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN
		IF nextval('public.check_number')=1 THEN PERFORM pg_sleep(5.1); END IF;
		RETURN NULL;
	END $$;
	CREATE TRIGGER slow_once BEFORE UPDATE OF fell_together ON public.infrastructure_state FOR EACH STATEMENT EXECUTE FUNCTION public.slow_once()`)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.srv.retireGear(t.Context()); err != nil {
		t.Fatal(err)
	}
	var retired, logged int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FILTER(WHERE retired_after IS NOT NULL),
		(SELECT count(*) FROM audit_log WHERE action='switch.out_of_service') FROM infrastructure_devices`).Scan(&retired, &logged); err != nil || retired != 1 || logged != 1 {
		t.Fatalf("after retry retired %d, logged %d: %v", retired, logged, err)
	}
}
