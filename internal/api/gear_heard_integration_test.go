//go:build integration

package api

import (
	"slices"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
)

// A switch is out of service because it was silent for weeks. If a sweep hears somebody at its address, it's asked at once and not only on its time of
// the day, but not more than once an hour, and less and less often if nothing comes of it.
func TestIntegrationHeardAtItsOldAddress(t *testing.T) {
	type yard struct {
		*fixture
		look func() *enrollv1.InfrastructureDevice
		id   string
	}
	// byNetwork is for one that a management network has found, which doesn't read by itself any more. One that was set up by hand is back in service as soon
	// as anything answers there.
	begin := func(t *testing.T, byNetwork bool) *yard {
		t.Helper()
		f, east, id, _, _, _ := retirementFixture(t)
		f.exec(`UPDATE infrastructure_devices SET out_of_service_at=now()-interval '9 days',retired_after=14,by_network=$2 WHERE infrastructure_device_id=$1`, id, byNetwork)
		if byNetwork {
			f.exec(`INSERT INTO management_networks(org_id,management_network_id,site_id,address_space_id,cidr,asks) VALUES('acme','floor','hq','lan','192.0.2.0/24',true)`)
			f.exec(`INSERT INTO management_network_eyes(org_id,management_network_id,eye_id) VALUES('acme','floor','east')`)
			f.exec(`INSERT INTO management_network_logins(org_id,management_network_id,login_id,place) SELECT 'acme','floor',login_id,0 FROM snmp_logins WHERE name='Floor'`)
			f.exec(`UPDATE infrastructure_snmp s SET login_id=l.login_id,login_copy=s.credentials FROM snmp_logins l WHERE l.name='Floor' AND s.infrastructure_device_id=$1`, id)
		}
		y := &yard{fixture: f, id: id}
		y.look = func() (found *enrollv1.InfrastructureDevice) {
			t.Helper()
			if err := f.srv.checkReturns(t.Context()); err != nil {
				t.Fatal(err)
			}
			for _, d := range east.config().GetInfrastructureDevices() {
				if d.GetFirstLook() {
					found = d
				}
			}
			return found
		}
		if y.look() == nil {
			t.Fatal("it isn't asked once a day")
		}
		return y
	}
	// inVain ends the check that's open, and says how long ago that began.
	inVain := func(t *testing.T, y *yard, ago time.Duration) {
		t.Helper()
		y.exec(`UPDATE gear_daily SET asked_at=now()-interval '55 minutes'`)
		if y.look() != nil {
			t.Fatal("it's still asked after an hour")
		}
		y.exec(`UPDATE gear_daily SET asked_at=now()-$1::interval`, ago)
	}
	hears := func(y *yard, at string) {
		y.t.Helper()
		y.exec(`INSERT INTO address_probes(org_id,address_space_id,ip,tcp_port,answered_at) VALUES('acme','lan','192.0.2.10',0,now()+$1::text::interval) ON CONFLICT(org_id,address_space_id,ip) DO UPDATE SET answered_at=EXCLUDED.answered_at`, at)
	}
	asks := func(t *testing.T, y *yard, what string, want bool) {
		t.Helper()
		if d := y.look(); (d != nil) != want {
			t.Fatalf("%s: it's asked: %t, want %t", what, d != nil, want)
		} else if want && (len(d.GetEngineId()) == 0 || !d.GetTied()) {
			t.Fatalf("%s: anybody gets the login: %v", what, d)
		}
	}

	t.Run("more and more seldom, if nobody answers", func(t *testing.T) {
		y := begin(t, false)
		inVain(t, y, 70*time.Minute)
		asks(t, y, "nobody was heard", false)
		hears(y, "-80 minutes")
		asks(t, y, "somebody was heard before the last check", false)
		hears(y, "-1 minute")
		y.exec(`UPDATE gear_daily SET asked_at=now()-interval '50 minutes'`)
		asks(t, y, "within the hour", false)
		for _, wait := range []time.Duration{1, 1, 2, 4, 8} {
			y.exec(`UPDATE gear_daily SET asked_at=now()-$1::interval`, wait*time.Hour-time.Minute)
			asks(t, y, "too early", false)
			y.exec(`UPDATE gear_daily SET asked_at=now()-$1::interval`, wait*time.Hour+time.Minute)
			asks(t, y, "it's time", true)
			inVain(t, y, time.Hour)
			hears(y, "-1 minute")
		}
		// A day without anybody there, and it counts as new.
		y.exec(`DELETE FROM address_probes`)
		y.exec(`UPDATE gear_daily SET asked_at=now()-interval '25 hours'`)
		asks(t, y, "its time of the day", true)
		inVain(t, y, 70*time.Minute)
		hears(y, "-1 minute")
		asks(t, y, "somebody is there again", true)
	})
	t.Run("once a day, if it's something else", func(t *testing.T) {
		for _, what := range []string{"another engine", "other hardware with its engine"} {
			t.Run(what, func(t *testing.T) {
				y := begin(t, true)
				inVain(t, y, 70*time.Minute)
				hears(y, "-1 minute")
				asks(t, y, "somebody is there", true)
				if what == "another engine" {
					y.exec(`UPDATE gear_daily SET said='other'`)
				} else {
					y.exec(`UPDATE gear_daily SET system_at=now(),interfaces_at=now(),serial_numbers='{ANOTHER}',port_macs='{00:00:5e:00:7f:ee}'`)
				}
				y.look() // which goes through the answers
				inVain(t, y, 23*time.Hour)
				hears(y, "-1 minute")
				asks(t, y, "on the same day", false)
				y.exec(`UPDATE gear_daily SET asked_at=now()-interval '25 hours'`)
				asks(t, y, "a day later", true)
			})
		}
	})
	t.Run("not if a person has taken it out", func(t *testing.T) {
		y := begin(t, false)
		inVain(t, y, 70*time.Minute)
		y.exec(`UPDATE infrastructure_devices SET retired_after=NULL WHERE infrastructure_device_id=$1`, y.id)
		hears(y, "-1 minute")
		asks(t, y, "a person has taken it out", false)
	})
	t.Run("not by a clock that's ahead", func(t *testing.T) {
		y := begin(t, false)
		inVain(t, y, 70*time.Minute)
		hears(y, "3 days")
		asks(t, y, "it was heard in the future", false)
	})
	// asked are those that are being asked now.
	asked := func(t *testing.T, y *yard) (ids []string) {
		t.Helper()
		if err := y.srv.checkReturns(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := y.pool.QueryRow(t.Context(), `SELECT coalesce(array_agg(infrastructure_device_id ORDER BY infrastructure_device_id),'{}') FROM gear_daily WHERE NOT closed AND last_version IS NULL`).Scan(&ids); err != nil {
			t.Fatal(err)
		}
		return ids
	}
	t.Run("the wait also holds when another one is due", func(t *testing.T) {
		y := begin(t, false)
		inVain(t, y, 13*time.Hour)
		y.exec(`UPDATE gear_daily SET heard_wait='24 hours'`)
		hears(y, "-1 minute")
		y.goneToo(y.id, 1)
		if ids := asked(t, y); !slices.Equal(ids, []string{"gone-1"}) {
			t.Errorf("asked are %q", ids)
		}
		// Without such a wait, it comes along.
		y.exec(`DELETE FROM address_probes`)
		y.exec(`UPDATE gear_daily SET closed=true,asked_at=now()-interval '25 hours'`)
		y.exec(`UPDATE gear_daily SET heard_wait='0',asked_at=now()-interval '13 hours' WHERE infrastructure_device_id=$1`, y.id)
		if ids := asked(t, y); len(ids) != 2 {
			t.Errorf("asked are %q", ids)
		}
	})
	t.Run("those that are always heard don't take all places", func(t *testing.T) {
		y := begin(t, false)
		inVain(t, y, 25*time.Hour) // nobody hears that one, and it's due
		y.goneToo(y.id, 100)
		y.exec(`INSERT INTO address_probes(org_id,address_space_id,ip,tcp_port,answered_at) SELECT org_id,address_space_id,address,0,now() FROM infrastructure_devices WHERE infrastructure_device_id LIKE 'gone-%'`)
		for wait, due := range map[string]string{"0": "37 hours", "1 hour": "25 hours", "8 hours": "25 hours"} { // 0: they're heard for the first time
			y.exec(`DELETE FROM gear_daily WHERE infrastructure_device_id LIKE 'gone-%'`)
			y.exec(`INSERT INTO gear_daily(org_id,infrastructure_device_id,eye_id,try_id,asked_at,closed,heard_wait) SELECT org_id,infrastructure_device_id,'east','try '||infrastructure_device_id,now()-interval '9 hours',true,$1::text::interval FROM infrastructure_devices WHERE infrastructure_device_id LIKE 'gone-%'`, wait)
			y.exec(`UPDATE gear_daily SET closed=true,asked_at=now()-$2::text::interval WHERE infrastructure_device_id=$1`, y.id, due)
			if ids := asked(t, y); len(ids) != triesAtOnce || !slices.Contains(ids, y.id) {
				t.Errorf("%d are asked after a wait of %s, and the one that's due is among them: %t", len(ids), wait, slices.Contains(ids, y.id))
			}
		}
	})
	t.Run("one that has waited long gets a place while other eyes take some", func(t *testing.T) {
		y := begin(t, false)
		inVain(t, y, 40*time.Hour)
		for _, eye := range []string{"far", "farther"} {
			y.exec(`INSERT INTO eyes(org_id,eye_id,site_id,name,routed_address_space_id) SELECT org_id,$1::text,site_id,$1::text,routed_address_space_id FROM eyes WHERE org_id='acme' AND eye_id='east' ON CONFLICT DO NOTHING`, eye)
			y.enrolled("acme", eye)
		}
		y.exec(`UPDATE eye_keys SET approved=true`)
		y.goneToo(y.id, 31)
		y.exec(`UPDATE infrastructure_devices SET last_poller_eye_id='far' WHERE infrastructure_device_id=ANY($1)`, []string{"gone-1", "gone-2", "gone-3", "gone-4", "gone-5"})
		y.exec(`UPDATE infrastructure_devices SET last_poller_eye_id='farther',out_of_service_at=now()-interval '37 hours' WHERE infrastructure_device_id='gone-6'`)
		y.exec(`INSERT INTO address_probes(org_id,address_space_id,ip,tcp_port,answered_at) SELECT org_id,address_space_id,address,0,now() FROM infrastructure_devices WHERE infrastructure_device_id LIKE 'gone-%' AND last_poller_eye_id='east'`)
		for _, x := range []struct{ goes, waits string }{{"gone-6", y.id}, {y.id, "gone-6"}} {
			// Five are being asked by one eye, 25 have just been heard by another one, and two haven't been asked for a day and a half.
			y.exec(`DELETE FROM gear_daily WHERE infrastructure_device_id<>$1`, y.id)
			y.exec(`UPDATE gear_daily SET closed=true,asked_at=now()-interval '40 hours'`)
			y.exec(`INSERT INTO gear_daily(org_id,infrastructure_device_id,eye_id,try_id,asked_at) SELECT org_id,infrastructure_device_id,'far','try '||infrastructure_device_id,now()-interval '1 minute' FROM infrastructure_devices WHERE last_poller_eye_id='far'`)
			if ids := asked(t, y); len(ids) != triesAtOnce || !slices.Contains(ids, x.goes) || slices.Contains(ids, x.waits) {
				t.Errorf("%q are asked, want %s among them and not %s", ids, x.goes, x.waits)
			}
			y.exec(`UPDATE infrastructure_devices SET retired_after=NULL WHERE infrastructure_device_id='gone-6'`) // the other eye has none then
		}
	})
	// Somebody else has the address by now, and answers. That's only when it's asked, and never who gets the login: the same goes for it as once a day.
	t.Run("who gets the login", func(t *testing.T) {
		for _, x := range []struct {
			name           string
			engine, routed bool
			macs           []string
			community      bool
			want           bool
		}{
			{name: "SNMPv3, and its engine is known", engine: true, want: true},
			{name: "SNMPv3, and its engine is known, behind a router", engine: true, routed: true, want: true},
			{name: "SNMPv3, and it has never signed"},
			{name: "SNMPv2c with an approved MAC address", community: true, macs: []string{"00:00:5e:00:01:01"}, want: true},
			{name: "SNMPv2c with an approved MAC address, behind a router", community: true, routed: true, macs: []string{"00:00:5e:00:01:01"}},
			{name: "SNMPv2c without one", community: true},
		} {
			t.Run(x.name, func(t *testing.T) {
				f, east, id, _, _, _ := retirementFixture(t)
				if x.community {
					other := call(t, f.as("acme-admin").infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Old router", "192.0.2.18"), Access: v2c(hush, nil)}).GetDevice().GetInfrastructureDeviceId()
					f.exec(`UPDATE infrastructure_devices SET address='192.0.2.19' WHERE infrastructure_device_id=$1`, id)
					f.exec(`UPDATE infrastructure_devices SET address='192.0.2.10' WHERE infrastructure_device_id=$1`, other)
					f.exec(`UPDATE infrastructure_snmp SET approved_macs=$2::text[]::macaddr[],withheld='',withheld_since=NULL WHERE infrastructure_device_id=$1`, other, append([]string{}, x.macs...))
					f.exec(`INSERT INTO infrastructure_hardware(org_id,infrastructure_device_id,first_at,last_at,serial_numbers,port_macs) VALUES('acme',$1,now()-interval '30 days',now()-interval '16 days','{S1}','{00:00:5e:00:01:01}')`, other)
					id = other
				} else if !x.engine {
					f.exec(`UPDATE infrastructure_snmp SET engine_id=NULL WHERE infrastructure_device_id=$1`, id)
					f.exec(`UPDATE infrastructure_hardware SET engine_id=NULL WHERE infrastructure_device_id=$1`, id)
				}
				if x.routed {
					f.exec(`UPDATE ranges SET kind='routed',interface=NULL,anchor='192.0.2.1',tcp_ports='{443}' WHERE range_id='office'`)
				}
				f.exec(`UPDATE infrastructure_devices SET out_of_service_at=now()-interval '70 minutes',retired_after=14 WHERE infrastructure_device_id=$1`, id)
				y := &yard{fixture: f, id: id}
				hears(y, "-1 minute")
				if ids := asked(t, y); slices.Contains(ids, id) != x.want {
					t.Fatalf("asked are %q, want it among them: %t", ids, x.want)
				}
				for _, d := range east.config().GetInfrastructureDevices() {
					if c := d.GetCredentials(); d.GetFirstLook() && (c.GetUser() != nil && (len(d.GetEngineId()) == 0 || !d.GetTied() || len(d.GetOwnMacs()) > 0) || c.GetCommunity() != nil && len(d.GetOnlyMacs()) == 0) {
						t.Errorf("anybody gets the login: %v", d)
					}
				}
			})
		}
	})
}
