//go:build integration

package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/silence"
	"github.com/melonsmasher/panoptes/internal/ingest"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
)

// goOut takes the silent switches of retirementSetup out of service, as the center does, two days ago.
func (f *fixture) goOut(witness string) {
	f.t.Helper()
	f.exec(`UPDATE organizations SET gear_silent_weeks=2 WHERE org_id='acme'`)
	f.exec(`UPDATE infrastructure_state SET read_here_days=datemultirange(daterange((now() AT TIME ZONE 'UTC')::date-14,(now() AT TIME ZONE 'UTC')::date,'[]')) WHERE infrastructure_device_id=$1`, witness)
	if err := f.srv.retireGear(f.t.Context()); err != nil {
		f.t.Fatal(err)
	}
	if n := f.text(`SELECT count(*)::text FROM infrastructure_devices WHERE out_of_service_at IS NULL AND infrastructure_device_id<>$1`, witness); n != "0" {
		f.t.Fatalf("%s silent switches are still in service", n)
	}
	f.exec(`UPDATE infrastructure_devices SET out_of_service_at=out_of_service_at-interval '2 days' WHERE retired_after IS NOT NULL`)
	f.exec(`UPDATE gear_daily SET asked_at=asked_at-interval '2 days'`) // that was in case a last reading was on its way
}

// west is a second eye in the network of retirementSetup.
func (f *fixture) west() *keyedEye {
	f.t.Helper()
	f.exec(`INSERT INTO eyes(org_id,eye_id,site_id,name,routed_address_space_id) VALUES('acme','west','hq','West','lan')`)
	west := f.enrolled("acme", "west")
	f.exec(`UPDATE eye_keys SET approved=true`)
	f.exec(`INSERT INTO ranges (org_id,range_id,site_id,address_space_id,eye_id,kind,cidr,interface) VALUES ('acme','office-west','hq','lan','west','attached','192.0.2.0/24','eth0')`)
	f.exec(`INSERT INTO eye_addresses (org_id,eye_id,interface,ip,prefix_length,up,containers,since) VALUES ('acme','west','eth0','192.0.2.251',24,true,false,now()-interval '30 days')`)
	return west
}

// returns looks after what's out of service an hour later, and says whether a switch is still out.
func (f *fixture) returns(what, id string, out bool) {
	f.t.Helper()
	f.srv.netAsked.Clear()
	if err := f.srv.checkReturns(f.t.Context()); err != nil {
		f.t.Fatal(what, err)
	}
	if got := f.text(`SELECT (out_of_service_at IS NOT NULL)::text FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id); got != fmt.Sprint(out) {
		f.t.Fatalf("%s: out of service is %s, want %t", what, got, out)
	}
}

// later lets hours pass for the ways back.
func (f *fixture) later(hours int) {
	f.t.Helper()
	f.exec(`UPDATE infrastructure_devices SET way_back_since=way_back_since-$1::int*interval '1 hour'`, hours)
}

// returnedEvents is how many people have been told of, once nothing else comes back.
func (f *fixture) returnedEvents() (total int) {
	f.t.Helper()
	f.tellsReturns()
	for _, e := range call(f.t, f.as("acme-admin").events().ListEvents, &apiv1.ListEventsRequest{Types: []string{"gear.question"}}).GetEvents() {
		if q := e.GetGearQuestion(); q.GetCause() == "returned" {
			total += int(q.GetTotal())
		}
	}
	return total
}

// tellsReturns has an hour go by for what's back, and tells people.
func (f *fixture) tellsReturns() {
	f.t.Helper()
	f.exec(`UPDATE gear_back SET back_at=back_at-interval '61 minutes'`)
	if err := f.srv.tellReturns(f.t.Context()); err != nil {
		f.t.Fatal(err)
	}
}

// looksWho has the eye called East look who has an address before it sends a login to another engine. An older one doesn't, and is told nothing
// about engines as long as nobody else is known to have the address.
func (f *fixture) looksWho() {
	f.t.Helper()
	f.exec(`UPDATE eye_heartbeats SET asks_for_own_macs=true WHERE eye_id='east'`)
	f.written("east")
}

// engineKnown says whether it's known which SNMPv3 engine the login of a device is for.
func (f *fixture) engineKnown(id string) bool {
	f.t.Helper()
	return f.text(`SELECT (engine_id IS NOT NULL)::text FROM infrastructure_snmp WHERE infrastructure_device_id=$1`, id) == "true"
}

// reads returns what the newest config of an eye has for a device that it reads, or nil.
func (e *keyedEye) reads(id string) *enrollv1.InfrastructureDevice {
	e.f.t.Helper()
	for _, d := range e.config().GetInfrastructureDevices() {
		if d.GetInfrastructureDeviceId() == id && d.GetCredentials() != nil {
			return d
		}
	}
	return nil
}

// Whatever Panoptes takes out of service has a way back. Somebody can take that away afterwards: then it's in service again after a day,
// without anybody being told that it has answered. There, it's like any other that shows no sign, until it's read again.
func TestIntegrationWhatLosesItsWayBackIsBackInService(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name            string
		network, itself bool // it was found by a network, and that still reads by itself
		west            bool // the network has a second eye
		lose, regain    func(f *fixture, login string)
		// again is what somebody does then, or the rules for all gear, and the eye that reads it after that.
		again func(t *testing.T, f *fixture, id, login string) (eye string)
	}{
		{
			name:   "its eye is shut out",
			lose:   func(f *fixture, _ string) { f.exec(`UPDATE eye_keys SET revoked_at=now() WHERE eye_id='east'`) },
			regain: func(f *fixture, _ string) { f.exec(`UPDATE eye_keys SET revoked_at=NULL`) },
			again: func(t *testing.T, f *fixture, id, login string) string {
				call(t, f.as("acme-admin").infrastructure().UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("west", "Cupboard", "192.0.2.40"), Access: takes(login)})
				return "west"
			},
		},
		{
			name: "its eye is shut out, and its network has another one", network: true, west: true,
			lose:   func(f *fixture, _ string) { f.exec(`UPDATE eye_keys SET revoked_at=now() WHERE eye_id='east'`) },
			regain: func(f *fixture, _ string) { f.exec(`UPDATE eye_keys SET revoked_at=NULL`) },
			again: func(t *testing.T, f *fixture, _, _ string) string {
				if err := f.srv.TendGear(t.Context()); err != nil {
					t.Fatal(err)
				}
				return "west"
			},
		},
		{
			name: "its network is deleted", network: true, itself: true,
			lose: func(f *fixture, _ string) {
				call(f.t, f.as("acme-admin").infrastructure().DeleteManagementNetwork, &apiv1.DeleteManagementNetworkRequest{ManagementNetworkId: "cupboards"})
			},
			regain: func(f *fixture, login string) { f.cupboards(login, true, false) },
			again: func(_ *testing.T, f *fixture, _, login string) string {
				f.cupboards(login, true, false)
				f.written("east")
				return "east"
			},
		},
		{
			name: "its network is narrowed", network: true, itself: true,
			lose:   func(f *fixture, login string) { f.narrows(login, "192.0.2.48/28") },
			regain: func(f *fixture, login string) { f.narrows(login, "192.0.2.32/27") },
			again: func(_ *testing.T, f *fixture, _, login string) string {
				f.narrows(login, "192.0.2.32/27")
				f.written("east")
				return "east"
			},
		},
		{
			name: "its login is a community string now",
			lose: func(f *fixture, login string) {
				call(f.t, f.as("acme-admin").infrastructure().UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: v2c(hush, nil)})
			},
			regain: func(f *fixture, login string) {
				call(f.t, f.as("acme-admin").infrastructure().UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: longV3()})
			},
			again: func(_ *testing.T, f *fixture, id, _ string) string {
				f.exec(`UPDATE infrastructure_snmp SET approved_macs='{00:00:5e:00:7f:04}',address_approved_at=now(),withheld='',withheld_since=NULL WHERE infrastructure_device_id=$1`, id)
				f.written("east")
				return "east"
			},
		},
		{
			name:   "its eye is in another network now",
			lose:   func(f *fixture, _ string) { f.exec(`UPDATE ranges SET address_space_id='lab' WHERE eye_id='east'`) },
			regain: func(f *fixture, _ string) { f.exec(`UPDATE ranges SET address_space_id='lan' WHERE eye_id='east'`) },
			again: func(t *testing.T, f *fixture, id, login string) string {
				// The same address is somebody else's there.
				if eye := f.text(`SELECT coalesce(poller_eye_id,'') FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id); eye != "" {
					t.Errorf("%s is to read it in another address space", eye)
				}
				call(t, f.as("acme-admin").infrastructure().UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("west", "Cupboard", "192.0.2.40"), Access: takes(login)})
				return "west"
			},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, withKey(t), keepsSecrets(t), readsGear)
			var id, login string
			f, east, _, _, witness, _ := retirementSetup(t, f, func(add func(string, string, *apiv1.SnmpAccess) string) {
				login = call(t, f.as("acme-admin").infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: longV3()}).GetLogin().GetLoginId()
				id = add("Cupboard", "192.0.2.40", takes(login))
			})
			eyes := map[string]*keyedEye{"east": east, "west": f.west()}
			if c.network {
				f.cupboards(login, c.itself, c.west)
				f.exec(`UPDATE infrastructure_devices SET by_network=true WHERE infrastructure_device_id=$1`, id)
			}
			f.goOut(witness)
			kept := func() string {
				t.Helper()
				return f.text(`SELECT (SELECT string_agg(day::text||at::text||reason,' ' ORDER BY day) FROM infrastructure_silent_days WHERE infrastructure_device_id=$1)||(SELECT string_agg(eye_id||probe::text||latest::text,' ') FROM infrastructure_sweep_replies WHERE infrastructure_device_id=$1)`, id)
			}
			before := kept()

			f.returns("it has a way back", id, true)
			c.lose(f, login)
			f.returns("it's gone since now", id, true)
			f.later(23)
			f.returns("for 23 hours", id, true)
			c.regain(f, login)
			f.returns("it's there again", id, true)
			c.lose(f, login)
			f.returns("it's gone once more", id, true)
			f.later(23)
			f.returns("for 23 hours again", id, true)
			f.later(1)
			f.returns("for a day", id, false)

			if now := kept(); now != before {
				t.Errorf("it has shown no sign, and what's known about its silence is now %q, and was %q", now, before)
			}
			if n := f.returnedEvents(); n != 0 {
				t.Errorf("%d are said to have come back", n)
			}
			says := func(want bool) {
				t.Helper()
				if err := f.srv.retireGear(t.Context()); err != nil {
					t.Fatal(err)
				}
				for _, d := range call(t, f.as("acme-admin").infrastructure().ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices() {
					if d.GetInfrastructureDeviceId() != id {
						continue
					}
					if got := slices.ContainsFunc(d.GetWarnings(), func(w string) bool { return strings.Contains(w, "couldn't bring it back by itself") }); got != want {
						t.Errorf("the page says %q, want why it stays: %t", d.GetWarnings(), want)
					}
					return
				}
				t.Error("it isn't in the list")
			}
			says(true)

			// Something has shown that it's there, and it still isn't read.
			f.exec(`INSERT INTO infrastructure_contact(org_id,infrastructure_device_id,confirmed_at) VALUES('acme',$1,now()) ON CONFLICT (org_id,infrastructure_device_id) DO UPDATE SET confirmed_at=now()`, id)
			says(false)
			f.exec(`UPDATE infrastructure_contact SET confirmed_at=NULL WHERE infrastructure_device_id=$1`, id)
			says(true)

			eye := c.again(t, f, id, login)
			// After weeks of silence, nobody else gets its login by itself.
			if d := eyes[eye].reads(id); d == nil {
				t.Errorf("%s doesn't read it", eye)
			} else if d.GetCredentials().GetUser() != nil && string(d.GetEngineId()) != string(engineOfOld(4)) {
				t.Errorf("its login is for the engine %q", d.GetEngineId())
			}
			f.exec(`UPDATE infrastructure_state SET answered_at=now(),read_here_at=now() WHERE infrastructure_device_id=$1`, id)
			f.written(eye)
			// An older eye isn't tied to its last engine any more. One that looks who has the address goes by its engine all the time.
			if d := eyes[eye].reads(id); d == nil || len(d.GetEngineId()) > 0 && !d.GetTied() {
				t.Errorf("once it has answered, its eye is told %v", d)
			}
			says(false)
		})
	}
}

// cupboards is a management network for the switch at 192.0.2.40.
func (f *fixture) cupboards(login string, itself, west bool) {
	f.t.Helper()
	f.exec(`INSERT INTO management_networks(org_id,management_network_id,site_id,address_space_id,cidr,asks,reads_since) VALUES('acme','cupboards','hq','lan','192.0.2.32/27',true,CASE WHEN $1 THEN now() END)`, itself)
	f.exec(`INSERT INTO management_network_eyes(org_id,management_network_id,eye_id) VALUES('acme','cupboards','east')`)
	if west {
		f.exec(`INSERT INTO management_network_eyes(org_id,management_network_id,eye_id) VALUES('acme','cupboards','west')`)
	}
	f.exec(`INSERT INTO management_network_logins(org_id,management_network_id,login_id,place) VALUES('acme','cupboards',$1,0)`, login)
}

// narrows has an administrator give the network of the cupboards another range.
func (f *fixture) narrows(login, cidr string) {
	f.t.Helper()
	call(f.t, f.as("acme-admin").infrastructure().UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: "cupboards", Settings: &apiv1.ManagementNetworkSettings{
		Cidr: cidr, AddressSpaceId: "lan", LoginIds: []string{login}, EyeIds: []string{"east"}}})
}

// What's back in service without having answered goes out again only after its way back was there for a day. Or it would go in and out with
// everything that somebody changes.
func TestIntegrationBackWithoutASignStaysForADay(t *testing.T) {
	f, east, id, spare, witness, _ := retirementFixture(t)
	f.goOut(witness)
	f.exec(`UPDATE eye_keys SET revoked_at=now()`)
	f.returns("its eye is shut out", id, true)
	f.later(25)
	if err := f.srv.checkReturns(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.text(`SELECT (out_of_service_at IS NOT NULL)::text FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id); got != "true" {
		t.Error("everything that's out of service is gone through every few minutes")
	}
	f.returns("for a day", id, false)
	f.exec(`UPDATE eye_keys SET revoked_at=NULL`)
	retires := func(what string, want bool) {
		t.Helper()
		f.written("east")
		version := east.config().GetVersion()
		// Its eye has asked and swept once more, and nobody has answered.
		f.exec(`UPDATE infrastructure_contact SET unanswered_at=now()-interval '25 minutes',swept_at=now()-interval '10 minutes',sweep_since=now()-interval '10 minutes',sweep_range_id='office',sweep_eye_id='east',sweep_version=$2,timeout_version=$2,sweep_answered=false WHERE infrastructure_device_id IN ($1,$3)`, id, version, spare)
		f.exec(`UPDATE eye_heartbeats SET received_at=now(),eye_clock=now(),applied_config_version=$1,applied_config_sha256=(SELECT payload_sha256 FROM eye_configs WHERE eye_id='east' AND version=$1) WHERE eye_id='east'`, version)
		f.exec(`UPDATE single_caught_up SET seen=now(),drained_at=now()`)
		f.returns(what, id, false)
		if err := f.srv.retireGear(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := f.text(`SELECT (retired_after IS NOT NULL)::text || coalesce(retirement_question,'') FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id); (got == "true") != want || !want && got != "false"+silence.NoWayBack {
			t.Errorf("%s: out of service is %s, want %t", what, got, want)
		}
	}
	retires("its eye is let in again", false)
	f.later(23)
	retires("for 23 hours", false)
	f.later(1)
	retires("for a day", true)
	told := 0
	for _, e := range call(t, f.as("acme-admin").events().ListEvents, &apiv1.ListEventsRequest{Types: []string{"gear.question"}}).GetEvents() {
		if q := e.GetGearQuestion(); q.GetCause() == "retired" {
			told += int(q.GetTotal())
		}
	}
	if told != 2 {
		t.Errorf("people have heard of %d that went out, and it were two", told)
	}
}

// Whoever has the address of a switch by now keeps it. It's no matter then whether there's a way back, or what answers there.
func TestIntegrationWhatStaysOutOfService(t *testing.T) {
	t.Parallel()
	for _, answers := range []bool{false, true} {
		t.Run(fmt.Sprintf("something answers %t", answers), func(t *testing.T) {
			f, _, id, _, witness, _ := retirementFixture(t)
			f.goOut(witness)
			f.exec(`UPDATE eye_keys SET revoked_at=now()`)
			if answers {
				f.exec(`INSERT INTO engine_answers(org_id,address_space_id,ip,eye_id,engine_id,boots,started_at,first_at,answered_at) VALUES('acme','lan','192.0.2.10','east','another',1,now()-interval '1 day',now(),now())`)
			}
			f.device("acme", "printer", "active")
			f.bind("acme", "printer", "lan", "192.0.2.10", noon.Add(-time.Hour), "", time.Time{})
			f.exec(`INSERT INTO device_types(org_id,device_id,type,network_type,confidence,rule,reasons,rules_version,decided_at) VALUES('acme','printer','printer','printer',0.7,'r','[]',1,now())`)
			for _, c := range []struct{ name, with, without string }{
				{"a printer is there", `UPDATE device_types SET confidence=0.9`, `UPDATE device_types SET confidence=0.7`},
				{"another switch is there", `INSERT INTO infrastructure_devices(org_id,infrastructure_device_id,name,address,site_id,address_space_id) VALUES('acme','successor','Successor','192.0.2.10','hq','lan')`, `DELETE FROM infrastructure_devices WHERE infrastructure_device_id='successor'`},
				{"a switch says that the address is its own", `INSERT INTO infrastructure_addresses(org_id,infrastructure_device_id,address_space_id,ip,if_index) VALUES('acme',$1,'lan','192.0.2.10',1)`, `DELETE FROM infrastructure_addresses WHERE infrastructure_device_id=$1`},
				{"somebody has excluded the address", `INSERT INTO exclusions(org_id,exclusion_id,cidr) VALUES('acme','x','192.0.2.8/29')`, `DELETE FROM exclusions`},
			} {
				run := func(sql string) {
					t.Helper()
					if strings.Contains(sql, "$1") {
						f.exec(sql, witness)
						return
					}
					f.exec(sql)
				}
				run(c.with)
				f.returns(c.name, id, true)
				f.later(25)
				f.returns(c.name+" for a day", id, true)
				run(c.without)
			}
			f.exec(`INSERT INTO infrastructure_devices(org_id,infrastructure_device_id,name,address,site_id,address_space_id) VALUES('acme','moved','Moved','192.0.2.99','hq','lan')`)
			f.exec(`INSERT INTO infrastructure_hardware(org_id,infrastructure_device_id,first_at,last_at,serial_numbers,port_macs) SELECT org_id,'moved',now(),now(),serial_numbers,port_macs FROM infrastructure_hardware WHERE infrastructure_device_id=$1`, id)
			f.returns("it's read elsewhere", id, true)
			f.later(25)
			f.returns("it's read elsewhere for a day", id, true)
			f.exec(`DELETE FROM infrastructure_devices WHERE infrastructure_device_id='moved'`)
			if !answers {
				f.returns("nobody has its address any more", id, true)
				f.later(25)
			}
			// It's only probably a printer, and can as well be the switch.
			f.returns("nothing keeps it out", id, false)
			if n := f.returnedEvents(); (n == 1) != answers {
				t.Errorf("%d are said to be back", n)
			}
		})
	}
}

// Somebody has set up just this address. So whoever answers there is read again, as in service, by what its eye says about the daily check. For
// what a network has found, only its own hardware counts.
func TestIntegrationSomethingElseAnswersTheDailyCheck(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t), readsGear)
	ids, login := map[string]string{}, ""
	f, east, old, _, witness, _ := retirementSetup(t, f, func(add func(string, string, *apiv1.SnmpAccess) string) {
		login = call(t, f.as("acme-admin").infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: longV3()}).GetLogin().GetLoginId()
		for i, name := range []string{"another engine", "turns it down", "two of three", "found", "approved"} {
			ids[name] = add(name, fmt.Sprintf("192.0.2.%d", 40+i), takes(login))
		}
		f.exec(`UPDATE infrastructure_hardware SET serial_numbers='{A,B,C}' WHERE infrastructure_device_id=$1`, ids["two of three"])
	})
	f.cupboards(login, false, false)
	f.exec(`UPDATE infrastructure_devices SET by_network=true WHERE infrastructure_device_id=$1`, ids["found"])
	f.exec(`UPDATE infrastructure_snmp SET approved_macs='{00:00:5e:00:7f:08}',address_approved_at=now() WHERE infrastructure_device_id=$1`, ids["approved"])
	f.goOut(witness)
	f.returns("the checks start", old, true)

	nc := natstest.Start(t).Admin(t)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	if err := ingest.EnsureStream(t.Context(), js, 64<<20, 1); err != nil {
		t.Fatal(err)
	}
	role, err := ingest.New(f.pool, nc, ingest.Config{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	asked := map[string]*enrollv1.InfrastructureDevice{}
	for _, d := range east.config().GetInfrastructureDevices() {
		if d.GetFirstLook() {
			asked[d.GetInfrastructureDeviceId()] = d
		}
	}
	sent := 0
	says := func(id string, m envelopev1.Method, fill func(*envelopev1.SnapshotChunk)) {
		t.Helper()
		sent++
		now := time.Now()
		try := f.text(`SELECT try_id FROM gear_daily WHERE infrastructure_device_id=$1 AND NOT closed`, id)
		if asked[try] == nil {
			t.Fatalf("its eye isn't told to ask %s", id)
		}
		x := &envelopev1.SnapshotChunk{ChunkCount: 1, Header: &envelopev1.SnapshotHeader{
			SnapshotId: fmt.Sprintf("daily-%d", sent), Method: m,
			Target:    &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: try}}},
			StartedAt: timestamppb.New(now), CompletedAt: timestamppb.New(now), Complete: true,
			SnmpEngine: &envelopev1.SnmpEngine{Id: asked[try].GetEngineId(), Boots: 4, Seconds: 600},
		}}
		fill(x)
		raw, err := proto.Marshal(&envelopev1.Envelope{
			SchemaVersion: envelopev1.SchemaVersion_SCHEMA_VERSION_1, MessageId: x.GetHeader().GetSnapshotId(), Kind: envelopev1.Kind_KIND_SNAPSHOT,
			CreatedAt: timestamppb.New(now), ConfigVersion: proto.Uint64(east.config().GetVersion()),
			Producer: &envelopev1.Producer{Type: envelopev1.ProducerType_PRODUCER_TYPE_EYE, OrgId: "acme", ProducerId: "east", SiteId: proto.String("hq")},
			Payload:  &envelopev1.Envelope_Snapshot{Snapshot: x},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := js.Publish(t.Context(), "obs.acme.hq.east.snapshot", raw); err != nil {
			t.Fatal(err)
		}
	}
	fails := func(id string, code envelopev1.SnapshotErrorCode) {
		t.Helper()
		for _, m := range []envelopev1.Method{envelopev1.Method_METHOD_SNMP_SYSTEM, envelopev1.Method_METHOD_SNMP_INTERFACES} {
			says(id, m, func(x *envelopev1.SnapshotChunk) {
				x.Header.Complete, x.Header.SnmpEngine, x.Header.Errors = false, nil, []*envelopev1.SnapshotError{{Code: code, Message: "no"}}
				x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{}}
				if m == envelopev1.Method_METHOD_SNMP_INTERFACES {
					x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: &envelopev1.SnmpInterfacesRows{}}
				}
			})
		}
	}
	answers := func(id string, port byte, serials ...string) {
		t.Helper()
		says(id, envelopev1.Method_METHOD_SNMP_SYSTEM, func(x *envelopev1.SnapshotChunk) {
			rows := &envelopev1.SnmpSystemRows{SysName: proto.String("it")}
			for i, s := range serials {
				rows.Units = append(rows.Units, &envelopev1.PhysicalUnitRow{Index: uint32(i + 1), Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, SerialNumber: proto.String(s)}) //nolint:gosec // a few
			}
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: rows}
		})
		says(id, envelopev1.Method_METHOD_SNMP_INTERFACES, func(x *envelopev1.SnapshotChunk) {
			x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: &envelopev1.SnmpInterfacesRows{Interfaces: []*envelopev1.InterfaceRow{
				{IfIndex: 1, IfName: proto.String("1/1"), IfType: proto.Uint32(6), Mac: []byte{0, 0, 0x5e, 0, 0x7f, port}, OperStatus: envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP.Enum()},
			}}}
		})
	}
	fails(ids["another engine"], envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE)
	fails(ids["approved"], envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE)
	fails(ids["found"], envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE)
	fails(ids["turns it down"], envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH)
	answers(ids["two of three"], 6, "A", "B")
	answers(old, 1, "OLD1")

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- role.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("stopping ingest: %v", err)
		}
	}()
	for start := time.Now(); f.text(`SELECT count(*)::text FROM gear_daily WHERE NOT closed AND (said<>'' OR system_at IS NOT NULL AND interfaces_at IS NOT NULL)`) != "6"; time.Sleep(20 * time.Millisecond) {
		if time.Since(start) > 25*time.Second {
			t.Fatalf("ingest has only kept %s", f.text(`SELECT coalesce(string_agg(infrastructure_device_id||' '||said||' '||coalesce(system_at::text,'')||' '||coalesce(interfaces_at::text,''),'; '),'nothing') FROM gear_daily WHERE NOT closed`))
		}
	}
	// The one called Spare is still off, and they've all waited for it long enough.
	f.exec(`UPDATE gear_daily SET asked_at=asked_at-interval '31 minutes',system_at=system_at-interval '31 minutes',interfaces_at=interfaces_at-interval '31 minutes'`)
	f.returns("found by a network", ids["found"], true)
	f.returns("all of it answers", old, false)
	// Another engine only gets the login if one of the device's own MAC addresses answers there, or once somebody has said that it's the device.
	for name, known := range map[string]bool{"another engine": true, "turns it down": true, "two of three": true, "approved": true} {
		f.returns(name, ids[name], false)
		if east.reads(ids[name]) == nil {
			t.Errorf("%s: its eye doesn't read it", name)
		}
		if f.engineKnown(ids[name]) != known {
			t.Errorf("%s: the engine that its login is for is known: %t", name, !known)
		}
	}
	f.looksWho()
	if d := east.reads(ids["another engine"]); len(d.GetEngineId()) == 0 || !d.GetTied() {
		t.Errorf("whoever has the address of the one with another engine gets its login: it's for %q", d.GetEngineId())
	}
	if d := east.reads(ids["approved"]); string(d.GetEngineId()) != string(engineOfOld(8)) {
		t.Errorf("another engine can get the login of the approved one: it's for %q", d.GetEngineId())
	}
	if got := f.text(`SELECT string_agg(name,', ' ORDER BY name) FROM infrastructure_devices WHERE out_of_service_at IS NOT NULL`); got != "Spare, found" && got != "found, Spare" {
		t.Errorf("still out are %s", got)
	}
	if n := f.returnedEvents(); n != 5 {
		t.Errorf("%d are said to be back, want 5", n)
	}
}

// Somebody has set up two switches by hand, and after a power cut each is where the other one was. Neither is taken for itself at its old address,
// and both are in service there again. Their eye doesn't send the login of either to the other one, unless it's too old to look who that is.
func TestIntegrationTwoThatHaveSwappedComeBack(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t), readsGear)
	var same string
	f, east, id, spare, witness, _ := retirementSetup(t, f, func(add func(string, string, *apiv1.SnmpAccess) string) {
		same = add("At its own address", "192.0.2.41", v3("reader"))
	})
	f.goOut(witness)
	answers := func(ip string, n int, when string) {
		t.Helper()
		f.exec(`INSERT INTO engine_answers(org_id,address_space_id,ip,eye_id,engine_id,boots,started_at,first_at,answered_at) VALUES('acme','lan',$1::text::inet,'east',$2,4,now()-interval '1 hour',now()`+when+`,now()`+when+`)
			ON CONFLICT (org_id,address_space_id,ip,eye_id) DO UPDATE SET answered_at=excluded.answered_at`, ip, engineOfOld(n))
	}
	answers("192.0.2.10", 2, "-interval '3 days'")
	answers("192.0.2.11", 1, "-interval '3 days'")
	answers("192.0.2.41", 4, "")
	f.returns("that was before it went out", id, true)
	answers("192.0.2.10", 2, "")
	answers("192.0.2.11", 1, "")
	f.returns("one", id, false)
	f.returns("the other", spare, false)
	f.returns("its own engine is up to the daily check", same, true)
	for _, id := range []string{id, spare} {
		if d := east.reads(id); d == nil || len(d.GetEngineId()) > 0 {
			t.Errorf("an older eye is told %v", d)
		}
	}
	f.looksWho()
	for n, id := range []string{id, spare} {
		if d := east.reads(id); d == nil || !d.GetTied() || string(d.GetEngineId()) != string(engineOfOld(n+1)) {
			t.Errorf("the login of switch %d is for the engine %q", n+1, d.GetEngineId())
		}
	}
}

// A switch is out of service, and the login of its network isn't on it yet. It turns that down. Somebody enters it an hour later, and it's read the
// next day, without a second message.
func TestIntegrationARefusalHoldsForADay(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.1"
	refusals := func(y *yard) (n int) {
		y.admin = y.as("acme-admin")
		for _, q := range y.questions() {
			if q == causeRefused {
				n++
			}
		}
		return n
	}
	again := func(y *yard, engine string, after time.Duration) {
		y.t.Helper()
		y.clock.advance(after)
		y.there(1, ip, true)
		y.answers(ip, engine)
		y.tend()
	}
	t.Run("its own engine", func(t *testing.T) {
		t.Parallel()
		y, id := retiredYard(t)
		again(y, engineNo(1), 0)
		y.tries("it's switched on", ip)
		y.ends(ip, "refused")
		again(y, engineNo(1), time.Minute)
		y.tries("it has turned the login down")
		if n := refusals(y); n != 1 {
			t.Errorf("people have been told %d times", n)
		}
		again(y, engineNo(1), 23*time.Hour)
		y.tries("the same day")
		again(y, engineNo(1), time.Hour)
		y.tries("the next day", ip)
		y.ends(ip, "refused")
		again(y, engineNo(1), time.Minute)
		if n := refusals(y); n != 1 {
			t.Errorf("after it has turned the login down again, people have been told %d times", n)
		}
		again(y, engineNo(1), 24*time.Hour)
		y.tries("the day after", ip)
		y.says(1, ip, ip)
		y.tend()
		requireBack(t, y.fixture, id, "ap-1", ip)
	})
	t.Run("another engine at its address", func(t *testing.T) {
		t.Parallel()
		y, id := retiredYard(t)
		again(y, engineNo(5), 0)
		y.tries("something is there", ip)
		y.ends(ip, "refused")
		again(y, engineNo(5), time.Minute)
		y.tries("it has turned the login down")
		// It's an access point like any other, so it's asked again after a day and then once a week. What was there before is asked each day.
		again(y, engineNo(5), 24*time.Hour)
		y.tries("the next day", ip)
		y.ends(ip, "refused")
		for range 6 {
			again(y, engineNo(5), 24*time.Hour)
			y.tries("within the week")
		}
		if got := y.one(`SELECT (out_of_service_at IS NOT NULL)::text FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id); got != "true" {
			t.Error("something else has brought it back")
		}
	})
}

// Behind a router, nobody sees a MAC address. The engine of a switch that's out of service speaks for it wherever it answers, unless that's known to
// be something else.
func TestIntegrationItsEngineAnswersElsewhere(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.7"
	y, id := retiredYard(t)
	y.there(8, "10.0.0.8", false)
	y.exec(`INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'dev-8', 'printer', 'printer', 0.9, 'r', '{}', 1, $1)`, y.clock.now())
	y.answers("10.0.0.8", engineNo(1))
	y.tend()
	y.tries("a printer has the same engine")
	y.answers(ip, engineNo(7))
	y.tend()
	y.tries("nobody knows this engine")
	y.clock.advance(time.Minute)
	y.answers(ip, engineNo(1))
	y.tend()
	y.tries("its engine", ip)
	y.says(1, ip, ip)
	y.tend()
	requireBack(t, y.fixture, id, "ap-1", ip)
}

// The login of a network is another one by the time that a switch is on again, and only that one is on it. The network finds it all the same.
func TestIntegrationItsNetworkTakesAnotherLogin(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.1"
	y, id := retiredYard(t)
	y.again()
	access := takesAnother()
	other := call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Later", Access: access}).GetLogin().GetLoginId()
	y.exec(`DELETE FROM management_network_logins`)
	y.exec(`INSERT INTO management_network_logins(org_id,management_network_id,login_id,place) VALUES('acme',$1,$2,0)`, y.id, other)
	y.there(1, ip, true)
	y.answers(ip, engineNo(1))
	y.tend()
	y.tries("it's switched on", ip)
	if got := y.tried()[ip].GetCredentials().GetUser().GetAuthPassphrase(); got != access.GetUser().GetAuthPassphrase() {
		t.Error("it's asked with the login that the network took before")
	}
	y.says(1, ip, ip)
	y.tend()
	requireBack(t, y.fixture, id, "ap-1", ip)
}

// Somebody enters the new login on a switch that's off, or changes it once more meanwhile. It's asked with the one that worked last and with the
// newest one, on alternate days, and either brings it back.
func TestIntegrationTheNewLoginBringsItBack(t *testing.T) {
	t.Parallel()
	for _, twice := range []bool{false, true} {
		t.Run(fmt.Sprintf("changed twice %t", twice), func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, withKey(t), keepsSecrets(t), readsGear)
			var id, login string
			f, east, _, _, witness, _ := retirementSetup(t, f, func(add func(string, string, *apiv1.SnmpAccess) string) {
				login = call(t, f.as("acme-admin").infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: longV3()}).GetLogin().GetLoginId()
				id = add("Cupboard", "192.0.2.40", takes(login))
			})
			f.goOut(witness)
			newest := takesAnother()
			call(t, f.as("acme-admin").infrastructure().UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: newest})
			if twice {
				newest = proto.CloneOf(newest)
				newest.GetUser().AuthPassphrase += " and again"
				call(t, f.as("acme-admin").infrastructure().UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: newest})
			}
			for day, want := range []string{longV3().GetUser().GetAuthPassphrase(), newest.GetUser().GetAuthPassphrase()} {
				f.returns("it's asked", id, true)
				try := f.text(`SELECT try_id FROM gear_daily WHERE infrastructure_device_id=$1 AND NOT closed`, id)
				if d := east.reads(try); d.GetCredentials().GetUser().GetAuthPassphrase() != want || len(d.GetEngineId()) == 0 {
					t.Fatalf("day %d: it's asked with another login than the one whose turn it is", day)
				}
				if day == 0 { // it only knows the newest one, and says nothing to this
					f.exec(`UPDATE gear_daily SET asked_at=asked_at-interval '45 minutes'`)
					f.returns("nobody has answered", id, true)
					f.exec(`UPDATE gear_daily SET asked_at=asked_at-interval '25 hours'`)
				}
			}
			f.exec(`UPDATE gear_daily g SET system_at=now(),interfaces_at=now(),serial_numbers=h.serial_numbers,port_macs=h.port_macs FROM infrastructure_hardware h WHERE h.infrastructure_device_id=g.infrastructure_device_id AND g.last_version IS NULL`)
			f.returns("it has answered to the newest one", id, false)
			d := east.reads(id)
			if d.GetLoginChange().GetNewCredentials().GetUser().GetAuthPassphrase() != newest.GetUser().GetAuthPassphrase() {
				t.Error("the newest login isn't tried on it any more")
			}
			if n := f.returnedEvents(); n != 3 { // the two others have answered as well
				t.Errorf("%d are said to be back", n)
			}
		})
	}
}

// Somebody leaves a network alone. What it has found stays out of service then, whatever becomes of its way back. What an administrator has set up
// there is theirs again, and goes by the rules for that.
func TestIntegrationWhatANetworkLeftAloneHasFoundStaysOut(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t), readsGear)
	var found, setUp, login string
	f, _, _, _, witness, _ := retirementSetup(t, f, func(add func(string, string, *apiv1.SnmpAccess) string) {
		login = call(t, f.as("acme-admin").infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: longV3()}).GetLogin().GetLoginId()
		found, setUp = add("Found", "192.0.2.40", takes(login)), add("Set up", "192.0.2.41", takes(login))
	})
	f.cupboards(login, true, false)
	f.exec(`UPDATE infrastructure_devices SET by_network=true,was_by_hand=infrastructure_device_id=$2 WHERE infrastructure_device_id IN ($1,$2)`, found, setUp)
	f.goOut(witness)
	call(t, f.as("acme-admin").infrastructure().LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: "cupboards", Alone: true})
	f.exec(`UPDATE eye_keys SET revoked_at=now()`)
	f.returns("its network is left alone", found, true)
	f.later(25)
	f.returns("for a day", found, true)
	f.returns("somebody has set it up, and its eye is shut out", setUp, false)
}

// Somebody has set up a switch by hand, and it's on again. Its engine says who it is, and it doesn't answer to the login. In service, the page says so.
func TestIntegrationGearSetUpIsSilentToTheLogin(t *testing.T) {
	f, _, id, _, witness, _ := retirementFixture(t)
	f.goOut(witness)
	f.returns("the check starts", id, true)
	f.exec(`UPDATE gear_daily SET asked_at=asked_at-interval '45 minutes'`)
	f.returns("nobody has answered", id, true)
	f.exec(`INSERT INTO engine_answers(org_id,address_space_id,ip,eye_id,engine_id,boots,started_at,first_at,answered_at) VALUES('acme','lan','192.0.2.10','east',$1,4,now()-interval '1 hour',now(),now())`, engineOfOld(1))
	f.returns("its engine still answers", id, false)
}

// The same for what a network has found: that stays out until it has answered to the login. It's tried again each time it says who it is, and people hear
// once that it's there.
func TestIntegrationItsEngineIsSilentToTheLogin(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.1"
	told := func(y *yard) (n int) {
		y.admin = y.as("acme-admin")
		for _, q := range y.questions() {
			if q == causeRefused {
				n++
			}
		}
		return n
	}
	try := func(y *yard, engine string, want ...string) {
		y.t.Helper()
		y.clock.advance(2 * time.Hour)
		y.there(1, ip, true)
		y.answers(ip, engine)
		y.tend()
		y.tries("it says who it is", want...)
		y.ends(ip, "silent")
		y.clock.advance(time.Minute)
		y.tend()
	}
	t.Run("its own engine", func(t *testing.T) {
		t.Parallel()
		y, id := retiredYard(t)
		for i, want := range []int{0, 0, 1, 1, 1} {
			try(y, engineNo(1), ip)
			if n := told(y); n != want {
				t.Errorf("after %d tries, people have been told %d times, want %d", i+1, n, want)
			}
		}
		if g := y.gear(ip); g.GetState() != apiv1.GearState_GEAR_STATE_UNREACHABLE || !strings.Contains(g.GetWhy(), "not once it gets the login") {
			t.Errorf("the list says %v, because %q", g.GetState(), g.GetWhy())
		}
		y.clock.advance(2 * time.Hour)
		y.there(1, ip, true)
		y.answers(ip, engineNo(1))
		y.tend()
		y.says(1, ip, ip)
		y.tend()
		requireBack(t, y.fixture, id, "ap-1", ip)
	})
	t.Run("another engine at its address", func(t *testing.T) {
		t.Parallel()
		y, _ := retiredYard(t)
		for range 3 {
			try(y, engineNo(5), ip)
		}
		// Like any other access point, it's asked once more after a day, and then once a week.
		for _, want := range [][]string{{ip}, nil} {
			y.clock.advance(24 * time.Hour)
			try(y, engineNo(5), want...)
		}
		if n := told(y); n != 1 {
			t.Errorf("people have been told %d times", n)
		}
	})
}

// A printer has the address of a switch that's out of service, and answers the question who it is. Nobody sends it the login of the network because of the
// switch that was there.
func TestIntegrationAPrinterAtTheOldAddress(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.1"
	y, id := retiredYard(t)
	y.there(8, ip, false)
	y.exec(`INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'dev-8', 'printer', 'printer', 0.9, 'r', '{}', 1, $1)`, y.clock.now())
	for range 3 {
		y.answers(ip, engineNo(8))
		y.tend()
		y.tries("a printer is there")
		y.clock.advance(24 * time.Hour)
	}
	// The switch is there again.
	y.there(1, ip, true)
	y.answers(ip, engineNo(1))
	y.tend()
	y.tries("the switch is there", ip)
	y.says(1, ip, ip)
	y.tend()
	requireBack(t, y.fixture, id, "ap-1", ip)
}

// Something is being tried at the address of a switch that's out of service. Until it's clear who that is, the switch doesn't come back there.
func TestIntegrationNobodyComesBackDuringATry(t *testing.T) {
	f, _, id, _, witness, _ := retirementFixture(t)
	f.goOut(witness)
	for _, sql := range onTheFloor[:3] {
		f.exec(sql)
	}
	f.exec(`INSERT INTO engine_answers(org_id,address_space_id,ip,eye_id,engine_id,boots,started_at,first_at,answered_at) VALUES('acme','lan','192.0.2.10','east','another',4,now()-interval '1 hour',now(),now())`)
	f.exec(`INSERT INTO gear_tries(org_id,try_id,management_network_id,address_space_id,ip,eye_id,login_id,login_entered_at,engine_id,pressed,state,made_at)
		SELECT 'acme','a-try','floor','lan','192.0.2.10','east',login_id,entered_at,'another',false,'trying',now() FROM snmp_logins WHERE name='Floor'`)
	f.returns("another engine is being tried", id, true)
	f.exec(`UPDATE gear_tries SET state='silent',ended_at=now()`)
	f.returns("that has ended", id, false)
}

// A network that made itself keeps the login of a switch that Panoptes took out of service. Otherwise, it would look for it with another one.
func TestIntegrationANetworkKeepsTheLoginOfWhatWentOut(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t), readsGear)
	var id, login, other, reader string
	f, _, _, _, witness, _ := retirementSetup(t, f, func(add func(string, string, *apiv1.SnmpAccess) string) {
		s := f.as("acme-admin").infrastructure()
		login = call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: longV3()}).GetLogin().GetLoginId()
		other = call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Other", Access: takesAnother()}).GetLogin().GetLoginId()
		id, reader = add("Cupboard", "192.0.2.40", takes(login)), add("Reader", "192.0.2.41", takes(other))
	})
	f.cupboards(login, true, false)
	f.exec(`INSERT INTO management_network_logins(org_id,management_network_id,login_id,place) VALUES('acme','cupboards',$1,1)`, other)
	f.exec(`UPDATE management_networks SET by_itself=true,goes_on=true`)
	f.exec(`UPDATE infrastructure_devices SET by_network=true WHERE infrastructure_device_id=$1`, id)
	f.goOut(witness)
	// The other one is on, and read well.
	f.exec(`UPDATE infrastructure_devices SET out_of_service_at=NULL,poller_eye_id='east' WHERE infrastructure_device_id=$1`, reader)
	f.exec(`INSERT INTO collection_coverage(org_id,eye_id,method,target_kind,target,since,last_started_at,last_completed_at,last_ok,last_error) VALUES('acme','east','snmp_system','device',$1,now()-interval '1 day',now(),now(),true,'')`, reader)
	if err := f.srv.TendGear(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.text(`SELECT count(*)::text FROM management_network_logins WHERE management_network_id='cupboards' AND login_id=ANY($1)`, []string{login, other}); got != "2" {
		t.Errorf("the network has %s of the two logins", got)
	}
}
