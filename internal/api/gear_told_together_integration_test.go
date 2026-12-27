//go:build integration

package api

import (
	"slices"
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// People are told what's back once nothing else has come back at that site for ten minutes, or after an hour.
func TestIntegrationToldTogetherWhatIsBack(t *testing.T) {
	f, _, one, two, three, _ := retirementFixture(t)
	f.exec(`INSERT INTO sites(org_id,site_id,name,address_space_id) SELECT org_id,'elsewhere','Elsewhere',address_space_id FROM sites WHERE org_id='acme' AND site_id='hq'`)
	back := func(id, ago string) {
		t.Helper()
		f.exec(`INSERT INTO gear_back(org_id,infrastructure_device_id,address,why,back_at) SELECT org_id,infrastructure_device_id,address,'',$2::timestamptz-$3::text::interval FROM infrastructure_devices WHERE infrastructure_device_id=$1
			ON CONFLICT (org_id,infrastructure_device_id) DO UPDATE SET back_at=EXCLUDED.back_at`, id, f.clock.now(), ago)
	}
	told := func(what string, want ...string) {
		t.Helper()
		if err := f.srv.tellReturns(t.Context()); err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, e := range call(t, f.as("acme-admin").events().ListEvents, &apiv1.ListEventsRequest{Types: []string{"gear.question"}}).GetEvents() {
			q := e.GetGearQuestion()
			said := q.GetNetwork() + ":"
			for _, g := range q.GetGear() {
				said += " " + g.GetName()
			}
			got = append(got, said)
		}
		slices.Sort(got)
		if want = append([]string{}, want...); !slices.Equal(got, want) {
			t.Fatalf("%s: people were told %q, want %q", what, got, want)
		}
	}
	site := f.text(`SELECT s.name FROM sites s JOIN infrastructure_devices d USING (org_id,site_id) WHERE d.infrastructure_device_id=$1`, one)

	back(one, "9 minutes")
	told("not ten minutes yet")
	back(one, "50 minutes")
	back(two, "5 minutes")
	told("another one has just come back")
	// Somebody was heard where a third one was that's still to be asked.
	back(two, "20 minutes")
	f.exec(`UPDATE infrastructure_devices SET out_of_service_at=now()-interval '2 days',retired_after=14 WHERE infrastructure_device_id=$1`, three)
	f.exec(`INSERT INTO gear_daily(org_id,infrastructure_device_id,eye_id,try_id,asked_at,closed) VALUES('acme',$1,'east','a-try',now()-interval '40 minutes',true) ON CONFLICT(org_id,infrastructure_device_id) DO UPDATE SET asked_at=EXCLUDED.asked_at,closed=true,last_version=NULL`, three)
	f.exec(`INSERT INTO address_probes(org_id,address_space_id,ip,tcp_port,answered_at) VALUES('acme','lan','192.0.2.12',0,now()-interval '5 minutes')`)
	told("one more is about to be asked")
	back(one, "61 minutes")
	told("it's been an hour", site+": Old switch Spare")
	told("once is enough", site+": Old switch Spare")

	// It has been asked meanwhile, and wasn't the one. Another site has a message of its own.
	f.exec(`UPDATE gear_daily SET asked_at=now(),heard_wait='1 hour' WHERE infrastructure_device_id=$1`, three)
	f.exec(`UPDATE infrastructure_devices SET site_id='elsewhere' WHERE infrastructure_device_id=$1`, two)
	back(one, "11 minutes")
	back(two, "11 minutes")
	told("ten minutes", "Elsewhere: Spare", site+": Old switch", site+": Old switch Spare")

	// It was written down while the server's clock was ahead.
	back(one, "-3 days")
	told("from the future", "Elsewhere: Spare", site+": Old switch", site+": Old switch", site+": Old switch Spare")
}
