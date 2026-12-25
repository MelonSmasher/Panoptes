//go:build integration

package api

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Two eyes contradict each other about who has an address. Both devices' pages say so, each from its side,
// for as long as the one that has it does.
func TestIntegrationAddressesInDoubt(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	dispute := func(org, ip, holder, other, eye, otherEye string, ago time.Duration) {
		f.exec(`INSERT INTO address_disputes (org_id, address_space_id, ip, device_id, other_device_id, eye_id, other_eye_id, started_at) VALUES ($1, 'lan', $2, nullif($3, ''), nullif($4, ''), $5, $6, $7)`,
			org, ip, holder, other, eye, otherEye, noon.Add(-ago))
	}
	for _, org := range []string{"other", "acme"} {
		f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ($1, 'west', 'hq', $2, 'lan')`, org, org+" West")
		for _, id := range []string{"printer", "camera", "calm"} {
			f.device(org, id, "active")
			f.exec(`INSERT INTO device_names (org_id, device_id, source, name, reporter, first_seen, last_seen) VALUES ($1, $2, 'user', $3, '', $4, $4)`, org, id, org+" "+id, noon)
		}
		// The one that was seen there first has become part of the printer since, and so has another one.
		f.merged(org, "ghost", "printer")
		f.merged(org, "ghost2", "printer")
		for _, ip := range []string{"192.0.2.9", "192.0.2.10", "192.0.2.11", "192.0.2.14"} {
			f.bind(org, "printer", "lan", ip, noon.Add(-time.Hour), "", time.Time{})
		}
		f.bind(org, "calm", "lan", "192.0.2.12", noon.Add(-time.Hour), "", time.Time{})
		dispute(org, "192.0.2.9", "ghost", "camera", "east", "west", time.Hour)
		dispute(org, "192.0.2.10", "printer", "", "west", "east", 2*time.Hour)
		dispute(org, "192.0.2.11", "printer", "camera", "east", "east", 3*time.Hour) // two switches that one eye reads
		dispute(org, "192.0.2.12", "printer", "camera", "east", "west", time.Minute) // somebody else has it by now
		dispute(org, "192.0.2.13", "", "camera", "west", "east", 4*time.Hour)        // a virtual gateway has it
		dispute(org, "192.0.2.14", "printer", "ghost2", "east", "west", 0)           // they turned out to be one
	}
	lan, east, west := &apiv1.Named{Id: "lan", Name: "acme LAN"}, &apiv1.Named{Id: "east", Name: "acme East"}, &apiv1.Named{Id: "west", Name: "acme West"}
	printer, camera := &apiv1.Named{Id: "printer", Name: "acme printer"}, &apiv1.Named{Id: "camera", Name: "acme camera"}
	b := f.as("acme-member")
	for id, want := range map[string][]*apiv1.Device_Dispute{
		"printer": {
			{Ip: "192.0.2.9", AddressSpace: lan, HasIt: true, Other: camera, Eye: east, OtherEye: west, Since: at(time.Hour)},
			{Ip: "192.0.2.10", AddressSpace: lan, HasIt: true, Eye: west, OtherEye: east, Since: at(2 * time.Hour)},
			{Ip: "192.0.2.11", AddressSpace: lan, HasIt: true, Other: camera, Eye: east, OtherEye: east, Since: at(3 * time.Hour)},
		},
		"camera": {
			{Ip: "192.0.2.9", AddressSpace: lan, Other: printer, Eye: west, OtherEye: east, Since: at(time.Hour)},
			{Ip: "192.0.2.11", AddressSpace: lan, Other: printer, Eye: east, OtherEye: east, Since: at(3 * time.Hour)},
			{Ip: "192.0.2.13", AddressSpace: lan, GatewayHasIt: true, Eye: east, OtherEye: west, Since: at(4 * time.Hour)},
		},
		"calm": nil,
	} {
		d, err := b.device(id)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, d.GetDisputes(), protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", id, diff)
		}
	}
	for n := range maxDisputes {
		ip := fmt.Sprintf("192.0.2.%d", 100+n)
		f.bind("acme", "printer", "lan", ip, noon.Add(-time.Hour), "", time.Time{})
		dispute("acme", ip, "printer", "camera", "east", "west", 0)
	}
	if d, err := b.device("camera"); err != nil || len(d.GetDisputes()) != maxDisputes {
		t.Errorf("there are %d, %v", len(d.GetDisputes()), err)
	}
}

// A device that's only gone because the last eye to look for it was taken away. When it comes back, that doesn't
// matter any more.
func TestIntegrationNobodyLooksForIt(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "stale")
	b := f.as("acme-member")
	for _, tt := range []struct {
		sql  string
		want []*apiv1.Named
	}{
		{`UPDATE devices SET status = 'stale'`, nil},
		{`UPDATE devices SET unwatched_by = '{east,gone}'`, []*apiv1.Named{{Id: "east", Name: "acme East"}, {Id: "gone", Name: "gone"}}},
		{`UPDATE devices SET status = 'active'`, nil},
	} {
		f.exec(tt.sql)
		d, err := b.device("dev")
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(tt.want, d.GetUnwatchedBy(), protocmp.Transform()); diff != "" {
			t.Errorf("after %s (-want +got):\n%s", tt.sql, diff)
		}
	}
}
