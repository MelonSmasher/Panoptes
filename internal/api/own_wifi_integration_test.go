//go:build integration

package api

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// The Wi-Fi that a device has signed in to itself, with who asked for it.
func TestIntegrationOwnWifi(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.switches()
	b := f.as("acme-member")
	own := func(what string, want *apiv1.Device_OwnWifi) {
		t.Helper()
		d, err := b.device("pc")
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, d.GetOwnWifi(), protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", what, diff)
		}
	}
	own("without a sign-in", nil)
	for _, org := range []string{"acme", "other"} {
		f.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ($1, 'nps', 'NPS', $1)`, org)
		f.exec(`INSERT INTO signin_wifi (org_id, mac, server_id, name, since, last_at, number, ticks, nas, nas_address) VALUES ($1, '00:00:5e:00:53:01', 'nps', $1 || ' Staff', $2, $3, 1, 1, 'ap-lobby', '192.0.2.77')`,
			org, noon.Add(-3*time.Hour), noon.Add(-time.Hour))
	}
	want := &apiv1.Device_OwnWifi{Name: "acme Staff", Vlan: proto.Uint32(30), VlanName: "acme", Since: at(3 * time.Hour), LastAt: at(time.Hour), Still: true, Mac: "00:00:5e:00:53:01", AskedByName: "ap-lobby", AskedByAddress: "192.0.2.77"}
	own("nobody has that address", want)

	// The core has it as one of its own, and turns out to be an access point.
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', 'core', 'lan', '192.0.2.77', 1)`)
	want.AskedBy = &apiv1.Named{Id: "core-dev", Name: "acme core"}
	own("a switch has it", want)
	f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'core-dev', 'WAP', 0.9, 'x', '[]', 1, $1)`, noon)
	want.AskedByAccessPoint = true
	own("it's an access point", want)

	// Another device has the same address elsewhere, so nobody can tell.
	f.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'elsewhere', 'Elsewhere')`)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', 'edge', 'elsewhere', '192.0.2.77', 1)`)
	want.AskedBy, want.AskedByAccessPoint = nil, false
	own("two have it", want)

	f.exec(`INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
		VALUES ('acme', 'nps', '00:00:5e:00:53:01', 'person', 'S-1-5-21-1', '', $1::timestamptz::date, $1, $1, 1, 2, 2, 'EXAMPLE\sam', '', '', 'Ethernet', '', '')`, noon)
	want.Still, want.Vlan, want.VlanName = false, nil, ""
	own("it has signed in over a cable since", want)

	// It goes with the server, and the search hears of it.
	version := func() (n int) {
		t.Helper()
		if err := f.pool.QueryRow(t.Context(), `SELECT version FROM devices WHERE org_id = 'acme' AND device_id = 'pc'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := version()
	call(t, f.as("acme-admin").networkSignIns().DeleteSignInServer, &apiv1.DeleteSignInServerRequest{ServerId: "nps"})
	own("without the server", nil)
	if after := version(); after != before+1 {
		t.Errorf("the device went from version %d to %d", before, after)
	}
}
