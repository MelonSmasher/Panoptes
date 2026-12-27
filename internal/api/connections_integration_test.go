//go:build integration

package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
)

func (b *browser) connections() apiv1connect.ConnectionServiceClient {
	return apiv1connect.NewConnectionServiceClient(b, b.f.web.URL)
}

// saidTimes puts times into words: the days before today with the hours, where, and who.
func saidTimes(list []*apiv1.Connection) (out []string) {
	hour := func(t *timestamppb.Timestamp) string {
		if t == nil {
			return "now"
		}
		return fmt.Sprintf("%d/%s", int(noon.Truncate(24*time.Hour).Sub(t.AsTime().Truncate(24*time.Hour)).Hours()/24), t.AsTime().Format("15:04"))
	}
	for _, c := range list {
		s := fmt.Sprintf("%s-%s", hour(c.GetFrom()), hour(c.GetTo()))
		if c.GetPluggedInUntil() != nil {
			s += "/" + hour(c.GetPluggedInUntil())
		}
		if c.GetOrEarlier() {
			s = "<" + s
		}
		for _, p := range c.GetPlaces() {
			switch {
			case p.GetAccessPoint() != nil:
				s += fmt.Sprintf(" at %s on %q", p.GetAccessPoint().GetName(), p.GetWifiName())
			case p.GetPort() != nil:
				s += " on " + p.GetPort().GetDevice().GetName() + " " + p.GetPort().GetPort()
			default:
				s += " in " + p.GetSite().GetName()
			}
		}
		for _, p := range c.GetPeople() {
			s += " by " + strings.TrimSpace(p.GetFullName()+" "+p.GetAccount())
		}
		out = append(out, s)
	}
	return out
}

// Where a device was in each of its times, and who had signed in, for a device and for a person.
func TestIntegrationHowLongSomebodyWasConnected(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.office()
	f.viewer()
	at := func(days int, hour float64) time.Time {
		return noon.Truncate(24*time.Hour).AddDate(0, 0, -days).Add(time.Duration(hour * float64(time.Hour)))
	}
	const phone, desk = "02:00:5e:00:00:03", "02:00:5e:00:00:05"
	f.exec(`UPDATE infrastructure_neighbors SET first_seen = $1`, at(30, 0))
	f.exec(`INSERT INTO wifi_learned (org_id, site_id, vlan, name) VALUES ('acme', 'hq', 30, 'Staff')`)
	for mac, id := range map[string]string{desk: "desk"} {
		f.device("acme", id, "active")
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, mac, id)
	}
	stay := func(mac, port string, from, until time.Time, exact bool) {
		f.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason, exact) VALUES ('acme', $1::text::macaddr, 30, 'core', 'core-dev', $2, $3, $4, $4, 'moved', $5)`, mac, port, from, until, exact)
	}
	times := func(mac string, from, until time.Time) {
		f.exec(`INSERT INTO connections (org_id, mac, from_at, heard_until, until_at, or_earlier, or_later) VALUES ('acme', $1::text::macaddr, $2, $3, $3, false, false)`, mac, from, until)
	}
	// The desk's computer was on a port of its own for weeks, and only now and then on. It's on right now, and its switch was last read two minutes ago.
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current, exact) VALUES ('acme', $1::text::macaddr, 30, 'core', 'core-dev', '0/5', $2, $3, true, true)`, desk, at(20, 0), noon.Add(-2*time.Minute))
	for _, m := range []int{2, 7, 12} {
		f.exec(`INSERT INTO forwarding_polls (org_id, infrastructure_device_id, polled_at, received_at) VALUES ('acme', 'core', $1, $1)`, noon.Add(-time.Duration(m)*time.Minute))
	}
	f.exec(`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) VALUES ('acme', 'core', $1::text::macaddr, 30, '0/5', $2)`, desk, noon.Add(-12*time.Minute))
	times(desk, at(5, 8), at(5, 9))
	times(desk, at(5, 9.8), at(5, 9.9))
	times(desk, at(4, 10), at(4, 11))
	times(desk, at(4, 17), at(4, 18))
	f.exec(`UPDATE connections SET until_at = $1 WHERE from_at = $2`, at(3, 7), at(4, 17)) // its dock kept the link all night
	// The phone went from one access point to a place that nobody knows more about.
	f.exec(`DELETE FROM locations WHERE mac = $1::text::macaddr`, phone)
	stay(phone, "0/2", at(4, 8), at(4, 9), false)
	stay(phone, "0/8", at(4, 9.1), at(4, 10), false)
	times(phone, at(4, 8), at(4, 10))

	f.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'signs', 'Signs', 'signs')`)
	sign := func(mac, name string, first, last time.Time) {
		f.exec(`INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
			VALUES ('acme', 'signs', $1::text::macaddr, 'person', $2, '', ($3::timestamptz AT TIME ZONE 'UTC')::date, $3, $4, 2, 1, 1, $5, '', '', 'Ethernet', '', '')`, mac, "S-"+name, first, last, `EXAMPLE\`+name)
		f.exec(`INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies) VALUES ('acme', 'signs', $1::text::macaddr, 'person', $2, $3, $4, $5, true, '{}') ON CONFLICT DO NOTHING`, mac, "S-"+name, `EXAMPLE\`+name, first, last)
	}
	sign(desk, "alma", at(5, 8), at(5, 12.5))
	sign(desk, "sam", at(5, 10), at(5, 16))
	sign(desk, "sam", at(4, 8), at(4, 16))
	f.mainlyUses("desk", "S-sam", `EXAMPLE\sam`)

	compare := func(what string, got []*apiv1.Connection, want ...string) {
		t.Helper()
		if said := saidTimes(got); !slices.Equal(said, want) {
			t.Errorf("%s:\n got %s\nwant %s", what, strings.Join(said, "\n     "), strings.Join(want, "\n     "))
		}
	}
	// A computer that was plugged in for two weeks, until its switch was put out of service. While it was there, nobody wrote down when it was last seen.
	const gone, behind = "02:00:5e:00:00:07", "02:00:5e:00:00:08"
	for mac, id := range map[string]string{gone: "gone", behind: "behind"} {
		f.device("acme", id, "active")
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, mac, id)
	}
	past := func(mac, port, why string, since, last, ended time.Time) {
		f.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason, exact) VALUES ('acme', $1::text::macaddr, 30, 'core', 'core-dev', $2, $3, $4, $5, $6, true)`, mac, port, since, last, ended, why)
	}
	past(gone, "0/6", "removed", at(20, 0), at(20, 0), at(6, 0))
	times(gone, at(10, 8), at(10, 9))
	// And one behind a port that turned out to lead to another switch on the second day, where it was all along.
	past(behind, "0/7", "rewired", at(12, 0), at(9, 10), at(9, 10))
	past(behind, "0/9", "moved", at(9, 10), at(8, 0), at(8, 0))
	times(behind, at(11, 8), at(11, 9))
	times(behind, at(9, 8), at(9, 12))

	admin := f.as("acme-admin").connections()
	compare("on a switch that's out of service", call(t, admin.ListDeviceConnections, &apiv1.ListDeviceConnectionsRequest{DeviceId: "gone"}).GetConnections(), "10/08:00-10/09:00 on Core 0/6")
	compare("behind a port that leads on", call(t, admin.ListDeviceConnections, &apiv1.ListDeviceConnectionsRequest{DeviceId: "behind"}).GetConnections(), "9/08:00-9/12:00 on Core 0/9", "11/08:00-11/09:00 in acme HQ")
	resp := call(t, admin.ListDeviceConnections, &apiv1.ListDeviceConnectionsRequest{DeviceId: "desk"})
	// At 9:48 on the first day, two people were on it that day, and neither signed in then. At 17:00 on the next, sam had signed in for the last time an
	// hour before.
	compare("the desk's computer", resp.GetConnections(), "<0/11:48-now on Core 0/5", "4/17:00-4/18:00/3/07:00 on Core 0/5", `4/10:00-4/11:00 on Core 0/5 by EXAMPLE\sam`, "5/09:48-5/09:54 on Core 0/5", `5/08:00-5/09:00 on Core 0/5 by EXAMPLE\alma`)
	if resp.GetWithin().AsDuration() != 5*time.Minute || resp.GetMore() {
		t.Errorf("within %v, more: %v", resp.GetWithin().AsDuration(), resp.GetMore())
	}
	compare("the phone", call(t, admin.ListDeviceConnections, &apiv1.ListDeviceConnectionsRequest{DeviceId: "phone"}).GetConnections(), `4/08:00-4/10:00 in acme HQ at Attic on "Staff"`)
	if few := call(t, admin.ListDeviceConnections, &apiv1.ListDeviceConnectionsRequest{DeviceId: "desk", Limit: 2}); !few.GetMore() || len(few.GetConnections()) != 2 {
		t.Errorf("two of five: %v", few)
	}
	for _, c := range call(t, f.as("acme-viewer").connections().ListDeviceConnections, &apiv1.ListDeviceConnectionsRequest{DeviceId: "desk"}).GetConnections() {
		if len(c.GetPeople()) > 0 {
			t.Errorf("somebody who isn't an administrator reads who it was: %v", c)
		}
	}
	refused(t, "another organization's", f.as("other-member").connections().ListDeviceConnections, &apiv1.ListDeviceConnectionsRequest{DeviceId: "desk"}, connect.CodeNotFound, "no device")

	// It's sam's, so what nobody signed in for counts for sam as well, but not what alma did. On a device that is not hers, only that counts for alma.
	person := func(name string) []*apiv1.Connection {
		return call(t, admin.ListPersonConnections, &apiv1.ListPersonConnectionsRequest{AccountId: "S-" + name, Name: `EXAMPLE\` + name}).GetConnections()
	}
	compare("sam", person("sam"), "<0/11:48-now on Core 0/5", "4/17:00-4/18:00/3/07:00 on Core 0/5", `4/10:00-4/11:00 on Core 0/5 by EXAMPLE\sam`, "5/09:48-5/09:54 on Core 0/5")
	compare("alma", person("alma"), `5/08:00-5/09:00 on Core 0/5 by EXAMPLE\alma`)
	// Somebody who has signed in on many devices, once on each, and long ago. Others are on them all the time.
	for n := range 60 {
		id, mac := fmt.Sprintf("room-%d", n), fmt.Sprintf("02:00:5e:00:01:%02x", n)
		f.device("acme", id, "active")
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, mac, id)
		f.exec(`INSERT INTO connections (org_id, mac, from_at, heard_until, until_at, or_earlier, or_later) SELECT 'acme', $1::text::macaddr, at, at + interval '20 minutes', at + interval '20 minutes', false, false
			FROM generate_series($2::timestamptz, $3::timestamptz, '1 hour') at`, mac, at(100, 0), at(2, 0))
		sign(mac, "help", at(90-n, 9.1), at(90-n, 9.1))
	}
	help := call(t, admin.ListPersonConnections, &apiv1.ListPersonConnectionsRequest{AccountId: "S-help", Name: `EXAMPLE\help`, Limit: 200}).GetConnections()
	if said := saidTimes(help); len(said) != 60 || said[0] != `31/09:00-31/09:20 by EXAMPLE\help` || said[59] != `90/09:00-90/09:20 by EXAMPLE\help` {
		t.Errorf("the help desk has %d times: %s", len(said), strings.Join(said, "\n     "))
	}
	if d := person("alma")[0].GetDevice(); d.GetId() != "desk" {
		t.Errorf("alma was on %v", d)
	}
	// Somebody signs in on it now, before its switch is read again.
	sign(desk, "kim", noon.Add(-time.Minute), noon.Add(-time.Minute))
	compare("kim", person("kim"), `<0/11:48-now on Core 0/5 by EXAMPLE\kim`)
}
