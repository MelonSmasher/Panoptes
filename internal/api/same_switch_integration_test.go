//go:build integration

package api

import (
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Somebody takes a switch out of service and adds it again. Both have a history by the time that they say it's one, and
// from then on it's one history, under the record that's in use. Taking it back leaves everything as it was.
func TestIntegrationTheSameSwitchAgain(t *testing.T) {
	t.Parallel()
	for name, newerInUse := range map[string]bool{"the new one is in use": true, "the old one is back in use": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, withKey(t), keepsSecrets(t))
			f.networks()
			east := f.enrolled("acme", "east")
			b := f.as("acme-admin")
			s := b.infrastructure()
			add := func(name string) string {
				return call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", name, "10.0.0.1"), Access: v3(name)}).GetDevice().GetInfrastructureDeviceId()
			}
			take := func(id string) {
				call(t, s.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: id})
			}
			// was adds what it was read as: a device, a host on a port in the past, and a change of that port.
			was := func(id, device, mac string, from time.Time) {
				f.device("acme", device, "active")
				f.exec(`UPDATE devices SET kind = 'infrastructure', first_seen = $2, last_seen = $3, status_at = $3 WHERE device_id = $1`, device, from, from.Add(time.Hour))
				f.exec(`UPDATE infrastructure_devices SET device_id = $2 WHERE infrastructure_device_id = $1`, id, device)
				f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, description, alias, if_type, physical, admin_status, oper_status, speed_bps, mtu, tagged_vlans, untagged_vlans, role, role_reason)
					VALUES ('acme', $1, '1/0/1', 1, '', '', 6, true, 'up', 'up', 0, 0, '{}', '{}', 'edge', '')`, id)
				f.exec(`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason) VALUES ('acme', $1, 0, $2, $3, '1/0/1', $4, $5, $5, 'moved')`,
					mac, id, device, from, from.Add(time.Hour))
				f.exec(`INSERT INTO port_changes (org_id, infrastructure_device_id, port, month, at, unsure, what) VALUES ('acme', $1, '1/0/1', date_trunc('month', $2::timestamptz AT TIME ZONE 'UTC')::date, '{60}', '{0}', '{1}')`, id, from)
			}
			first := add("Core")
			was(first, "core", "00:00:5e:00:53:71", noon.Add(-90*24*time.Hour))
			f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id, vendor) VALUES ('acme', '00:00:5e:00:53:01', '', 'core', 'ICANN, IANA Department')`)
			f.exec(`INSERT INTO port_overrides (org_id, infrastructure_device_id, port, treat_as) VALUES ('acme', $1, '1/0/1', 'edge'), ('acme', $1, '1/0/2', 'uplink')`, first)
			f.exec(`UPDATE devices SET notes = 'in the basement' WHERE device_id = 'core'`)
			take(first)
			second := add("Core again")
			was(second, "again", "00:00:5e:00:53:72", noon.Add(-10*24*time.Hour))
			f.exec(`INSERT INTO port_overrides (org_id, infrastructure_device_id, port, treat_as) VALUES ('acme', $1, '1/0/1', 'uplink')`, second)

			merge := &apiv1.MergeDevicesRequest{DeviceId: "again", OtherDeviceId: "core"}
			kept, part, called := second, first, "Core again"
			if !newerInUse {
				take(second)
				call(t, s.BringInfrastructureDeviceBack, &apiv1.BringInfrastructureDeviceBackRequest{InfrastructureDeviceId: first})
				kept, part, called = first, second, "Core"
			}

			// The review of the switches does this: nobody asks it any more.
			f.exec(`UPDATE devices SET status = 'stale' WHERE device_id = (SELECT device_id FROM infrastructure_devices WHERE out_of_service_at IS NOT NULL)`)

			state := func() string {
				var all []string
				for _, sql := range []string{
					`SELECT to_jsonb(x)::text FROM infrastructure_devices x ORDER BY infrastructure_device_id`, `SELECT to_jsonb(x)::text FROM port_overrides x ORDER BY infrastructure_device_id, port`,
					`SELECT (to_jsonb(x) - 'version' - 'indexed_last_seen')::text FROM devices x ORDER BY device_id`, `SELECT to_jsonb(x)::text FROM device_macs x ORDER BY mac`,
					`SELECT to_jsonb(x)::text FROM infrastructure_snmp x ORDER BY infrastructure_device_id`, `SELECT to_jsonb(x)::text FROM location_history x ORDER BY mac`,
				} {
					rows, err := f.pool.Query(t.Context(), sql)
					if err != nil {
						t.Fatal(err)
					}
					for rows.Next() {
						var line string
						if err := rows.Scan(&line); err != nil {
							t.Fatal(err)
						}
						all = append(all, line)
					}
					if rows.Err() != nil {
						t.Fatal(rows.Err())
					}
				}
				return strings.Join(all, "\n")
			}
			changes := func(device string) int {
				return len(call(t, b.ports().ListPortChanges, &apiv1.ListPortChangesRequest{DeviceId: device, Port: "1/0/1"}).GetChanges())
			}
			before := state()
			login := east.config().GetInfrastructureDevices()[0].GetCredentials().GetUser().GetName()
			call(t, b.same().PreviewMerge, &apiv1.PreviewMergeRequest{DeviceId: "again", OtherDeviceId: "core"})
			if got := state(); got != before {
				t.Errorf("asking what would happen changes something:\n%s\nwas\n%s", got, before)
			}

			done := call(t, b.same().MergeDevices, merge)
			if done.GetDeviceId() != "core" {
				t.Errorf("it's %s in the inventory, not the one with the longer history", done.GetDeviceId())
			}
			list := call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()
			if len(list) != 1 || list[0].GetInfrastructureDeviceId() != kept || list[0].GetDeviceId() != "core" || list[0].GetSettings().GetName() != called {
				t.Errorf("the switches are %v", list)
			} else if p := list[0].GetSettings().GetPorts(); len(p) != 2 || p[0].GetTreatAs() != map[bool]string{true: "uplink", false: "edge"}[newerInUse] {
				t.Errorf("what people said about its ports is %v", p)
			}
			if out := call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{OutOfService: true}).GetDevices(); len(out) != 0 {
				t.Errorf("its other record is still offered: %v", out)
			}
			refused(t, "bringing back a part", s.BringInfrastructureDeviceBack, &apiv1.BringInfrastructureDeviceBackRequest{InfrastructureDeviceId: part}, connect.CodeFailedPrecondition, called)
			if n := changes("core"); n != 2 {
				t.Errorf("its port has changed %d times, want both records' 2", n)
			}
			if n := changes("again"); n != 2 {
				t.Errorf("by its other name, its port has changed %d times", n)
			}
			// The eye goes on with the login that it had, at the same address.
			if d := east.config().GetInfrastructureDevices(); len(d) != 1 || d[0].GetInfrastructureDeviceId() != kept || d[0].GetCredentials().GetUser().GetName() != login {
				t.Error("the eye is told something else")
			}

			call(t, b.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: done.GetDecisionId()})
			if got := state(); got != before {
				is, was := strings.Split(got, "\n"), strings.Split(before, "\n")
				for i := range max(len(is), len(was)) {
					if i >= len(is) || i >= len(was) || is[i] != was[i] {
						t.Errorf("taken back, this isn't as it was:\n%s\nwas\n%s", strings.Join(is[min(i, len(is)):min(i+1, len(is))], ""), strings.Join(was[min(i, len(was)):min(i+1, len(was))], ""))
					}
				}
			}
			if n, m := changes("core"), changes("again"); n != 1 || m != 1 {
				t.Errorf("taken back, their ports have changed %d and %d times", n, m)
			}
			// And once more, because people change their minds.
			again := call(t, b.same().MergeDevices, merge)
			if changes("core") != 2 {
				t.Error("merged again, it doesn't have both histories")
			}
			if ids := call(t, b.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: again.GetDecisionId()}).GetDeviceIds(); !slices.Contains(ids, "again") {
				t.Errorf("taken back again, there are %v", ids)
			}
		})
	}
}
