//go:build integration

package api

import (
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
)

func TestIntegrationDailyCheck(t *testing.T) {
	f, east, id, _, _, _ := retirementFixture(t)
	f.exec(`UPDATE infrastructure_snmp SET engine_id='engine' WHERE infrastructure_device_id=$1`, id)
	f.exec(`INSERT INTO infrastructure_hardware(org_id,infrastructure_device_id,first_at,last_at,engine_id,serial_numbers,port_macs)
    VALUES('acme',$1,now()-interval '30 days',now()-interval '16 days','engine','{S1}','{00:00:5e:00:01:01}')`, id)
	f.exec(`UPDATE infrastructure_devices SET out_of_service_at=now()-interval '2 days',retired_after=14 WHERE infrastructure_device_id=$1`, id)
	check := func(want bool) *enrollv1.InfrastructureDevice {
		t.Helper()
		if err := f.srv.checkReturns(t.Context()); err != nil {
			t.Fatal(err)
		}
		var found *enrollv1.InfrastructureDevice
		for _, d := range east.config().GetInfrastructureDevices() {
			if d.GetFirstLook() {
				found = d
			}
		}
		if (found != nil) != want {
			t.Fatalf("check present %t, want %t", found != nil, want)
		}
		return found
	}
	f.exec(`UPDATE infrastructure_snmp SET withheld='not_seen_now',withheld_since=now() WHERE infrastructure_device_id=$1`, id)
	check(false)
	f.exec(`UPDATE infrastructure_snmp SET withheld='',withheld_since=NULL WHERE infrastructure_device_id=$1`, id)
	f.exec(`UPDATE infrastructure_devices SET address='192.0.2.10' WHERE name='Spare'`)
	check(false)
	f.exec(`UPDATE infrastructure_devices SET address='192.0.2.11' WHERE name='Spare'`)
	f.exec(`INSERT INTO eye_network_reports (org_id, eye_id, network_id, interface, state, since, members_there)
		VALUES ('acme', 'east', 'office', 'eth0', 'another', now(), 0)`)
	check(false)
	f.exec(`UPDATE eye_network_reports SET state = 'own' WHERE org_id = 'acme' AND eye_id = 'east'`)
	d := check(true)
	if d.GetInfrastructureDeviceId() == id || string(d.GetEngineId()) != "engine" || !d.GetTied() || d.GetCredentials().GetUser() == nil {
		t.Fatal("unprotected daily look")
	}
	f.exec(`UPDATE gear_daily SET asked_at=asked_at-interval '45 minutes'`) // nobody has answered
	check(false)
	check(false)
	f.exec(`UPDATE infrastructure_devices SET out_of_service_at=now()-interval '3 days' WHERE infrastructure_device_id=$1`, id)
	f.exec(`UPDATE gear_daily SET asked_at=now()-interval '25 hours'`)
	if check(true).GetInfrastructureDeviceId() == d.GetInfrastructureDeviceId() {
		t.Fatal("yesterday's check is still valid")
	}
	f.exec(`UPDATE gear_daily SET system_at=now(),interfaces_at=now(),serial_numbers='{S1}',port_macs='{00:00:5e:00:01:01}'`)
	check(false)
	requireBack(t, f, id, "Old switch", "192.0.2.10")
}

func TestIntegrationDailyCommunity(t *testing.T) {
	f, east, _, _, _, _ := retirementFixture(t)
	s := f.as("acme-admin").infrastructure()
	id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Old router", "192.0.2.18"), Access: v2c(hush, nil)}).GetDevice().GetInfrastructureDeviceId()
	f.exec(`UPDATE infrastructure_snmp SET approved_macs='{00:00:5e:00:01:01}',withheld='',withheld_since=NULL WHERE infrastructure_device_id=$1`, id)
	f.exec(`INSERT INTO infrastructure_hardware(org_id,infrastructure_device_id,first_at,last_at,serial_numbers,port_macs)
    VALUES('acme',$1,now()-interval '30 days',now()-interval '16 days','{S1}','{00:00:5e:00:01:01}')`, id)
	f.exec(`UPDATE infrastructure_devices SET out_of_service_at=now()-interval '2 days',retired_after=14 WHERE infrastructure_device_id=$1`, id)
	check := func(want bool) {
		t.Helper()
		if err := f.srv.checkReturns(t.Context()); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, d := range east.config().GetInfrastructureDevices() {
			if d.GetFirstLook() {
				if len(d.GetOnlyMacs()) != 1 || d.GetCredentials().GetCommunity() == nil {
					t.Fatal("unprotected community")
				}
				found = true
			}
		}
		if found != want {
			t.Fatalf("daily check %t, want %t", found, want)
		}
	}
	check(true)
	f.exec(`UPDATE ranges SET kind='routed',interface=NULL,anchor='192.0.2.1',tcp_ports='{443}' WHERE range_id='office'`)
	check(false)
	f.exec(`UPDATE gear_daily SET asked_at=now()-interval '25 hours'`)
	check(false)
}
