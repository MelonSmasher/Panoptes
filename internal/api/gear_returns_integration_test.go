//go:build integration

package api

import (
	"slices"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

func retiredYard(t *testing.T) (*yard, string) {
	t.Helper()
	y := newYard(t)
	const ip = "10.0.0.1"
	y.there(1, ip, true)
	y.answers(ip, engineNo(1))
	y.press(y.list())
	y.says(1, ip, ip)
	y.tend()
	y.read("before retirement", "ap-1 "+ip)
	id := retireForReturn(t, y.fixture)
	return y, id
}

func retireForReturn(t *testing.T, f *fixture) string {
	t.Helper()
	f.clock.advance(time.Minute)
	var id string
	if err := f.pool.QueryRow(t.Context(), `UPDATE infrastructure_devices SET retired_after=14,out_of_service_at=$1 WHERE by_network RETURNING infrastructure_device_id`, f.clock.now()).Scan(&id); err != nil {
		t.Fatal(err)
	}
	f.clock.advance(25 * time.Hour)
	return id
}

func requireBack(t *testing.T, f *fixture, id, name, ip string) {
	t.Helper()
	var ok bool
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*)=1 FROM infrastructure_devices WHERE infrastructure_device_id=$1 AND name=$2 AND address=$3 AND poller_eye_id='east' AND retired_after IS NULL AND out_of_service_at IS NULL`, id, name, ip).Scan(&ok); err != nil || !ok {
		t.Fatalf("original record %s was not restored as %s at %s: %v", id, name, ip, err)
	}
}

func TestIntegrationRetiredHardwareReturns(t *testing.T) {
	t.Parallel()
	for _, ip := range []string{"10.0.0.1", "10.0.0.2"} {
		t.Run(ip, func(t *testing.T) {
			y, id := retiredYard(t)
			name := "ap-1"
			if ip != "10.0.0.1" {
				y.exec(`INSERT INTO infrastructure_devices(org_id,infrastructure_device_id,site_id,address_space_id,address,name) VALUES ('acme','other-switch','hq','lan','10.0.0.50','ap-1')`)
				name += " (2)"
			}
			y.there(1, ip, true)
			y.answers(ip, engineNo(2))
			y.tend()
			y.tries("first look", ip)
			y.says(1, ip, ip)
			y.tend()
			requireBack(t, y.fixture, id, name, ip)
			y.tellsReturns()
			if !slices.Contains(y.questions(), "returned") {
				t.Error("missing return message")
			}
		})
	}
}

// Something answers at the address of an access point that went out of service by itself. If that isn't the engine that has signed for it, nobody
// takes it for the access point, and it isn't sent the login. Not even if somebody ticked that address back then.
func TestIntegrationBackWithAnotherEngine(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.1"
	for name, test := range map[string]struct {
		n          int // whose MAC address is there
		was, is    string
		ticked, in bool
	}{
		"its own engine":                                 {n: 1, was: engineNo(1), is: engineNo(1), in: true},
		"its own engine, and it was ticked":              {n: 1, was: engineNo(1), is: engineNo(1), ticked: true, in: true},
		"another engine":                                 {n: 9, was: engineNo(1), is: engineNo(9)},
		"another engine, and the address was ticked":     {n: 9, was: engineNo(1), is: engineNo(9), ticked: true},
		"an ID of the address, and it's there":           {n: 1, was: fromAddress, is: fromAddress, in: true},
		"an ID of the address, and somebody else has it": {n: 9, was: fromAddress, is: fromAddress},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			y, id := retiredYard(t)
			y.exec(`UPDATE infrastructure_snmp SET engine_id=$1,own_macs='{00:00:5e:00:01:01}'`, []byte(test.was))
			y.exec(`UPDATE infrastructure_hardware SET engine_id=$1`, []byte(test.was))
			y.exec(`INSERT INTO infrastructure_state(org_id,infrastructure_device_id,answered_at) SELECT org_id,infrastructure_device_id,out_of_service_at FROM infrastructure_devices ON CONFLICT (org_id,infrastructure_device_id) DO UPDATE SET answered_at=EXCLUDED.answered_at`)
			if test.ticked {
				y.exec(`UPDATE gear_choices SET about=host(ip),mac=NULL`)
			} else {
				y.exec(`DELETE FROM gear_choices`)
			}
			y.exec(`DELETE FROM device_types`) // nothing else says that it's gear
			y.there(test.n, ip, false)
			y.answers(ip, test.is)
			y.tend()
			if !test.in {
				y.tries(name)
				if out := y.one(`SELECT (out_of_service_at IS NOT NULL)::text FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id); out != "true" {
					t.Error("it's back in service")
				}
				return
			}
			y.tries(name, ip)
			y.says(1, ip, ip)
			y.tend()
			requireBack(t, y.fixture, id, "ap-1", ip)
		})
	}
}

func TestIntegrationRetirementNeedsHardware(t *testing.T) {
	t.Parallel()
	for _, what := range []string{"manual stop", "same engine", "early answer", "part of stack"} {
		t.Run(what, func(t *testing.T) {
			y, id := retiredYard(t)
			const ip = "10.0.0.2"
			y.there(1, ip, true)
			y.answers(ip, engineNo(1))
			y.tend()
			y.tries("first look", ip)
			y.says(1, ip, ip)
			switch what {
			case "manual stop":
				// Somebody presses on a page from before Panoptes was faster.
				call(t, y.s.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: id})
				if got := y.one(`SELECT actor_kind || ' ' || object_id FROM audit_log WHERE action='switch.out_of_service'`); got != "user "+id {
					t.Fatalf("the log says %s", got)
				}
			case "same engine":
				y.exec(`UPDATE gear_tries SET serial_numbers='{}',port_macs='{}' WHERE state='trying'`)
			case "early answer":
				y.exec(`UPDATE infrastructure_devices SET out_of_service_at=$1`, y.clock.now())
			case "part of stack":
				y.exec(`UPDATE infrastructure_hardware SET serial_numbers='{SN1,SN2}'`)
			}
			y.tend()
			var out bool
			if err := y.pool.QueryRow(t.Context(), `SELECT out_of_service_at IS NOT NULL AND poller_eye_id IS NULL FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id).Scan(&out); err != nil || !out {
				t.Fatalf("lost the stop: %v", err)
			}
			// Only a person's stop ends the search for it.
			want := "dropped"
			if what == "manual stop" {
				want = "unclear"
			}
			if got := y.one(`SELECT state FROM gear_tries WHERE ip=$1 ORDER BY made_at DESC LIMIT 1`, ip); got != want {
				t.Fatalf("the first look is %s, want %s", got, want)
			}
		})
	}
}

func TestIntegrationRetiredV2CReturns(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	ip := p.there("20", extreme+"20", "switch", true)
	p.save(true)
	p.is("first look", ip)
	p.clock.advance(time.Minute)
	p.answers("20", "sw-20", "S20")
	p.is("read", ip)
	var name string
	if err := p.pool.QueryRow(t.Context(), `SELECT name FROM infrastructure_devices WHERE by_network`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	id := retireForReturn(t, p.fixture)
	p.exec(`DELETE FROM bindings`)
	p.exec(`DELETE FROM eye_neighbors`)
	ip = p.there("21", "00:04:96:01:00:20", "switch", true)
	p.is("first look after retirement", ip)
	p.clock.advance(time.Minute)
	p.answers("21", "sw-20", "S20")
	p.is("back", ip)
	requireBack(t, p.fixture, id, name, ip)
}

func TestIntegrationTwoTakeTurns(t *testing.T) {
	t.Parallel()
	const ip = "10.0.0.1"
	for _, moved := range []bool{false, true} {
		y, id := retiredYard(t)
		change := func(n int) {
			t.Helper()
			y.clock.advance(time.Hour)
			y.there(n, ip, true)
			y.answers(ip, engineNo(n))
			y.tend()
			y.tries("after failover", ip)
			y.says(n, ip, ip)
			y.tend()
		}
		change(2)
		if got := y.one(`SELECT count(*)::text FROM infrastructure_devices WHERE partner_id IS NOT NULL`); got != "0" {
			t.Fatal("one change isn't enough")
		}
		if moved {
			y.exec(`UPDATE infrastructure_devices SET address='10.0.0.99' WHERE infrastructure_device_id=$1`, id)
			y.exec(`UPDATE infrastructure_devices SET address=$2 WHERE infrastructure_device_id=$1`, id, ip)
		}
		y.exec(`UPDATE infrastructure_devices SET displaced_at=$1,other_at=$1 WHERE name='ap-2'`, y.clock.now())
		change(1)
		requireBack(t, y.fixture, id, "ap-1", ip)
		want := "2"
		if moved {
			want = "0"
		}
		if got := y.one(`SELECT count(*)::text FROM infrastructure_devices a JOIN infrastructure_devices b ON b.infrastructure_device_id=a.partner_id AND b.partner_id=a.infrastructure_device_id`); got != want {
			t.Fatalf("moved %t: %s partners, want %s", moved, got, want)
		}
		y.exec(`UPDATE infrastructure_devices SET address='10.0.0.98' WHERE infrastructure_device_id=$1`, id)
		if got := y.one(`SELECT count(*)::text FROM infrastructure_devices WHERE partner_id IS NOT NULL`); got != "0" {
			t.Fatal("partners after a move")
		}
	}
}
