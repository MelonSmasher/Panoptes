//go:build integration

package devices

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/identity"
)

func (w *world) mac(id, mac string) {
	w.t.Helper()
	w.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', $1::text::macaddr, $2, '')`, mac, id)
}

func TestIntegrationVirtualMachines(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	want := func(id, want string) {
		t.Helper()
		got := ""
		for _, f := range strings.Split(w.facts(id), ", ") {
			if rest, ok := strings.CutPrefix(f, "virtual "); ok {
				got = rest
			}
		}
		if got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
	w.device("app", 1, "")
	want("app", "")
	w.mac("app", "00:50:56:00:53:01")
	want("app", "vmware? ()")

	// A computer that virtual machines run on has a network card of its own.
	w.device("host", 2, "")
	w.mac("host", "00:50:56:00:53:02")
	w.mac("host", "00:00:5e:00:53:02")
	want("host", "")
	w.device("firewall", 5, "")
	w.mac("firewall", "58:9c:fc:10:53:05") // the bridge of a FreeBSD on real hardware
	want("firewall", "")
	w.device("esxi", 3, "")
	w.mac("esxi", "00:50:56:6a:53:03")
	want("esxi", "")

	// Its interfaces come after what it says about itself, and it's looked at again because of them.
	w.polled("mail", 4, "Hardware: Intel64 - Software: Windows Version 10.0 (Build 12345 Multiprocessor Free)", "1.3.6.1.4.1.311.1.1.3.1.2")
	w.mac("mail", "00:50:56:00:53:04")
	want("mail", "vmware? ()")
	w.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, description, if_type, physical) VALUES ('acme', 'i-mail', 'Ethernet0', 7, 'vmxnet3 Ethernet Adapter', 6, true)`)
	want("mail", "vmware (snmp)")
	w.exec(`UPDATE infrastructure_interfaces SET description = 'Another' WHERE infrastructure_device_id = 'i-mail'`)
	want("mail", "vmware? ()")
	w.exec(`UPDATE infrastructure_interfaces SET description = 'vmxnet3 Ethernet Adapter' WHERE infrastructure_device_id = 'i-mail'`)
	want("mail", "vmware (snmp)")
	w.exec(`DELETE FROM infrastructure_interfaces WHERE infrastructure_device_id = 'i-mail'`)
	want("mail", "vmware? ()")
	// Some have it in their name only, and get that later.
	w.polled("web", 6, "Hardware: Intel64 - Software: Windows Version 10.0 (Build 12345 Multiprocessor Free)", "1.3.6.1.4.1.311.1.1.3.1.2")
	w.mac("web", "00:50:56:00:53:06")
	w.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, description, if_type, physical) VALUES ('acme', 'i-web', 'Ethernet0', 7, '', 6, true)`)
	want("web", "vmware? ()")
	w.exec(`UPDATE infrastructure_interfaces SET name = 'vmxnet3 Ethernet Adapter' WHERE infrastructure_device_id = 'i-web'`)
	want("web", "vmware (snmp)")
	w.exec(`UPDATE infrastructure_interfaces SET name = 'Ethernet0' WHERE infrastructure_device_id = 'i-web'`)
	want("web", "vmware? ()")
	// Those of a switch say nothing, and there are thousands.
	w.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, description, if_type, physical) VALUES ('acme', 'i-mail', '1/1', 8, 'Port 1', 6, true)`)
	if n := w.count(`SELECT count(*) FROM classify_queue`); n != 0 {
		t.Errorf("%d devices are looked at again for nothing", n)
	}

	// People know better, until they leave it to the rules again.
	say := func(id, value string) {
		t.Helper()
		w.tx(func(tx pgx.Tx) error {
			return ChooseFact(w.ctx, tx, "acme", identity.DeviceID(id), classify.Virtual, value, "u1", w.now)
		})
	}
	now := func(id string) (v string) {
		t.Helper()
		w.work()
		if err := w.pool.QueryRow(w.ctx, `SELECT coalesce((SELECT value || CASE WHEN probably THEN '?' ELSE '' END FROM device_facts_now WHERE org_id = 'acme' AND device_id = $1 AND fact = 'virtual'), '')`, id).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, step := range []struct{ id, says, want string }{{"app", "no", "no"}, {"app", "proxmox", "proxmox"}, {"app", "", "vmware?"}, {"host", "other", "other"}, {"host", "", ""}} {
		if say(step.id, step.says); now(step.id) != step.want {
			t.Errorf("%s, of which somebody says %q, is %q, want %q", step.id, step.says, now(step.id), step.want)
		}
	}

	// After a merge, the rules' word is there beside somebody's until the device is looked at again. Theirs is certain.
	w.exec(`UPDATE device_facts SET value = 'vmware', probably = false, version = 'probably', clue = 'snmp' WHERE device_id = 'web' AND fact = 'virtual'`)
	version := func() (v string) {
		t.Helper()
		if err := w.pool.QueryRow(w.ctx, `SELECT version FROM device_facts_now WHERE org_id = 'acme' AND device_id = 'web' AND fact = 'virtual'`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := version(); v != classify.HypervisorProbably {
		t.Errorf("the rules' version is %q", v)
	}
	w.exec(`INSERT INTO device_fact_choices (org_id, device_id, fact, value, chosen_by, chosen_at) VALUES ('acme', 'web', 'virtual', 'vmware', 'u1', $1)`, w.now)
	if v := version(); v != "" {
		t.Errorf("somebody has said it, and it's still %q", v)
	}
}
