//go:build integration

package devices

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// facts returns what's stored about a device besides its type.
func (w *world) facts(id string) string {
	w.t.Helper()
	w.work()
	rows, _ := w.pool.Query(w.ctx, `SELECT fact, value || array_to_string(several, '+') || CASE WHEN probably THEN '?' ELSE '' END || CASE WHEN built_on <> '' THEN ' on ' || built_on || ' ' || built_on_version ELSE '' END || ' (' || clue || ')'
		FROM device_facts WHERE org_id = 'acme' AND device_id = $1 ORDER BY array_position(ARRAY['maker', 'model', 'firmware', 'os', 'virtual'], fact)`, id)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
		var fact, value string
		err := row.Scan(&fact, &value)
		return fact + " " + value, err
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return strings.Join(list, ", ")
}

func (w *world) unit(id string, n int, class, model, software string) {
	w.t.Helper()
	w.exec(`INSERT INTO infrastructure_units (org_id, infrastructure_device_id, unit, class, model, software_version, firmware_version) VALUES ('acme', 'i-' || $1::text, $2, $3, $4, $5, 'boot 0.1')
		ON CONFLICT (org_id, infrastructure_device_id, unit) DO UPDATE SET model = EXCLUDED.model, software_version = EXCLUDED.software_version`, id, n, class, model, software)
}

func TestIntegrationFacts(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	want := func(id, want string) {
		t.Helper()
		if got := w.facts(id); got != want {
			t.Errorf("%s:\n got %s\nwant %s", id, got, want)
		}
	}

	w.polled("switch", 1, "USW-Example-8, 1.2.3, Linux 3.9.8", "1.3.6.1.4.1.4413")
	want("switch", "maker Ubiquiti (snmp), model USW-Example-8? (snmp), firmware 1.2.3 (snmp), os unifi on linux 3.9.8 (snmp)")
	w.exec(`UPDATE infrastructure_state SET description = 'USW-Example-8, 1.2.4, Linux 3.9.8' WHERE infrastructure_device_id = 'i-switch'`)
	want("switch", "maker Ubiquiti (snmp), model USW-Example-8? (snmp), firmware 1.2.4 (snmp), os unifi on linux 3.9.8 (snmp)")
	w.exec(`UPDATE infrastructure_state SET description = 'Attic' WHERE infrastructure_device_id = 'i-switch'`)
	want("switch", "")

	// What it's made of comes later than what it says about itself. Modules don't count.
	w.polled("stack", 2, "Example Stackable Switch", "1.3.6.1.4.1.32473.1")
	want("stack", "")
	w.unit("stack", 1, "chassis", "EX-24", "5.1")
	w.unit("stack", 9, "module", "EX-UP-2", "")
	want("stack", "model EX-24 (units), firmware 5.1 (units)")
	w.unit("stack", 2, "chassis", "EX-48", "5.2")
	want("stack", "model EX-24+EX-48 (units), firmware 5.1+5.2 (units)")
	w.exec(`DELETE FROM infrastructure_units WHERE unit = 1`)
	want("stack", "model EX-48 (units), firmware 5.2 (units)")

	// Extreme's switches have a part number where others have the model. The members of a stack say which model they are.
	w.polled("extreme", 9, "ExtremeXOS (Stack) version 30.9.8.7 30.9.8.7 by release-manager on Sun Jan 5 10:00:00 EST 2020", "1.3.6.1.4.1.1916.2.9999")
	want("extreme", "maker Extreme Networks (snmp), firmware 30.9.8.7 (snmp), os exos (snmp)")
	w.unit("extreme", 1, "chassis", "800999-00-01", "")
	w.unit("extreme", 2, "chassis", "800999-00-02", "")
	w.exec(`UPDATE infrastructure_units SET description = 'X000-24t' WHERE infrastructure_device_id = 'i-extreme'`)
	want("extreme", "maker Extreme Networks (snmp), model X000-24t (units), firmware 30.9.8.7 (snmp), os exos (snmp)")

	// Nobody has to look again if it only says the same.
	w.unit("stack", 2, "chassis", "EX-48", "5.2")
	if n := w.count(`SELECT count(*) FROM classify_queue`); n != 0 {
		t.Errorf("%d devices are looked at again for nothing", n)
	}

	// Who a MAC is registered to isn't who made the device.
	w.device("plug", 3, "Espressif Inc.")
	want("plug", "")
}

// The index has to hear of it, but only if something changes.
func TestIntegrationFactsReachTheIndex(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.polled("switch", 1, "USW-Example-8, 1.2.3, Linux 3.9.8", "")
	w.facts("switch")
	version := func() int { return w.count(`SELECT version FROM devices WHERE device_id = 'switch'`) }
	before := version()
	again := func() {
		w.exec(`SELECT classify_again('acme', ARRAY['switch'])`)
		w.work()
	}
	again()
	if version() != before {
		t.Error("it's indexed again though nothing has changed")
	}
	w.exec(`UPDATE infrastructure_state SET description = 'USW-Example-8, 1.2.4, Linux 3.9.8'`)
	w.work()
	if version() == before {
		t.Error("the index doesn't hear of a new firmware")
	}
}

// Somebody takes away what was never true. That's no news, unless there was some already.
func TestIntegrationCorrection(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for i, id := range []string{"wrong", "waiting"} {
		w.polled(id, i+1, "Example", "")
		w.work()
		w.exec(fmt.Sprintf(`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at) VALUES ('acme', 'i-%s', '02:00:5e:00:00:63', 1, 'p1', now())`, id))
	}
	w.exec(`SELECT classify_again('acme', ARRAY['waiting'])`)
	w.tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(w.ctx, `SET LOCAL panoptes.correction = 'on'`); err != nil {
			return err
		}
		_, err := tx.Exec(w.ctx, `UPDATE infrastructure_state SET description = description || ' 2'`)
		return err
	})
	for id, want := range map[string]int{"wrong": 1, "waiting": 0} {
		if got := w.count(`SELECT baseline::int FROM classify_queue WHERE device_id = $1`, id); got != want {
			t.Errorf("%s: baseline is %d, want %d", id, got, want)
		}
	}
	w.exec(`UPDATE infrastructure_state SET description = description || ' 3'`) // and afterwards it's news again
	if got := w.count(`SELECT count(*) FROM classify_queue WHERE baseline`); got != 0 {
		t.Errorf("%d are still no news", got)
	}
}

// A laptop that asks with another system says two things for a week. Nothing new comes at the end of it, and the old one
// is dropped all the same.
func TestIntegrationReinstalled(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("laptop", 1, "")
	windows := Said{Hostname: "desk", Class: "MSFT 5.0", Options: "1,3,6,15,31,33,43,44,46,47,119,121,249,252"}
	linux := Said{Hostname: "desk", Class: "dhcpcd-9.4.1:Linux-6.1.0:x86_64:x", Options: "1,3,6"}
	want := func(when, want string) {
		t.Helper()
		if got := w.facts("laptop"); got != want {
			t.Errorf("%s: got %s, want %s", when, got, want)
		}
	}
	w.says(1, "dhcp", "", windows)
	want("at first", "os windows? (announcement)")
	w.now = w.now.Add(24 * time.Hour)
	w.says(1, "dhcp", "", linux)
	want("the next day", "os linux+windows (announcement)")
	if n := w.count(`SELECT count(*) FROM device_types WHERE recheck_at IS NOT NULL`); n != 1 {
		t.Errorf("%d devices are looked at again later", n)
	}
	w.now = w.now.Add(5 * 24 * time.Hour)
	want("five days later", "os linux+windows (announcement)")
	w.now = w.now.Add(24 * time.Hour)
	want("a week after it was Windows", "os linux (announcement)")
	if n := w.count(`SELECT count(*) FROM device_types WHERE recheck_at IS NOT NULL`); n != 0 {
		t.Errorf("%d devices are still looked at again later", n)
	}
}

// The last two requests that differ are kept of each address, and what's only said again keeps its place.
func TestIntegrationRequestsAreKeptApart(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("dock", 1, "")
	w.device("other", 2, "")
	kept := func() string {
		rows, _ := w.pool.Query(w.ctx, `SELECT coalesce(said->>'class', '-') || '/' || coalesce(said->>'options', '-') || '/' || coalesce(said->>'hostname', '-') FROM device_announcements WHERE mac = $1::text::macaddr ORDER BY heard_at`, macOf(1).String())
		list, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(list, " ")
	}
	w.says(2, "dhcp", "", Said{Class: "z", Options: "9"})
	for _, step := range []struct {
		s    Said
		want string
	}{
		{Said{Class: "a", Options: "1", Hostname: "one"}, "a/1/one"},
		{Said{Options: "2"}, "a/1/one -/2/-"},
		{Said{Class: "a", Options: "1", Hostname: "two"}, "-/2/- a/1/two"},
		{Said{Hostname: "three"}, "-/2/- a/1/two -/-/three"}, // a request without a list doesn't push one out
		{Said{Class: "c", Options: "3"}, "a/1/two -/-/three c/3/-"},
	} {
		w.says(1, "dhcp", "", step.s)
		if got := kept(); got != step.want {
			t.Errorf("after %v: %s, want %s", step.s, got, step.want)
		}
	}
	if n := w.count(`SELECT count(*) FROM device_announcements WHERE mac = $1::text::macaddr`, macOf(2).String()); n != 1 {
		t.Errorf("another address has %d", n)
	}
}

// The clue leads to the row that has its time.
func TestIntegrationCluesAreFound(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("pc", 1, "")
	w.device("phone", 2, "")
	w.service("pc", 1, &enrichv1.Service{Port: 445, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "smb", Os: "Windows 10.0.22631"})
	w.says(2, "dhcp", "", Said{Class: "android-dhcp-14", Options: "1,3"})
	if got := w.facts("pc") + "; " + w.facts("phone"); got != "os windows (port); os android (announcement)" {
		t.Errorf("got %s", got)
	}
	if n := w.count(`SELECT count(*) FROM device_facts f JOIN active_services s ON s.org_id = f.org_id AND s.address_space_id = f.place->>'space' AND s.ip = (f.place->>'ip')::inet
		AND s.transport = f.place->>'transport' AND s.port = (f.place->>'port')::int WHERE f.clue = 'port' AND f.version = '11 23H2'`); n != 1 {
		t.Errorf("%d ports are found", n)
	}
	if n := w.count(`SELECT count(*) FROM device_facts f JOIN device_announcements a ON a.org_id = f.org_id AND a.address_space_id = f.place->>'space' AND a.mac = (f.place->>'mac')::macaddr
		AND a.kind = f.place->>'kind' AND a.name = f.place->>'name' WHERE f.clue = 'announcement'`); n != 1 {
		t.Errorf("%d announcements are found", n)
	}
}

// A worker asks some devices who they are, and stores the answer with the service that gave it.
func TestIntegrationOwnAnswers(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	answer := func(product string) *enrichv1.Service {
		return &enrichv1.Service{Port: 443, Product: product, About: []*enrichv1.About{
			{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION, Name: "Example App", Version: "9"},
			{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE, Name: "Bridge", Maker: "Signify", Model: "EX-1", Firmware: "1.2", ObservedAt: timestamppb.New(w.now)},
		}}
	}
	w.device("bridge", 5, "Espressif")
	w.service("bridge", 5, answer(""))
	if got, want := w.facts("bridge"), "maker Philips (port), model EX-1 (port), firmware 1.2 (port)"; got != want {
		t.Errorf("it says who it is: %s, want %s", got, want)
	}
	w.device("proxy", 6, "Dell")
	w.service("proxy", 6, answer("nginx"))
	if got, want := w.facts("proxy"), "maker Dell? ()"; got != want {
		t.Errorf("a proxy in front of it is %s, want %s", got, want)
	}
}

// A hostile device that varies its announcements every few seconds mustn't make us classify and index it over and over:
// once its initial burst is spent, it's checked at most once per cooldown, while a user's choice still applies right away.
func TestIntegrationHostileChurnIsPaced(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("noisy", 7, "")
	version := func() int { return w.count(`SELECT version FROM devices WHERE device_id = 'noisy'`) }
	before := version()

	for i := 1; i <= 25; i++ {
		w.now = w.now.Add(5 * time.Second)
		w.says(7, "mdns", "printer", Said{
			Service: "_ipp._tcp",
			Label:   "Printer",
			Text:    map[string]string{"rp": "ipp/print", "usb_mfg": "Brother", "usb_mdl": fmt.Sprintf("EX-%d", i)},
		})
		w.work()
	}
	if got := version() - before; got > burst {
		t.Errorf("noisy device bumped version %d times within one cooldown, want at most %d", got, burst)
	}
	if n := w.count(`SELECT count(*) FROM device_types WHERE device_id = 'noisy' AND wait_at IS NOT NULL`); n != 1 {
		t.Errorf("wait_at wasn't scheduled for the noisy device")
	}

	// After one cooldown, it catches up to the latest model once, and steady-state stays capped at one per cooldown.
	w.now = w.now.Add(cooldown)
	w.work()
	if got := w.facts("noisy"); !strings.Contains(got, "model EX-25") {
		t.Errorf("after cooldown: %s, want model EX-25", got)
	}
	mid := version()
	for i := 26; i <= 35; i++ {
		w.now = w.now.Add(5 * time.Second)
		w.says(7, "mdns", "printer", Said{
			Service: "_ipp._tcp",
			Label:   "Printer",
			Text:    map[string]string{"rp": "ipp/print", "usb_mfg": "Brother", "usb_mdl": fmt.Sprintf("EX-%d", i)},
		})
		w.work()
	}
	if got := version() - mid; got != 0 {
		t.Errorf("steady-state churn bumped version %d times within one cooldown, want 0", got)
	}
	w.now = w.now.Add(cooldown)
	w.work()
	if got := w.facts("noisy"); !strings.Contains(got, "model EX-35") {
		t.Errorf("after second cooldown: %s, want model EX-35", got)
	}

}

// Directional override characters announced by a device are dropped before facts are stored.
func TestIntegrationBidiIsDropped(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("bidi", 8, "")
	w.says(8, "mdns", "printer", Said{
		Service: "_ipp._tcp",
		Label:   "Printer",
		Text:    map[string]string{"rp": "ipp/print", "usb_mfg": "Acme\u202eCorp", "usb_mdl": "EX\u2066-1\u202e"},
	})
	if got, want := w.facts("bidi"), "maker AcmeCorp (announcement), model EX-1 (announcement)"; got != want {
		t.Errorf("stored %q, want %q", got, want)
	}
}

func TestIntegrationUserEditDuringCooldown(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.device("desk", 7, "")
	w.work()
	deferModel := func(model string) {
		w.exec(`UPDATE device_types SET pace_until = $1 WHERE device_id = 'desk'`, w.now.Add(burst*cooldown))
		w.says(7, "mdns", "printer", Said{Service: "_ipp._tcp", Label: "Printer", Text: map[string]string{"rp": "ipp/print", "usb_mfg": "Brother", "usb_mdl": model}})
		w.work()
		if w.count(`SELECT count(*) FROM device_types WHERE wait_at IS NOT NULL`) != 1 {
			t.Fatal("not deferred")
		}
	}
	deferModel("First")
	w.say("desk", "model", "") // Nothing to delete, no trigger.
	if got := w.facts("desk"); !strings.Contains(got, "model First") {
		t.Errorf("pending model lost: %s", got)
	}
	w.say("desk", "model", "Mine")
	w.work()
	deferModel("Second")
	w.say("desk", "model", "")
	// An older decision writes its computed pace after the user commits.
	w.exec(`UPDATE device_types SET pace_until = $1, wait_at = NULL WHERE device_id = 'desk'`, w.now.Add(burst*cooldown))
	if got := w.facts("desk"); !strings.Contains(got, "model Second") {
		t.Errorf("choice taken back: %s", got)
	}
	deferModel("Third")
	w.choose("desk", "webcam")
	if got := w.facts("desk"); !strings.Contains(got, "model Third") {
		t.Errorf("type choice left evidence deferred: %s", got)
	}
	deferModel("Fourth")
	w.choose("desk", "")
	if got := w.facts("desk"); !strings.Contains(got, "model Fourth") {
		t.Errorf("clearing type left evidence deferred: %s", got)
	}
}
