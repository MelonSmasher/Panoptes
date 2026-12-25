//go:build integration

package devices

import (
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// say is a user who says what something is.
func (w *world) say(id, fact, value string) {
	w.t.Helper()
	w.tx(func(tx pgx.Tx) error {
		return ChooseFact(w.ctx, tx, "acme", identity.DeviceID(id), fact, value, "u1", w.now)
	})
}

func TestIntegrationWhatAUserSays(t *testing.T) {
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
	w.say("switch", "model", "The one in the attic")
	want("switch", "maker Ubiquiti (snmp), model The one in the attic (user), firmware 1.2.3 (snmp), os unifi on linux 3.9.8 (snmp)")
	// It stays, whatever the device says from then on.
	w.exec(`UPDATE infrastructure_state SET description = 'USW-Example-16, 1.2.4, Linux 3.9.8' WHERE infrastructure_device_id = 'i-switch'`)
	want("switch", "maker Ubiquiti (snmp), model The one in the attic (user), firmware 1.2.4 (snmp), os unifi on linux 3.9.8 (snmp)")
	w.say("switch", "model", "")
	want("switch", "maker Ubiquiti (snmp), model USW-Example-16? (snmp), firmware 1.2.4 (snmp), os unifi on linux 3.9.8 (snmp)")
	// The model was said by who's said not to have made it.
	w.say("switch", "maker", "Example")
	w.say("switch", "os", "openwrt")
	want("switch", "maker Example (user), firmware 1.2.4 (snmp), os openwrt (user)")

	// It counts at once, and where nobody else says anything.
	w.device("plug", 3, "")
	w.say("plug", "maker", "Acme Plugs")
	if n := w.count(`SELECT count(*) FROM device_facts WHERE device_id = 'plug' AND value = 'Acme Plugs' AND NOT probably`); n != 1 {
		t.Error("it doesn't count before the rules have looked")
	}
	want("plug", "maker Acme Plugs (user)")

	// Of two that are one now, the one that stays has its own.
	w.device("lamp", 4, "")
	w.say("lamp", "maker", "Acme Lamps")
	w.say("lamp", "model", "L-1")
	w.merge("lamp", "plug")
	want("plug", "maker Acme Plugs (user), model L-1 (user)")
	w.say("plug", "maker", "")
	want("plug", "model L-1 (user)")

	// Correcting the whole takes nothing away from its parts. Leaving it to the rules sets aside what they had, until
	// they're devices of their own again.
	said := func() string {
		var s string
		if err := w.pool.QueryRow(w.ctx, `SELECT coalesce(string_agg(device_id || ' ' || fact || ' ' || value || CASE WHEN set_aside THEN ' aside' ELSE '' END, ', ' ORDER BY device_id, fact), '')
			FROM device_fact_choices WHERE device_id IN ('lamp', 'plug')`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	w.say("plug", "model", "P-2")
	want("plug", "model P-2 (user)")
	if got := said(); got != "lamp maker Acme Lamps aside, lamp model L-1, plug model P-2" {
		t.Errorf("after correcting it: %s", got)
	}
	w.say("plug", "model", "")
	want("plug", "")
	w.tx(func(tx pgx.Tx) error { return TakenApart(w.ctx, tx, "acme", "lamp") })
	if got := said(); got != "lamp maker Acme Lamps, lamp model L-1" {
		t.Errorf("after they were taken apart: %s", got)
	}

	for _, bad := range [][2]string{{"os", "toaster"}, {"maker", " x"}, {"maker", "a\nb"}, {"firmware", "1.2"}} {
		if err := pgx.BeginFunc(w.ctx, w.pool, func(tx pgx.Tx) error { return ChooseFact(w.ctx, tx, "acme", "plug", bad[0], bad[1], "u1", w.now) }); err == nil {
			t.Errorf("its %s can be %q", bad[0], bad[1])
		}
	}
}

// The view has a person's word whatever a version from before that writes, and nothing that's nobody's word any more.
func TestIntegrationFactsNow(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	now := func(id string) (s string) {
		t.Helper()
		if err := w.pool.QueryRow(w.ctx, `SELECT coalesce(string_agg(concat_ws(' ', fact, value, array_to_string(several, '+'), version, clue, CASE WHEN probably THEN '?' END, jsonb_array_length(reasons)), ', ' ORDER BY fact), '')
			FROM device_facts_now WHERE org_id = 'acme' AND device_id = $1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	want := func(when, id, want string) {
		t.Helper()
		if got := now(id); got != want {
			t.Errorf("%s:\n got %s\nwant %s", when, got, want)
		}
	}
	older := func(id, fact, value string) { // what the rules say, over whatever was there
		w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, version, clue, rule, reasons) VALUES ('acme', $1, $2, $3, 0.7, true, '12', 'port', 'example', '[{}]')
			ON CONFLICT (org_id, device_id, fact) DO UPDATE SET value = EXCLUDED.value, confidence = 0.7, probably = true, version = '12', clue = 'port', rule = 'example', reasons = EXCLUDED.reasons`, id, fact, value)
	}
	w.device("plug", 1, "")
	w.device("lamp", 2, "")
	w.say("plug", "maker", "Acme Plugs")
	w.say("plug", "os", "debian")
	older("plug", "maker", "Other")
	older("plug", "os", "debian")
	older("plug", "firmware", "1.2")
	want("overwritten", "plug", "firmware 1.2  12 port ? 1, maker Acme Plugs   user 1, os debian  12 user 1")
	w.exec(`DELETE FROM device_facts WHERE device_id = 'plug'`)
	want("deleted", "plug", "maker Acme Plugs   user 0, os debian   user 0")

	w.say("lamp", "maker", "Acme Lamps")
	w.say("lamp", "model", "L-1")
	w.merge("lamp", "plug")
	want("merged, before the rules have looked", "plug", "maker Acme Plugs   user 0, model L-1   user 0, os debian   user 0")
	w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'plug', 'model', 'L-1', 1, false, 'user', '', '[]')`)
	w.exec(`DELETE FROM device_aliases WHERE old_device_id = 'lamp'`)
	want("taken apart", "plug", "maker Acme Plugs   user 0, os debian   user 0")
	want("taken apart", "lamp", "maker Acme Lamps   user 0, model L-1   user 0")
}
