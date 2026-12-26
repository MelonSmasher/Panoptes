//go:build integration

package server_test

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

// While two devices claim a router's address, its eye doesn't have its login. It gets it back once that's over, and
// nobody has to do anything for either. As long as nothing changes, nothing is written.
func TestIntegrationLoginsComeAndGo(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	id := eye.GetEyeId()
	i.SetAPI(false) // this test has one of its own
	addDevices(t, i, server.NewDeviceSecrets(enrolltest.Secrets(t)), id)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	i.Tx(t, func(tx pgx.Tx) error {
		_, err := i.Configs.Write(t.Context(), tx, "acme", id, 0)
		return err
	})
	device := func(name string) *enrollv1.InfrastructureDevice {
		t.Helper()
		got, err := config(t, i, id, k, eye.GetApiCurveKey())
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range got.GetInfrastructureDevices() {
			if d.GetInfrastructureDeviceId() == name {
				return d
			}
		}
		t.Fatalf("%s isn't in the config", name)
		return nil
	}
	secret := func(d *enrollv1.InfrastructureDevice) bool {
		return d.GetCredentials() != nil || strings.Contains(d.String(), "tenants only")
	}
	noted := func(want string) {
		t.Helper()
		var got string
		if err := i.DB.App.QueryRow(t.Context(), `SELECT coalesce(string_agg(infrastructure_device_id || ' ' || withheld || ' ' || (withheld_since IS NOT NULL), ', ' ORDER BY infrastructure_device_id), '')
			FROM infrastructure_snmp WHERE withheld <> ''`).Scan(&got); err != nil || got != want {
			t.Errorf("kept back are %q, want %q: %v", got, want, err)
		}
	}
	if !secret(device("router")) || !secret(device("switch")) {
		t.Fatal("the eye doesn't have the logins to begin with")
	}
	noted("")

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan struct{})
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler), Every: 50 * time.Millisecond}
	go func() { defer close(done); f.Run(ctx) }()
	eventually := func(what string, is func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); !is(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: it never happens", what)
			}
		}
	}
	quiet := func(what string) {
		t.Helper()
		n := configsWritten(t, i, id)
		time.Sleep(400 * time.Millisecond)
		if more := configsWritten(t, i, id); more != n {
			t.Errorf("%s: %d more configs were written, and nothing had changed", what, more-n)
		}
	}
	quiet("at first")

	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'd', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, contested, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b', 'home', '192.0.2.1', '00:00:5e:00:53:01', 'd', 1, now(), true, now(), now(), '30 minutes')`)
	eventually("two claim the router's address", func() bool { return !secret(device("router")) })
	if d := device("router"); !strings.Contains(d.GetWithheldBecause(), "two devices have its address") || d.GetCredentialsWithheld() || d.GetCredentialsPending() || len(d.GetVrfs()) != 2 {
		t.Errorf("the router is %v", d)
	}
	if !secret(device("switch")) {
		t.Error("the switch's login is gone too")
	}
	noted("router contested_address true")
	quiet("while two claim it")

	exec(`UPDATE bindings SET contested = false`)
	eventually("it's settled", func() bool { return secret(device("router")) })
	if why := device("router").GetWithheldBecause(); why != "" {
		t.Errorf("it has the login, and still says that %s", why)
	}
	noted("")

	// Whoever excludes an address has the login taken out with the same config.
	stop()
	<-done
	exec(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x2', '2001:db8::2/128')`)
	i.Tx(t, func(tx pgx.Tx) error {
		_, err := i.Configs.Write(t.Context(), tx, "acme", id, 0)
		return err
	})
	if secret(device("switch")) || !secret(device("router")) {
		t.Error("the eye has the login of an excluded device, or not the other one")
	}
	noted("switch excluded true")
}

// A pair that shares an address on purpose goes from a community string to SNMPv3. While both have the address, it's read with
// the string, for which both are approved, and nobody gets the new login. Once one has it, that goes out, though nothing has
// changed for the string.
func TestIntegrationNewLoginGoesOutAfterADispute(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	id := eye.GetEyeId()
	i.SetAPI(false) // this test has one of its own
	secrets := server.NewDeviceSecrets(enrolltest.Secrets(t))
	addDevices(t, i, secrets, id)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	community, err := secrets.SealCredentials(&enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_Community{Community: &enrollv1.SnmpCommunity{Community: "the old one"}}}, "acme", "router")
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', $1, 'hq', 'home', 'attached', '192.0.2.0/24', 'eth0')`, id)
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'd', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b', 'home', '192.0.2.1', '00:00:5e:00:53:01', 'd', 1, now(), now(), now(), '30 minutes')`)
	exec(`UPDATE infrastructure_snmp SET approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr, '00:00:5e:00:53:02'::macaddr], priv_protocol = 'aes128',
		login_change_id = 'c', login_changed_at = now(), old_credentials = $1, old_version = 'v2c', old_priv_protocol = '' WHERE infrastructure_device_id = 'router'`, community)
	i.Tx(t, func(tx pgx.Tx) error {
		_, err := i.Configs.Write(t.Context(), tx, "acme", id, 0)
		return err
	})
	told := func() string {
		t.Helper()
		got, err := config(t, i, id, k, eye.GetApiCurveKey())
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range got.GetInfrastructureDevices() {
			if d.GetInfrastructureDeviceId() == "router" {
				return fmt.Sprintf("%q, new %t", d.GetCredentials().GetCommunity().GetCommunity(), d.GetLoginChange().GetNewCredentials().GetUser() != nil)
			}
		}
		return "it isn't there"
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan struct{})
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler), Every: 50 * time.Millisecond}
	before := configsWritten(t, i, id)
	go func() { defer close(done); f.Run(ctx) }()
	defer func() { stop(); <-done }()
	for end := time.Now().Add(10 * time.Second); configsWritten(t, i, id) == before; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the eye isn't told again after the start")
		}
	}
	for _, step := range []struct{ what, sql, want string }{
		{"at first", `SELECT 1`, `"the old one", new true`},
		{"both have the address", `WITH b AS (UPDATE bindings SET contested = true)
			INSERT INTO addresses (org_id, address_space_id, ip, contest_until, contests) VALUES ('acme', 'home', '192.0.2.1', 'infinity', '[{"macs":["00:00:5e:00:53:01","00:00:5e:00:53:02"]}]')`, `"the old one", new false`},
		{"one has it, the same as before", `WITH b AS (UPDATE bindings SET contested = false) UPDATE addresses SET contest_until = NULL, contests = '[]'`, `"the old one", new true`},
	} {
		exec(step.sql)
		var got string
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if got = told(); got == step.want {
				break
			}
		}
		if got != step.want {
			t.Fatalf("%s: the eye is told %s, want %s", step.what, got, step.want)
		}
		n := configsWritten(t, i, id)
		time.Sleep(300 * time.Millisecond)
		if more := configsWritten(t, i, id); more != n {
			t.Errorf("%s: %d more configs were written, and nothing had changed", step.what, more-n)
		}
	}
}

// Somebody goes back to the version before while a login is being changed, and changes a setting there. That version writes a config
// with the new login and without a word about the change, and notes nothing that would show it. After the upgrade, the eye is told
// again, without anybody touching anything, and only once.
func TestIntegrationChangesAreToldAgainAfterTheVersionBefore(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	id := eye.GetEyeId()
	i.SetAPI(false) // this test has one of its own
	secrets := server.NewDeviceSecrets(enrolltest.Secrets(t))
	addDevices(t, i, secrets, id)
	old, err := secrets.SealCredentials(user("the old one"), "acme", "router")
	if err != nil {
		t.Fatal(err)
	}
	const begin = `UPDATE infrastructure_snmp SET login_change_id = 'c', login_changed_at = now(), old_credentials = $1, old_version = 'v3', old_priv_protocol = 'aes128' WHERE infrastructure_device_id = 'router'`
	write := func(before, after func(tx pgx.Tx) error) {
		t.Helper()
		i.Tx(t, func(tx pgx.Tx) error {
			if err := before(tx); err != nil {
				return err
			}
			if _, err := i.Configs.Write(t.Context(), tx, "acme", id, 0); err != nil {
				return err
			}
			return after(tx)
		})
	}
	told := func() string {
		t.Helper()
		got, err := config(t, i, id, k, eye.GetApiCurveKey())
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range got.GetInfrastructureDevices() {
			if d.GetInfrastructureDeviceId() == "router" {
				return d.GetCredentials().GetUser().GetName() + ", then " + d.GetLoginChange().GetNewCredentials().GetUser().GetName()
			}
		}
		return "it isn't there"
	}
	const both = "the old one, then router"
	write(func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), begin, old)
		return err
	}, func(pgx.Tx) error { return nil })
	if got := told(); got != both {
		t.Fatalf("while its login is being changed, the eye is told %s", got)
	}
	// The version before knows none of these columns: it writes as if there were no change, and leaves them as they are.
	write(func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `UPDATE infrastructure_snmp SET login_change_id = NULL, old_credentials = NULL, old_version = NULL, old_priv_protocol = NULL WHERE infrastructure_device_id = 'router'`)
		return err
	}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), begin, old); err != nil {
			return err
		}
		_, err := tx.Exec(t.Context(), `UPDATE infrastructure_snmp SET next_withheld = '' WHERE infrastructure_device_id = 'router'`)
		return err
	})
	if got := told(); got != "router, then " {
		t.Fatalf("by the version before, the eye is told %s", got)
	}
	n := configsWritten(t, i, id)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan struct{})
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler), Every: 50 * time.Millisecond}
	go func() { defer close(done); f.Run(ctx) }()
	defer func() { stop(); <-done }()
	for end := time.Now().Add(10 * time.Second); told() != both; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("after the upgrade, the eye is still told %s", told())
		}
	}
	time.Sleep(400 * time.Millisecond)
	if more := configsWritten(t, i, id) - n; more != 1 {
		t.Errorf("%d configs were written after the upgrade, want 1", more)
	}
}

// People hear of a switch that nobody reads because its login is kept back, but not of every quarter of an hour in
// which two devices have one address. Whoever has excluded it knows.
func TestIntegrationPeopleHearOfUnreadSwitches(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	eye, err := enrollWith(t, dial(t, i), newKeys(t).request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	i.SetAPI(false)
	addDevices(t, i, server.NewDeviceSecrets(enrolltest.Secrets(t)), eye.GetEyeId())
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Only what it tells matters here, so nothing decides about the logins meanwhile.
	keeps := func(id, why string, minutes int) {
		t.Helper()
		exec(`UPDATE infrastructure_snmp SET withheld = $2, withheld_since = CASE WHEN $2 <> '' THEN now() - make_interval(mins => $3) END WHERE infrastructure_device_id = $1`, id, why, minutes)
	}
	told := func(what, want string) {
		t.Helper()
		if err := server.TellUnread(t.Context(), i.DB.App); err != nil {
			t.Fatal(err)
		}
		rows, err := i.DB.App.Query(t.Context(), `SELECT event FROM events WHERE type LIKE 'switch.%' ORDER BY occurred_at, event_id`)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for rows.Next() {
			var raw []byte
			ev := &eventsv1.Event{}
			if err := rows.Scan(&raw); err != nil || proto.Unmarshal(raw, ev) != nil {
				t.Fatal("an event can't be read")
			}
			if u := ev.GetSwitchUnread(); u != nil {
				got = append(got, u.GetName()+" isn't read by "+u.GetEyeName())
				if !strings.Contains(u.GetWhy(), "two devices") || u.GetHelp() == "" || time.Since(u.GetSince().AsTime()) < 15*time.Minute {
					t.Errorf("%s: people are told %v", what, u)
				}
			} else {
				got = append(got, ev.GetSwitchReadAgain().GetName()+" is read")
			}
		}
		if s := strings.Join(got, ", "); s != want {
			t.Errorf("%s, people have been told %q, want %q", what, s, want)
		}
	}
	told("at first", "")
	keeps("router", "contested_address", 14)
	told("after 14 minutes", "")
	keeps("router", "", 0)
	told("once that's over", "")
	keeps("router", "contested_address", 16)
	told("after 16 minutes", "Router isn't read by East")
	told("a minute later", "Router isn't read by East")
	keeps("router", "", 0)
	told("once it's read", "Router isn't read by East, Router is read")
	keeps("switch", "excluded", 600)
	keeps("router", "eye_not_let_in", 600)
	told("what somebody has done, or is told anyway", "Router isn't read by East, Router is read")
	keeps("switch", "contested_address", 600)
	keeps("router", "", 0)
	told("the other one", "Router isn't read by East, Router is read, Switch isn't read by East")
	const sofar = "Router isn't read by East, Router is read, Switch isn't read by East"
	exec(`UPDATE infrastructure_devices SET displaced_at = now(), by_network = true WHERE infrastructure_device_id = 'switch'`)
	told("other hardware is there now", sofar)
	exec(`UPDATE infrastructure_devices SET displaced_at = NULL, by_network = false WHERE infrastructure_device_id = 'switch'`)
	told("it's the old one again, and still waits", sofar+", Switch isn't read by East")
	exec(`UPDATE infrastructure_devices SET displaced_at = now(), by_network = true WHERE infrastructure_device_id = 'router'`)
	keeps("router", "contested_address", 600)
	told("nobody waits for a login where other hardware is", sofar+", Switch isn't read by East")
	exec(`UPDATE infrastructure_devices SET poller_eye_id = NULL WHERE infrastructure_device_id = 'switch'`)
	told("somebody has taken it from its eye", sofar+", Switch isn't read by East")

	// One that has gone silent gets its login again each day, to see whether it's back. That's no news before it has answered.
	exec(`UPDATE infrastructure_devices SET displaced_at = NULL, by_network = false WHERE infrastructure_device_id = 'router'`)
	const silent = sofar + ", Switch isn't read by East, Router isn't read by East"
	told("the router is waited for again", silent)
	exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) VALUES ('acme', 'router', now() - interval '3 days')`)
	for day := 2; day > 0; day-- {
		keeps("router", "", 0)
		exec(`INSERT INTO infrastructure_unanswered_days (org_id, infrastructure_device_id, day, at) VALUES ('acme', 'router', (now() - make_interval(days => $1))::date, now() - make_interval(days => $1))`, day)
		told("it has its login, and doesn't answer", silent)
		keeps("router", "contested_address", 600)
		told("it's kept back again", silent)
	}
	keeps("router", "", 0)
	told("it's asked once more", silent)
	exec(`UPDATE infrastructure_state SET answered_at = now() WHERE infrastructure_device_id = 'router'`)
	told("it has answered", silent+", Router is read")
	told("that's said once", silent+", Router is read")
}

// While two devices have a switch's address, its login is only for the engine that has signed there. A community string is
// only for whoever had the address when it was last clear, if the eye can ask for that. Nothing else narrows it down: an
// access point can make up another engine ID whenever it starts.
func TestIntegrationWhoMayHaveALogin(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	id := eye.GetEyeId()
	i.SetAPI(false) // this test has one of its own
	addDevices(t, i, server.NewDeviceSecrets(enrolltest.Secrets(t)), id)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE infrastructure_snmp SET priv_protocol = 'aes128'`)
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'd', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b', 'home', '192.0.2.1', '00:00:5e:00:53:01', 'd', 1, now(), now(), now(), '30 minutes')`)
	i.Tx(t, func(tx pgx.Tx) error {
		_, err := i.Configs.Write(t.Context(), tx, "acme", id, 0)
		return err
	})
	router := func() string {
		t.Helper()
		got, err := config(t, i, id, k, eye.GetApiCurveKey())
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range got.GetInfrastructureDevices() {
			if d.GetInfrastructureDeviceId() != "router" {
				continue
			}
			if d.GetCredentials() == nil {
				return "nobody"
			}
			return fmt.Sprintf("%s by %x", d.GetEngineId(), d.GetOnlyMac())
		}
		return "it isn't there"
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan struct{})
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler), Every: 50 * time.Millisecond}
	go func() { defer close(done); f.Run(ctx) }()
	defer func() { stop(); <-done }()
	for _, step := range []struct{ what, sql, want string }{
		{"at first", `SELECT 1`, " by "},
		{"it has signed", `UPDATE infrastructure_snmp SET engine_id = 'core'`, " by "},
		{"two have its address", `UPDATE bindings SET contested = true`, "core by "},
		{"it isn't clear any more what's there", `UPDATE infrastructure_snmp SET engine_id = NULL`, "nobody"},
		{"it has signed again", `UPDATE infrastructure_snmp SET engine_id = 'core2'`, "core2 by "},
		{"one has it", `UPDATE bindings SET contested = false`, " by "},
		{"a community string for one behind a router", `UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr]`, " by "},
		{"on a network of the eye", `WITH r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) SELECT 'acme', 'r', eye_id, 'hq', 'home', 'attached', '192.0.2.0/24', 'eth0' FROM eyes WHERE name = 'East')
			INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) SELECT 'acme', eye_id, 'eth0', '192.0.2.9', 24, true, false, now() FROM eyes WHERE name = 'East'`, " by 00005e005301"},
		{"the switch goes off; approved MAC still guards the eye", `UPDATE bindings SET closed_at = now(), close_reason = 'absent', relevant_until = now()`, " by 00005e005301"},
		{"another device takes over the address", `UPDATE bindings SET closed_at = NULL, close_reason = NULL, relevant_until = NULL, mac = '00:00:5e:00:53:02'`, "nobody"},
		{"an administrator approves the new MAC (added for stack/pair)", `UPDATE infrastructure_snmp SET approved_macs = array_append(approved_macs, '00:00:5e:00:53:02'::macaddr)`, " by 00005e005301"},
		{"an administrator removes the old MAC", `UPDATE infrastructure_snmp SET approved_macs = array_remove(approved_macs, '00:00:5e:00:53:01'::macaddr)`, " by 00005e005302"},
		{"two have it, and only a community string", `UPDATE bindings SET contested = true`, "nobody"},
		{"the eye isn't there any more", `WITH b AS (UPDATE bindings SET contested = false) DELETE FROM ranges`, " by "},
	} {
		exec(step.sql)
		var got string
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if got = router(); got == step.want {
				break
			}
		}
		if got != step.want {
			t.Fatalf("%s: the login is for %q, want %q", step.what, got, step.want)
		}
		n := configsWritten(t, i, id)
		time.Sleep(300 * time.Millisecond)
		if more := configsWritten(t, i, id); more != n || router() != step.want {
			t.Errorf("%s: %d more configs were written, and it's for %q", step.what, more-n, router())
		}
	}
}

// Finisher.lookAgain must record contest_held_at even when Excluded masks withheld
// so that lifting the exclusion later after a silent eye ended coverage does not leak the login.
func TestIntegrationFinisherTracksContestHeldUnderExclusion(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	eye, err := enrollWith(t, dial(t, i), newKeys(t).request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	id := eye.GetEyeId()
	i.SetAPI(false)
	addDevices(t, i, server.NewDeviceSecrets(enrolltest.Secrets(t)), id)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Exclude the router first and write its config -> withheld = 'excluded', contest_held_at = NULL.
	exec(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x-r', '192.0.2.1/32')`)
	i.Tx(t, func(tx pgx.Tx) error {
		_, err := i.Configs.Write(t.Context(), tx, "acme", id, 0)
		return err
	})
	// Now a contest starts at 192.0.2.1 while the exclusion is still active.
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'd', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, contested, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b', 'home', '192.0.2.1', '00:00:5e:00:53:01', 'd', 1, now(), true, now(), now(), '30 minutes')`)

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan struct{})
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler), Every: 50 * time.Millisecond}
	go func() { defer close(done); f.Run(ctx) }()
	defer func() { stop(); <-done }()

	var held bool
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if err := i.DB.App.QueryRow(t.Context(), `SELECT contest_held_at IS NOT NULL FROM infrastructure_snmp WHERE infrastructure_device_id = 'router'`).Scan(&held); err != nil {
			t.Fatal(err)
		}
		if held {
			break
		}
	}
	if !held {
		t.Errorf("Finisher.lookAgain did not record contest_held_at while withheld was masked by excluded")
	}
}

// Finisher.lookAgain's holdOnly path must take LockSettings and re-read Facts
// inside the transaction so a concurrent settings update moving a switch to a clean IP cannot have
// its withheld/contest_held_at overwritten with stale pre-lock facts.
func TestIntegrationFinisherHoldOnlyTakesSettingsLock(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	eye, err := enrollWith(t, dial(t, i), newKeys(t).request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	id := eye.GetEyeId()
	i.SetAPI(false)
	addDevices(t, i, server.NewDeviceSecrets(enrolltest.Secrets(t)), id)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Exclude the router and write its config -> withheld = 'excluded', contest_held_at = NULL.
	exec(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x-r', '192.0.2.1/32')`)
	i.Tx(t, func(tx pgx.Tx) error {
		_, err := i.Configs.Write(t.Context(), tx, "acme", id, 0)
		return err
	})
	// Contest starts at 192.0.2.1 while exclusion is active -> lookAgain will put router into holdOnly.
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'd', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, contested, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b', 'home', '192.0.2.1', '00:00:5e:00:53:01', 'd', 1, now(), true, now(), now(), '30 minutes')`)

	// Concurrent settings transaction takes LockSettings and moves the router to a clean IP (192.0.2.50),
	// holding the row lock on infrastructure_snmp until it commits.
	moveTx, err := i.DB.App.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = moveTx.Rollback(t.Context()) }()
	if err := server.LockSettings(t.Context(), moveTx, "acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := moveTx.Exec(t.Context(), `UPDATE infrastructure_devices SET address = '192.0.2.50' WHERE org_id = 'acme' AND infrastructure_device_id = 'router'`); err != nil {
		t.Fatal(err)
	}
	if _, err := moveTx.Exec(t.Context(), `UPDATE infrastructure_snmp SET withheld = '', contest_held_at = NULL WHERE org_id = 'acme' AND infrastructure_device_id = 'router'`); err != nil {
		t.Fatal(err)
	}

	// Start Finisher while moveTx is open: without LockSettings+re-read, lookAgain reads the pre-move
	// contested/excluded state, blocks on infrastructure_snmp's row lock, and clobbers withheld/contest_held_at
	// as soon as moveTx commits. Every is long so only that one lookAgain pass runs.
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan struct{})
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler), Every: time.Hour}
	go func() { defer close(done); f.Run(ctx) }()
	defer func() { stop(); <-done }()

	// Wait until Finisher's lookAgain transaction is actively blocked on either LockSettings or the row lock.
	var blocked bool
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(15 * time.Millisecond) {
		if err := i.DB.App.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid)))`,
			int32(moveTx.Conn().PgConn().PID())).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
	}
	if !blocked {
		t.Fatal("Finisher.lookAgain never blocked on moveTx")
	}
	if err := moveTx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Give the unblocked single lookAgain pass time to complete before stopping Finisher.
	time.Sleep(250 * time.Millisecond)
	stop()
	<-done

	var withheld string
	var held bool
	if err := i.DB.App.QueryRow(t.Context(), `SELECT withheld, contest_held_at IS NOT NULL FROM infrastructure_snmp WHERE org_id = 'acme' AND infrastructure_device_id = 'router'`).Scan(&withheld, &held); err != nil {
		t.Fatal(err)
	}
	if withheld != "" || held {
		t.Errorf("r2-5) stale holdOnly clobbered moved switch: withheld=%q contest_held_at_set=%v, want empty/false", withheld, held)
	}
}
