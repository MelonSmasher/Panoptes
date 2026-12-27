//go:build integration

package server_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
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
	exec(`INSERT INTO eye_network_reports (org_id, eye_id, network_id, interface, state, since, members_there)
		VALUES ('acme', $1, 'a', 'eth0', 'another', now(), 0)`, eye.GetEyeId())
	told("while the eye is elsewhere", "")
	exec(`DELETE FROM eye_network_reports WHERE eye_id = $1`, eye.GetEyeId())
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

	// It went out of service because it was silent, and is only back because its eye is shut out. That's no news either, until it has answered.
	exec(`UPDATE infrastructure_devices SET unheard_since = now() + interval '1 minute' WHERE infrastructure_device_id = 'router'`)
	keeps("router", "contested_address", 600)
	told("it's back without a sign", silent+", Router is read")
	// Something else shows that it's there. As long as its login is kept back, it can't answer to its eye.
	exec(`INSERT INTO infrastructure_contact (org_id, infrastructure_device_id, confirmed_at) VALUES ('acme', 'router', now() + interval '2 minutes') ON CONFLICT (org_id, infrastructure_device_id) DO UPDATE SET confirmed_at = EXCLUDED.confirmed_at`)
	told("it's there", silent+", Router is read, Router isn't read by East")
}

// An eye is told who made a device as soon as that's known, if there are places to ask for more. It takes one config for each change.
func TestIntegrationWhoMadeWhatAnEyeReads(t *testing.T) {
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
	exec := func(sql string) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'd', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	exec(`UPDATE infrastructure_devices SET device_id = 'd' WHERE infrastructure_device_id = 'router'`)
	// A storage box and a printer, which are read by themselves.
	login, err := server.NewSingleSecrets(enrolltest.Secrets(t)).SealLogin(user("box"), "acme", "login")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.DB.App.Exec(t.Context(), `INSERT INTO single_snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'login', 'Boxes', $1, 'v3', 'box', 'sha256', 'aes128')`, login); err != nil {
		t.Fatal(err)
	}
	for n, one := range []string{"box", "printer"} {
		exec(fmt.Sprintf(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', '%s', 1, 'mac', 'active', now(), false, now(), now(), now())`, one))
		exec(fmt.Sprintf(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
			VALUES ('acme', 'b-%[1]s', 'home', '192.0.2.3%[2]d', '00:00:5e:00:53:3%[2]d', '%[1]s', 1, now(), now(), now(), '30 minutes')`, one, n))
		exec(fmt.Sprintf(`INSERT INTO single_approvals (org_id, device_id, generation, address_space_id, ip, port, eye_id, login_id, kind, v3, approved_mac, check_mac, engine_id, said_version)
			VALUES ('acme', '%[1]s', 'gen-%[1]s', 'home', '192.0.2.3%[2]d', 161, '%[3]s', 'login', %[4]d, true, '00:00:5e:00:53:3%[2]d', false, '\x80001f8801020304'::bytea, '')`, one, n, id, 3-2*n))
	}
	i.Tx(t, func(tx pgx.Tx) error {
		_, err := i.Configs.Write(t.Context(), tx, "acme", id, 0)
		return err
	})
	made := func() string {
		t.Helper()
		got, err := config(t, i, id, k, eye.GetApiCurveKey())
		if err != nil {
			t.Fatal(err)
		}
		var all []string
		for _, d := range got.GetInfrastructureDevices() {
			all = append(all, d.GetInfrastructureDeviceId()+" "+d.GetKnownMaker())
		}
		for _, d := range got.GetSingleDevices() {
			all = append(all, d.GetTarget().GetDeviceId()+" "+d.GetKnownMaker())
		}
		return strings.Join(all, ", ")
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler), Every: 50 * time.Millisecond}
	go func() { defer close(done); f.Run(ctx) }()
	defer func() { stop(); <-done }()
	for _, step := range []struct {
		what, sql, want string
		configs         int
	}{
		{"nobody knows", `SELECT 1`, "router , switch , box , printer ", 0},
		{"by a rule", `INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'd', 'maker', 'Synology', 0.7, true, 'vendor', '', '[]')`, "router Synology, switch , box , printer ", 1},
		{"it's surer", `UPDATE device_facts SET confidence = 1, probably = false`, "router Synology, switch , box , printer ", 0},
		{"somebody without places", `UPDATE device_facts SET value = 'Example'`, "router , switch , box , printer ", 1},
		{"another one", `UPDATE device_facts SET value = 'Example Two'`, "router , switch , box , printer ", 0},
		{"and back", `UPDATE device_facts SET value = 'QNAP'`, "router QNAP, switch , box , printer ", 1},
		{"a storage box and a printer", `INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) SELECT 'acme', d, 'maker', 'Synology', 1, false, 'mdns', '', '[]' FROM unnest(ARRAY['box', 'printer']) AS d`,
			"router QNAP, switch , box Synology, printer ", 1},
		{"it says something there", `UPDATE single_approvals SET said_model = 'DS999+', said_version = 'DSM 9.8-98765' WHERE device_id = 'box'`, "router QNAP, switch , box Synology, printer ", 0},
		{"it was somebody else's", `UPDATE device_facts SET value = 'Example' WHERE device_id = 'box'`, "router QNAP, switch , box , printer ", 1},
		{"its login is gone", `WITH gone AS (DELETE FROM single_snmp_logins) UPDATE device_facts SET value = 'Synology' WHERE device_id = 'box'`, "router QNAP, switch , box , printer ", 0},
	} {
		before := configsWritten(t, i, id)
		exec(step.sql)
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && made() != step.want; time.Sleep(20 * time.Millisecond) {
		}
		time.Sleep(300 * time.Millisecond)
		if got, n := made(), configsWritten(t, i, id)-before; got != step.want || n != step.configs {
			t.Errorf("%s: %q after %d configs, want %q after %d", step.what, got, n, step.want, step.configs)
		}
	}
	var said string
	if err := i.DB.App.QueryRow(t.Context(), `SELECT said_model || said_version FROM single_approvals WHERE device_id = 'box'`).Scan(&said); err != nil || said != "" {
		t.Errorf("what it said at another maker's place is still there: %q, %v", said, err)
	}
}

// While two devices have a switch's address, its login is only for the engine that has signed there. A community string is
// only for whoever had the address when it was last clear, if the eye can ask for that. Nothing else narrows it down: an
// access point can make up another engine ID whenever it starts. That's for older eyes: a newer one asks who has the address.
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
	exec(`INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, applied_config_version, guard_state, asks_for_own_macs) VALUES ('acme', $1, now(), now(), 0, 'ok', false)`, id) // it's an older one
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

// Finisher.lookAgain keeps single-device logins in step with contention, pinned v3 engines,
// attached IPv4 OnlyMac, and auth_failed; mayuse.InContest includes contested single approvals.
func TestIntegrationSingleLoginsComeAndGo(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	id := eye.GetEyeId()
	i.SetAPI(false)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface)
		VALUES ('acme', 'r1', $1, 'hq', 'home', 'attached', '192.0.2.0/24', 'eth0')`, id)
	exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since)
		VALUES ('acme', $1, 'eth0', '192.0.2.9', 24, true, false, now())`, id)
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'ups-v3', 1, 'mac', 'active', now(), false, now(), now(), now()),
		       ('acme', 'ups-v2', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b-v3', 'home', '192.0.2.21', '00:00:5e:00:53:21', 'ups-v3', 1, now(), now(), now(), '5 minutes'),
		       ('acme', 'b-v2', 'home', '192.0.2.22', '00:00:5e:00:53:22', 'ups-v2', 1, now(), now(), now(), '5 minutes')`)

	sg := server.NewSingleSecrets(enrolltest.Secrets(t))
	v3Creds := &enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_User{User: &enrollv1.SnmpUser{
		Name:           "ups-ro",
		AuthProtocol:   enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA256,
		AuthPassphrase: "auth-password",
		PrivProtocol:   enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES128,
		PrivPassphrase: "priv-password",
	}}}
	v2Creds := &enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_Community{Community: &enrollv1.SnmpCommunity{Community: "ups-public"}}}
	v3Blob, err := sg.SealLogin(v3Creds, "acme", "login-v3")
	if err != nil {
		t.Fatal(err)
	}
	v2Blob, err := sg.SealLogin(v2Creds, "acme", "login-v2")
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO single_snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol)
		VALUES ('acme', 'login-v3', 'UPS-V3', $1, 'v3', 'ups-ro', 'sha256', 'aes128'),
		       ('acme', 'login-v2', 'UPS-V2', $2, 'v2c', '', '', '')`, v3Blob, v2Blob)
	exec(`INSERT INTO single_approvals (org_id, device_id, generation, address_space_id, ip, port, eye_id, login_id, kind, v3, approved_mac, check_mac, engine_id)
		VALUES ('acme', 'ups-v3', 'gen-v3', 'home', '192.0.2.21', 161, $1, 'login-v3', 2, true, '00:00:5e:00:53:21', false, '\x80001f8801020304'::bytea),
		       ('acme', 'ups-v2', 'gen-v2', 'home', '192.0.2.22', 161, $1, 'login-v2', 2, false, '00:00:5e:00:53:22', true, NULL)`, id)
	i.Tx(t, func(tx pgx.Tx) error {
		_, err := i.Configs.Write(t.Context(), tx, "acme", id, 0)
		return err
	})
	singleByID := func(devID string) *enrollv1.SingleDevice {
		t.Helper()
		got, err := config(t, i, id, k, eye.GetApiCurveKey())
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range got.GetSingleDevices() {
			if d.GetTarget().GetDeviceId() == devID {
				return d
			}
		}
		return nil
	}

	if d := singleByID("ups-v3"); d == nil || !bytes.Equal(d.GetEngineId(), []byte{0x80, 0x00, 0x1f, 0x88, 0x01, 0x02, 0x03, 0x04}) {
		t.Fatalf("initial ups-v3 = %v, want pinned engine", d)
	}
	if d := singleByID("ups-v2"); d == nil || !bytes.Equal(d.GetOnlyMac(), []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x22}) {
		t.Fatalf("initial ups-v2 = %v, want OnlyMac 00005e005322", d)
	}

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan struct{})
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler), Every: 50 * time.Millisecond}
	go func() { defer close(done); f.Run(ctx) }()
	defer func() { stop(); <-done }()

	// Contention on both addresses: pinned v3 stays allowed (with pinned engine_id),
	// while v2c is withheld by Finisher.lookAgain; InContest reports true for ups-v3.
	exec(`INSERT INTO addresses (org_id, address_space_id, ip, contest_until)
		VALUES ('acme', 'home', '192.0.2.21', 'infinity'), ('acme', 'home', '192.0.2.22', 'infinity')`)
	// Note: single_end deletes unpinned/v2c approvals on addresses contest_until='infinity', while pinned v3 survives!
	if in, err := mayuse.InContest(t.Context(), i.DB.App, "acme", "ups-v3"); err != nil || !in {
		t.Errorf("mayuse.InContest(ups-v3) = (%t, %v), want (true, nil)", in, err)
	}
	for end := time.Now().Add(10 * time.Second); singleByID("ups-v2") != nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("v2c single approval stayed in EyeConfig during contention")
		}
	}
	if d := singleByID("ups-v3"); d == nil || !bytes.Equal(d.GetEngineId(), []byte{0x80, 0x00, 0x1f, 0x88, 0x01, 0x02, 0x03, 0x04}) {
		t.Errorf("pinned v3 single approval lost during contention: %v", d)
	}

	// auth_failed marks eye incomplete and Finisher omits ups-v3.
	exec(`UPDATE single_approvals SET auth_failed = true WHERE org_id = 'acme' AND device_id = 'ups-v3'`)
	for end := time.Now().Add(10 * time.Second); singleByID("ups-v3") != nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("auth_failed single approval stayed in EyeConfig")
		}
	}
}

// Configs.Write and ingest single.Lock/Accept both acquire single_approvals before eyes so
// concurrent config writes (noteSingleTold) and ingest updates (single_refresh) never deadlock.
func TestIntegrationSingleConfigsWriteAndIngestNoDeadlock(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	eyeID := eye.GetEyeId()
	i.SetAPI(false)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface)
		VALUES ('acme', 'r1', $1, 'hq', 'home', 'attached', '192.0.2.0/24', 'eth0')`, eyeID)
	exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since)
		VALUES ('acme', $1, 'eth0', '192.0.2.9', 24, true, false, now())`, eyeID)
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'ups-dl', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b-dl', 'home', '192.0.2.30', '00:00:5e:00:53:30', 'ups-dl', 1, now(), now(), now(), '5 minutes')`)
	sg := server.NewSingleSecrets(enrolltest.Secrets(t))
	v3Creds := &enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_User{User: &enrollv1.SnmpUser{
		Name: "ups-ro", AuthProtocol: enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA256, AuthPassphrase: "auth-password",
		PrivProtocol: enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES128, PrivPassphrase: "priv-password",
	}}}
	blob, err := sg.SealLogin(v3Creds, "acme", "login-dl")
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO single_snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol)
		VALUES ('acme', 'login-dl', 'UPS-DL', $1, 'v3', 'ups-ro', 'sha256', 'aes128')`, blob)
	exec(`INSERT INTO single_approvals (org_id, device_id, generation, address_space_id, ip, port, eye_id, login_id, kind, v3, approved_mac, issued_at)
		VALUES ('acme', 'ups-dl', 'gen-dl', 'home', '192.0.2.30', 161, $1, 'login-dl', 2, true, '00:00:5e:00:53:30', now() - interval '1 hour')`, eyeID)

	target := &envelopev1.SingleTarget{
		DeviceId: "ups-dl", AddressSpaceId: "home",
		Ip: netip.MustParseAddr("192.0.2.30").AsSlice(), Port: 161, ApprovalGeneration: "gen-dl",
	}
	eng := &envelopev1.SnmpEngine{Id: []byte{0x80, 0x00, 0x1f, 0x88, 0x09, 0x09, 0x09, 0x09}}

	// Run 30 concurrent pairs of Configs.Write (noteSingleTold + lockEye) and single.Lock/Accept (single_refresh on eyes).
	for round := range 30 {
		// Reset engine_id & told_engine & eyes.config_incomplete_since so BOTH sides always write their conflicting tables!
		exec(`UPDATE single_approvals SET engine_id = NULL, told_engine = NULL, auth_failed = false, high_sequence = $1 WHERE org_id = 'acme' AND device_id = 'ups-dl'`, round*2)
		exec(`UPDATE eyes SET config_incomplete_since = NULL WHERE org_id = 'acme' AND eye_id = $1`, eyeID)

		start := make(chan struct{})
		errs := make(chan error, 2)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			tx, err := i.DB.App.Begin(t.Context())
			if err != nil {
				errs <- err
				return
			}
			defer func() { _ = tx.Rollback(t.Context()) }()
			if _, err := i.Configs.Write(t.Context(), tx, "acme", eyeID, 0); err != nil {
				errs <- fmt.Errorf("Configs.Write: %w", err)
				return
			}
			errs <- tx.Commit(t.Context())
		}()
		go func() {
			defer wg.Done()
			<-start
			tx, err := i.DB.App.Begin(t.Context())
			if err != nil {
				errs <- err
				return
			}
			defer func() { _ = tx.Rollback(t.Context()) }()
			seq := uint64(round*2 + 1) //nolint:gosec // non-negative
			ok, err := single.Lock(t.Context(), tx, "acme", "hq", eyeID, target, seq)
			if err != nil {
				errs <- fmt.Errorf("single.Lock: %w", err)
				return
			}
			if ok {
				now := time.Now()
				chunk := &envelopev1.SnapshotChunk{
					Header: &envelopev1.SnapshotHeader{
						SnapshotId:  fmt.Sprintf("snap-dl-%d", round),
						Method:      envelopev1.Method_METHOD_SINGLE,
						Target:      &envelopev1.Target{Target: &envelopev1.Target_Single{Single: target}},
						StartedAt:   timestamppb.New(now.Add(-time.Second)),
						CompletedAt: timestamppb.New(now),
						Complete:    true,
						SnmpEngine:  eng,
					},
					ChunkCount: 1,
					Rows: &envelopev1.SnapshotChunk_Single{Single: &envelopev1.SingleRows{
						Sequence: seq,
						Groups: []*envelopev1.Group{{
							MibObject: "upsOutputSource", Sequence: seq, ObservedAt: timestamppb.New(now), Complete: true,
							Cells: []*envelopev1.Cell{{Column: "upsOutputSource", Value: &envelopev1.Cell_Number{Number: 3}}},
						}},
					}},
				}
				if err := single.Accept(t.Context(), tx, "acme", eyeID, chunk, now, now); err != nil {
					errs <- fmt.Errorf("single.Accept: %w", err)
					return
				}
			}
			errs <- tx.Commit(t.Context())
		}()
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("round %d concurrent Configs.Write vs ingest failed: %v", round, err)
			}
		}
	}
}

// Forged unsigned SNMPv3 answers for a pinned device must not revoke or permanently disable
// polling on a single packet; sustained AUTH refusals (>=3 spanning >=1h) set auth_failed;
// TellSingleUnread emits device.single_unread once after 1h and device.single_read_again once read again.
func TestIntegrationSinglePinnedV3ForgedAnswersAndUnreadEvents(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	eyeID := eye.GetEyeId()
	i.SetAPI(false)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface)
		VALUES ('acme', 'r-spoof', $1, 'hq', 'home', 'attached', '192.0.2.0/24', 'eth0')`, eyeID)
	exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since)
		VALUES ('acme', $1, 'eth0', '192.0.2.9', 24, true, false, now())`, eyeID)
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'ups-spoof', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b-spoof', 'home', '192.0.2.40', '00:00:5e:00:53:40', 'ups-spoof', 1, now(), now(), now(), '5 minutes')`)
	exec(`INSERT INTO single_approvals (org_id, device_id, generation, address_space_id, ip, port, eye_id, login_id, kind, v3, approved_mac, engine_id, issued_at)
		VALUES ('acme', 'ups-spoof', 'gen-spoof', 'home', '192.0.2.40', 161, $1, 'login-sp', 2, true, '00:00:5e:00:53:40', '\x80001f8801020304'::bytea, now() - interval '2 hours')`, eyeID)

	target := &envelopev1.SingleTarget{
		DeviceId: "ups-spoof", AddressSpaceId: "home",
		Ip: netip.MustParseAddr("192.0.2.40").AsSlice(), Port: 161, ApprovalGeneration: "gen-spoof",
	}
	eng := &envelopev1.SnmpEngine{Id: []byte{0x80, 0x00, 0x1f, 0x88, 0x01, 0x02, 0x03, 0x04}}

	accept := func(seq uint64, when time.Time, errCode envelopev1.SnapshotErrorCode, okGroup bool) error {
		t.Helper()
		var out error
		i.Tx(t, func(tx pgx.Tx) error {
			locked, err := single.Lock(t.Context(), tx, "acme", "hq", eyeID, target, seq)
			if err != nil {
				return err
			}
			if !locked {
				out = errors.New("lock returned false")
				return nil
			}
			h := &envelopev1.SnapshotHeader{
				SnapshotId:  fmt.Sprintf("snap-sp-%d", seq),
				Method:      envelopev1.Method_METHOD_SINGLE,
				Target:      &envelopev1.Target{Target: &envelopev1.Target_Single{Single: target}},
				StartedAt:   timestamppb.New(when.Add(-time.Second)),
				CompletedAt: timestamppb.New(when),
				Complete:    okGroup,
			}
			if errCode != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSPECIFIED {
				h.Errors = []*envelopev1.SnapshotError{{Code: errCode}}
			}
			var groups []*envelopev1.Group
			if okGroup {
				h.SnmpEngine = eng
				groups = []*envelopev1.Group{{
					MibObject: "upsOutputSource", Sequence: seq, ObservedAt: timestamppb.New(when), Complete: true,
					Cells: []*envelopev1.Cell{{Column: "upsOutputSource", Value: &envelopev1.Cell_Number{Number: 3}}},
				}}
			}
			out = single.Accept(t.Context(), tx, "acme", eyeID, &envelopev1.SnapshotChunk{
				Header: h, ChunkCount: 1,
				Rows: &envelopev1.SnapshotChunk_Single{Single: &envelopev1.SingleRows{Sequence: seq, Groups: groups}},
			}, when, when)
			return nil
		})
		return out
	}

	base := time.Now().UTC().Add(-90 * time.Minute)

	// 1. One forged OTHER_DEVICE on pinned v3 does NOT revoke the approval.
	if err := accept(1, base, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE, false); !errors.Is(err, single.Refusal("other_device")) {
		t.Fatalf("pinned v3 OTHER_DEVICE = %v, want Refusal(other_device)", err)
	}
	var stillThere bool
	if err := i.DB.App.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM single_approvals WHERE org_id='acme' AND device_id='ups-spoof')`).Scan(&stillThere); err != nil || !stillThere {
		t.Fatalf("pinned v3 approval was revoked by single OTHER_DEVICE (exists=%t, err=%v)", stillThere, err)
	}

	// 2. Two AUTH refusals within 30 minutes do NOT set auth_failed.
	if err := accept(2, base.Add(5*time.Minute), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, false); err != nil {
		t.Fatalf("1st AUTH refusal: %v", err)
	}
	if err := accept(3, base.Add(35*time.Minute), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, false); err != nil {
		t.Fatalf("2nd AUTH refusal: %v", err)
	}
	var authFailed bool
	var refusalCount int
	if err := i.DB.App.QueryRow(t.Context(), `SELECT auth_failed, auth_refusal_count FROM single_approvals WHERE org_id='acme' AND device_id='ups-spoof'`).Scan(&authFailed, &refusalCount); err != nil {
		t.Fatal(err)
	}
	if authFailed || refusalCount != 2 {
		t.Fatalf("after 2 AUTH refusals in 30m: auth_failed=%t count=%d, want false, 2", authFailed, refusalCount)
	}

	// 3. TellSingleUnread emits device.single_unread ONCE (because issued_at was 2h ago and never read). Its eye is gone, too, so
	// that's why, and not what the eye said last.
	last, err := proto.Marshal(&eyev1.Heartbeat{SingleDeviceProblems: []*eyev1.SingleDeviceProblem{{DeviceId: "ups-spoof", Message: "its address is excluded"}}})
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, guard_state, heartbeat) VALUES ('acme', $1, now() - interval '90 minutes', now(), 'ok', $2)
		ON CONFLICT (org_id, eye_id) DO UPDATE SET received_at = excluded.received_at, heartbeat = excluded.heartbeat`, eyeID, last)
	exec(`INSERT INTO eye_network_reports (org_id, eye_id, network_id, interface, state, since, members_there)
		VALUES ('acme', $1, 'a', 'eth0', 'another', now(), 0)`, eyeID)
	if err := server.TellSingleUnread(t.Context(), i.DB.App); err != nil {
		t.Fatal(err)
	}
	var toldAway bool
	if err := i.DB.App.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM events WHERE type = 'device.single_unread')`).Scan(&toldAway); err != nil || toldAway {
		t.Fatalf("an unread device while its eye was elsewhere: %v, %v", toldAway, err)
	}
	exec(`DELETE FROM eye_network_reports WHERE eye_id = $1`, eyeID)
	if err := server.TellSingleUnread(t.Context(), i.DB.App); err != nil {
		t.Fatal(err)
	}
	if err := server.TellSingleUnread(t.Context(), i.DB.App); err != nil {
		t.Fatal(err)
	}
	var unreadCount int
	if err := i.DB.App.QueryRow(t.Context(), `SELECT count(*) FROM events WHERE org_id='acme' AND device_id='ups-spoof' AND type='device.single_unread'`).Scan(&unreadCount); err != nil {
		t.Fatal(err)
	}
	if unreadCount != 1 {
		t.Fatalf("device.single_unread count = %d, want 1", unreadCount)
	}
	var raw []byte
	if err := i.DB.App.QueryRow(t.Context(), `SELECT event FROM events WHERE org_id='acme' AND device_id='ups-spoof' AND type='device.single_unread'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	because := func(raw []byte, want string) {
		t.Helper()
		unread := &eventsv1.Event{}
		if err := proto.Unmarshal(raw, unread); err != nil {
			t.Fatal(err)
		}
		if why := unread.GetDeviceSingleUnread().GetWhy(); !strings.HasPrefix(why, want) {
			t.Errorf("why nobody reads it: %q, want %q", why, want)
		}
	}
	because(raw, "its eye is offline")
	// One that went to another address: its page asks whether it's still the same, whatever is wrong at the old one.
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'ups-moved', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b-moved', 'home', '192.0.2.42', '00:00:5e:00:53:42', 'ups-moved', 1, now(), now(), now(), '5 minutes')`)
	exec(`INSERT INTO single_approvals (org_id, device_id, generation, address_space_id, ip, port, eye_id, login_id, kind, v3, issued_at, withheld)
		VALUES ('acme', 'ups-moved', 'gen-moved', 'home', '192.0.2.41', 161, $1, 'login-sp', 2, true, now() - interval '2 hours', 'excluded')`, eyeID)
	if err := server.TellSingleUnread(t.Context(), i.DB.App); err != nil {
		t.Fatal(err)
	}
	if err := i.DB.App.QueryRow(t.Context(), `SELECT event FROM events WHERE org_id='acme' AND device_id='ups-moved' AND type='device.single_unread'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	because(raw, "it has a new address")

	// 4. A valid signed reading clears auth_refusal_count, records last_read_at, and triggers device.single_read_again ONCE.
	if err := accept(4, time.Now().UTC(), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSPECIFIED, true); err != nil {
		t.Fatalf("valid reading: %v", err)
	}
	if err := i.DB.App.QueryRow(t.Context(), `SELECT auth_failed, auth_refusal_count FROM single_approvals WHERE org_id='acme' AND device_id='ups-spoof'`).Scan(&authFailed, &refusalCount); err != nil {
		t.Fatal(err)
	}
	if authFailed || refusalCount != 0 {
		t.Fatalf("after valid reading: auth_failed=%t count=%d, want false, 0", authFailed, refusalCount)
	}
	if err := server.TellSingleUnread(t.Context(), i.DB.App); err != nil {
		t.Fatal(err)
	}
	if err := server.TellSingleUnread(t.Context(), i.DB.App); err != nil {
		t.Fatal(err)
	}
	var readAgainCount int
	if err := i.DB.App.QueryRow(t.Context(), `SELECT count(*) FROM events WHERE org_id='acme' AND device_id='ups-spoof' AND type='device.single_read_again'`).Scan(&readAgainCount); err != nil {
		t.Fatal(err)
	}
	if readAgainCount != 1 {
		t.Fatalf("device.single_read_again count = %d, want 1", readAgainCount)
	}

	// 5. Three AUTH refusals spanning >= 1 hour DO set auth_failed = true.
	if err := accept(5, base.Add(10*time.Minute), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, false); err != nil {
		t.Fatalf("refusal 1: %v", err)
	}
	if err := accept(6, base.Add(40*time.Minute), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, false); err != nil {
		t.Fatalf("refusal 2: %v", err)
	}
	if err := accept(7, base.Add(75*time.Minute), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, false); err != nil {
		t.Fatalf("refusal 3: %v", err)
	}
	if err := i.DB.App.QueryRow(t.Context(), `SELECT auth_failed, auth_refusal_count FROM single_approvals WHERE org_id='acme' AND device_id='ups-spoof'`).Scan(&authFailed, &refusalCount); err != nil {
		t.Fatal(err)
	}
	if !authFailed || refusalCount != 3 {
		t.Fatalf("after 3 AUTH refusals over 65m: auth_failed=%t count=%d, want true, 3", authFailed, refusalCount)
	}
}

// An eye that enrolls again ends what it reads one by one. Ingest can have one of those approvals, and need the eye next. So
// the function takes the approvals first.
func TestIntegrationEnrollingAgainLocksApprovalsFirst(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	first := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), first.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	i.SetAPI(false)
	for _, sql := range []string{
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'ups', 1, 'mac', 'active', now(), false, now(), now(), now())`,
		`INSERT INTO single_approvals (org_id, device_id, generation, address_space_id, ip, port, eye_id, login_id, kind, v3) SELECT 'acme', 'ups', 'g', 'home', '192.0.2.40', 161, eye_id, 'l', 2, true FROM eyes`,
	} {
		if _, err := i.DB.App.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	request, client := newKeys(t).request(t, i.Token(t, server.TokenRequest{EyeID: eye.GetEyeId()}), "East"), dial(t, i)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	ingest, err := i.DB.App.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ingest.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := ingest.Exec(ctx, `SELECT FROM single_approvals FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := enrollWith(t, client, request)
		done <- err
	}()
	for waiting := false; !waiting; time.Sleep(5 * time.Millisecond) {
		if err := ingest.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid() = ANY (pg_blocking_pids(pid)))`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ingest.Exec(ctx, `SELECT FROM eyes FOR NO KEY UPDATE NOWAIT`); err != nil {
		t.Errorf("the eye enrolls with its row, and waits for an approval: %v", err)
	}
	if err := ingest.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var why string
	if err := i.DB.App.QueryRow(ctx, `SELECT why FROM single_endings`).Scan(&why); err != nil || why != "eye" {
		t.Errorf("it ended because of %q, %v", why, err)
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

// When giveOrTake hits ErrNotEnrolled for a shut-out eye, it must re-read SingleFacts inside
// LockSettings rather than passing stale pre-lock singleChanged to noteSingleTold.
func TestIntegrationFinisherShutOutEyeSingleReReadsInsideLock(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	east, err := enrollWith(t, dial(t, i), newKeys(t).request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	west, err := enrollWith(t, dial(t, i), newKeys(t).request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "West"))
	if err != nil {
		t.Fatal(err)
	}
	i.SetAPI(false)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	sg := server.NewSingleSecrets(enrolltest.Secrets(t))
	v3Creds := &enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_User{User: &enrollv1.SnmpUser{
		Name: "ups-ro", AuthProtocol: enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA256, AuthPassphrase: "auth-password",
		PrivProtocol: enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES128, PrivPassphrase: "priv-password",
	}}}
	blob, err := sg.SealLogin(v3Creds, "acme", "login-ups")
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'ups-moved', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	exec(`INSERT INTO single_snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol)
		VALUES ('acme', 'login-ups', 'UPS login', $1, 'v3', 'ups-ro', 'sha256', 'aes128')`, blob)
	// Shut out east first, then insert the approval on east with withheld = '' so lookAgain will
	// try to call giveOrTake(east) and hit ErrNotEnrolled.
	exec(`UPDATE eye_keys SET revoked_at = now() WHERE org_id = 'acme' AND eye_id = $1`, east.GetEyeId())
	exec(`INSERT INTO single_approvals (org_id, device_id, generation, address_space_id, ip, port, eye_id, login_id, kind, v3, withheld)
		VALUES ('acme', 'ups-moved', 'gen-moved', 'home', '192.0.2.60', 161, $1, 'login-ups', 2, true, '')`, east.GetEyeId())

	// Concurrent settings transaction takes LockSettings and moves ups-moved to west (enrolled, approved)
	// with withheld = ''.
	moveTx, err := i.DB.App.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = moveTx.Rollback(t.Context()) }()
	if err := server.LockSettings(t.Context(), moveTx, "acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := moveTx.Exec(t.Context(), `UPDATE single_approvals SET eye_id = $1, withheld = '' WHERE org_id = 'acme' AND device_id = 'ups-moved'`, west.GetEyeId()); err != nil {
		t.Fatal(err)
	}

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan struct{})
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler), Every: time.Hour}
	go func() { defer close(done); f.Run(ctx) }()
	defer func() { stop(); <-done }()

	// Wait until Finisher's giveOrTake(east) is blocked on moveTx's LockSettings.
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
		t.Fatal("Finisher.giveOrTake never blocked on moveTx")
	}
	if err := moveTx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	stop()
	<-done

	var withheld string
	if err := i.DB.App.QueryRow(t.Context(), `SELECT withheld FROM single_approvals WHERE org_id = 'acme' AND device_id = 'ups-moved'`).Scan(&withheld); err != nil {
		t.Fatal(err)
	}
	if withheld != "" {
		t.Errorf("stale singleChanged clobbered moved single approval: withheld=%q, want empty", withheld)
	}
}
