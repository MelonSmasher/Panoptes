//go:build integration

package doctor

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/relay"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// examine runs the doctor on an installation with this database, and returns what it writes.
func examine(t *testing.T, env map[string]string) (int, string) {
	t.Helper()
	settings := roles.NewSettings(func(name string) (string, bool) { v, ok := env[name]; return v, ok })
	var out bytes.Buffer
	n := 0
	err := roles.Once(settings, slog.New(slog.DiscardHandler), func(e *roles.Env) error {
		var err error
		n, err = Examine(t.Context(), e, &out)
		return err
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, &out)
	}
	return n, out.String()
}

func TestIntegrationExamine(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id)
			SELECT 'acme', name, 'hq', name, 'lan' FROM unnest(ARRAY['attic', 'barn', 'gone']) AS name`,
		`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at, revoked_at)
			SELECT 'acme', name, 'U' || rpad(upper(name), 55, 'A'), 'X' || rpad(upper(name), 55, 'A'), now() - interval '9 days', CASE name WHEN 'gone' THEN now() END
			FROM unnest(ARRAY['attic', 'barn', 'gone']) AS name`,
		`INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, guard_state)
			VALUES ('acme', 'attic', now(), now(), 'ok'), ('acme', 'barn', now() - interval '5 hours', now(), 'ok')`,
		`INSERT INTO outbox (id, org_id, subject, latest_only, shard, payload, created_at, attempts, last_error)
			VALUES ('1', 'acme', 'evt.acme.device.new', false, 1, '', now() - interval '3 hours', 9, 'no such stream')`,
		`INSERT INTO notification_channels (org_id, channel_id, name, kind, config, deleted_at)
			VALUES ('acme', 'mail', 'Ops mail', 'email', '{}', NULL), ('acme', 'former', 'Former chat', 'webhook', '{}', now())`,
		`INSERT INTO notification_channel_health (org_id, channel_id, failing_since, last_error)
			VALUES ('acme', 'mail', now() - interval '2 hours', 'no route'), ('acme', 'former', now() - interval '9 days', 'gone')`,
	} {
		if _, err := d.App.Exec(t.Context(), stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	srv, err := server.NewServer(&server.Options{Host: "127.0.0.1", Port: server.RANDOM_PORT, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	t.Cleanup(srv.Shutdown)
	if !srv.ReadyForConnections(10 * time.Second) {
		t.Fatal("NATS didn't start")
	}
	env := map[string]string{"PANOPTES_DB_URL": d.AppURL, "PANOPTES_NATS_URL": srv.ClientURL(), "PANOPTES_HEALTH_ADDR": "127.0.0.1:1"}

	want := func(n int, out string, count int, says ...string) {
		t.Helper()
		// How full this machine's disk is doesn't matter here.
		attention := 0
		for line := range strings.Lines(out) {
			if f := strings.Fields(line); len(f) > 1 && f[1] != "disk" && (f[0] == "PROBLEM" || f[0] == "WARNING") {
				attention++
			}
		}
		if attention != count || n < count {
			t.Errorf("%d findings need attention, and it counts %d; want %d", attention, n, count)
		}
		for _, s := range says {
			if !strings.Contains(out, s) {
				t.Errorf("it doesn't say %q", s)
			}
		}
		if t.Failed() {
			t.Logf("it says:\n%s", out)
		}
	}
	// None of the queues are there yet, and nobody has looked for floods.
	n, out := examine(t, env)
	want(n, out, 8, "nobody has looked for floods on the message bus yet", "ok       NATS accounts eyes and workers can't reach each other",
		"don't run in this container", "1 messages wait for NATS, the oldest for 3 hours; NATS refuses 1 of them: no such stream",
		"PROBLEM  queue OBS", "ok       search        turned off", "1 of 2 are well", "barn hasn't been heard from for 5 hours", "ok       changes",
		"nothing has got through to Ops mail for 2 hours: no route")
	var kept int
	if err := d.App.QueryRow(t.Context(), `SELECT count(*) FROM audit_log`).Scan(&kept); err != nil || kept != 0 {
		t.Errorf("the doctor has left %d rows in the log of changes, %v", kept, err)
	}
	if strings.Contains(out, "gone") {
		t.Errorf("it's about an eye or a channel that was removed:\n%s", out)
	}

	// The clock has jumped, or nothing was running for a year. Nobody else has looked at it yet.
	if _, err := d.Owner(t).Exec(t.Context(), `UPDATE clock_state SET trusted = trusted - 400, last = last - 400`); err != nil {
		t.Fatal(err)
	}
	n, out = examine(t, env)
	want(n, out, 9, "WARNING  clock", "but the last day without doubt was", "Somebody has to say that the date in UTC is right", "/app clock --today")
	if _, err := d.Owner(t).Exec(t.Context(), `UPDATE clock_state SET trusted = trusted + 400, last = last + 400`); err != nil {
		t.Fatal(err)
	}

	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.EnsureStreams(t.Context(), js, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := js.Publish(t.Context(), "obs.acme.hq.attic.passive", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.NATSAuth(t).Exec(t.Context(), `SELECT bus_is_guarded()`); err != nil {
		t.Fatal(err)
	}
	n, out = examine(t, env)
	want(n, out, 5, "ok       NATS guard", "ok       queue EVT", "1 messages wait, and nothing moves: the role ingest isn't at work")

	// Without search, devices wait for an index that nobody wants. With it, somebody should be at work on them.
	if _, err := js.Publish(t.Context(), "idx.acme.printer", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if n, out = examine(t, env); strings.Contains(out, "queue IDX") {
		t.Errorf("without search, it's about the queue for it:\n%s", out)
	}
	want(n, out, 5)
	env["PANOPTES_OPENSEARCH_URL"] = "http://127.0.0.1:1"
	n, out = examine(t, env)
	want(n, out, 7, "PROBLEM  search", "1 messages wait, and nothing moves: the role indexer isn't at work")
	delete(env, "PANOPTES_OPENSEARCH_URL")

	// Somebody has returned to this version from a newer one, and nobody looks for vulnerabilities.
	if _, err := d.App.Exec(t.Context(), `INSERT INTO vuln_rules (org_id, rules) VALUES ('acme', 1000000)`); err != nil {
		t.Fatal(err)
	}
	n, out = examine(t, env)
	want(n, out, 6, "PROBLEM  vulnerabilities a newer version of Panoptes was here", "UPDATE vuln_rules SET rules = 0")
	if _, err := d.App.Exec(t.Context(), `UPDATE vuln_rules SET rules = 0`); err != nil {
		t.Fatal(err)
	}

	// Nobody can write into the log of changes.
	if _, err := d.Owner(t).Exec(t.Context(), `REVOKE INSERT ON audit_log FROM panoptes_app`); err != nil {
		t.Fatal(err)
	}
	n, out = examine(t, env)
	want(n, out, 6, "PROBLEM  changes       can't be written into their log", "permission denied")

	// Without NATS and without a database, it still says what it can.
	srv.Shutdown()
	env["PANOPTES_DB_URL"] = "postgres://nobody@127.0.0.1:1/none"
	n, out = examine(t, env)
	want(n, out, 3, "PROBLEM  database", "PROBLEM  NATS", "there's no connection to it", "disk")
}

// The guard notes down that it looks for each organization, and there's none before somebody has set Panoptes up.
func TestIntegrationGuardBeforeSetup(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	says := func() Finding {
		t.Helper()
		found := guard(t.Context(), &patient{pool: d.App, now: time.Now()})
		if len(found) != 1 {
			t.Fatalf("it finds %v", found)
		}
		return found[0]
	}
	if _, err := d.NATSAuth(t).Exec(t.Context(), `SELECT bus_is_guarded()`); err != nil {
		t.Fatal(err)
	}
	if f := says(); f.Level != Good || !strings.Contains(f.Says, "once Panoptes is set up") {
		t.Errorf("without an organization: %v", f)
	}
	if _, err := d.App.Exec(t.Context(), `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`); err != nil {
		t.Fatal(err)
	}
	if f := says(); f.Level != Warning {
		t.Errorf("with an organization, and nobody has looked: %v", f)
	}
}

// Only those that are on have a line.
func TestIntegrationDirectories(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO sign_on_providers (org_id, provider_id, issuer, from_files, created_at, kind, name, config, secret, off_since, unasked_since, waits_until)
			SELECT 'acme', name, 'ldap:' || name, false, now(), 'ldap', name, '{}', '', off, unasked, waits FROM (VALUES
				('fine', NULL::timestamptz, NULL::timestamptz, now() - interval '1 minute'), ('off', now(), now() - interval '1 day', NULL),
				('quiet', NULL, now() - interval '3 hours', NULL), ('refuses', NULL, now() - interval '5 minutes', now() + interval '20 minutes')) v (name, off, unasked, waits)`,
	} {
		if _, err := d.App.Exec(t.Context(), stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	var got []string
	for _, f := range directories(t.Context(), &patient{pool: d.App, now: time.Now()}) {
		got = append(got, f.Level.String()+" "+strings.Fields(f.Says)[0])
	}
	if all := strings.Join(got, ", "); all != `ok "fine", WARNING "quiet", PROBLEM "refuses"` {
		t.Errorf("it says %s", all)
	}
}

// A sign-in server that has reached a limit needs nobody: the limit is gone the next day, and the server's entry in Settings says it.
func TestIntegrationASignInLimitNeedsNobody(t *testing.T) {
	db := dbtest.New(t)
	ctx := t.Context()
	if _, err := db.App.Exec(ctx, `INSERT INTO organizations(org_id,name) VALUES('acme','Example');
 INSERT INTO signin_servers(org_id,server_id,name,key_hash,limited_at) VALUES('acme','one','East','one',now())`); err != nil {
		t.Fatal(err)
	}
	for _, f := range database(ctx, &patient{pool: db.App, now: time.Now()}) {
		if f.Level != Good {
			t.Errorf("it says %s: %s. %s", f.About, f.Says, f.Do)
		}
	}
}
