//go:build integration

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationPortHealth(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := d.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	public := func(pair nkeys.KeyPair, err error) (string, string) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		key, err := pair.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		seed, err := pair.Seed()
		if err != nil {
			t.Fatal(err)
		}
		return key, string(seed)
	}
	exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`)
	nkey, _ := public(nkeys.CreateUser())
	curve, _ := public(nkeys.CreateCurveKeys())
	exec(`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, approved) VALUES ('acme', 'east', $1, $2, true)`, nkey, curve)
	exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ('acme', 'core', 'Core', '192.0.2.1', 'hq', 'lan', 'east')`)
	exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, port_health) VALUES ('acme', 'core', 'x', 'v2c', false)`)

	_, seed := public(nkeys.CreateCurveKeys())
	env := map[string]string{"PANOPTES_DB_URL": d.SuperURL, "PANOPTES_CURVE_KEY": seed, "PANOPTES_SECRETS_KEY": strings.Repeat("5e", 32)}
	run := func(args ...string) (int, string, string) {
		t.Helper()
		var out, errs bytes.Buffer
		code := run(t.Context(), append([]string{"port-health"}, args...), func(k string) (string, bool) { v, ok := env[k]; return v, ok }, strings.NewReader(""), &out, &errs)
		return code, out.String(), errs.String()
	}
	on := func() (is bool) {
		t.Helper()
		if err := d.App.QueryRow(t.Context(), `SELECT port_health FROM infrastructure_snmp`).Scan(&is); err != nil {
			t.Fatal(err)
		}
		return is
	}
	// The eye takes what it's sent, a while later.
	took := func(ctx context.Context) {
		for ctx.Err() == nil {
			time.Sleep(300 * time.Millisecond)
			_, _ = d.App.Exec(ctx, `INSERT INTO eye_heartbeats AS h (org_id, eye_id, received_at, eye_clock, guard_state, applied_config_version) SELECT org_id, eye_id, now(), now(), 'ok', max(version) FROM eye_configs GROUP BY 1, 2
			ON CONFLICT (org_id, eye_id) DO UPDATE SET applied_config_version = EXCLUDED.applied_config_version`)
		}
	}
	for _, step := range []struct {
		args  []string
		takes bool
		code  int
		says  string
		on    bool
	}{
		{args: nil, code: 2, says: "usage: panoptes port-health [flags] on|off DEVICE...|all"},
		{args: []string{"on"}, code: 2, says: "usage:"},
		{args: []string{"maybe", "all"}, code: 2, says: "usage:"},
		{args: []string{"on", "nobody"}, code: 1, says: "Nothing has changed: there's no switch with the name, address or ID \"nobody\""},
		{args: []string{"--wait", "0s", "on", "Core"}, code: 1, says: "\"Core\" is on now\nThe eye \"East\" has a new config, version 1, and hasn't said yet that it goes by it.", on: true},
		{args: []string{"--wait", "30s", "off", "all"}, takes: true, says: "\"Core\" is off now\nThe eye \"East\" goes by it now, version 2.\n"},
		{args: []string{"--wait", "30s", "on", "192.0.2.1"}, takes: true, says: "\"Core\" is on now\nThe eye \"East\" goes by it now, version 3.\n", on: true},
		{args: []string{"--wait", "30s", "on", "core"}, takes: true, says: "\"Core\" was on before\nThe eye \"East\" goes by it now, version 4.\n", on: true},
	} {
		ctx, stop := context.WithCancel(t.Context())
		if step.takes {
			go took(ctx)
		}
		code, out, errs := run(step.args...)
		stop()
		if code != step.code || !strings.Contains(out+errs, step.says) || on() != step.on {
			t.Errorf("%q ends with %d, and says\n%s%s\nwant %d and %s. It's on: %v", step.args, code, out, errs, step.code, step.says, on())
		}
	}
	delete(env, "PANOPTES_CURVE_KEY")
	if code, out, errs := run("off", "all"); code != 1 || !strings.Contains(out+errs, "CURVE_KEY is missing") || !on() {
		t.Errorf("without the key, it ends with %d, and says %s%s", code, out, errs)
	}
}
