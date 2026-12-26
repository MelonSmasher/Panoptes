//go:build integration

package main

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationOldDevices(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	exec := func(sql string) {
		t.Helper()
		if _, err := d.App.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', id, 1, 'mac', status, now() - ago * interval '1 day', true, now() - ago * interval '1 day', now() - ago * interval '1 day', now() FROM (VALUES ('phone', 'retired', 460), ('here', 'active', 0)) x (id, status, ago)`)
	// Somebody was watching all the time.
	exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	exec(`INSERT INTO watched_days (org_id, site_id, day, hours) SELECT 'acme', 'hq', (now() AT TIME ZONE 'UTC')::date - n, 255 FROM generate_series(0, 500) n`)
	exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', 'da:a1:19:91:3f:a2', 'phone'), ('acme', 'da:a1:19:00:53:02', 'here')`)
	exec("INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'phone', 'dhcp', E'iPhone\\u202e', now(), now())")
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'printer', 1, 'mac', 'retired', at, false, at, at, at FROM (SELECT now() - interval '250 days' AS at) x`)
	exec(`UPDATE devices SET site_id='hq',site_at=last_seen WHERE org_id='acme' AND site_id IS NULL`)
	exec(`INSERT INTO network_watches(org_id,site_id,day,address_space_id,network)
 SELECT org_id,site_id,day,'lan','192.0.2.0/24' FROM watched_days ON CONFLICT DO NOTHING`)
	exec(`INSERT INTO bindings(org_id,binding_id,address_space_id,ip,device_id,generation,opened_at,closed_at,close_reason,last_observed,source_interval,relevant_until)
 SELECT org_id,'old-'||device_id,'lan','192.0.2.90',device_id,1,last_seen,last_seen,'absent',last_seen,'5 minutes',last_seen FROM devices WHERE org_id='acme'`)
	run := func(args ...string) string {
		t.Helper()
		var out, errs bytes.Buffer
		env := map[string]string{"PANOPTES_DB_URL": d.SuperURL, "PANOPTES_HISTORY_KEPT": "4800h"} // 200 days, which says nothing about devices
		if code := run(t.Context(), append([]string{"old-devices"}, args...), func(k string) (string, bool) { v, ok := env[k]; return v, ok }, strings.NewReader(""), &out, &errs); code != 0 {
			t.Fatalf("it ends with %d: %s", code, errs.String())
		}
		return out.String()
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, `(?s)^acme, on \d{4}-\d\d-\d\d: 1 devices could go\.\nThat's after 800 days, or 450 if they make up their MAC address\. It's off, so none go by themselves\.\n0 more .*  "iPhone\\u202e"  +last seen \d{4}-\d\d-\d\d +phone\n.*  1  +device_macs +its MAC addresses\n.*Nothing was deleted\.\n$`},
		{[]string{"--in", "11000h"}, `: 2 devices could go\.`},
		{[]string{"--randomized", "12000h"}, `: 0 devices could go\.`},
	} {
		if out := run(c.args...); !regexp.MustCompile(c.want).MatchString(out) {
			t.Errorf("%q says\n%s\nwant %s", c.args, out, c.want)
		}
	}
	exec(`INSERT INTO deletion_settings (org_id, by_age, kept_days, randomized_days, set_at) VALUES ('acme', true, 240, 210, now())`)
	if out := run(); !strings.Contains(out, "2 devices could go.\nThat's after 240 days, or 210 if they make up their MAC address. It's on, so they go by themselves.") || !strings.Contains(out, "printer") {
		t.Errorf("once it's set, it says\n%s", out)
	}
	var left int
	if err := d.App.QueryRow(t.Context(), `SELECT count(*) FROM devices`).Scan(&left); err != nil || left != 3 {
		t.Errorf("%d devices are left (%v)", left, err)
	}
}
