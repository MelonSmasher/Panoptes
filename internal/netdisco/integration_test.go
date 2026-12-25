//go:build integration

package netdisco

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/internal/api"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// The whole way, from the files to the database of an installation.
func TestIntegrationImport(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`,
		`INSERT INTO owned_networks (org_id, cidr) VALUES ('acme', '192.0.2.0/24'), ('acme', '198.51.100.0/24'), ('acme', '203.0.113.0/24'), ('acme', '2001:db8:1::/64')`,
		`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES
			('acme', 'office', 'east', 'hq', 'lan', 'attached', '192.0.2.0/25', 'eth0'), ('acme', 'labs', 'east', 'hq', 'lan', 'attached', '198.51.100.0/24', 'eth1')`,
	} {
		if _, err := d.App.Exec(t.Context(), stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	key, err := nkeys.CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := key.Seed()
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"PANOPTES_DB_URL": d.AppURL, "PANOPTES_CURVE_KEY": string(seed), "PANOPTES_SECRETS_KEY": strings.Repeat("a1", 32)}
	in := archive(t, "deployment.yml", testdata(t, "deployment.yml"), "netdisco-devices.csv", testdata(t, "netdisco-devices.csv"))
	var log bytes.Buffer
	command := func(o Options) (bool, string) {
		t.Helper()
		settings := roles.NewSettings(func(name string) (string, bool) { v, ok := env[name]; return v, ok })
		var out bytes.Buffer
		var done bool
		if err := roles.Once(settings, slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})), func(env *roles.Env) error {
			to, err := api.NewSwitchImport(env)
			if err != nil {
				return err
			}
			done, err = Import(t.Context(), bytes.NewReader(in), &out, o, to)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String()+log.String(), "SECRET") {
			t.Errorf("there's a secret in this:\n%s\n%s", &out, &log)
		}
		return done, out.String()
	}
	switches := func() []string {
		t.Helper()
		rows, err := d.App.Query(t.Context(), `
			SELECT d.name || ' ' || host(d.address) || ':' || i.port || ' ' || d.poller_eye_id || ' ' || i.version || ' ' || coalesce(i.username, '')
			FROM infrastructure_devices d JOIN infrastructure_snmp i USING (org_id, infrastructure_device_id) ORDER BY d.address`)
		if err != nil {
			t.Fatal(err)
		}
		list, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return list
	}

	done, preview := command(Options{})
	if !done || len(switches()) != 0 {
		t.Errorf("a preview changes something, or fails:\n%s", preview)
	}
	_, code, _ := strings.Cut(strings.TrimSpace(preview), "--apply ")
	if done, out := command(Options{Apply: code}); !done || !strings.Contains(out, "Added these 5 devices") {
		t.Errorf("applying %s:\n%s", code, out)
	}
	want := []string{
		"core-1 192.0.2.1:161 east v3 reader", "edge-2.example.net 192.0.2.2:161 east v2c ", "Switch (192.0.2.30) 192.0.2.30:161 east v2c ",
		"lab, first floor 198.51.100.5:1161 east v3 lab-reader", "lab-2 198.51.100.6:161 east v3 lab-reader",
	}
	if diff := cmp.Diff(want, switches()); diff != "" {
		t.Errorf("after the import (-want +got):\n%s", diff)
	}
	if done, out := command(Options{Apply: code}); !done || !strings.Contains(out, "nothing to add") || len(switches()) != len(want) {
		t.Errorf("once more:\n%s", out)
	}
	// Whoever says that East gets there has the rest as well.
	_, preview = command(Options{Eye: "East"})
	_, code, _ = strings.Cut(strings.TrimSpace(preview), "--apply ")
	if done, out := command(Options{Eye: "East", Apply: code}); !done || len(switches()) != len(want)+2 {
		t.Errorf("with an eye for the rest: %v\n%s", switches(), out)
	}
}
