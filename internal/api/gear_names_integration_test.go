//go:build integration

package api

import (
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// Existing gear gets its own name after the upgrade when it wasn't named by hand: "_gateway" and
// "name (address)" are mended even when the log of changes can't tell how they came to be, while
// names typed by a person (or whose origin can't be told and that aren't machine-made) stay.
func TestIntegrationGearNamesAfterUpgrade(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	before := int64(0)
	for _, s := range provider.ListSources() {
		if strings.HasSuffix(s.Path, "_api_gear_by_its_own_name.sql") {
			break
		}
		before = s.Version
	}
	if before == 0 {
		t.Fatal("didn't find _api_gear_by_its_own_name.sql")
	}
	if _, err := provider.UpTo(t.Context(), before); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		// 1. Core switch added by press, stuck with _gateway.
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, by_network)
			VALUES ('acme', 'sw-core', '_gateway', '192.0.2.1', 'hq', 'lan', true)`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at)
			VALUES ('acme', 'sw-core', 'sw-north-core-01', now())`,
		`INSERT INTO audit_log (org_id, entry_id, at, actor_kind, actor_id, action, object_kind, object_id, object_name, details)
			VALUES ('acme', 'e1', now() - interval '2 days', 'user', 'u1', 'switch.read_by_press', 'switch', 'sw-core', '_gateway', '{}')`,

		// 2. Switch with "name (address)" and NO audit entry (e.g. log expired): loses "(address)".
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, by_network)
			VALUES ('acme', 'sw-lab11', 'sw-lab-11 (192.0.2.50)', '192.0.2.50', 'hq', 'lan', true)`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at)
			VALUES ('acme', 'sw-lab11', 'sw-lab-11', now())`,

		// 3. Switch added by itself, then renamed by a user in audit_log: person's name stays.
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, by_network)
			VALUES ('acme', 'sw-typed', 'Core North', '192.0.2.51', 'hq', 'lan', true)`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at)
			VALUES ('acme', 'sw-typed', 'sw-core-02', now())`,
		`INSERT INTO audit_log (org_id, entry_id, at, actor_kind, actor_id, action, object_kind, object_id, object_name, details) VALUES
			('acme', 'e2', now() - interval '2 days', 'nobody', '', 'switch.read_by_itself', 'switch', 'sw-typed', '192.0.2.51', '{}'),
			('acme', 'e3', now() - interval '1 day', 'user', 'u1', 'switch.changed', 'switch', 'sw-typed', '192.0.2.51', '{"name": ["192.0.2.51", "Core North"]}')`,

		// 4. Switch with NO audit entry and a sensible name (origin can't be told): stays.
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, by_network)
			VALUES ('acme', 'sw-unknown', 'Closet West', '192.0.2.52', 'hq', 'lan', true)`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at)
			VALUES ('acme', 'sw-unknown', 'sw-closet-03', now())`,

		// 5. Switch with NO audit entry and a made-up resolver name (_outbound): replaced.
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, by_network)
			VALUES ('acme', 'sw-out', '_outbound', '192.0.2.53', 'hq', 'lan', true)`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at)
			VALUES ('acme', 'sw-out', 'sw-edge-04', now())`,

		// 6. Switch added by itself where a user changed profile (not name): still follows system_name.
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, by_network)
			VALUES ('acme', 'sw-prof', '192.0.2.54', '192.0.2.54', 'hq', 'lan', true)`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at)
			VALUES ('acme', 'sw-prof', 'sw-real-05', now())`,
		`INSERT INTO audit_log (org_id, entry_id, at, actor_kind, actor_id, action, object_kind, object_id, object_name, details) VALUES
			('acme', 'e4', now() - interval '2 days', 'nobody', '', 'switch.read_by_itself', 'switch', 'sw-prof', '192.0.2.54', '{}'),
			('acme', 'e5', now() - interval '1 day', 'user', 'u1', 'switch.changed', 'switch', 'sw-prof', '192.0.2.54', '{"profile": ["auto", "standard"]}')`,

		// 7. Switch handed over from manual setup (was_by_hand): stays.
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, by_network, was_by_hand)
			VALUES ('acme', 'sw-hand', 'Handed Over', '192.0.2.55', 'hq', 'lan', true, true)`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at)
			VALUES ('acme', 'sw-hand', 'sw-real-06', now())`,

		// 8. Switch where a user explicitly typed a made-up name: person's name stays, always.
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, by_network)
			VALUES ('acme', 'sw-user-bad', '_localdnsstub', '192.0.2.56', 'hq', 'lan', true)`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at)
			VALUES ('acme', 'sw-user-bad', 'sw-real-07', now())`,
		`INSERT INTO audit_log (org_id, entry_id, at, actor_kind, actor_id, action, object_kind, object_id, object_name, details) VALUES
			('acme', 'e6', now() - interval '2 days', 'nobody', '', 'switch.read_by_itself', 'switch', 'sw-user-bad', '192.0.2.56', '{}'),
			('acme', 'e7', now() - interval '1 day', 'user', 'u1', 'switch.changed', 'switch', 'sw-user-bad', '192.0.2.56', '{"name": ["192.0.2.56", "_localdnsstub"]}')`,
	} {
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}

	if err := db.Migrate(t.Context(), d.OwnerURL, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	appPool, err := db.Open(t.Context(), db.Config{URL: d.AppURL, MaxConns: 4, AppName: t.Name()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(appPool.Close)

	f := newFixtureOn(t, appPool, withKey(t), keepsSecrets(t), func(c *Config) { c.ReadsGear = true })
	if err := f.srv.TendGear(t.Context()); err != nil {
		t.Fatal(err)
	}
	// A second round must do nothing and write no more audit entries.
	if err := f.srv.TendGear(t.Context()); err != nil {
		t.Fatal(err)
	}

	want := map[string]string{
		"sw-core":     "sw-north-core-01",
		"sw-lab11":    "sw-lab-11",
		"sw-typed":    "Core North",
		"sw-unknown":  "Closet West",
		"sw-out":      "sw-edge-04",
		"sw-prof":     "sw-real-05",
		"sw-hand":     "Handed Over",
		"sw-user-bad": "_localdnsstub",
	}
	for id, wantName := range want {
		var got string
		if err := f.pool.QueryRow(t.Context(), `SELECT name FROM infrastructure_devices WHERE org_id = 'acme' AND infrastructure_device_id = $1`, id).Scan(&got); err != nil || got != wantName {
			t.Errorf("%s: name = %q (%v), want %q", id, got, err, wantName)
		}
	}

	// At most one audit entry per renamed device, none for the untouched ones, and zero events or questions.
	var logged []string
	rows, err := f.pool.Query(t.Context(), `SELECT object_id || ':' || (details -> 'name' ->> 0) || '->' || (details -> 'name' ->> 1)
		FROM audit_log WHERE org_id = 'acme' AND actor_kind = 'nobody' AND action = 'switch.changed' ORDER BY object_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		logged = append(logged, s)
	}
	wantLogged := []string{
		"sw-core:_gateway->sw-north-core-01",
		"sw-lab11:sw-lab-11 (192.0.2.50)->sw-lab-11",
		"sw-out:_outbound->sw-edge-04",
		"sw-prof:192.0.2.54->sw-real-05",
	}
	if !slices.Equal(logged, wantLogged) {
		t.Errorf("audit entries = %v, want %v", logged, wantLogged)
	}
	for _, table := range []string{"events", "outbox", "gear_told"} {
		var n int
		if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM `+table).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s has %d rows (%v), want 0", table, n, err)
		}
	}
}

// freeGearName refuses systemd-resolved's made-up names, localhost, and bare addresses, and ignores out-of-service records.
func TestIntegrationFreeGearNameRefusesNobodys(t *testing.T) {
	t.Parallel()
	p := newPressing(t, true)
	p.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, out_of_service_at)
		VALUES ('acme', 'old', 'sw-retired', '198.51.100.70', 'hq', 'lan', now())`)
	tx, err := p.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context()) //nolint:errcheck // read-only
	for raw, want := range map[string]string{
		"_gateway":              "192.0.2.10",
		"_GATEWAY.":             "192.0.2.10",
		"_outbound":             "192.0.2.10",
		"_localdnsstub":         "192.0.2.10",
		"_localdnsproxy":        "192.0.2.10",
		"localhost":             "192.0.2.10",
		"localhost.localdomain": "192.0.2.10",
		"198.51.100.99":         "192.0.2.10",
		"sw-retired":            "sw-retired",
	} {
		if got, err := freeGearName(t.Context(), tx, "acme", raw, "192.0.2.10"); err != nil || got != want {
			t.Errorf("freeGearName(%q) = %q (%v), want %q", raw, got, err, want)
		}
	}
}

// Gear put in by itself follows its system_name, drops "(address)" once the bare name is free,
// stays put if a person typed its name, doesn't take turns on duplicates or unusable names,
// and emits no event or alert.
func TestIntegrationGearNameFollowsSystemName(t *testing.T) {
	t.Parallel()
	p := newPressing(t, false)
	addAuto := func(id, name, ip, sysName string) {
		t.Helper()
		p.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, by_network)
			VALUES ('acme', $1, $2, $3::inet, 'hq', 'lan', 'east', true)`, id, name, ip)
		p.exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, login_id, login_copy)
			SELECT 'acme', $1, credentials, version, login_id, credentials FROM snmp_logins WHERE org_id = 'acme' AND login_id = $2`, id, p.login)
		if sysName != "" {
			p.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at) VALUES ('acme', $1, $2, $3)`, id, sysName, p.clock.now())
		}
	}
	nameOf := func(id string) string {
		t.Helper()
		var got string
		if err := p.pool.QueryRow(t.Context(), `SELECT name FROM infrastructure_devices WHERE org_id = 'acme' AND infrastructure_device_id = $1`, id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	countOf := func(table string) int {
		t.Helper()
		var n int
		if err := p.pool.QueryRow(t.Context(), `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	tend := func() {
		t.Helper()
		beforeOutbox := countOf("outbox")
		if err := p.srv.TendGear(t.Context()); err != nil {
			t.Fatal(err)
		}
		if afterOutbox := countOf("outbox"); afterOutbox != beforeOutbox {
			t.Errorf("TendGear wrote %d outbox rows, want 0", afterOutbox-beforeOutbox)
		}
	}
	autoAuditCount := func(id string) int {
		t.Helper()
		var n int
		if err := p.pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_log WHERE org_id = 'acme' AND actor_kind = 'nobody' AND action = 'switch.changed' AND object_id = $1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// 1. "_gateway" gets its own name, and renaming the switch renames it here after the next reading.
	addAuto("sw-1", "_gateway", "10.0.0.11", "sw-north-core-01")
	tend()
	if got := nameOf("sw-1"); got != "sw-north-core-01" {
		t.Fatalf("after first tend: sw-1 = %q, want sw-north-core-01", got)
	}
	if n := autoAuditCount("sw-1"); n != 1 {
		t.Errorf("sw-1 audit entries = %d, want 1", n)
	}
	p.exec(`UPDATE infrastructure_state SET system_name = 'sw-north-core-02', system_at = $1 WHERE infrastructure_device_id = 'sw-1'`, p.clock.now().Add(time.Minute))
	tend()
	if got := nameOf("sw-1"); got != "sw-north-core-02" {
		t.Fatalf("after switch rename: sw-1 = %q, want sw-north-core-02", got)
	}
	if n := autoAuditCount("sw-1"); n != 2 {
		t.Errorf("sw-1 audit entries after rename = %d, want 2", n)
	}

	// 2. Two switches calling themselves the same: one gets bare name, one gets "(address)", neither takes turns.
	addAuto("sw-a", "10.0.0.21", "10.0.0.21", "sw-lab-11")
	addAuto("sw-b", "10.0.0.22", "10.0.0.22", "sw-lab-11")
	tend()
	if gotA, gotB := nameOf("sw-a"), nameOf("sw-b"); gotA != "sw-lab-11" || gotB != "sw-lab-11 (10.0.0.22)" {
		t.Fatalf("duplicates: sw-a=%q sw-b=%q", gotA, gotB)
	}
	for range 3 {
		tend()
		if gotA, gotB := nameOf("sw-a"), nameOf("sw-b"); gotA != "sw-lab-11" || gotB != "sw-lab-11 (10.0.0.22)" {
			t.Fatalf("duplicates took turns: sw-a=%q sw-b=%q", gotA, gotB)
		}
	}
	if n := autoAuditCount("sw-a") + autoAuditCount("sw-b"); n != 2 {
		t.Errorf("duplicate audit entries = %d, want 2", n)
	}

	// 3. Once sw-a no longer holds "sw-lab-11", sw-b loses "(10.0.0.22)".
	p.exec(`UPDATE infrastructure_devices SET out_of_service_at = $1 WHERE infrastructure_device_id = 'sw-a'`, p.clock.now())
	tend()
	if gotB := nameOf("sw-b"); gotB != "sw-lab-11" {
		t.Fatalf("after sw-a retired: sw-b = %q, want sw-lab-11", gotB)
	}

	// 4. Editing a non-name setting keeps automatic naming; typing a new name locks it permanently.
	s := p.b.infrastructure()
	list := call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()
	var sw1 *apiv1.InfrastructureDevice
	for _, d := range list {
		if d.GetInfrastructureDeviceId() == "sw-1" {
			sw1 = d
		}
	}
	set := sw1.GetSettings()
	set.Profile = "standard"
	sw1 = call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: "sw-1", Settings: set, Revision: sw1.GetRevision()}).GetDevice()
	p.exec(`UPDATE infrastructure_state SET system_name = 'sw-north-core-03' WHERE infrastructure_device_id = 'sw-1'`)
	tend()
	if got := nameOf("sw-1"); got != "sw-north-core-03" {
		t.Fatalf("after editing profile only: sw-1 = %q, want sw-north-core-03", got)
	}
	// Reload after automatic rename and now change the name by hand.
	for _, d := range call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices() {
		if d.GetInfrastructureDeviceId() == "sw-1" {
			sw1 = d
		}
	}
	set = sw1.GetSettings()
	set.Name = "My Core"
	call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: "sw-1", Settings: set, Revision: sw1.GetRevision()})
	p.exec(`UPDATE infrastructure_state SET system_name = 'sw-north-core-04' WHERE infrastructure_device_id = 'sw-1'`)
	tend()
	if got := nameOf("sw-1"); got != "My Core" {
		t.Fatalf("after person typed a name: sw-1 = %q, want My Core", got)
	}

	// 5. Unusable system names (empty, localhost, own model, own maker, own IP) neither flap nor overwrite good names.
	p.device("acme", "dev-model", "active")
	p.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES
		('acme', 'dev-model', 'model', 'X460G2-48p-10G4', 0.95, false, 'snmp', 'exos-runs', '[]'),
		('acme', 'dev-model', 'maker', 'Extreme Networks', 0.95, false, 'snmp', 'exos-runs', '[]')`)
	p.device("acme", "dev-maker", "active")
	p.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES
		('acme', 'dev-maker', 'maker', 'MikroTik', 0.95, false, 'snmp', 'mikrotik', '[]')`)
	addAuto("sw-empty", "10.0.0.31", "10.0.0.31", "")
	addAuto("sw-local", "10.0.0.32", "10.0.0.32", "localhost")
	addAuto("sw-model", "10.0.0.33", "10.0.0.33", "X460G2-48p-10G4")
	p.exec(`UPDATE infrastructure_devices SET device_id = 'dev-model' WHERE infrastructure_device_id = 'sw-model'`)
	addAuto("sw-maker", "10.0.0.36", "10.0.0.36", "MikroTik")
	p.exec(`UPDATE infrastructure_devices SET device_id = 'dev-maker' WHERE infrastructure_device_id = 'sw-maker'`)
	addAuto("sw-ip", "10.0.0.34", "10.0.0.34", "10.0.0.34")
	addAuto("sw-gw-empty", "_gateway", "10.0.0.35", "localhost")
	tend()
	tend()
	for id, want := range map[string]string{
		"sw-empty":    "10.0.0.31",
		"sw-local":    "10.0.0.32",
		"sw-model":    "10.0.0.33",
		"sw-maker":    "10.0.0.36",
		"sw-ip":       "10.0.0.34",
		"sw-gw-empty": "10.0.0.35",
	} {
		if got := nameOf(id); got != want {
			t.Errorf("%s: got %q, want %q", id, got, want)
		}
	}

	// 6. Two switches swapping system names swap cleanly with no unique constraint error and one audit row each.
	addAuto("sw-x", "sw-alpha", "10.0.0.41", "sw-beta")
	addAuto("sw-y", "sw-beta", "10.0.0.42", "sw-alpha")
	tend()
	if gotX, gotY := nameOf("sw-x"), nameOf("sw-y"); gotX != "sw-beta" || gotY != "sw-alpha" {
		t.Fatalf("swap: sw-x=%q sw-y=%q", gotX, gotY)
	}
	if nX, nY := autoAuditCount("sw-x"), autoAuditCount("sw-y"); nX != 1 || nY != 1 {
		t.Errorf("swap audit entries: sw-x=%d sw-y=%d, want 1 each", nX, nY)
	}

	// 7. No event or gear question came from any of the renames (outbox delta is checked on every tend).
	for _, table := range []string{"events", "gear_told"} {
		if n := countOf(table); n != 0 {
			t.Errorf("%s has %d rows, want 0", table, n)
		}
	}
}
