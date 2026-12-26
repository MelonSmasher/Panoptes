//go:build integration

package api

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/roles"
)

func imported(address, name string) ImportedSwitch {
	return ImportedSwitch{Address: netip.MustParseAddr(address), Name: name, Access: v2c(hush, nil)}
}

// runImport runs one, and returns what became of each switch, in a line of text.
func (f *fixture) runImport(list []ImportedSwitch, eye string, confirmed bool) []string {
	f.t.Helper()
	i := &SwitchImport{infrastructureService{f.srv}}
	results, err := i.Run(f.t.Context(), list, eye, func([]ImportResult, []byte) bool { return confirmed })
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, r := range results {
		out = append(out, fmt.Sprintf("%s %s, %s: %s", map[ImportState]string{ImportAdded: "+", ImportPresent: "=", ImportRefused: "-"}[r.State], r.Name, r.Eye, r.Why))
	}
	return out
}

func (f *fixture) readOverSNMP() []string {
	f.t.Helper()
	var all []string
	if err := f.pool.QueryRow(f.t.Context(), `
		SELECT coalesce(array_agg(name || ' ' || host(address) || ' ' || address_space_id || ' ' || coalesce(poller_eye_id, '') ORDER BY address), '{}') FROM infrastructure_devices WHERE org_id = 'acme'`).Scan(&all); err != nil {
		f.t.Fatal(err)
	}
	return all
}

// onlyAcme removes the other organization. An installation has one.
func onlyAcme(t *testing.T, d *dbtest.DB) {
	t.Helper()
	for _, table := range []string{"eyes", "sites", "address_spaces", "users", "organizations"} {
		if _, err := d.Owner(t).Exec(t.Context(), `DELETE FROM `+table+` WHERE org_id = 'other'`); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIntegrationSwitchImport(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App, withKey(t), keepsSecrets(t))
	f.networks()
	onlyAcme(t, d)
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan'), ('acme', 'gone', 'hq', 'Gone', 'lan')`)
	east, west := f.enrolled("acme", "east"), f.enrolled("acme", "west")
	f.enrolled("acme", "gone")
	f.exec(`UPDATE eye_keys SET revoked_at = now() WHERE eye_id = 'gone'`)
	b := f.as("acme-admin")
	for _, r := range []*apiv1.RangeSettings{
		onVLAN("east", "eth0", "10.0.0.0/24"), behindRouter("west", "10.0.4.0/22", "10.0.4.1"), behindRouter("gone", "10.0.8.0/24", "10.0.8.1"),
		onVLAN("east", "eth1", "10.0.9.0/24"),
	} {
		call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: r})
	}
	// The same network in two address spaces.
	twice := onVLAN("west", "eth1", "10.0.9.0/24")
	twice.AddressSpaceId = "lab"
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: twice})
	call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.66", AddressSpaceId: "lan"})
	call(t, b.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("west", "My core", "10.0.0.1"), Access: v3("reader")})
	// Somebody has named a device that Panoptes found by itself.
	f.device("acme", "dev", "active")
	f.bind("acme", "dev", "lan", "10.0.0.2", noon.Add(-time.Hour), "", time.Time{})
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'dev', 'user', 'Basement', $1, $1)`, noon)

	short := imported("10.0.0.8", "short")
	short.Access = v3("reader")
	short.Access.GetUser().AuthPassphrase = "short"
	known := imported("10.0.0.1", "core-1")
	known.Problem, known.Access = "no credentials", nil
	unknown := imported("10.0.0.7", "lost")
	unknown.Problem, unknown.Access = "no credentials", nil
	list := []ImportedSwitch{
		known, imported("10.0.0.2", "sw-basement"), imported("10.0.5.1", "far-1"), imported("10.0.0.3", "My core"), imported("10.0.0.66", "left-alone"),
		imported("10.0.8.1", "gone-1"), imported("10.0.9.1", "both-1"), imported("172.16.0.1", "nowhere"), short, unknown, imported("127.0.0.1", "itself"),
	}
	before := f.readOverSNMP()
	versions := []uint64{east.config().GetVersion(), west.config().GetVersion()}
	want := []string{
		"= My core, West: ",
		"+ Basement, acme East: ",
		"+ far-1, West: ",
		`- My core, acme East: there's already a device called "My core"`,
		"- left-alone, acme East: 10.0.0.66 is excluded, so it can't be read",
		"- gone-1, : no eye reaches it: none has a range with this address in it",
		"- both-1, : it can't tell which one is meant, because eyes have this address in acme LAN and in acme Lab",
		"- nowhere, : no eye reaches it: none has a range with this address in it",
		"- short, acme East: the passphrase for authentication has 8 to 255 characters",
		"- lost, : no credentials",
		"- itself, : no eye reaches it: none has a range with this address in it",
	}
	if diff := cmp.Diff(want, f.runImport(list, "", false)); diff != "" {
		t.Errorf("the preview (-want +got):\n%s", diff)
	}
	if after := f.readOverSNMP(); !slices.Equal(after, before) || east.config().GetVersion() != versions[0] || west.config().GetVersion() != versions[1] {
		t.Errorf("a preview has changed something: %v", after)
	}

	if diff := cmp.Diff(want, f.runImport(list, "", true)); diff != "" {
		t.Errorf("the import (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"My core 10.0.0.1 lan west", "Basement 10.0.0.2 lan east", "far-1 10.0.5.1 lan west"}, f.readOverSNMP()); diff != "" {
		t.Errorf("after the import (-want +got):\n%s", diff)
	}
	logged := func() (rows []string) {
		for _, l := range f.logOf("acme") {
			if strings.HasPrefix(l, "host ") {
				rows = append(rows, anID.ReplaceAllString(l, "*"))
			}
		}
		return rows
	}
	added := []string{
		`host switch.added * Basement {"eye": "acme East", "name": "Basement", "address": "10.0.0.2"}`, `host switch.added * far-1 {"eye": "West", "name": "far-1", "address": "10.0.5.1"}`,
	}
	if diff := cmp.Diff(added, logged()); diff != "" {
		t.Errorf("in the log (-want +got):\n%s", diff)
	}
	if d := east.config().GetInfrastructureDevices(); east.config().GetVersion() != versions[0]+1 || len(d) != 1 || d[0].GetCredentials().GetCommunity().GetCommunity() != hush || d[0].GetPort() != 161 {
		t.Errorf("East is told about %d switches, in version %d after %d", len(d), east.config().GetVersion(), versions[0])
	}
	if d := west.config().GetInfrastructureDevices(); west.config().GetVersion() != versions[1]+1 || len(d) != 2 {
		t.Errorf("West is told about %d switches, in version %d after %d", len(d), west.config().GetVersion(), versions[1])
	}

	// Once more, and nothing happens.
	want[1], want[2] = "= Basement, acme East: ", "= far-1, West: "
	if diff := cmp.Diff(want, f.runImport(list, "", true)); diff != "" {
		t.Errorf("the second import (-want +got):\n%s", diff)
	}
	if len(f.readOverSNMP()) != 3 || east.config().GetVersion() != versions[0]+1 || west.config().GetVersion() != versions[1]+1 {
		t.Error("the second import has changed something")
	}
	if n := len(logged()); n != 2 {
		t.Errorf("after the second import, the log has %d rows", n)
	}

	// Somebody says which eye reads the ones that aren't clear.
	want[5], want[6], want[7] = "+ gone-1, West: ", "+ both-1, West: ", "+ nowhere, West: "
	want[10] = "- itself, West: 127.0.0.1 is a loopback address, so no device can be read there"
	if diff := cmp.Diff(want, f.runImport(list, "West", true)); diff != "" {
		t.Errorf("with an eye for the rest (-want +got):\n%s", diff)
	}
	if !slices.Contains(f.readOverSNMP(), "both-1 10.0.9.1 lab west") || !slices.Contains(f.readOverSNMP(), "nowhere 172.16.0.1 lan west") {
		t.Errorf("they're not in the address spaces that West has them in: %v", f.readOverSNMP())
	}
	f.hushed("an import")
}

func TestIntegrationSwitchImportRefuses(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App, withKey(t))
	i := &SwitchImport{infrastructureService{f.srv}}
	run := func(what, eye, says string, list ...ImportedSwitch) {
		t.Helper()
		_, err := i.Run(t.Context(), list, eye, func([]ImportResult, []byte) bool { t.Errorf("%s: it asks whether to go on", what); return true })
		if err == nil || !strings.Contains(err.Error(), says) || strings.Contains(err.Error(), hush) {
			t.Errorf("%s: %v, want something with %q", what, err, says)
		}
	}
	run("before the setup", "", "isn't set up yet")
	f.networks()
	run("with two organizations", "", "several organizations")
	onlyAcme(t, d)
	run("with an eye that isn't there", "Nobody", `no eye called "Nobody"`)
	run("with too many", "", "up to 10000", make([]ImportedSwitch, maxImport+1)...)

	// Without a key for secrets, there's nothing to preview but why.
	f.exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'east', 'hq', 'lan', 'attached', '10.0.0.0/24', 'eth0')`)
	got, err := i.Run(t.Context(), []ImportedSwitch{imported("10.0.0.1", "core-1")}, "", func([]ImportResult, []byte) bool { return true })
	if err != nil || len(got) != 1 || got[0].State != ImportRefused || !strings.Contains(got[0].Why, "PANOPTES_SECRETS_KEY") || len(f.readOverSNMP()) != 0 {
		t.Errorf("without a key for secrets: %v, %v", got, err)
	}
}

// An import writes the configs of eyes. What's in them besides switches stays there.
func TestIntegrationSwitchImportKeepsFirstLooks(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	y := newYardOn(t, d)
	onlyAcme(t, d)
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	y.press(y.list())
	y.tries("before the import", "10.0.0.1")
	seed, err := y.srv.cfg.Configs.Key.Seed()
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"PANOPTES_DB_URL": d.AppURL, "PANOPTES_CURVE_KEY": string(seed), "PANOPTES_SECRETS_KEY": strings.Repeat("a1", 32), "PANOPTES_GEAR_READS_ITSELF": "1"}
	settings := roles.NewSettings(func(name string) (string, bool) { v, ok := env[name]; return v, ok })
	if err := roles.Once(settings, slog.New(slog.DiscardHandler), func(env *roles.Env) error {
		i, err := NewSwitchImport(env)
		if err != nil {
			return err
		}
		got, err := i.Run(t.Context(), []ImportedSwitch{imported("10.0.0.5", "core-5")}, "acme East", func([]ImportResult, []byte) bool { return true })
		if err == nil && (len(got) != 1 || got[0].State != ImportAdded) {
			t.Errorf("the import: %v", got)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n := len(y.east.config().GetInfrastructureDevices()); n != 2 {
		t.Errorf("the eye has %d devices in its config, want the one of the import and the one to try", n)
	}
	y.tries("after the import", "10.0.0.1")
}

// Whoever agrees to an import has to know what speaks against it, and agrees to all of it.
func TestIntegrationWhatAnImportIsAbout(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App, withKey(t), keepsSecrets(t))
	f.networks()
	onlyAcme(t, d)
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	f.enrolled("acme", "east")
	f.enrolled("acme", "west")
	b := f.as("acme-admin")
	r := call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")}).GetRange()
	for id, kind := range map[string]string{"dev-2": "printer", "dev-3": "switch", "dev-4": ""} {
		ip := "10.0.0." + id[4:]
		f.device("acme", id, "active")
		f.bind("acme", id, "lan", ip, noon.Add(-time.Hour), "", time.Time{})
		f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', $1, 'mdns', $1, $2, $2)`, id, noon)
		if kind != "" {
			f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1, $2, 0.85, 'r', '{}', 1, $3)`, id, kind, noon)
		}
	}
	// Somebody was there once, and has left.
	f.device("acme", "gone", "active")
	f.bind("acme", "gone", "lan", "10.0.0.5", noon.Add(-2*time.Hour), "", noon.Add(-time.Hour))

	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip, generation) SELECT org_id, address_space_id, ip, 1 FROM bindings WHERE org_id = 'acme'`)
	// Something answers here, and nobody knows its MAC address yet. And one that only a switch says it has.
	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip, claim_since, claim_last, claim_hold_until) VALUES ('acme', 'lan', '10.0.0.8', $1, $1, $1)`, noon)
	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip, router_device_id) VALUES ('acme', 'lan', '10.0.0.6', 'dev-3')`)

	list := func() []ImportedSwitch {
		return []ImportedSwitch{
			imported("10.0.0.2", "sw-2"), imported("10.0.0.3", "sw-3"), imported("10.0.0.4", "sw-4"), imported("10.0.0.5", "sw-5"), imported("10.0.0.6", "sw-6"), imported("10.0.0.8", "sw-8"), imported("172.16.0.1", "far"),
		}
	}
	i := &SwitchImport{infrastructureService{f.srv}}
	stampOf := func(what string, change func([]ImportedSwitch), eye string) (results []ImportResult, stamp string) {
		t.Helper()
		l := list()
		change(l)
		if _, err := i.Run(t.Context(), l, eye, func(r []ImportResult, s []byte) bool { results, stamp = r, string(s); return false }); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return results, stamp
	}
	same := func([]ImportedSwitch) {}
	results, first := stampOf("the first time", same, "West")
	var got []string
	for _, r := range results {
		got = append(got, fmt.Sprintf("%s: %s, holder: %s, unseen: %v", r.Name, r.Doubt, r.Holder, r.Unseen))
	}
	if diff := cmp.Diff([]string{
		`sw-2: what's there looks like another kind of device: printer, holder: dev-2, unseen: false`, "sw-3: , holder: , unseen: false", "sw-4: , holder: , unseen: false", "sw-5: , holder: , unseen: false", "sw-6: , holder: , unseen: true", "sw-8: , holder: , unseen: false",
		"far: it's in none of the ranges, holder: , unseen: true",
	}, got); diff != "" {
		t.Errorf("what speaks against them (-want +got):\n%s", diff)
	}

	if _, again := stampOf("once more", same, "West"); len(first) != 32 || again != first {
		t.Error("the same import has another stamp")
	}
	stamps := map[string]string{"nothing": first}
	differs := func(what, stamp string) {
		t.Helper()
		if stamps[what] = stamp; stamp == first {
			t.Errorf("with %s, the stamp is the same", what)
		}
	}
	for what, change := range map[string]func([]ImportedSwitch){
		"another community string": func(l []ImportedSwitch) { l[1].Access = v2c("something-else", nil) },
		"another user":             func(l []ImportedSwitch) { l[1].Access = v3("reader") },
		"another passphrase": func(l []ImportedSwitch) {
			l[1].Access = v3("reader")
			l[1].Access.GetUser().AuthPassphrase = "another-one"
		},
		"another port":    func(l []ImportedSwitch) { l[1].Port = 1161 },
		"another address": func(l []ImportedSwitch) { l[1].Address = netip.MustParseAddr("10.0.0.7") },
		"one less":        func(l []ImportedSwitch) { l[1].Problem, l[1].Access = "no credentials", nil },
	} {
		_, stamp := stampOf(what, change, "West")
		differs(what, stamp)
	}
	_, stamp := stampOf("another eye", same, "")
	differs("no eye for the rest", stamp)
	f.exec(`UPDATE ranges SET address_space_id = 'lab' WHERE range_id = $1`, r.GetRangeId())
	_, stamp = stampOf("another address space", same, "West")
	differs("another address space", stamp)
	f.exec(`UPDATE ranges SET address_space_id = 'lan', eye_id = 'west' WHERE range_id = $1`, r.GetRangeId())
	_, stamp = stampOf("another eye", same, "West")
	differs("another eye", stamp)
	f.exec(`UPDATE ranges SET eye_id = 'east' WHERE range_id = $1`, r.GetRangeId())
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'annex', 'Annex', 'lan')`)
	f.exec(`UPDATE eyes SET site_id = 'annex' WHERE org_id = 'acme' AND eye_id = 'west'`)
	_, stamp = stampOf("another site", same, "West")
	differs("another site", stamp)
	f.exec(`UPDATE eyes SET site_id = 'hq' WHERE org_id = 'acme' AND eye_id = 'west'`)
	if stamps["another passphrase"] == stamps["another user"] {
		t.Error("two passphrases have the same stamp")
	}

	// It's what was agreed to that's then done.
	if _, err := i.Run(t.Context(), list(), "West", func(_ []ImportResult, s []byte) bool { return string(s) == first }); err != nil || len(f.readOverSNMP()) != 7 {
		t.Errorf("%v: %v", err, f.readOverSNMP())
	}
}
