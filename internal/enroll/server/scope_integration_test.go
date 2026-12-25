//go:build integration

package server_test

import (
	"log/slog"
	"net/netip"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

// What a config lets an eye look at stays known after there's a newer one.
func TestIntegrationWhatConfigsAllow(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	i.SetAPI(false) // so that nobody else writes configs
	eye, err := enrollWith(t, dial(t, i), newKeys(t).request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	id := eye.GetEyeId()
	write := func(change string, args ...any) (version uint64) {
		t.Helper()
		i.Tx(t, func(tx pgx.Tx) (err error) {
			if _, err = tx.Exec(t.Context(), change, args...); err != nil {
				return err
			}
			version, err = i.Configs.Write(t.Context(), tx, "acme", id, 0)
			return err
		})
		return version
	}
	// The ranges that a version allowed, and the version that it's kept under.
	at := func(version uint64) (since uint64, ranges []string) {
		t.Helper()
		var raw []byte
		if err := i.DB.App.QueryRow(t.Context(), `SELECT version, scope FROM eye_config_scopes WHERE org_id = 'acme' AND eye_id = $1 AND version <= $2 ORDER BY version DESC LIMIT 1`,
			id, version).Scan(&since, &raw); err != nil {
			t.Fatal(err)
		}
		scope := &enrollv1.EyeConfig{}
		if err := proto.Unmarshal(raw, scope); err != nil {
			t.Fatal(err)
		}
		for _, r := range scope.GetRanges() {
			ranges = append(ranges, r.GetRangeId())
		}
		return since, ranges
	}
	want := func(version, since uint64, ranges ...string) {
		t.Helper()
		if gotSince, got := at(version); gotSince != since || !slices.Equal(got, ranges) {
			t.Errorf("version %d allows %v since version %d, want %v since %d", version, got, gotSince, ranges, since)
		}
	}
	empty := write(`SELECT`)
	one := write(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r1', 'hq', 'home', $1, 'attached', '192.0.2.0/24', 'vlan30')`, id)
	same := write(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '192.0.2.9')`)
	none := write(`DELETE FROM ranges`)
	want(empty, empty)
	want(one, one, "r1")
	want(same, one, "r1")
	want(none, none)
	want(none+100, none)

	// An eye from before this was noted down gets it afterwards, for the config that it has now.
	// It finished enrolling before: only its scope is missing.
	if _, err := i.DB.App.Exec(t.Context(), `DELETE FROM eye_config_scopes`); err != nil {
		t.Fatal(err)
	}
	if _, err := i.DB.App.Exec(t.Context(), `UPDATE eyes SET config_incomplete_since = NULL`); err != nil {
		t.Fatal(err)
	}
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler)}
	for range 2 {
		if err := f.Finish(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	want(none, none)
	var n int
	count := func() int {
		t.Helper()
		if err := i.DB.App.QueryRow(t.Context(), `SELECT count(*) FROM eye_config_scopes`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count() != 1 {
		t.Errorf("there are %d, want the one", n)
	}

	// What was replaced long ago goes. What's in force stays, however old it is.
	two := write(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r2', 'hq', 'home', $1, 'attached', '192.0.2.0/24', 'vlan30')`, id)
	if _, err := i.DB.Owner(t).Exec(t.Context(), `UPDATE eye_config_scopes SET created_at = created_at - interval '59 days'`); err != nil {
		t.Fatal(err)
	}
	write(`SELECT`)
	if count() != 2 {
		t.Errorf("after 59 days, there are %d, want 2", n)
	}
	if _, err := i.DB.Owner(t).Exec(t.Context(), `UPDATE eye_config_scopes SET created_at = created_at - interval '2 days'`); err != nil {
		t.Fatal(err)
	}
	last := write(`SELECT`)
	want(last, two, "r2")
	if count() != 1 {
		t.Errorf("after 61 days, there are %d, want 1", n)
	}
}

// An eye that management networks name asks there who answers in SNMPv3, and learns what's excluded there, although it has
// nothing else in their address space. Nobody asks for a network that names other eyes, and an eye that no administrator
// has let in isn't told of any.
func TestIntegrationWhereEyesAskForEngines(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	i.SetAPI(false) // so that nobody else writes configs
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	id := eye.GetEyeId()
	told := func(change string, args ...any) *enrollv1.EyeConfig {
		t.Helper()
		i.Tx(t, func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), change, args...); err != nil {
				return err
			}
			_, err := i.Configs.Write(t.Context(), tx, "acme", id, 0)
			return err
		})
		got, err := config(t, i, id, k, eye.GetApiCurveKey())
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	excluded := func(c *enrollv1.EyeConfig) (all []string) {
		for _, x := range c.GetExclusions() {
			ip, _ := netip.AddrFromSlice(x.GetPrefix().GetNetworkIp())
			all = append(all, netip.PrefixFrom(ip, int(x.GetPrefix().GetLength())).String())
		}
		return all
	}
	before := told(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x1', 'dmz', '192.0.2.128/25'), ('acme', 'x2', 'home', '192.0.2.7/32')`)
	if len(before.GetEngineDiscoveries()) != 0 || len(before.GetExclusions()) != 0 {
		t.Errorf("before any network is named, it's told %v", before)
	}
	told(`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id)
		VALUES ('acme', 'mine', 'dmz', '192.0.2.0/24', 'lab'), ('acme', 'not-mine', 'home', '198.51.100.0/24', 'hq')`)
	got := told(`INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'mine', $1)`, id)
	if len(got.GetEngineDiscoveries()) != 0 {
		t.Errorf("whoever named it was told that nothing is sent, and it's told to ask in %v", got.GetEngineDiscoveries())
	}
	if got = told(`UPDATE management_networks SET asks = true`); len(got.GetEngineDiscoveries()) != 0 {
		t.Errorf("it has no login for SNMPv3, and the eye is told to ask in %v", got.GetEngineDiscoveries())
	}
	told(`INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l', 'Gear', 'x', 'v3', 'reader', 'sha256', 'aes128')`)
	got = told(`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'mine', 'l', 0), ('acme', 'not-mine', 'l', 0)`)
	want := []*enrollv1.EngineDiscovery{{DiscoveryId: "mine", SiteId: "lab", AddressSpaceId: "dmz", Prefix: &envelopev1.IpPrefix{NetworkIp: []byte{192, 0, 2, 0}, Length: 24}}}
	if diff := cmp.Diff(want, got.GetEngineDiscoveries(), protocmp.Transform()); diff != "" {
		t.Errorf("where it asks (-want +got):\n%s", diff)
	}
	if x := excluded(got); !slices.Equal(x, []string{"192.0.2.128/25"}) {
		t.Errorf("it's told that %v is excluded, want what's excluded where it asks", x)
	}
	got = told(`UPDATE eye_keys SET approved = false WHERE eye_id = $1`, id)
	if len(got.GetEngineDiscoveries()) != 0 {
		t.Errorf("an eye that nobody has let in is told to ask in %v", got.GetEngineDiscoveries())
	}
}
