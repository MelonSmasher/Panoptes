//go:build integration

package keeper_test

import (
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/natsauth/keeper"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
)

func TestIntegrationRevokedKeys(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'home', 'Home')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'home')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'home')`,
		`INSERT INTO workers (org_id, worker_id, name) VALUES ('acme', 'w1', 'Scanner')`,
	} {
		if _, err := d.App.Exec(t.Context(), stmt); err != nil {
			t.Fatal(err)
		}
	}
	add := func(revoked string) string {
		_, nkey := natstest.NewUser(t)
		if _, err := d.App.Exec(t.Context(), `
			INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, revoked_at)
			VALUES ('acme', 'east', $1, 'X' || substr($1, 2), now() - $2::text::interval)`, nkey, revoked); err != nil {
			t.Fatal(err)
		}
		return nkey
	}
	revokedKeys := keeper.RevokedKeys(d.App)
	if got, err := revokedKeys(t.Context()); err != nil || len(got) != 0 {
		t.Errorf("with no keys at all, got %v and the error %v", got, err)
	}
	want := []string{add("0 seconds"), add("25 hours")}
	add("3 days")
	for _, revoked := range []any{"0 seconds", "3 days", nil} {
		_, nkey := natstest.NewUser(t)
		if _, err := d.App.Exec(t.Context(), `
			INSERT INTO worker_keys (org_id, worker_id, nkey, revoked_at) VALUES ('acme', 'w1', $1, now() - $2::text::interval)`, nkey, revoked); err != nil {
			t.Fatal(err)
		}
		if revoked == "0 seconds" {
			want = append(want, nkey)
		}
	}
	if _, err := d.App.Exec(t.Context(), `
		INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key) VALUES ('acme', 'east', $1, 'X' || substr($1, 2))`,
		func() string { _, nkey := natstest.NewUser(t); return nkey }()); err != nil {
		t.Fatal(err)
	}
	slices.Sort(want)
	if got, err := revokedKeys(t.Context()); err != nil || !slices.Equal(got, want) {
		t.Errorf("got %v and the error %v, want %v", got, err, want)
	}
}
