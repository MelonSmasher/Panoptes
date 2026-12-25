//go:build integration

package server_test

import (
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

// Another organization can have an eye with the same ID. What that one polls, its logins and its exclusions aren't in this one's config.
func TestIntegrationAConfigIsForOneOrganization(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	i.SetAPI(false)
	s := server.NewDeviceSecrets(enrolltest.Secrets(t))
	addDevices(t, i, s, eye.GetEyeId())
	sealed, err := s.SealCredentials(user("theirs"), "other", "router")
	if err != nil {
		t.Fatal(err)
	}
	community, err := s.SealCommunity("theirs", "other", "router", "theirs")
	if err != nil {
		t.Fatal(err)
	}
	owner := i.DB.Owner(t)
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organizations (org_id, name) VALUES ('other', 'Other')`, nil},
		{`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('other', 'home', 'Home')`, nil},
		{`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('other', 'hq', 'HQ', 'home')`, nil},
		{`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('other', $1, 'hq', 'Theirs', 'home')`, []any{eye.GetEyeId()}},
		{`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
			VALUES ('other', 'router', 'Theirs', '192.0.2.99', 'hq', 'home', $1)`, []any{eye.GetEyeId()}},
		{`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username) VALUES ('other', 'router', $1, 'v3', 'theirs')`, []any{sealed}},
		{`INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id, snmp_context, snmp_community)
			VALUES ('other', 'router', 'theirs', 'home', '', $1)`, []any{community}},
		{`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('other', 'router', '198.51.100.0/24')`, nil},
	} {
		if _, err := owner.Exec(t.Context(), stmt.sql, stmt.args...); err != nil {
			t.Fatalf("%s: %v", stmt.sql, err)
		}
	}
	i.Tx(t, func(tx pgx.Tx) error {
		_, err := i.Configs.Write(t.Context(), tx, "acme", eye.GetEyeId(), 0)
		return err
	})
	got, err := config(t, i, eye.GetEyeId(), k, eye.GetApiCurveKey())
	if err != nil {
		t.Fatal(err)
	}
	var ids, vrfs []string
	for _, d := range got.GetInfrastructureDevices() {
		ids = append(ids, d.GetInfrastructureDeviceId())
		for _, v := range d.GetVrfs() {
			vrfs = append(vrfs, v.GetName())
		}
	}
	if !slices.Equal(ids, []string{"router", "switch"}) || slices.Contains(vrfs, "theirs") {
		t.Errorf("the config has the devices %v and the VRFs %v, want only the router and the switch of its own", ids, vrfs)
	}
	if x := got.GetExclusions(); len(x) != 1 || x[0].GetAddressSpaceId() != "dmz" {
		t.Errorf("the exclusions are %v, want only its own", x)
	}
}
