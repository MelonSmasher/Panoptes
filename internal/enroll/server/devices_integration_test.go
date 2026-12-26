//go:build integration

package server_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

// addDevices adds a router with VRFs and a switch that the eye polls, and two devices that it
// doesn't.
func addDevices(t *testing.T, i *enrolltest.Installation, s server.DeviceSecrets, eyeID string) {
	t.Helper()
	seal := func(id string) []byte {
		sealed, err := s.SealCredentials(user(id), "acme", id)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	community, err := s.SealCommunity("tenants only", "acme", "router", "tenants")
	if err != nil {
		t.Fatal(err)
	}
	i.Tx(t, func(tx pgx.Tx) error {
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
				VALUES ('acme', 'router', 'Router', '192.0.2.1', 'hq', 'home', $1), ('acme', 'switch', 'Switch', '2001:db8::2', 'hq', 'dmz', $1),
					('acme', 'silent', 'Nobody said how', '192.0.2.3', 'hq', 'home', $1), ('acme', 'off', 'Nobody polls it', '192.0.2.4', 'hq', 'home', NULL)`, []any{eyeID}},
			{`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, port, profile, credentials, version, username, topology_every, fdb_every, neighbors_every, careful_neighbors, port_health)
				VALUES ('acme', 'router', 1161, 'cisco-ios', $1, 'v3', 'router', NULL, '10 minutes', '1 day', 'anyway', false)`, []any{seal("router")}},
			{`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username)
				VALUES ('acme', 'switch', $1, 'v3', 'switch')`, []any{seal("switch")}},
			{`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username)
				VALUES ('acme', 'off', $1, 'v3', 'off')`, []any{seal("off")}},
			{`INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id, snmp_context, snmp_community)
				VALUES ('acme', 'router', 'guests', 'dmz', 'vrf-guests', NULL), ('acme', 'router', 'tenants', 'dmz', '', $1)`, []any{community}},
			{`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x1', 'dmz', '2001:db8:0:1::/64')`, nil},
		} {
			if _, err := tx.Exec(t.Context(), stmt.sql, stmt.args...); err != nil {
				return err
			}
		}
		return nil
	})
}

// TestIntegrationConfigDevices checks what an eye is told about the devices it polls.
func TestIntegrationConfigDevices(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	i.SetAPI(false) // it would write configs too, once the credentials are missing
	addDevices(t, i, server.NewDeviceSecrets(enrolltest.Secrets(t)), eye.GetEyeId())

	// It has never reported, so it's a new one, which goes by which device a login is for.
	router := &enrollv1.InfrastructureDevice{
		Tied: true, InfrastructureDeviceId: "router", AddressSpaceId: "home", Ip: []byte{192, 0, 2, 1}, Port: 1161,
		Profile: enrollv1.SnmpProfile_SNMP_PROFILE_CISCO_IOS, Credentials: user("router"),
		Vrfs: []*enrollv1.SnmpVrf{{Name: "guests", Context: "vrf-guests"}, {Name: "tenants", Community: "tenants only"}},
		Schedules: []*enrollv1.Schedule{
			every(envelopev1.Method_METHOD_SNMP_FDB, 10*time.Minute), every(envelopev1.Method_METHOD_SNMP_NEIGHBORS, 24*time.Hour),
		},
		CarefulNeighbors: enrollv1.CarefulNeighbors_CAREFUL_NEIGHBORS_ANYWAY, // and somebody has turned off that it's asked about its ports
	}
	sw := &enrollv1.InfrastructureDevice{
		Tied: true, InfrastructureDeviceId: "switch", AddressSpaceId: "dmz", Port: 161,
		Ip:      []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2},
		Profile: enrollv1.SnmpProfile_SNMP_PROFILE_AUTO, Credentials: user("switch"), PortHealth: true,
	}
	check := func(name string, configs server.Configs, want ...*enrollv1.InfrastructureDevice) {
		t.Helper()
		i.Tx(t, func(tx pgx.Tx) error {
			_, err := configs.Write(t.Context(), tx, "acme", eye.GetEyeId(), 0)
			return err
		})
		got, err := config(t, i, eye.GetEyeId(), k, eye.GetApiCurveKey())
		if err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(&enrollv1.EyeConfig{InfrastructureDevices: got.GetInfrastructureDevices()}, &enrollv1.EyeConfig{InfrastructureDevices: want}) {
			t.Errorf("%s: the devices are\n%v\nwant\n%v", name, got.GetInfrastructureDevices(), want)
		}
		// Whether a device may be polled depends on this, so it's there in any case.
		if x := got.GetExclusions(); len(x) != 1 || x[0].GetAddressSpaceId() != "dmz" {
			t.Errorf("%s: the exclusions are %v, want the one for the switch's address space", name, x)
		}
	}
	check("with the key", i.Configs, router, sw)

	// The credentials are missing without the key, or with another one. Everything else is there.
	// Only without the key will somebody else see to them.
	lost := func(d *enrollv1.InfrastructureDevice, pending bool) *enrollv1.InfrastructureDevice {
		c := proto.CloneOf(d)
		c.Credentials, c.CredentialsPending = nil, pending
		for _, v := range c.GetVrfs() {
			v.Community = ""
		}
		return c
	}
	check("without a key", server.Configs{Key: i.Configs.Key}, lost(router, true), lost(sw, true))
	if !incomplete(t, i, eye.GetEyeId()) {
		t.Error("nobody is told that the credentials are missing")
	}
	check("with another key", server.Configs{Key: i.Configs.Key, Secrets: ring(t, "7a")}, lost(router, false), lost(sw, false))
	if incomplete(t, i, eye.GetEyeId()) {
		t.Error("somebody is told to try again, and it would come to the same")
	}

	// A community string that can't be opened, while the login can: the router gets neither, because with the wrong
	// community string it would only fail, and that would look like something else.
	other, err := server.NewDeviceSecrets(enrolltest.Secrets(t)).SealCommunity("tenants only", "acme", "router", "guests")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.DB.App.Exec(t.Context(), `UPDATE infrastructure_vrfs SET snmp_community = $1 WHERE vrf = 'tenants'`, other); err != nil {
		t.Fatal(err)
	}
	check("with a community string that can't be opened", i.Configs, lost(router, false), sw)
}

// TestIntegrationResealDevices replaces the key for secrets.
func TestIntegrationResealDevices(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	eye, err := enrollWith(t, dial(t, i), newKeys(t).request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	addDevices(t, i, server.NewDeviceSecrets(ring(t, "01")), eye.GetEyeId())

	// A login that the switch takes, and that somebody has replaced on the one that's off, with a version that
	// didn't know about logins.
	before := server.NewDeviceSecrets(ring(t, "01"))
	login, err := before.SealLogin(user("shared"), "acme", "all")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.DB.App.Exec(t.Context(), `INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username) VALUES ('acme', 'all', 'All', $1, 'v3', 'shared')`, login); err != nil {
		t.Fatal(err)
	}
	if _, err := i.DB.App.Exec(t.Context(), `UPDATE infrastructure_snmp SET login_id = 'all', login_copy = CASE infrastructure_device_id WHEN 'switch' THEN credentials ELSE 'another' END
		WHERE infrastructure_device_id IN ('switch', 'off')`); err != nil {
		t.Fatal(err)
	}

	// It's still read with the one before.
	old, err := before.SealCredentials(user("before"), "acme", "switch")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.DB.App.Exec(t.Context(), `UPDATE infrastructure_snmp SET login_change_id = 'c', old_credentials = $1, old_version = 'v3', old_priv_protocol = 'aes128' WHERE infrastructure_device_id = 'switch'`, old); err != nil {
		t.Fatal(err)
	}

	reseal := func(name string, s server.DeviceSecrets, wantDone, wantLost int) {
		t.Helper()
		if done, lost, err := s.Reseal(t.Context(), i.DB.App); err != nil || done != wantDone || lost != wantLost {
			t.Errorf("%s: %d done, %d lost, %v, want %d and %d", name, done, lost, err, wantDone, wantLost)
		}
	}
	reseal("without a key", server.NewDeviceSecrets(nil), 0, 0)
	reseal("with a key that opens nothing", server.NewDeviceSecrets(ring(t, "02")), 0, 6)
	reseal("with a new key in front", server.NewDeviceSecrets(ring(t, "02", "01")), 6, 0)
	reseal("once more", server.NewDeviceSecrets(ring(t, "02", "01")), 0, 0)

	// The old key can go now.
	after := server.NewDeviceSecrets(ring(t, "02"))
	var credentials, community []byte
	if err := i.DB.App.QueryRow(t.Context(), `
		SELECT s.credentials, v.snmp_community FROM infrastructure_snmp s JOIN infrastructure_vrfs v USING (org_id, infrastructure_device_id)
		WHERE v.vrf = 'tenants'`).Scan(&credentials, &community); err != nil {
		t.Fatal(err)
	}
	if got, err := after.OpenCredentials(credentials, "acme", "router"); err != nil || !proto.Equal(got, user("router")) {
		t.Errorf("the credentials after that: %v, or they aren't the same", err)
	}
	if got, err := after.OpenCommunity(community, "acme", "router", "tenants"); err != nil || got != "tenants only" {
		t.Errorf("the community string after that: %q, %v", got, err)
	}
	if err := i.DB.App.QueryRow(t.Context(), `SELECT old_credentials FROM infrastructure_snmp WHERE infrastructure_device_id = 'switch'`).Scan(&old); err != nil {
		t.Fatal(err)
	}
	if got, err := after.OpenCredentials(old, "acme", "switch"); err != nil || !proto.Equal(got, user("before")) {
		t.Errorf("the one before, after that: %v, or it isn't the same", err)
	}
	if err := i.DB.App.QueryRow(t.Context(), `SELECT credentials FROM snmp_logins`).Scan(&login); err != nil {
		t.Fatal(err)
	}
	if got, err := after.OpenLogin(login, "acme", "all"); err != nil || !proto.Equal(got, user("shared")) {
		t.Errorf("the login after that: %v, or it isn't the same", err)
	}
	var taking []string
	if err := i.DB.App.QueryRow(t.Context(), `SELECT array_agg(infrastructure_device_id) FROM infrastructure_snmp WHERE login_copy = credentials`).Scan(&taking); err != nil || len(taking) != 1 || taking[0] != "switch" {
		t.Errorf("these take the login after that: %v, %v, want only the switch", taking, err)
	}
}
