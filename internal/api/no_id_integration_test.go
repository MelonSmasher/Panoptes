//go:build integration

package api

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Most queries look for an ID, and no two organizations have the same one. Those of the tests here look for
// addresses, for MAC addresses, for all there is of something, or for how many there are. If one of them forgets
// about organizations, it finds what another one has. TestIntegrationNothingOfAnotherOrganization can't see that where
// it takes more than two that have the same.

// What another organization has in its settings doesn't limit this one, and doesn't allow it anything.
func TestIntegrationSettingsOfAnotherOrganization(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.enrolled("other", "east")
	b := f.as("other-admin")
	routed := func(cidr, anchor string) *apiv1.CreateRangeRequest {
		return &apiv1.CreateRangeRequest{Settings: behindRouter("east", cidr, anchor)}
	}
	call(t, b.settings().CreateRange, routed("10.1.0.0/24", "10.1.0.1"))

	// acme leaves these alone, sweeps one behind this anchor, owns a network on the internet, and reads a switch there.
	f.exec(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '10.9.0.0/16')`)
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES ('acme', 'r', 'hq', 'lan', 'east', 'routed', '10.8.1.0/24', '10.8.0.1')`)
	f.exec(`INSERT INTO owned_networks (org_id, cidr) VALUES ('acme', '203.0.113.0/24')`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ('acme', 'i', 'Far away', '203.0.113.1', 'hq', 'lan', 'east')`)

	call(t, b.settings().CreateRange, routed("10.9.0.0/24", "10.9.0.1"))
	call(t, b.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.9.0.2"), Access: v3("reader")})
	call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.8.0.0/24"})
	refused(t, "a network that another organization owns", b.settings().CreateRange, routed("203.0.113.0/24", "10.1.0.1"), connect.CodeInvalidArgument, "internet")
	refused(t, "a switch there", b.infrastructure().CreateInfrastructureDevice,
		&apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Edge", "203.0.113.2"), Access: v3("reader")}, connect.CodeInvalidArgument, "internet")

	// Which ports are common, and what the log says about a change of that.
	f.exec(`INSERT INTO common_ports (org_id, tcp, udp) VALUES ('acme', '{1,2,3}', '{4,5}')`)
	ports := func(r *apiv1.SetCommonPortsRequest, want string) {
		t.Helper()
		call(t, b.settings().SetCommonPorts, r)
		log := f.logOf("other")
		if last := log[len(log)-1]; !strings.HasSuffix(last, want) {
			t.Errorf("the log says %s, want something with %s", last, want)
		}
	}
	ports(&apiv1.SetCommonPortsRequest{Tcp: []uint32{22, 80}}, `{"tcp": {"added": 2, "removed": 0}, "own_list": ["no", "yes"]}`)
	ports(&apiv1.SetCommonPortsRequest{Reset_: true}, `{"tcp": {"added": 0, "removed": 2}, "own_list": ["yes", "no"]}`)
	var tcp []int32
	if err := f.pool.QueryRow(t.Context(), `SELECT tcp FROM common_ports WHERE org_id = 'acme'`).Scan(&tcp); err != nil || len(tcp) != 3 {
		t.Errorf("acme's list of common ports: %v, %v", tcp, err)
	}

	// How many alert rules there can be.
	f.exec(`INSERT INTO saved_searches (org_id, search_id, name, query, normalized, shared) VALUES ('acme', 's', 'S', 'port:22', 'port:22', true)`)
	f.exec(`INSERT INTO alert_rules (org_id, rule_id, name, search_id, mode, enabled) SELECT 'acme', 'r' || n, 'R' || n, 's', 'new', true FROM generate_series(1, $1) n`, maxRules)
	call(t, b.rules().CreateAlertRule, &apiv1.CreateAlertRuleRequest{Settings: &apiv1.AlertRuleSettings{
		Name: "New", SavedSearchId: b.save("SSH", "port:22", true), Mode: apiv1.AlertRuleMode_ALERT_RULE_MODE_NEW, Enabled: true,
	}})
}

// Each organization gets its first searches, and has its own owner.
func TestIntegrationOwnersOfTwoOrganizations(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	rows := func(sql string) []string {
		t.Helper()
		found, _ := f.pool.Query(t.Context(), sql)
		out, err := pgx.CollectRows(found, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	f.exec(`UPDATE users SET owner = true WHERE user_id IN ('acme-admin', 'other-admin')`)
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) SELECT 'other', 'other-second', 'other-second', 'admin', password_hash FROM users WHERE user_id = 'other-admin'`)
	var out bytes.Buffer
	if err := f.srv.ownerPassword(t.Context(), "other-second", strings.NewReader("another password\n"), &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if got, want := rows(`SELECT user_id FROM users WHERE owner ORDER BY 1`), []string{"acme-admin", "other-second"}; !slices.Equal(got, want) {
		t.Errorf("the owners are %q, want %q", got, want)
	}

	if err := f.srv.addSearches(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := rows(`SELECT org_id || ' ' || count(*) FROM saved_searches GROUP BY org_id ORDER BY 1`); !slices.Equal(got, []string{fmt.Sprintf("acme %d", len(firstSearches)), fmt.Sprintf("other %d", len(firstSearches))}) {
		t.Errorf("the first searches: %q, and there are %d", got, len(firstSearches))
	}
}

// A MAC address can be in two organizations: a device has moved, or somebody has made it up. Each only sees its
// own device behind it, and goes by its own.
func TestIntegrationMACsOfAnotherOrganization(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	now := f.clock.now()
	const (
		both, theirs, theirPort, ownPort, heardPort, unwanted = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:03", "00:00:5e:00:53:04", "00:00:5e:00:53:05", "00:00:5e:00:53:06"
	)
	add := func(org, sw string) {
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id) VALUES ($1, $2, $2, '10.0.0.1', 'hq', 'lan', 'east', $3)`, org, sw, sw+"-dev")
		f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at, interfaces_at, forwarding_at) VALUES ($1, $2, $2, $3, $3, $3)`, org, sw, now)
	}
	hears := func(org, sw, port, name, mac string) {
		f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, mac, capabilities, addresses, first_seen, last_seen, current)
			VALUES ($1, $2, $3, 'lldp', $4, '1', $4, $5::text::macaddr, '{bridge}', ARRAY['10.0.0.1'::inet + right($5::text, 2)::int], $6, $6, true)`, org, sw, port, name, mac, now)
	}
	port := func(org, sw, name string, mac any) {
		f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, admin_status, oper_status, role, mac) VALUES ($1, $2, $3, 1, 6, true, 'up', 'up', 'edge', $4::text::macaddr)`, org, sw, name, mac)
	}
	device := func(org, id, name string, macs ...string) {
		f.device(org, id, "active")
		f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ($1, $2, 'mdns', $3, $4, $4)`, org, id, name, now)
		for _, mac := range macs {
			f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ($1, $2::text::macaddr, '', $3)`, org, mac, id)
		}
	}
	for _, org := range []string{"acme", "other"} {
		device(org, org+"-sw-dev", org+"-sw")
		add(org, org+"-sw")
	}
	// acme's devices sort first, so that a query for one of several takes them.
	device("acme", "a-laptop", "acme's laptop", both, ownPort)
	device("acme", "a-server", "acme's server", theirs)
	device("other", "laptop", "the laptop", both)
	port("other", "other-sw", "1", ownPort)
	port("other", "other-sw", "2", nil)
	port("other", "other-sw", "3", nil)
	port("acme", "acme-sw", "1", theirPort)
	for _, l := range []struct{ port, mac string }{{"1", both}, {"2", theirs}} {
		f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('other', $1::text::macaddr, 1, 'other-sw', 'other-sw-dev', $2, $3, $3, true)`, l.mac, l.port, now)
	}
	hears("other", "other-sw", "2", "Attic", theirs)   // a device of acme's has that one
	hears("other", "other-sw", "3", "Shed", theirPort) // a switch of acme's has it on a port
	hears("other", "other-sw", "3", "Porch", unwanted) // acme doesn't want to read it
	hears("other", "other-sw", "3", "Itself", ownPort) // the switch hears itself, and acme has a device with it
	hears("acme", "acme-sw", "1", "Vault", heardPort)
	f.exec(`INSERT INTO infrastructure_dismissals (org_id, dismissal_id, keys, dismissed_at) VALUES ('acme', 'd', ARRAY['mac ' || $1::text], $2)`, unwanted, now)
	f.exec(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '0.0.0.0/0')`)

	b := f.as("other-admin")
	var got []string
	for _, s := range call(t, b.infrastructure().ListInfrastructureSuggestions, &apiv1.ListInfrastructureSuggestionsRequest{}).GetSuggestions() {
		got = append(got, fmt.Sprintf("%s, dismissed: %v", s.GetSettings().GetName(), s.GetDismissedAt() != nil))
	}
	if want := []string{"Attic, dismissed: false", "Porch, dismissed: false", "Shed, dismissed: false"}; !slices.Equal(got, want) {
		t.Errorf("it suggests %q, want %q", got, want)
	}

	got = nil
	for _, p := range call(t, b.devices().GetSwitch, &apiv1.GetSwitchRequest{DeviceId: "other-sw-dev"}).GetPorts() {
		for _, a := range p.GetAttached() {
			got = append(got, fmt.Sprintf("%s: %s %q", p.GetName(), a.GetMac(), a.GetDevice().GetName()))
		}
	}
	if want := []string{"1: " + both + ` "the laptop"`, "2: " + theirs + ` ""`}; !slices.Equal(got, want) {
		t.Errorf("on the switch's ports are %q, want %q", got, want)
	}

	sites := call(t, b.topology().ListTopologySites, &apiv1.ListTopologySitesRequest{}).GetSites()
	if len(sites) != 1 || sites[0].GetDevices() != 1 {
		t.Errorf("the sites are %v, want one with one device", sites)
	}
	if text := call(t, b.topology().GetTopology, &apiv1.GetTopologyRequest{SiteId: "hq"}).String(); strings.Contains(text, "acme") || !strings.Contains(text, "Attic") {
		t.Errorf("the map has something of acme's, or lacks something: %s", text)
	}
}
