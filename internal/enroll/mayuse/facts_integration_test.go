//go:build integration

package mayuse

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// Each fact is noticed, and what's only close to it isn't.
func TestIntegrationFacts(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := app.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme'), ('other', 'Other')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN'), ('acme', 'lab', 'Lab'), ('other', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan'), ('other', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan'), ('acme', 'west', 'hq', 'West', 'lan'), ('other', 'east', 'hq', 'East', 'lan')`,
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES
			('acme', 'core', 'Core', '192.0.2.1', 'hq', 'lan', 'east'), ('acme', 'theirs', 'Read by another', '192.0.2.2', 'hq', 'lan', 'west'), ('acme', 'nobodys', 'Read by nobody', '192.0.2.3', 'hq', 'lan', NULL)`,
		`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol)
			SELECT org_id, infrastructure_device_id, 'x', 'v3', 'reader', 'sha256', 'aes128' FROM infrastructure_devices`,
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'd', 1, 'infrastructure', 'active', now(), false, now(), now(), now())`,
	} {
		exec(sql)
	}
	const binding = `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, closed_at, close_reason, contested, last_bound, last_observed, source_interval, relevant_until)
		VALUES ('acme', 'b', $1, $2::text::inet, '00:00:5e:00:53:01', $3, 1, now(), CASE WHEN $4 THEN now() END, CASE WHEN $4 THEN 'absent' END, $5, now(), now(), '30 minutes', CASE WHEN $4 THEN now() END)`
	const own = `INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', $1, $2, $3::text::inet, 24, $4, $5, now())`
	const hardware = `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, engine_id, unclear_since) VALUES ('acme', 'core', now() - make_interval(hours => $1), now(), $2, CASE WHEN $3 THEN now() END)`
	// It was read, it was tried without an answer, and somebody said that its login may go to the address, so many hours ago.
	const silent = `WITH s AS (UPDATE infrastructure_snmp SET version = $1, username = CASE $1 WHEN 'v2c' THEN '' ELSE username END, auth_protocol = CASE $1 WHEN 'v2c' THEN '' ELSE auth_protocol END,
		priv_protocol = CASE $1 WHEN 'v2c' THEN '' ELSE priv_protocol END, address_approved_at = now() - make_interval(hours => $4) WHERE infrastructure_device_id = 'core'),
		n AS (UPDATE infrastructure_devices SET by_network = true),
		t AS (INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) VALUES ('acme', 'core', now() - make_interval(hours => $2))),
		u AS (INSERT INTO infrastructure_unanswered_days (org_id, infrastructure_device_id, day, at) SELECT 'acme', 'core', n::date, n FROM generate_series(now() - make_interval(hours => $3) - interval '6 days', now() - make_interval(hours => $3), interval '1 day') n)`
	base := Asked{Login: V3, Port: 161, ByHand: true}
	id := func(a Asked) []Device { return []Device{{ID: "core", Eye: "east", Asks: true, Asked: a}} }
	is := func(change func(*Asked)) Asked { a := base; change(&a); return a }
	pressed := func(change func(*Asked)) Asked {
		a := Asked{Login: V2C, Port: 161, Marked: true}
		change(&a)
		return a
	}
	seen := func(ago string) string {
		return `, b AS (INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
			VALUES ('acme', 'b', 'lan', '192.0.2.1', '00:00:5e:00:53:02', 'd', 1, now() - interval '` + ago + `', now() - interval '` + ago + `', now() - interval '` + ago + `', '30 minutes')) SELECT 1`
	}
	// The other eye, which is in its network, swept that for the first time days ago.
	const firstSweep = `INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at) VALUES ('acme', 's0', 'r', 'lan', '192.0.2.0/24', now() - interval '3 days', now() - interval '3 days')`
	// Another eye is in its network, and has last seen an approved MAC address there so long ago. Then it may have seen another one, and some
	// sweeps since then haven't found it. There's no binding, because ingest takes that MAC address for another device's.
	seenApart := func(ago, other string, sweeps int) string {
		return `WITH r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'west', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')), first AS (` + firstSweep + `),
			w AS (INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at)
				SELECT 'acme', 's' || n, 'r', 'lan', '192.0.2.0/24', now() - make_interval(mins => n), now() - make_interval(mins => n) FROM generate_series(1, ` + strconv.Itoa(sweeps) + `) n),
			g AS (INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac) SELECT 'acme', 'lan', '192.0.2.1', now() - x.ago::interval, x.mac::macaddr
				FROM (VALUES ('` + ago + `', '00:00:5e:00:53:01'), ('` + ago + `', nullif('` + other + `', '')), ('3 hours', '00:00:5e:00:53:07')) x (ago, mac) WHERE x.mac IS NOT NULL)
			UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = '{00:00:5e:00:53:01,00:00:5e:00:53:02}' WHERE infrastructure_device_id = 'core'`
	}
	// It was seen there three hours ago, and two sweeps haven't found it since. Its binding is still open, because of something that was said a minute ago.
	missed := func(said, more string) string {
		return `WITH r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'west', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0'))` + more + `,
			w AS (INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at)
				SELECT 'acme', 's' || n, 'r', 'lan', '192.0.2.0/24', now() - make_interval(hours => n), now() - make_interval(hours => n) FROM generate_series(1, 2) n),
			b AS (INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
				VALUES ('acme', 'b', 'lan', '192.0.2.1', '00:00:5e:00:53:01', 'd', 1, now() - interval '3 hours', now(), now(), '1 hour', jsonb_build_array(
					jsonb_build_object('method', 'arp_sweep', 'reporter', 'west', 'last', now() - interval '3 hours'), jsonb_build_object('method', '` + said + `', 'reporter', 'x', 'last', now() - interval '1 minute'))))
			UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = '{00:00:5e:00:53:01}' WHERE infrastructure_device_id = 'core'`
	}
	approved := strings.Replace(silent, "address_approved_at =", "approved_macs = '{00:00:5e:00:53:02}', address_approved_at =", 1)
	for name, test := range map[string]struct {
		sql  string
		args []any
		want Asked
	}{
		"nothing speaks against it":           {`SELECT 1`, nil, base},
		"a community string":                  {`UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = ''`, nil, is(func(a *Asked) { a.Login = V2C })},
		"no encryption":                       {`UPDATE infrastructure_snmp SET priv_protocol = 'none'`, nil, is(func(a *Asked) { a.Login = V3Open })},
		"nobody knows whether it's encrypted": {`UPDATE infrastructure_snmp SET priv_protocol = ''`, nil, is(func(a *Asked) { a.Login = V3Open })},
		"its key was let in":                  {`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, approved) VALUES ('acme', 'east', 'U' || repeat('A', 55), 'X' || repeat('A', 55), true)`, nil, is(func(a *Asked) { a.EyeLetIn = true })},
		"its key wasn't let in":               {`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, approved) VALUES ('acme', 'east', 'U' || repeat('A', 55), 'X' || repeat('A', 55), false)`, nil, base},
		"it was shut out":                     {`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, approved, revoked_at) VALUES ('acme', 'east', 'U' || repeat('A', 55), 'X' || repeat('A', 55), true, now())`, nil, base},
		"another port":                        {`UPDATE infrastructure_snmp SET port = 10161`, nil, is(func(a *Asked) { a.Port = 10161 })},

		"excluded":                      {`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x', 'lan', '192.0.2.0/29')`, nil, is(func(a *Asked) { a.Excluded = true })},
		"excluded everywhere":           {`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '192.0.2.1/32')`, nil, is(func(a *Asked) { a.Excluded = true })},
		"excluded somewhere else":       {`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x', 'lab', '192.0.2.0/24')`, nil, base},
		"excluded by somebody else":     {`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('other', 'x', '192.0.2.0/24')`, nil, base},
		"the address next to it is":     {`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '192.0.2.2/32')`, nil, base},
		"two have it":                   {binding, []any{"lan", "192.0.2.1", "d", false, true}, is(func(a *Asked) { a.Contested = true })},
		"one has it":                    {binding, []any{"lan", "192.0.2.1", "d", false, false}, base},
		"two have the one next to it":   {binding, []any{"lan", "192.0.2.2", "d", false, true}, base},
		"two have it in the lab":        {binding, []any{"lab", "192.0.2.1", "d", false, true}, base},
		"two took turns, still":         {`INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '192.0.2.1', 'infinity')`, nil, is(func(a *Asked) { a.Contested = true })},
		"two took turns, and it's over": {`INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '192.0.2.1', now())`, nil, base},
		"two took turns, silent eye ended coverage": {
			`WITH c AS (INSERT INTO arp_coverage (org_id, range_id, covered_from, covered_until, address_space_id, cidr, sweep_interval, ended_silent)
				VALUES ('acme', 'r', now() - interval '2 days', now() - interval '1 day', 'lan', '192.0.2.0/24', '30 minutes', true))
			INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '192.0.2.1', now() - interval '1 day')`,
			nil, is(func(a *Asked) { a.ContestedSilent = true }),
		},
		"two took turns, silent eye ended coverage, 2 sweeps since": {
			`WITH c AS (INSERT INTO arp_coverage (org_id, range_id, covered_from, covered_until, address_space_id, cidr, sweep_interval, ended_silent)
				VALUES ('acme', 'r', now() - interval '2 days', now() - interval '1 day', 'lan', '192.0.2.0/24', '30 minutes', true)),
			sw AS (INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at) VALUES
				('acme', 's1', 'r', 'lan', '192.0.2.0/24', now() - interval '23 hours', now() - interval '23 hours' + interval '1 minute'),
				('acme', 's2', 'r', 'lan', '192.0.2.0/24', now() - interval '22 hours', now() - interval '22 hours' + interval '1 minute'))
			INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '192.0.2.1', now() - interval '1 day')`,
			nil, is(func(a *Asked) { a.ContestedSilent = true }),
		},
		"two took turns, silent eye ended coverage, 3 sweeps since": {
			`WITH c AS (INSERT INTO arp_coverage (org_id, range_id, covered_from, covered_until, address_space_id, cidr, sweep_interval, ended_silent)
				VALUES ('acme', 'r', now() - interval '2 days', now() - interval '1 day', 'lan', '192.0.2.0/24', '30 minutes', true)),
			sw AS (INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at) VALUES
				('acme', 's1', 'r', 'lan', '192.0.2.0/24', now() - interval '23 hours', now() - interval '23 hours' + interval '1 minute'),
				('acme', 's2', 'r', 'lan', '192.0.2.0/24', now() - interval '22 hours', now() - interval '22 hours' + interval '1 minute'),
				('acme', 's3', 'r', 'lan', '192.0.2.0/24', now() - interval '21 hours', now() - interval '21 hours' + interval '1 minute'))
			INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '192.0.2.1', now() - interval '1 day')`,
			nil, base,
		},
		"two took turns, silent eye ended coverage, 3 sweeps saw two devices": {
			`WITH c AS (INSERT INTO arp_coverage (org_id, range_id, covered_from, covered_until, address_space_id, cidr, sweep_interval, ended_silent)
				VALUES ('acme', 'r', now() - interval '2 days', now() - interval '1 day', 'lan', '192.0.2.0/24', '30 minutes', true)),
			sw AS (INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at) VALUES
				('acme', 's1', 'r', 'lan', '192.0.2.0/24', now() - interval '23 hours', now() - interval '23 hours' + interval '1 minute'),
				('acme', 's2', 'r', 'lan', '192.0.2.0/24', now() - interval '22 hours', now() - interval '22 hours' + interval '1 minute'),
				('acme', 's3', 'r', 'lan', '192.0.2.0/24', now() - interval '21 hours', now() - interval '21 hours' + interval '1 minute')),
			sg AS (INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac) VALUES
				('acme', 'lan', '192.0.2.1', now() - interval '23 hours' + interval '30 seconds', '00:00:5e:00:53:01'),
				('acme', 'lan', '192.0.2.1', now() - interval '22 hours' + interval '30 seconds', '00:00:5e:00:53:02'),
				('acme', 'lan', '192.0.2.1', now() - interval '21 hours' + interval '30 seconds', '00:00:5e:00:53:02'))
			INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '192.0.2.1', now() - interval '1 day')`,
			nil, is(func(a *Asked) { a.ContestedSilent = true }),
		},
		"two took turns, silent eye ended coverage, 4th sweep settles last 3": {
			`WITH c AS (INSERT INTO arp_coverage (org_id, range_id, covered_from, covered_until, address_space_id, cidr, sweep_interval, ended_silent)
				VALUES ('acme', 'r', now() - interval '2 days', now() - interval '1 day', 'lan', '192.0.2.0/24', '30 minutes', true)),
			sw AS (INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at) VALUES
				('acme', 's1', 'r', 'lan', '192.0.2.0/24', now() - interval '23 hours', now() - interval '23 hours' + interval '1 minute'),
				('acme', 's2', 'r', 'lan', '192.0.2.0/24', now() - interval '22 hours', now() - interval '22 hours' + interval '1 minute'),
				('acme', 's3', 'r', 'lan', '192.0.2.0/24', now() - interval '21 hours', now() - interval '21 hours' + interval '1 minute'),
				('acme', 's4', 'r', 'lan', '192.0.2.0/24', now() - interval '20 hours', now() - interval '20 hours' + interval '1 minute')),
			sg AS (INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac) VALUES
				('acme', 'lan', '192.0.2.1', now() - interval '23 hours' + interval '30 seconds', '00:00:5e:00:53:01'),
				('acme', 'lan', '192.0.2.1', now() - interval '22 hours' + interval '30 seconds', '00:00:5e:00:53:02'),
				('acme', 'lan', '192.0.2.1', now() - interval '21 hours' + interval '30 seconds', '00:00:5e:00:53:02'),
				('acme', 'lan', '192.0.2.1', now() - interval '20 hours' + interval '30 seconds', '00:00:5e:00:53:02'))
			INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '192.0.2.1', now() - interval '1 day')`,
			nil, base,
		},
		"a virtual gateway":        {binding, []any{"lan", "192.0.2.1", nil, false, false}, is(func(a *Asked) { a.Virtual = true })},
		"it was a virtual gateway": {binding, []any{"lan", "192.0.2.1", nil, true, false}, base},
		"nobody knows who answers": {
			`INSERT INTO addresses (org_id, address_space_id, ip, claim_since, claim_last, claim_hold_until) VALUES ('acme', 'lan', '192.0.2.1', now(), now(), now())`, nil, is(func(a *Asked) { a.Unsettled = true }),
		},
		"it says itself that it's the one": {
			`INSERT INTO addresses (org_id, address_space_id, ip, claim_since, claim_last, claim_hold_until, router_device_id) VALUES ('acme', 'lan', '192.0.2.1', now(), now(), now(), 'd')`, nil, base,
		},

		"the eye says where it is": {own, []any{"east", "eth0", "192.0.2.9", true, false}, is(func(a *Asked) { a.EyeSaysWhere = true })},
		"another eye does":         {own, []any{"west", "eth0", "192.0.2.9", true, false}, base},
		"another eye has the address": {
			`WITH r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'west', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0'))
				INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'west', 'eth0', '192.0.2.1', 24, true, false, now())`, nil, is(func(a *Asked) { a.OurOwn = true }),
		},
		"another eye says so of a network that isn't one of its own": {own, []any{"west", "eth0", "192.0.2.1", true, false}, base},
		"it's read because of a network that nobody has named":       {`UPDATE infrastructure_devices SET by_network = true`, nil, is(func(a *Asked) { a.ByHand, a.Marked = false, true })},
		"it's read because of a network": {
			`WITH d AS (UPDATE infrastructure_devices SET by_network = true),
				l AS (INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l', 'Gear', 'x', 'v3', 'reader', 'sha256', 'aes128')),
				s AS (UPDATE infrastructure_snmp SET login_id = 'l', login_copy = credentials),
				m AS (INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id) VALUES ('acme', 'm', 'lan', '192.0.2.0/24', 'hq')),
				n AS (INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'm', 'l', 0))
			INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'm', 'east')`,
			nil, is(func(a *Asked) { a.ByHand, a.Marked, a.Network = false, true, &Network{HasLogin: true, HasEye: true} }),
		},
		"it has another login than its network, and another eye": {
			`WITH d AS (UPDATE infrastructure_devices SET by_network = true),
				m AS (INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id) VALUES ('acme', 'm', 'lan', '192.0.2.0/24', 'hq'))
			INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'm', 'west')`,
			nil, is(func(a *Asked) { a.ByHand, a.Marked, a.Network = false, true, &Network{} }),
		},
		"its interface is down":        {own, []any{"west", "eth0", "192.0.2.1", false, false}, base},
		"it's only for its containers": {own, []any{"west", "docker0", "192.0.2.1", true, true}, base},
		"it has it in the lab": {
			`WITH r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'west', 'hq', 'lab', 'attached', '192.0.2.0/24', 'eth7'))
				INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'west', 'eth7', '192.0.2.1', 24, true, false, now())`, nil, base,
		},

		"a press, and a week of silence":        {silent + ` SELECT 1`, []any{"v2c", 200, 2, 200}, pressed(func(a *Asked) { a.AddressOver = true })},
		"the same with SNMPv3":                  {silent + ` SELECT 1`, []any{"v3", 200, 2, 200}, pressed(func(a *Asked) { a.Login = V3 })},
		"a press, and it was read since":        {silent + ` SELECT 1`, []any{"v2c", 0, 2, 200}, pressed(func(*Asked) {})},
		"a press, and somebody pressed again":   {silent + ` SELECT 1`, []any{"v2c", 200, 2, 0}, pressed(func(*Asked) {})},
		"a press, and six days of silence":      {silent + ` SELECT 1`, []any{"v2c", 200, 40, 200}, pressed(func(*Asked) {})},
		"set by hand, and a week of silence":    {strings.Replace(silent, "by_network = true", "by_network = false", 1) + ` SELECT 1`, []any{"v2c", 200, 2, 200}, is(func(a *Asked) { a.Login = V2C })},
		"a press, and it was asked on two days": {strings.Replace(silent, "interval '6 days'", "interval '1 day'", 1) + ` SELECT 1`, []any{"v2c", 200, 2, 200}, pressed(func(*Asked) {})},
		"a press, a week of silence, and an eye is next to it": {silent + `, r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'west', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth7')) SELECT 1`,
			[]any{"v2c", 200, 2, 200}, pressed(func(a *Asked) { a.NoApprovedMAC = true })},
		"a press, a week of silence, and a router names somebody there":                  {silent + seen("0 days"), []any{"v2c", 200, 2, 200}, pressed(func(a *Asked) { a.NoApprovedMAC = true })},
		"a press for a MAC address, a week of silence, and a router names it":            {approved + seen("0 days"), []any{"v2c", 200, 2, 200}, pressed(func(a *Asked) { a.Pressed = true })},
		"a press for a MAC address, a week of silence, and the router isn't read either": {approved + seen("9 days"), []any{"v2c", 200, 2, 200}, pressed(func(a *Asked) { a.Pressed, a.AddressOver = true, true })},
		"a press for a MAC address, a week of silence, and nobody sees it":               {approved + ` SELECT 1`, []any{"v2c", 200, 2, 200}, pressed(func(a *Asked) { a.Pressed, a.AddressOver, a.MACNotSeen = true, true, true })},
		"a press, and other hardware answers":                                            {strings.Replace(silent, "by_network = true", "by_network = true, other_at = now()", 1) + ` SELECT 1`, []any{"v2c", 0, 2, 200}, pressed(func(a *Asked) { a.OtherHardware = true })},
		"it has signed":                                                                  {`UPDATE infrastructure_snmp SET engine_id = 'engine'`, nil, is(func(a *Asked) { a.Proven = true })},
		"it has signed, and is read by v2c now":                                          {`UPDATE infrastructure_snmp SET engine_id = 'engine', version = 'v2c', username = '', auth_protocol = '', priv_protocol = ''`, nil, is(func(a *Asked) { a.Login = V2C })},
		"it signed for another login":                                                    {hardware, []any{1, []byte("engine"), false}, is(func(a *Asked) { a.TookV3 = true })},
		"it was read without a signature":                                                {hardware, []any{1, nil, false}, base},
		"what was there before has signed": {
			`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, engine_id) VALUES ('acme', 'core', now() - interval '2 days', now() - interval '1 day', 'engine'), ('acme', 'core', now(), now(), NULL)`,
			nil, is(func(a *Asked) { a.TookV3 = true }),
		},
		"approved MAC matches current MAC on attached network": {
			`WITH r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'east', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')),
				ea AS (INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '192.0.2.9', 24, true, false, now())),
				b AS (INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
					VALUES ('acme', 'b', 'lan', '192.0.2.1', '00:00:5e:00:53:01', 'd', 1, now(), now(), now(), '30 minutes'))
				UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr] WHERE infrastructure_device_id = 'core'`,
			nil, is(func(a *Asked) { a.Login, a.EyeSaysWhere = V2C, true }),
		},
		"second approved MAC matches current MAC (stack/pair)": {
			`WITH r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'east', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')),
				b AS (INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
					VALUES ('acme', 'b', 'lan', '192.0.2.1', '00:00:5e:00:53:02', 'd', 1, now(), now(), now(), '30 minutes'))
				UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr, '00:00:5e:00:53:02'::macaddr] WHERE infrastructure_device_id = 'core'`,
			nil, is(func(a *Asked) { a.Login = V2C }),
		},
		"v2c switch on attached network with no approved MAC yet": {
			`WITH r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'east', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0'))
				UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '' WHERE infrastructure_device_id = 'core'`,
			nil, is(func(a *Asked) { a.Login, a.NoApprovedMAC = V2C, true }),
		},
		"another MAC takes over IP of v2c switch (attached space, even without eye_addresses)": {
			`WITH r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'west', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')),
				b AS (INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
					VALUES ('acme', 'b', 'lan', '192.0.2.1', '00:00:5e:00:53:02', 'd', 1, now(), now(), now(), '30 minutes'))
				UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr] WHERE infrastructure_device_id = 'core'`,
			nil, is(func(a *Asked) { a.Login, a.OtherMAC = V2C, true }),
		},
		"routed v2c switch with router ARP binding for another MAC (no attached range)": {
			`WITH b AS (INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
					VALUES ('acme', 'b', 'lan', '192.0.2.1', '00:00:5e:00:53:02', 'd', 1, now(), now(), now(), '30 minutes', '[{"method":"snmp_neighbors","reporter":"core-router"}]'))
				UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr] WHERE infrastructure_device_id = 'core'`,
			nil, is(func(a *Asked) { a.Login = V2C }),
		},
		"routed v2c switch ignores snmp_addresses-only binding": {
			`WITH b AS (INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
					VALUES ('acme', 'b', 'lan', '192.0.2.1', '00:00:5e:00:53:02', 'd', 1, now(), now(), now(), '30 minutes', '[{"method":"snmp_addresses","reporter":"core"}]'))
				UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr] WHERE infrastructure_device_id = 'core'`,
			nil, is(func(a *Asked) { a.Login = V2C }),
		},
		"attached space, routed poller, switch offline (no current_mac)": {
			`WITH r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'west', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')), first AS (` + firstSweep + `)
				UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr] WHERE infrastructure_device_id = 'core'`,
			nil, is(func(a *Asked) { a.Login, a.NotSeenNow = V2C, true }),
		},
		"attached space, routed poller, the other eye hasn't swept its network yet": {
			`WITH r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'west', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0'))
				UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr] WHERE infrastructure_device_id = 'core'`,
			nil, is(func(a *Asked) { a.Login = V2C }),
		},
		"its approved MAC address is there, and was taken for another device's": {seenApart("1 hour", "", 1), nil, is(func(a *Asked) { a.Login = V2C })},
		"it was there, and two sweeps have missed it since":                     {seenApart("1 hour", "", 2), nil, is(func(a *Asked) { a.Login, a.NotSeenNow = V2C, true })},
		"it was there two days ago":                                             {seenApart("2 days", "", 0), nil, is(func(a *Asked) { a.Login, a.NotSeenNow = V2C, true })},
		"it's there, and somebody else was too": {
			seenApart("1 hour", "00:00:5e:00:53:09", 0), nil, is(func(a *Asked) { a.Login, a.NotSeenNow = V2C, true }),
		},
		"it's there, and so was the other one of a pair": {
			seenApart("1 hour", "00:00:5e:00:53:02", 0), nil, is(func(a *Asked) { a.Login, a.NotSeenNow = V2C, true }),
		},
		"two sweeps have missed it, and only its own word is newer": {missed("snmp_addresses", ""), nil, is(func(a *Asked) { a.Login, a.NotSeenNow = V2C, true })},
		"two sweeps have missed it, and a router still knows it":    {missed("snmp_neighbors", ""), nil, is(func(a *Asked) { a.Login = V2C })},
		"it was seen hours ago, and no eye is in its network": {
			strings.Replace(missed("snmp_addresses", ""), "'attached', '192.0.2.0/24', 'eth0'", "'attached', '198.51.100.0/24', 'eth0'", 1), nil, is(func(a *Asked) { a.Login = V2C }),
		},
		"two sweeps of an eye that never sees it have missed it": {
			missed("snmp_addresses", `, r2 AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r2', 'west', 'hq', 'lan', 'attached', '192.0.2.0/25', 'eth1'))`),
			nil, is(func(a *Asked) { a.Login = V2C }),
		},
		"failover pair read by attached poller with both contesting MACs approved": {
			`WITH r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'east', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')),
				b AS (INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, contested) VALUES
					('acme', 'b1', 'lan', '192.0.2.1', '00:00:5e:00:53:01', 'd', 1, now(), now(), now(), '30 minutes', true)),
				a AS (INSERT INTO addresses (org_id, address_space_id, ip, contest_until, contests)
					VALUES ('acme', 'lan', '192.0.2.1', 'infinity', '[{"macs":["00:00:5e:00:53:01","00:00:5e:00:53:02"]}]'))
				UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr, '00:00:5e:00:53:02'::macaddr] WHERE infrastructure_device_id = 'core'`,
			nil, is(func(a *Asked) { a.Login, a.Contested, a.ApprovedPair = V2C, true, true }),
		},
		"failover pair read by routed poller stays withheld during two-MAC contest": {
			`WITH r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'west', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')), first AS (` + firstSweep + `),
				b AS (INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, contested) VALUES
					('acme', 'b1', 'lan', '192.0.2.1', '00:00:5e:00:53:01', 'd', 1, now(), now(), now(), '30 minutes', true)),
				a AS (INSERT INTO addresses (org_id, address_space_id, ip, contest_until, contests)
					VALUES ('acme', 'lan', '192.0.2.1', 'infinity', '[{"macs":["00:00:5e:00:53:01","00:00:5e:00:53:02"]}]'))
				UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr, '00:00:5e:00:53:02'::macaddr] WHERE infrastructure_device_id = 'core'`,
			nil, is(func(a *Asked) { a.Login, a.Contested, a.NotSeenNow = V2C, true, true }),
		},
		"failover pair read by routed poller stays NotSeenNow after two-MAC contest ends": {
			`WITH r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'west', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')), first AS (` + firstSweep + `),
				a AS (INSERT INTO addresses (org_id, address_space_id, ip, contest_until, contests)
					VALUES ('acme', 'lan', '192.0.2.1', now(), '[{"macs":["00:00:5e:00:53:01","00:00:5e:00:53:02"]}]'))
				UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr, '00:00:5e:00:53:02'::macaddr] WHERE infrastructure_device_id = 'core'`,
			nil, is(func(a *Asked) { a.Login, a.NotSeenNow = V2C, true }),
		},
		"failover pair with an unapproved open binding during two-MAC contest": {
			`WITH r AS (INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r', 'east', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')),
				b AS (INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, contested) VALUES
					('acme', 'b1', 'lan', '192.0.2.1', '00:00:5e:00:53:09', 'd', 1, now(), now(), now(), '30 minutes', true)),
				a AS (INSERT INTO addresses (org_id, address_space_id, ip, contest_until, contests)
					VALUES ('acme', 'lan', '192.0.2.1', 'infinity', '[{"macs":["00:00:5e:00:53:01","00:00:5e:00:53:02"]}]'))
				UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '', approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr, '00:00:5e:00:53:02'::macaddr] WHERE infrastructure_device_id = 'core'`,
			nil, is(func(a *Asked) { a.Login, a.Contested = V2C, true }),
		},
		"two took turns, silent eye ended coverage, 3 sweeps span over 14 days (old sightings deleted)": {
			`WITH c AS (INSERT INTO arp_coverage (org_id, range_id, covered_from, covered_until, address_space_id, cidr, sweep_interval, ended_silent)
					VALUES ('acme', 'r', now() - interval '40 days', now() - interval '25 days', 'lan', '192.0.2.0/24', '10 days', true)),
				sw AS (INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at) VALUES
					('acme', 's1', 'r', 'lan', '192.0.2.0/24', now() - interval '20 days', now() - interval '20 days' + interval '1 minute'),
					('acme', 's2', 'r', 'lan', '192.0.2.0/24', now() - interval '10 days', now() - interval '10 days' + interval '1 minute'),
					('acme', 's3', 'r', 'lan', '192.0.2.0/24', now() - interval '1 day', now() - interval '1 day' + interval '1 minute')),
				sg AS (INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac) VALUES
					-- s1's sighting (20 days ago) was archived/deleted after 14 days; only s2 and s3 remain
					('acme', 'lan', '192.0.2.1', now() - interval '10 days' + interval '30 seconds', '00:00:5e:00:53:02'),
					('acme', 'lan', '192.0.2.1', now() - interval '1 day' + interval '30 seconds', '00:00:5e:00:53:02'))
				INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '192.0.2.1', now() - interval '25 days')`,
			nil, is(func(a *Asked) { a.ContestedSilent = true }),
		},
	} {
		tx, err := app.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(t.Context(), test.sql, test.args...); err != nil {
			t.Errorf("%s: %v", name, err)
		} else if got, err := Facts(t.Context(), tx, "acme", "east"); err != nil {
			t.Errorf("%s: %v", name, err)
		} else if diff := cmp.Diff(id(test.want), got, cmpopts.IgnoreFields(Device{}, "Engine", "MACs", "Strange", "OwnMACs")); diff != "" {
			t.Errorf("%s (-want +got):\n%s", name, diff)
		} else {
			// The address says the same without the device.
			ip := netip.MustParseAddr("192.0.2.1")
			want := Asked{Excluded: test.want.Excluded, Contested: test.want.Contested, ContestedSilent: test.want.ContestedSilent, Unsettled: test.want.Unsettled, Virtual: test.want.Virtual, OurOwn: test.want.OurOwn}
			if at, err := AtAddresses(t.Context(), tx, "acme", "lan", []netip.Addr{ip}); err != nil || at[ip] != want {
				t.Errorf("%s: of the address, it says %+v, want %+v: %v", name, at[ip], want, err)
			}
		}
		_ = tx.Rollback(t.Context())
	}
	// Whether it's gone also says so by itself, for whoever asks just that. Nobody has missed it where no eye is.
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
		VALUES ('acme', 'b', 'lan', '192.0.2.1', '00:00:5e:00:53:01', 'd', 1, now(), now(), now(), '1 hour', jsonb_build_array(jsonb_build_object('method', 'arp_sweep', 'last', now() - interval '3 hours')))`)
	const sweepOf = `INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at) SELECT 'acme', $1::text || n, $1::text, 'lan', '192.0.2.0/24', now() - make_interval(hours => n), now() FROM generate_series(1, 2) n`
	exec(sweepOf, "routed")
	exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, anchor) VALUES ('acme', 'routed', 'east', 'hq', 'lan', 'routed', '192.0.2.0/24', '192.0.2.254')`)
	for _, step := range []struct {
		what string
		do   func()
		want bool
	}{
		{"no eye is in its network", func() {}, false},
		{"one is, and hasn't swept it", func() {
			exec(`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'near', 'west', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')`)
		}, false},
		{"one is, and has missed it twice", func() { exec(sweepOf, "near") }, true},
	} {
		step.do()
		var got bool
		if err := app.QueryRow(t.Context(), `SELECT `+gone+` FROM infrastructure_devices d WHERE d.org_id = $1 AND d.infrastructure_device_id = 'core'`, "acme").Scan(&got); err != nil || got != step.want {
			t.Errorf("%s: whether it's gone is %v, want %v: %v", step.what, got, step.want, err)
		}
	}
	all, err := Facts(t.Context(), app, "acme", "")
	if err != nil || len(all) != 2 || all[0].ID != "core" || all[1].ID != "theirs" || all[1].Eye != "west" {
		t.Errorf("all eyes read %+v: %v", all, err)
	}
}

// SingleFacts scans all 6 aboutAddress columns (including ContestedSilent) and handles both
// eyes with no single device and single devices held back by a silent-eye contest.
func TestIntegrationSingleFactsSilentContest(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := app.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`,
		`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, approved) VALUES ('acme', 'east', 'U' || repeat('A', 55), 'X' || repeat('A', 55), true)`,
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'prn', 1, 'mac', 'active', now(), false, now(), now(), now())`,
		`INSERT INTO single_snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l1', 'Printers', 'x', 'v2c', '', '', '')`,
	} {
		exec(sql)
	}
	// Eye with no single device succeeds cleanly.
	empty, err := SingleFacts(t.Context(), app, "acme", "east")
	if err != nil || len(empty) != 0 {
		t.Fatalf("SingleFacts with no single device = (%+v, %v), want empty nil", empty, err)
	}
	exec(`INSERT INTO single_approvals (org_id, device_id, generation, address_space_id, ip, port, eye_id, login_id, kind, v3, approved_mac, check_mac, told_mac)
		VALUES ('acme', 'prn', 'g1', 'lan', '192.0.2.21', 161, 'east', 'l1', 1, false, '00:00:5e:00:53:21', true, '00:00:5e:00:53:21')`)
	exec(`WITH c AS (INSERT INTO arp_coverage (org_id, range_id, covered_from, covered_until, address_space_id, cidr, sweep_interval, ended_silent)
			VALUES ('acme', 'r', now() - interval '2 days', now() - interval '1 day', 'lan', '192.0.2.0/24', '30 minutes', true))
		INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '192.0.2.21', now() - interval '1 day')`)

	got, err := SingleFacts(t.Context(), app, "acme", "east")
	if err != nil {
		t.Fatalf("SingleFacts: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("len(SingleFacts) = %d, want 1", len(got))
	}
	if !got[0].ContestedSilent || May(got[0].Asked) != ContestedSilent {
		t.Errorf("ContestedSilent=%t May=%q, want true / %q", got[0].ContestedSilent, May(got[0].Asked), ContestedSilent)
	}
	if got[0].Told.FirstMAC().String() != "00:00:5e:00:53:21" {
		t.Errorf("Told.FirstMAC() = %v, want 00:00:5e:00:53:21", got[0].Told.FirstMAC())
	}
}

// SingleFacts enforces v2c MAC-safety rules (NotSeenNow, OtherMAC, NoApprovedMAC) when another
// eye has an attached IPv4 range on the space.
func TestIntegrationSingleFactsV2CSafety(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := app.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan'), ('acme', 'west', 'hq', 'West', 'lan')`,
		`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, approved) VALUES ('acme', 'east', 'U' || repeat('A', 55), 'X' || repeat('A', 55), true)`,
		`INSERT INTO ranges (org_id, range_id, eye_id, site_id, address_space_id, kind, cidr, interface) VALUES ('acme', 'r-west', 'west', 'hq', 'lan', 'attached', '192.0.2.0/24', 'eth0')`,
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'ups', 1, 'mac', 'active', now(), false, now(), now(), now())`,
		`INSERT INTO single_snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l-v2', 'UPS-V2', 'x', 'v2c', '', '', '')`,
		`INSERT INTO single_approvals (org_id, device_id, generation, address_space_id, ip, port, eye_id, login_id, kind, v3, approved_mac, check_mac)
			VALUES ('acme', 'ups', 'g1', 'lan', '192.0.2.22', 161, 'east', 'l-v2', 2, false, '00:00:5e:00:53:22', false)`,
	} {
		exec(sql)
	}
	// Routed eye east, attached eye west on same space, no open binding -> NotSeen, once west has swept its network.
	got, err := SingleFacts(t.Context(), app, "acme", "east")
	if err != nil || len(got) != 1 || May(got[0].Asked) != Yes {
		t.Fatalf("SingleFacts before the first sweep = (%+v, %v)", got, err)
	}
	exec(`INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at) VALUES ('acme', 's', 'r-west', 'lan', '192.0.2.0/24', now(), now())`)
	got, err = SingleFacts(t.Context(), app, "acme", "east")
	if err != nil || len(got) != 1 {
		t.Fatalf("SingleFacts = (%+v, %v)", got, err)
	}
	if !got[0].NotSeenNow || May(got[0].Asked) != NotSeen {
		t.Errorf("routed v2c without open binding: NotSeenNow=%t May=%q, want true / %q", got[0].NotSeenNow, May(got[0].Asked), NotSeen)
	}
	// Open binding with approved MAC -> Yes.
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b1', 'lan', '192.0.2.22', '00:00:5e:00:53:22', 'ups', 1, now(), now(), now(), '5 minutes')`)
	got, err = SingleFacts(t.Context(), app, "acme", "east")
	if err != nil || len(got) != 1 {
		t.Fatalf("SingleFacts with matching binding = (%+v, %v)", got, err)
	}
	if May(got[0].Asked) != Yes {
		t.Errorf("routed v2c with matching binding: May=%q, want Yes", May(got[0].Asked))
	}
	// Open binding with another MAC -> OtherMAC. (Test inside a rolled-back tx with approved_mac changed on single_approvals so bindings trigger doesn't delete it.)
	exec(`UPDATE single_approvals SET approved_mac = '00:00:5e:00:53:99' WHERE org_id = 'acme' AND device_id = 'ups'`)
	got, err = SingleFacts(t.Context(), app, "acme", "east")
	if err != nil || len(got) != 1 {
		t.Fatalf("SingleFacts with mismatched MAC = (%+v, %v)", got, err)
	}
	if !got[0].OtherMAC || May(got[0].Asked) != OtherMAC {
		t.Errorf("v2c with another MAC: OtherMAC=%t May=%q, want true / %q", got[0].OtherMAC, May(got[0].Asked), OtherMAC)
	}
	// Missing approved MAC on attached space -> NoApprovedMAC.
	exec(`UPDATE single_approvals SET approved_mac = NULL WHERE org_id = 'acme' AND device_id = 'ups'`)
	got, err = SingleFacts(t.Context(), app, "acme", "east")
	if err != nil || len(got) != 1 {
		t.Fatalf("SingleFacts without approved_mac = (%+v, %v)", got, err)
	}
	if !got[0].NoApprovedMAC || May(got[0].Asked) != NoApprovedMAC {
		t.Errorf("v2c without approved MAC: NoApprovedMAC=%t May=%q, want true / %q", got[0].NoApprovedMAC, May(got[0].Asked), NoApprovedMAC)
	}
}

// InContest and ContestedIn handle single_approvals using contested() (never contestedSwitch(),
// which references infrastructure_snmp alias s).
func TestIntegrationSingleContestChecks(t *testing.T) {
	t.Parallel()
	app := dbtest.New(t).App
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := app.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan'), ('acme', 'west', 'hq', 'West', 'lan')`,
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'prn', 1, 'mac', 'active', now(), false, now(), now(), now())`,
		`INSERT INTO single_approvals (org_id, device_id, generation, address_space_id, ip, port, eye_id, login_id, kind, v3, engine_id)
			VALUES ('acme', 'prn', 'g1', 'lan', '192.0.2.23', 161, 'east', 'l1', 1, true, '\x80001f8801020304'::bytea)`,
		`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, contested, last_bound, last_observed, source_interval)
			VALUES ('acme', 'b1', 'lan', '192.0.2.23', '00:00:5e:00:53:23', 'prn', 1, now(), true, now(), now(), '5 minutes')`,
	} {
		exec(sql)
	}
	if in, err := InContest(t.Context(), app, "acme", "prn"); err != nil || !in {
		t.Errorf("InContest(prn) = (%t, %v), want (true, nil)", in, err)
	}
	prefix := netip.MustParsePrefix("192.0.2.0/24")
	if got, err := ContestedIn(t.Context(), app, "acme", "lan", prefix, "west"); err != nil || !got {
		t.Errorf("ContestedIn(except west) = (%t, %v), want (true, nil)", got, err)
	}
	if got, err := ContestedIn(t.Context(), app, "acme", "lan", prefix, "east"); err != nil || got {
		t.Errorf("ContestedIn(except east) = (%t, %v), want (false, nil)", got, err)
	}
}
