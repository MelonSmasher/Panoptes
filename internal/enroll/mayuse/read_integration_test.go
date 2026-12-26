//go:build integration

package mayuse

import (
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// readAlone is a switch behind a router that's read over SNMPv2c, and whose MAC address nobody sees.
func readAlone(t *testing.T) *pgxpool.Pool {
	t.Helper()
	app := dbtest.New(t).App
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`,
		`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, approved) VALUES ('acme', 'east', 'U' || repeat('A', 55), 'X' || repeat('A', 55), true)`,
		`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '198.51.100.9', 24, true, false, now())`,
		`INSERT INTO snmp_logins (org_id, login_id, name, credentials, version) VALUES ('acme', 'old', 'Old gear', 'x', 'v2c')`,
		`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id) VALUES ('acme', 'gear', 'lan', '192.0.2.0/24', 'hq')`,
		`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'gear', 'old', 0)`,
		`INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'gear', 'east')`,
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'd', 1, 'infrastructure', 'active', now(), false, now(), now(), now())`,
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, by_network) VALUES ('acme', 'core', 'Core', '192.0.2.1', 'hq', 'lan', 'east', true)`,
		// It has just answered, and said what it's made of. Nobody sees its MAC address.
		`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, login_id, login_copy, version, approved_macs, address_approved_at) VALUES ('acme', 'core', 'x', 'old', 'x', 'v2c', '{00:00:5e:00:53:01}', now() - interval '30 days')`,
		`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) VALUES ('acme', 'core', now() - interval '3 minutes')`,
		`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs) VALUES ('acme', 'core', now() - interval '29 days', now() - interval '9 minutes', '{SN1}', '{00:00:5e:00:53:01}')`,
	} {
		if _, err := app.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	return app
}

// A switch behind a router is read over SNMPv2c all the time, and has dropped out of everybody's ARP tables, because nobody else talks
// to it. That it answers there itself counts as much as such an entry. Whatever else speaks against its login still does.
func TestIntegrationWhoAnswersIsThere(t *testing.T) {
	t.Parallel()
	app := readAlone(t)
	const (
		// ago has the last answer be from then, and what it's made of from a bit before.
		ago = `WITH h AS (UPDATE infrastructure_hardware SET last_at = now() - $1::interval - interval '6 minutes') UPDATE infrastructure_state SET answered_at = now() - $1::interval`
		// vain has it be asked in vain so long after its last answer.
		vain    = `INSERT INTO infrastructure_unanswered_days (org_id, infrastructure_device_id, day, at) SELECT org_id, infrastructure_device_id, (answered_at + $1::interval)::date, answered_at + $1::interval FROM infrastructure_state`
		binding = `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, closed_at, close_reason, relevant_until, contested, sources)
			SELECT 'acme', 'b', 'lan', '192.0.2.1', $1::text::macaddr, 'd', 1, x.at, x.at, x.at, '30 minutes', x.gone, CASE WHEN x.gone IS NOT NULL THEN 'absent' END, x.gone, $4, jsonb_build_array(jsonb_build_object('method', $5::text, 'reporter', 'r'))
			FROM (SELECT now() - $2::interval AS at, now() - $3::interval AS gone) x`
		leave = `INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by) VALUES ('acme', 'gear', coalesce($1, '192.0.2.1'), '192.0.2.1', $1::text::macaddr, 'leave', now(), 'sam')`
		// elsewhere has somebody leave its MAC address alone in another network, that long ago.
		elsewhere = `WITH n AS (INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id) VALUES ('acme', 'branch', 'lan', '198.51.100.0/24', 'hq') RETURNING *)
			INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by) SELECT org_id, management_network_id, $1, '198.51.100.7', $1::text::macaddr, 'leave', now() - $2::interval, 'sam' FROM n`
		// said has it be that long since it has said what it's made of.
		said = `UPDATE infrastructure_hardware SET last_at = now() - $1::interval`
		// asked has its eye ask it each hour since then.
		asked = `INSERT INTO collection_runs (org_id, eye_id, snapshot_id, started_at, completed_at, received_at, method, target_kind, target, config_version, complete, rows, counted_from, counted_until)
			SELECT 'acme', 'east', 'run ' || n, n, n, n, 'snmp_system', 'device', 'core', 1, true, 1, n, n FROM generate_series(now() - $1::interval, now(), interval '1 hour') n`
		its     = "00:00:5e:00:53:01"
		another = "00:00:5e:00:53:02"
	)
	type change struct {
		sql  string
		args []any
	}
	for name, test := range map[string]struct {
		changes []change
		want    Reason
		// stands is whether what says nothing about its hardware is kept as its own, such as its tables of others.
		stands bool
	}{
		"it goes on answering":                                               {nil, Yes, true},
		"only it says itself that it's there":                                {[]change{{binding, []any{its, "1 minute", nil, false, "snmp_addresses"}}}, Yes, true},
		"it hasn't been asked since it answered yesterday":                   {[]change{{ago, []any{"1 day"}}}, Yes, true},
		"its login has been kept back for hours because nobody saw it":       {[]change{{ago, []any{"5 hours"}}, {`UPDATE infrastructure_snmp SET withheld = 'mac_not_seen', withheld_since = now() - interval '5 hours'`, nil}}, Yes, true},
		"half an hour without an answer":                                     {[]change{{ago, []any{"40 minutes"}}, {vain, []any{"30 minutes"}}}, Yes, true},
		"more than an hour without an answer":                                {[]change{{ago, []any{"70 minutes"}}, {vain, []any{"65 minutes"}}}, MACNotSeen, false},
		"the last question in vain was more than an hour ago":                {[]change{{ago, []any{"3 hours"}}, {vain, []any{"110 minutes"}}}, Yes, true},
		"the last question in vain was half an hour ago":                     {[]change{{ago, []any{"3 hours"}}, {vain, []any{"150 minutes"}}}, MACNotSeen, false},
		"after two days, the last one in vain was hours ago":                 {[]change{{ago, []any{"2 days"}}, {vain, []any{"45 hours"}}}, MACNotSeen, false},
		"after three days, the last one in vain was yesterday":               {[]change{{ago, []any{"3 days"}}, {vain, []any{"47 hours"}}}, Yes, true},
		"it answers again after days, and hasn't said yet what it's made of": {[]change{{said, []any{"3 days"}}, {vain, []any{"-1 day"}}}, Yes, true},
		"it has answered for days without saying it":                         {[]change{{said, []any{"3 days"}}, {vain, []any{"-60 hours"}}, {asked, []any{"3 days"}}}, MACNotSeen, false},
		"its eye was off for days, and has only just asked it":               {[]change{{said, []any{"3 days"}}, {asked, []any{"30 minutes"}}}, Yes, true},
		"its eye was off for days, and it has answered for hours since":      {[]change{{said, []any{"3 days"}}, {asked, []any{"5 hours"}}}, MACNotSeen, false},
		"its eye was off for more than a week":                               {[]change{{said, []any{"9 days"}}, {asked, []any{"30 minutes"}}}, MACNotSeen, false},
		"it answers again, and said it more than a week ago":                 {[]change{{said, []any{"9 days"}}, {vain, []any{"-1 day"}}}, MACNotSeen, false},
		"after a week, nobody asks any more":                                 {[]change{{ago, []any{"8 days"}}, {vain, []any{"6 days"}}}, MACNotSeen, false},
		"one question in vain, and it's asked every two hours": {[]change{{ago, []any{"3 hours"}}, {vain, []any{"2 hours"}},
			{`UPDATE infrastructure_snmp SET topology_every = '1 day', fdb_every = '2 hours', neighbors_every = '3 hours'`, nil}}, Yes, true},
		"its last answer is from more than a week ago":     {[]change{{ago, []any{"8 days"}}}, MACNotSeen, false},
		"it answered before somebody approved who's there": {[]change{{`UPDATE infrastructure_snmp SET address_approved_at = now()`, nil}}, MACNotSeen, false},
		"it has never said what it's made of":              {[]change{{`DELETE FROM infrastructure_hardware`, nil}}, MACNotSeen, false},
		"it says nothing that could be compared":           {[]change{{`UPDATE infrastructure_hardware SET serial_numbers = '{}', port_macs = '{}'`, nil}}, MACNotSeen, false},
		"whoever answers hasn't said it for days":          {[]change{{said, []any{"2 days"}}, {asked, []any{"2 days"}}}, MACNotSeen, false},
		"what it says contradicts that":                    {[]change{{`UPDATE infrastructure_hardware SET unclear_since = now()`, nil}}, MACNotSeen, false},
		"other hardware has answered":                      {[]change{{`UPDATE infrastructure_devices SET other_at = now()`, nil}}, OtherHardware, false},
		"a router sees somebody else there":                {[]change{{binding, []any{another, "1 minute", nil, false, "snmp_neighbors"}}}, OtherMAC, false},
		"somebody else was there since, and is gone again": {[]change{{ago, []any{"5 hours"}}, {binding, []any{another, "3 hours", "2 hours", false, "snmp_neighbors"}}}, MACNotSeen, false},
		"another MAC address was there since, and it's one of its own": {[]change{{ago, []any{"5 hours"}}, {binding, []any{another, "3 hours", "2 hours", false, "snmp_neighbors"}},
			{`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', 'core', '0/2', 2, 6, true, '00:00:5e:00:53:02')`, nil}}, Yes, true},
		"somebody else was there before it answered":                   {[]change{{binding, []any{another, "3 days", "2 days", false, "snmp_neighbors"}}}, Yes, true},
		"two say that they have its address":                           {[]change{{binding, []any{another, "1 minute", nil, true, "snmp_neighbors"}}}, Contested, false},
		"a contest that's open":                                        {[]change{{`INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '192.0.2.1', 'infinity')`, nil}}, Contested, true},
		"excluded":                                                     {[]change{{`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '192.0.2.1/32')`, nil}}, Excluded, true},
		"somebody has said to leave its MAC address alone":             {[]change{{leave, []any{its}}}, MACNotSeen, false},
		"somebody has said to leave its address alone":                 {[]change{{leave, []any{nil}}}, MACNotSeen, false},
		"somebody has left it alone in another network since":          {[]change{{elsewhere, []any{its, "1 day"}}}, MACNotSeen, false},
		"somebody left it alone in another one before it was approved": {[]change{{elsewhere, []any{its, "40 days"}}}, Yes, true},
		"somebody has left something else alone there":                 {[]change{{elsewhere, []any{another, "1 day"}}}, Yes, true},
		"it's no gear": {[]change{{`UPDATE infrastructure_snmp SET stopped_by_itself = 'no_gear'`, nil}}, NoGear, true},
		"its network doesn't name the login any more":      {[]change{{`DELETE FROM management_network_logins`, nil}}, OtherLogin, true},
		"it's looked for, because it isn't there any more": {[]change{{`UPDATE infrastructure_devices SET displaced_at = now()`, nil}}, MACNotSeen, false},
	} {
		tx, err := app.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range test.changes {
			if _, err := tx.Exec(t.Context(), c.sql, c.args...); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if got, err := Facts(t.Context(), tx, "acme", "east"); err != nil || len(got) != 1 {
			t.Errorf("%s: %v, %v", name, got, err)
		} else if why := May(got[0].Asked); why != test.want {
			t.Errorf("%s: the login may not be used because %q, want %q", name, why, test.want)
		}
		if stands, err := PressStands(t.Context(), tx, "acme", "core"); err != nil || stands != test.stands {
			t.Errorf("%s: what it answers counts as its own: %t, want %t: %v", name, stands, test.stands, err)
		}
		_ = tx.Rollback(t.Context())
	}
	// Out of service, nobody is told anything about it.
	if _, err := app.Exec(t.Context(), `UPDATE infrastructure_devices SET out_of_service_at = now(), poller_eye_id = NULL`); err != nil {
		t.Fatal(err)
	}
	if got, err := Facts(t.Context(), app, "acme", ""); err != nil || len(got) != 0 {
		t.Errorf("out of service, there's still %v: %v", got, err)
	}
}

// A switch goes silent, and its login is given back for a try now and then: each hour for a day, then each day until a week is over.
func TestIntegrationHowOftenASilentSwitchIsAsked(t *testing.T) {
	t.Parallel()
	tx, err := readAlone(t).Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context()) //nolint:errcheck // nothing of it stays
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`UPDATE infrastructure_state SET answered_at = now()`)
	exec(`UPDATE infrastructure_hardware SET last_at = now()`)
	// The time in a transaction stands still, so everything else gets older. Whenever its eye has the login, it asks in vain.
	const step = 10
	var tries []int // in minutes since its last answer, without those before its login was taken
	taken := false
	for at := step; at <= 8*24*60; at += step {
		exec(`WITH s AS (UPDATE infrastructure_state SET answered_at = answered_at - make_interval(mins => $1)), h AS (UPDATE infrastructure_hardware SET first_at = first_at - make_interval(mins => $1), last_at = last_at - make_interval(mins => $1))
			UPDATE infrastructure_unanswered_days SET at = at - make_interval(mins => $1)`, step)
		all, err := Facts(t.Context(), tx, "acme", "east")
		if err != nil || len(all) != 1 {
			t.Fatalf("%v: %v", all, err)
		}
		if May(all[0].Asked) != Yes {
			taken = true
			continue
		}
		if taken {
			tries = append(tries, at)
		}
		exec(`INSERT INTO infrastructure_unanswered_days (org_id, infrastructure_device_id, day, at) VALUES ('acme', 'core', '2026-01-01'::date + $1::integer, now())
			ON CONFLICT (org_id, infrastructure_device_id, day) DO UPDATE SET at = EXCLUDED.at`, at/(24*60))
	}
	var want []int
	for at := 130; at < 24*60; at += 60 { // the login was taken after 70 minutes
		want = append(want, at)
	}
	for day := 1; day <= 6; day++ {
		want = append(want, 1390+day*(24*60-10))
	}
	if !slices.Equal(tries, want) {
		t.Errorf("it's asked again after these minutes:\n%v, want\n%v", tries, want)
	}
}
