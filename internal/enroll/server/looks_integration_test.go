//go:build integration

package server_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

// Nobody has to do anything for somebody new to be asked: the server writes the eye a config with a look, and only one
// while the eye hasn't said what came of it. What comes of looks is tested along with ingest.
func TestIntegrationLooksAreHandedOut(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	id := eye.GetEyeId()
	i.SetAPI(false) // this test has one of its own
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks) VALUES ('acme', 'gear', 'home', '192.0.2.0/24', 'hq', true)`)
	exec(`INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'gear', $1)`, id)
	exec(`INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l', 'Gear', 'x', 'v3', 'reader', 'sha256', 'aes128')`)
	exec(`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'gear', 'l', 0)`) // without one for SNMPv3, nobody asks
	exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, address_space_id, cidr, since, last_started_at, last_completed_at, last_ok, last_error, first_ok_started_at, first_ok_completed_at, last_ok_started_at, last_ok_completed_at)
		VALUES ('acme', $1, 'engine_discovery', 'range', 'gear', 'home', '192.0.2.0/24', now() - interval '1 hour', now() - interval '1 hour', now() - interval '1 hour', true, '', now() - interval '1 hour', now() - interval '1 hour', now() - interval '1 hour', now() - interval '1 hour')`, id)
	exec(`INSERT INTO collection_runs (org_id, eye_id, snapshot_id, started_at, completed_at, received_at, method, target_kind, target, address_space_id, cidr, config_version, complete, rows, counted_from, counted_until)
		SELECT 'acme', $1, 's', at, at, at, 'engine_discovery', 'range', 'gear', 'home', '192.0.2.0/24', 1, true, 0, at, at FROM (SELECT now() - interval '1 hour' AS at) x`, id)
	i.Tx(t, func(tx pgx.Tx) error {
		_, err := i.Configs.Write(t.Context(), tx, "acme", id, 0)
		return err
	})
	look := func() *enrollv1.EngineLook {
		t.Helper()
		c, err := config(t, i, id, k, eye.GetApiCurveKey())
		if err != nil || len(c.GetEngineDiscoveries()) != 1 {
			t.Fatalf("the eye asks in %v: %v", c.GetEngineDiscoveries(), err)
		}
		return c.GetEngineDiscoveries()[0].GetLook()
	}
	if look() != nil {
		t.Fatal("there's a look before anybody is new")
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	off := i.Configs
	off.ReadsGear = false
	go (&server.Finisher{Configs: off, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler), Every: 50 * time.Millisecond}).Run(ctx)
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'early', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'early', 'home', '192.0.2.8', '00:00:5e:00:53:08', 'early', 1, now(), now(), now(), '30 minutes')`)
	time.Sleep(400 * time.Millisecond)
	if look() != nil {
		t.Error("with the switch off, somebody new is asked at once")
	}
	exec(`DELETE FROM bindings`)
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler), Every: 50 * time.Millisecond}
	go f.Run(ctx)
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'd', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'b', 'home', '192.0.2.7', '00:00:5e:00:53:07', 'd', 1, now(), now(), now(), '30 minutes')`)
	for end := time.Now().Add(20 * time.Second); look() == nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("nobody has the eye ask")
		}
	}
	if l := look(); len(l.GetIps()) != 1 || string(l.GetIps()[0]) != string([]byte{192, 0, 2, 7}) {
		t.Errorf("it's to ask %v", l)
	}
	n := configsWritten(t, i, id)
	time.Sleep(400 * time.Millisecond)
	if more := configsWritten(t, i, id); more != n {
		t.Errorf("%d more configs were written, and the eye hasn't said anything", more-n)
	}
}

// The clock jumps ahead by 20 days, a moment after an exclusion has ended, and after an address was asked as often as it may be. Neither is
// long ago because of it. In an installation's first days, a day is still over after a day.
func TestIntegrationWhoIsAskedOutlastsAClockThatJumps(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	eye, err := enrollWith(t, dial(t, i), newKeys(t).request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	i.SetAPI(false) // it would do the same at the same time
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.Owner(t).Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks) VALUES ('acme', 'gear', 'home', '192.0.2.0/24', 'hq', true)`)
	exec(`INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'gear', $1)`, eye.GetEyeId())
	for _, test := range []struct {
		what, clock  string
		ended, asked int
	}{
		{"while there's doubt", `UPDATE clock_state SET trusted = (now() AT TIME ZONE 'UTC')::date - 20, last = (now() AT TIME ZONE 'UTC')::date, watched = 1, skipped = 19, person = false`, 1, 1},
		{"after a jump in the first days", `UPDATE clock_state SET trusted = NULL, last = (now() AT TIME ZONE 'UTC')::date, watched = 2, skipped = 19, person = false`, 1, 1},
		{"in the first days", `UPDATE clock_state SET trusted = NULL, last = (now() AT TIME ZONE 'UTC')::date, watched = 2, skipped = 0, person = false`, 0, 0},
		{"once the date is right", `SELECT clock_right((now() AT TIME ZONE 'UTC')::date)`, 0, 0},
	} {
		exec(`DELETE FROM exclusions_ended`)
		exec(`DELETE FROM engine_asked`)
		exec(`INSERT INTO exclusions_ended (org_id, exclusion_id, eye_id, cidr, ended_at, config_version) VALUES ('acme', 'x', $1, '192.0.2.7/32', now() - interval '20 days', 1)`, eye.GetEyeId())
		exec(`INSERT INTO engine_asked (org_id, management_network_id, eye_id, ip, look_id, asked_at) VALUES ('acme', 'gear', $1, '192.0.2.7', 'l', now() - interval '20 days')`, eye.GetEyeId())
		exec(test.clock)
		if err := server.AskAtOnce(t.Context(), i.Configs, i.DB.App); err != nil {
			t.Fatal(err)
		}
		var ended, asked int
		if err := i.DB.App.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM exclusions_ended), (SELECT count(*) FROM engine_asked)`).Scan(&ended, &asked); err != nil {
			t.Fatal(err)
		}
		if ended != test.ended || asked != test.asked {
			t.Errorf("%s, %d ended exclusions and %d questions are known, want %d and %d", test.what, ended, asked, test.ended, test.asked)
		}
	}
}
