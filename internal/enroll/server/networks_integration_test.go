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

// An eye is told by whom it recognizes its networks once something proves them, and again when that has changed. While it's switched off, no eye
// hears of it, whatever has been learned.
func TestIntegrationAnEyeHearsOfItsNetworks(t *testing.T) {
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
	networks := func() []*enrollv1.KnownNetwork {
		t.Helper()
		c, err := config(t, i, id, k, eye.GetApiCurveKey())
		if err != nil {
			t.Fatal(err)
		}
		return c.GetNetworks()
	}
	const (
		sure   = `{"ip": "192.0.2.1", "mac": "00:00:5e:00:53:01", "first": 0, "last": 0, "sure": true}`
		unsure = `{"ip": "192.0.2.3", "mac": "00:00:5e:00:53:03", "first": 0, "last": 0, "sure": false}`
		two    = `{"ip": "192.0.2.11", "mac": "00:00:5e:00:53:11"}, {"ip": "192.0.2.12", "mac": "00:00:5e:00:53:12"}`
	)
	exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'office', 'hq', 'home', $1, 'attached', '192.0.2.0/24', 'eth0'), ('acme', 'small', 'hq', 'home', $1, 'attached', '198.51.100.0/24', 'eth1')`, id)
	exec(`INSERT INTO eye_networks (org_id, range_id, eye_id, cidr, since, gateways, members) VALUES
		('acme', 'office', $1, '192.0.2.0/24', now(), $2::text::jsonb, '[]'), ('acme', 'small', $1, '198.51.100.0/24', now(), $3::text::jsonb, $4::text::jsonb)`,
		id, `[`+sure+`, `+unsure+`]`, `[`+unsure+`]`, `[`+two+`]`)
	write := func(c server.Configs) {
		t.Helper()
		i.Tx(t, func(tx pgx.Tx) error { _, err := c.Write(t.Context(), tx, "acme", id, 0); return err })
	}
	if write(i.Configs); len(networks()) != 0 {
		t.Errorf("while it's switched off, the eye hears of %v", networks())
	}

	on := i.Configs
	on.TellsNetworks = true
	exec(`UPDATE eye_networks SET cidr = '192.0.3.0/24' WHERE range_id = 'office'`)
	write(on)
	if got := networks(); len(got) != 0 {
		t.Fatalf("proof from another subnet: %v", got)
	}
	exec(`UPDATE eye_networks SET cidr = '192.0.2.0/24' WHERE range_id = 'office'`)
	exec(`INSERT INTO eye_network_reports (org_id, eye_id, network_id, interface, state, since, members_there)
		VALUES ('acme', $1, 'office', 'eth0', 'another', now(), 0), ('acme', $1, 'missing', 'eth1', 'own', now(), 0)`, id)
	write(on)
	if got := networks(); len(got) != 0 {
		t.Fatalf("new proof while away or retirement of an unknown network: %v", got)
	}
	exec(`DELETE FROM eye_network_reports WHERE eye_id = $1`, id)
	f := &server.Finisher{Configs: on, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler), Every: 50 * time.Millisecond}
	if err := f.LookOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	wait := func(what string, match func([]*enrollv1.KnownNetwork) bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); !match(networks()); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: the eye has heard of %v", what, networks())
			}
		}
	}
	wait("a gateway that's sure, and two members alone, which prove nothing", func(all []*enrollv1.KnownNetwork) bool {
		return len(all) == 1 && all[0].GetNetworkId() == "office" && all[0].GetInterface() == "eth0" && len(all[0].GetGateways()) == 1 && all[0].GetGateways()[0].GetMac()[5] == 1 &&
			all[0].GetGateways()[0].GetIp()[3] == 1 && len(all[0].GetMembers()) == 0
	})
	go f.Run(ctx)
	still := func(what string) {
		t.Helper()
		n := configsWritten(t, i, id)
		time.Sleep(400 * time.Millisecond)
		if more := configsWritten(t, i, id); more != n {
			t.Errorf("%s: %d more configs were written", what, more-n)
		}
	}
	still("nothing has changed")
	exec(`UPDATE eye_networks SET own_sweeps = own_sweeps + 1, known = $1::text::jsonb, gateways = replace(gateways::text, '"last": 0', '"last": 5')::jsonb`, `[`+two+`]`)
	still("another sweep has counted, which matters to nobody")
	exec(`UPDATE eye_networks SET members = $1::text::jsonb WHERE range_id = 'small'`, `[`+two+`, {"ip": "198.51.100.13", "mac": "00:00:5e:00:53:13"}]`)
	wait("a third member", func(all []*enrollv1.KnownNetwork) bool {
		return len(all) == 2 && all[1].GetNetworkId() == "small" && len(all[1].GetGateways()) == 0 && len(all[1].GetMembers()) == 3
	})
	exec(`UPDATE ranges SET interface = 'eth2' WHERE range_id = 'small'`)
	wait("another interface", func(all []*enrollv1.KnownNetwork) bool { return len(all) == 2 && all[1].GetInterface() == "eth2" })
	still("in the end")

	// The range is gone, and the eye still reports its network. So it's told to forget it, once.
	exec(`INSERT INTO eye_network_reports (org_id, eye_id, network_id, interface, state, since, members_there) VALUES ('acme', $1, 'small', 'eth2', 'own', now(), 3), ('acme', $1, 'office', 'eth0', 'own', now(), 0)`, id)
	exec(`UPDATE eye_network_reports SET recognized = true WHERE eye_id = $1`, id)
	still("the eye reports both")
	exec(`UPDATE eye_network_reports SET state = 'not_known' WHERE network_id = 'small'`)
	exec(`DELETE FROM ranges WHERE range_id = 'small'`)
	still("the eye cannot verify the deleted network")
	exec(`UPDATE eye_network_reports SET state = 'another' WHERE network_id = 'small'`)
	still("the eye is away from the deleted network")
	exec(`UPDATE eye_network_reports SET state = 'own' WHERE network_id = 'small'`)
	wait("a network that's over", func(all []*enrollv1.KnownNetwork) bool {
		return len(all) == 2 && all[0].GetNetworkId() == "office" && !all[0].GetOver() && all[1].GetNetworkId() == "small" && all[1].GetOver()
	})
	still("until the eye has forgotten it")
}

func TestIntegrationOneNetworkAlertPerEye(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	i.SetAPI(false)
	ctx := t.Context()
	exec := func(sql string) {
		t.Helper()
		if _, err := i.DB.App.Exec(ctx, sql, eye.GetEyeId()); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, guard_state) VALUES ('acme', $1, now(), now(), 'ok')`)
	exec(`INSERT INTO eye_network_reports (org_id, eye_id, network_id, interface, state, since, members_there)
		VALUES ('acme', $1, 'a', 'eth0', 'another', now(), 0), ('acme', $1, 'b', 'eth1', 'another', now(), 0)`)
	c := i.Configs
	check := func(away, back int) {
		t.Helper()
		for range 2 {
			if err := server.TellNetworkChange(ctx, c, i.DB.App); err != nil {
				t.Fatal(err)
			}
		}
		var a, b int
		if err := i.DB.App.QueryRow(ctx, `SELECT count(*) FILTER (WHERE type = 'eye.elsewhere'), count(*) FILTER (WHERE type = 'eye.back') FROM events`).Scan(&a, &b); err != nil {
			t.Fatal(err)
		}
		if a != away || b != back {
			t.Fatalf("got %d departures and %d returns, want %d and %d", a, b, away, back)
		}
	}
	c.TellsNetworks = true
	check(0, 0)
	exec(`UPDATE eye_network_reports SET since = now() - interval '31 minutes' WHERE eye_id = $1`)
	c.TellsNetworks = false
	check(0, 0)
	c.TellsNetworks = true
	check(1, 0)
	exec(`UPDATE eye_network_reports SET state = 'not_known' WHERE eye_id = $1`)
	check(1, 0)
	exec(`UPDATE eye_network_reports SET state = CASE WHEN network_id = 'a' THEN 'own' ELSE 'another' END WHERE eye_id = $1`)
	check(1, 1)
}
