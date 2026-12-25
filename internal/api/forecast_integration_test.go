//go:build integration

package api

import (
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// What would go goes by those that aren't here now. Whoever is here, or means something to people, isn't among them.
func TestIntegrationWhichDevicesWouldGo(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	now := time.Now()
	f.clock.advance(now.Sub(f.clock.now()))
	for id, d := range map[string]struct {
		status     string
		randomized bool
		days       int
	}{"old": {"retired", false, 800}, "phone": {"retired", true, 100}, "tagged": {"retired", true, 120}, "laptop": {"stale", false, 20}, "here": {"active", true, 0}, "server": {"active", false, 0}} {
		at := now.AddDate(0, 0, -d.days)
		f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, 'mac', $2, $3, $4, 'hq', $3, $3, $3, $3)`, id, d.status, at, d.randomized)
	}
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'old', 'dhcp', 'fax', now(), now())`)
	f.exec(`INSERT INTO device_tags (org_id, device_id, tag) VALUES ('acme', 'tagged', 'spare')`)
	f.exec(`INSERT INTO watched_days (org_id, site_id, day, hours) SELECT 'acme', 'hq', (now() AT TIME ZONE 'UTC')::date - n, 16777215 FROM generate_series(0, 900) n`)
	f.exec(`UPDATE devices SET site_id='hq',site_at=last_seen WHERE org_id='acme' AND site_id IS NULL`)
	f.exec(`INSERT INTO network_watches(org_id,site_id,day,address_space_id,network)
 SELECT org_id,site_id,day,'lan','192.0.2.0/24' FROM watched_days ON CONFLICT DO NOTHING`)
	f.exec(`INSERT INTO bindings(org_id,binding_id,address_space_id,ip,device_id,generation,opened_at,closed_at,close_reason,last_observed,source_interval,relevant_until)
 SELECT org_id,'old-'||device_id,'lan','192.0.2.90',device_id,1,last_seen,last_seen,'absent',last_seen,'5 minutes',last_seen FROM devices WHERE org_id='acme'`)
	settings := func(user string) apiv1connect.SettingsServiceClient {
		b := f.as(user)
		return apiv1connect.NewSettingsServiceClient(b, f.web.URL)
	}
	refused(t, "a member asks", settings("acme-member").ForecastDeletion, &apiv1.ForecastDeletionRequest{}, connect.CodePermissionDenied, "administrator")
	got := call(t, settings("acme-admin").ForecastDeletion, &apiv1.ForecastDeletionRequest{})
	if got.GetByAge() || got.GetByHand() || got.GetKeptDays() != 730 || got.GetRandomizedDays() != 180 || got.GetDevices() != 6 || len(got.GetForecasts()) != 3 {
		t.Fatalf("it says %v", got)
	}
	for n, want := range []string{"1 [old fax] 0 0", "2 [old fax, phone 192.0.2.90] 1 0", "3 [old fax, phone 192.0.2.90, laptop 192.0.2.90] 1 0"} {
		o := got.GetForecasts()[n]
		first := ""
		for _, d := range o.GetFirst() {
			first += ", " + d.GetId() + " " + d.GetName()
		}
		if say := fmt.Sprintf("%d [%s] %d %d", o.GetGoes(), first[min(len(first), 2):], o.GetKept(), o.GetAlerted()); say != want {
			t.Errorf("in %s: %s, want %s", o.GetAt().AsTime().Sub(now).Round(time.Hour), say, want)
		}
	}
	// It goes by what's set.
	f.exec(`INSERT INTO deletion_settings (org_id, by_hand, kept_days, randomized_days, set_at) VALUES ('acme', true, 1000, 90, now())`)
	got = call(t, settings("acme-admin").ForecastDeletion, &apiv1.ForecastDeletionRequest{})
	if !got.GetByHand() || got.GetByAge() || got.GetKeptDays() != 1000 || got.GetForecasts()[0].GetGoes() != 1 || got.GetForecasts()[0].GetFirst()[0].GetId() != "phone" {
		t.Errorf("with other rules, it says %v", got)
	}
}

func TestIntegrationForecastOneRun(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App)
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(f.log.String())
		}
	})
	f.networks()
	f.clock.advance(time.Since(f.clock.now()))
	f.exec(`INSERT INTO deletion_settings (org_id, kept_days, randomized_days, set_at) VALUES ('acme', 180, 365, now())`)
	f.exec(`INSERT INTO watched_days (org_id, site_id, day, hours) SELECT 'acme', 'hq', (now() AT TIME ZONE 'UTC')::date - n, 16777215 FROM generate_series(0, 400) n`)
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || n, 1, 'mac', 'retired', at, true, 'hq', at, at, at, at
		FROM generate_series(1, 502) n CROSS JOIN (SELECT now() - interval '300 days' AS at) x`)
	f.exec(`UPDATE devices SET status = 'merged', merged_into = 'd1' WHERE device_id = 'd502'`)
	f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd502', 'd1', now())`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', 'sw', 'sw', '192.0.2.9', 'hq', 'lan', 'd502')`)
	f.exec(`UPDATE devices SET site_id='hq',site_at=last_seen WHERE org_id='acme' AND site_id IS NULL`)
	f.exec(`INSERT INTO network_watches(org_id,site_id,day,address_space_id,network)
 SELECT org_id,site_id,day,'lan','192.0.2.0/24' FROM watched_days ON CONFLICT DO NOTHING`)
	f.exec(`INSERT INTO bindings(org_id,binding_id,address_space_id,ip,device_id,generation,opened_at,closed_at,close_reason,last_observed,source_interval,relevant_until)
 SELECT org_id,'old-'||device_id,'lan','192.0.2.90',device_id,1,last_seen,last_seen,'absent',last_seen,'5 minutes',last_seen FROM devices WHERE org_id='acme'`)
	// Production has statistics by the time this much history has accumulated.
	if _, err := d.Owner(t).Exec(t.Context(), "ANALYZE devices; ANALYZE bindings; ANALYZE watched_days; ANALYZE network_watches"); err != nil {
		t.Fatal(err)
	}
	client := apiv1connect.NewSettingsServiceClient(f.as("acme-admin"), f.web.URL)
	forecast := func() *apiv1.ForecastDeletionResponse {
		return call(t, client.ForecastDeletion, &apiv1.ForecastDeletionRequest{})
	}
	got := forecast()
	today := got.GetForecasts()[0]
	if got.GetDevices() != 501 || got.GetRandomizedDays() != 180 || today.GetGoes() != 499 || today.GetKept() != 1 || got.GetForecasts()[1].GetGoes() != 500 {
		t.Fatalf("merged switch consumes one attempt: %v", got)
	}
	f.exec(`UPDATE infrastructure_devices SET device_id = NULL WHERE org_id = 'acme'`)
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('acme', '00:00:5e:00:53:00', 1, 'sw', 'd502', 'Gi1/0/9', now(), now(), true)`)
	if today = forecast().GetForecasts()[0]; today.GetGoes() != 499 || today.GetKept() != 1 {
		t.Fatalf("switch still in use: %v", today)
	}
	f.exec(`UPDATE devices SET notes = 'keep' WHERE device_id = 'd2'`)
	f.exec(`UPDATE devices SET status = 'active', last_seen = now(), status_at = now() WHERE device_id = 'd3'`)
	if today = forecast().GetForecasts()[0]; today.GetGoes() != 498 || today.GetKept() != 2 {
		t.Fatalf("after a note and a new sighting: %v", today)
	}
}

// Somebody who has looked at the date can say that it's right, if there's doubt about it.
func TestIntegrationConfirmTheClock(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App)
	f.networks()
	client := apiv1connect.NewSettingsServiceClient(f.as("acme-admin"), f.web.URL)
	clock := func() *apiv1.ForecastDeletionResponse_DoubtedClock {
		return call(t, client.ForecastDeletion, &apiv1.ForecastDeletionRequest{}).GetClock()
	}
	if c := clock(); c != nil {
		t.Errorf("there's no doubt, and it says %v", c)
	}
	if _, err := d.Owner(t).Exec(t.Context(), `UPDATE clock_state SET trusted = '2020-01-05', last = '2020-01-05'`); err != nil {
		t.Fatal(err)
	}
	f.exec(`SELECT observe_clock()`)
	today := time.Now().UTC()
	if c := clock(); c.GetDay() != today.Format(time.DateOnly) || c.GetTrusted() != "2020-01-05" || c.GetDays() != 0 || !c.GetPerson() {
		t.Errorf("after a jump of years, it says %v", c)
	}
	refused(t, "the date of two days ago", client.ConfirmClock, &apiv1.ConfirmClockRequest{Day: today.AddDate(0, 0, -2).Format(time.DateOnly)}, connect.CodeFailedPrecondition, "this server has "+today.Format(time.DateOnly))
	if c := clock(); !c.GetPerson() {
		t.Errorf("somebody has said another date, and that has settled it: %v", c)
	}
	refused(t, "no date", client.ConfirmClock, &apiv1.ConfirmClockRequest{Day: "today"}, connect.CodeInvalidArgument, "isn't a date")
	refused(t, "a member", apiv1connect.NewSettingsServiceClient(f.as("acme-member"), f.web.URL).ConfirmClock, &apiv1.ConfirmClockRequest{Day: today.Format(time.DateOnly)}, connect.CodePermissionDenied, "administrator")
	call(t, client.ConfirmClock, &apiv1.ConfirmClockRequest{Day: today.Format(time.DateOnly)})
	if c := clock(); c != nil {
		t.Errorf("somebody has confirmed it, and it says %v", c)
	}
	var logs string
	if err := f.pool.QueryRow(t.Context(), `SELECT string_agg(org_id || ' ' || actor_kind || ' ' || actor_id, ', ' ORDER BY org_id) FROM audit_log WHERE action = 'clock.confirmed'`).Scan(&logs); err != nil || logs != "acme user acme-admin, other nobody " {
		t.Errorf("in the logs of changes, there's %q (%v)", logs, err)
	}
}
