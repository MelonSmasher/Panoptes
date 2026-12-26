//go:build integration

package api

import (
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// One Wi-Fi leads to several VLANs, if the sign-in server decides who gets into which.
func TestIntegrationWifiLeadsToVLANs(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'annex', 'Annex', 'lan')`)
	for _, org := range []string{"acme", "other"} {
		for i, id := range []string{"s1", "s2", "s3"} {
			f.device(org, id+"-dev", "active")
			f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ($1, $2, $2, ('192.0.2.' || $3::integer)::inet, 'hq', 'lan', $2 || '-dev')`, org, id, i+1)
		}
		// Most of the switches agree about the name.
		f.exec(`INSERT INTO infrastructure_vlans (org_id, infrastructure_device_id, vlan, name) VALUES
			($1, 's1', 10, 'staff'), ($1, 's2', 10, 'staff'), ($1, 's3', 10, 'VLAN0010'), ($1, 's1', 20, ''), ($1, 's2', 20, 'students'), ($1, 's1', 30, '')`, org)
	}
	f.exec(`INSERT INTO wifi_learned (org_id, site_id, vlan, name) VALUES ('acme', 'hq', 20, 'Fernwood'), ('acme', 'hq', 10, 'Fernwood'), ('acme', 'annex', 70, 'Fernwood'), ('other', 'hq', 10, 'Not theirs')`)
	// Three are there now, one of them with two addresses, and one was.
	for i, d := range []struct {
		id      string
		vlan    int
		current bool
	}{{"a", 10, true}, {"a", 10, true}, {"b", 10, true}, {"c", 20, true}, {"d", 20, false}} {
		if i != 1 {
			f.device("acme", d.id, "active")
		}
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', ('02:00:5e:03:00:0' || $1::integer)::macaddr, $2)`, i, d.id)
		f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ('acme', ('02:00:5e:03:00:0' || $1::integer)::macaddr, $2, 's1', 's1-dev', '0/1', $3, $3, $4)`,
			i, d.vlan, noon.Add(-time.Hour), d.current)
	}
	s := f.as("acme-admin").settings()
	for _, n := range []*apiv1.AddWifiNameRequest{{SiteId: "hq", Vlan: 10, Name: "Fernwood"}, {SiteId: "hq", Vlan: 30, Name: "Barn"}} {
		call(t, s.AddWifiName, n)
	}
	hq, annex := &apiv1.Named{Id: "hq", Name: "acme HQ"}, &apiv1.Named{Id: "annex", Name: "Annex"}
	want := []*apiv1.ListWifiNamesResponse_Place{
		{Name: "Barn", Site: hq, Vlan: 30},
		{Name: "Fernwood", Site: hq, Vlan: 10, VlanName: "staff", DevicesNow: 2, Learned: true}, // somebody has entered it too
		{Name: "Fernwood", Site: hq, Vlan: 20, VlanName: "students", DevicesNow: 1, Learned: true},
		{Name: "Fernwood", Site: annex, Vlan: 70, Learned: true},
	}
	if diff := cmp.Diff(want, call(t, s.ListWifiNames, &apiv1.ListWifiNamesRequest{}).GetPlaces(), protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	// What a person has said is still there without the sign-ins.
	f.exec(`DELETE FROM wifi_learned WHERE org_id = 'acme'`)
	want = []*apiv1.ListWifiNamesResponse_Place{{Name: "Barn", Site: hq, Vlan: 30}, {Name: "Fernwood", Site: hq, Vlan: 10, VlanName: "staff", DevicesNow: 2}}
	if diff := cmp.Diff(want, call(t, s.ListWifiNames, &apiv1.ListWifiNamesRequest{}).GetPlaces(), protocmp.Transform()); diff != "" {
		t.Errorf("without sign-ins (-want +got):\n%s", diff)
	}
}

// If something goes wrong with one organization, the others have theirs all the same.
func TestIntegrationWifiOfOneOrganizationFails(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App)
	f.networks()
	f.exec(`INSERT INTO wifi_names (org_id, site_id, vlan, name) VALUES ('acme', 'hq', 10, 'Fernwood'), ('other', 'hq', 10, 'Barn')`)
	if _, err := d.Owner(t).Exec(t.Context(), `CREATE FUNCTION public.fails() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'not this one'; END $$;
		CREATE TRIGGER fails BEFORE INSERT ON wifi_told FOR EACH ROW WHEN (NEW.org_id = 'acme') EXECUTE FUNCTION public.fails()`); err != nil {
		t.Fatal(err)
	}
	if err := f.srv.learnWifi(t.Context()); err == nil || !strings.Contains(err.Error(), "acme: ") || !strings.Contains(err.Error(), "not this one") {
		t.Errorf("it says %v", err)
	}
	var told string
	if err := f.pool.QueryRow(t.Context(), `SELECT string_agg(org_id || ' ' || array_to_string(names, '+'), ', ') FROM wifi_told`).Scan(&told); err != nil || told != "other Barn" {
		t.Errorf("the index was told %q, %v", told, err)
	}
}
