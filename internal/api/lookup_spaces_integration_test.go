//go:build integration

package api

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/inventorytest"
)

// curious makes a lookup key that gets to see everything about its address spaces.
func (f *fixture) curious(org string, spaces ...string) string {
	f.t.Helper()
	resp, err := f.as(org+"-admin").keys().CreateLookupKey(f.t.Context(), connect.NewRequest(&apiv1.CreateLookupKeyRequest{
		Name: "siem", AddressSpaceIds: spaces, Groups: []apiv1.LookupGroup{apiv1.LookupGroup_LOOKUP_GROUP_SERVICES, apiv1.LookupGroup_LOOKUP_GROUP_VULNERABILITIES},
	}))
	if err != nil {
		f.t.Fatal(err)
	}
	return resp.Msg.GetSecret()
}

// indexed puts an organization's devices into the index as they are now.
func (f *fixture) indexed(x *index, org string, ids ...string) {
	f.t.Helper()
	var keys []indexer.Key
	for _, id := range ids {
		keys = append(keys, indexer.Key{OrgID: org, DeviceID: id})
	}
	devices, err := indexer.NewPostgres(f.pool).Devices(f.t.Context(), keys)
	if err != nil {
		f.t.Fatal(err)
	}
	x.store(devices...)
}

// A key for some address spaces gets the answers that a key for everything gets out of an inventory
// that never had the others. And whether the index knows a device makes no difference to anybody.
//
// To try other seeds, or more of them:
//
//	PANOPTES_SEED_OFFSET=1000 PANOPTES_SEED_ROUNDS=100 \
//		go test -tags integration -run TestIntegrationPropertyLookupWithin ./internal/api
func TestIntegrationPropertyLookupWithin(t *testing.T) {
	t.Parallel()
	number := func(name string, otherwise int) int {
		n, err := strconv.Atoi(os.Getenv(name))
		if err != nil {
			return otherwise
		}
		return n
	}
	offset, rounds := number("PANOPTES_SEED_OFFSET", 0), number("PANOPTES_SEED_ROUNDS", 6)
	hidden, places, tags := 0, 0, 0
	for seed := offset; seed < offset+rounds; seed++ {
		d, x := dbtest.New(t), newIndex(t)
		public := d.Vulndata(t)
		for _, cve := range inventorytest.CVEs {
			if _, err := public.Exec(t.Context(), `INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, severity, cwes, links, configurations, match_hash)
				VALUES ($1, $2, $2, 'Analyzed', '', 'high', '{}', '{}', '[]', '')`, cve, noon); err != nil {
				t.Fatal(err)
			}
		}
		public.Close()
		f := newFixtureOn(t, d.App, withIndex(x))
		f.organizations()

		rnd := rand.New(rand.NewPCG(uint64(seed), 3))
		inv := inventorytest.Random(rnd)
		some := slices.Clone(inv.Spaces)
		rnd.Shuffle(len(some), func(a, b int) { some[a], some[b] = some[b], some[a] })
		some = some[:1+rnd.IntN(len(some)-1)]
		inv.Write(t, f.pool, "acme", inv.Spaces)
		inv.Write(t, f.pool, "other", some)

		raw, err := json.Marshal(map[string]any{"ips": inv.IPs, "aspace": "all"})
		if err != nil {
			t.Fatal(err)
		}
		ask := func(secret string) string {
			t.Helper()
			var out strings.Builder
			got := f.ask(secret, "", string(raw), nil)
			if got.status != http.StatusOK {
				t.Fatalf("seed %d: %d %s", seed, got.status, got.raw)
			}
			for _, a := range got.body.Lookups {
				text, err := json.MarshalIndent(a, "", " ")
				if err != nil {
					t.Fatal(err)
				}
				_, _ = out.Write(append(text, '\n'))
				for _, r := range a.Results {
					places, tags = places+len(r.Locations), tags+len(r.RuleTags)
				}
			}
			for _, ip := range inv.IPs { // out of the default one
				one := f.ask(secret, "/"+ip, "", nil)
				_, _ = fmt.Fprintf(&out, "%d %s", one.status, one.raw)
			}
			return out.String()
		}
		limited, unlimited, never := f.curious("acme", some...), f.curious("acme", inv.Spaces...), f.curious("other", some...)

		want, everything := ask(never), ask(unlimited)
		if diff := cmp.Diff(want, ask(limited)); diff != "" {
			t.Fatalf("seed %d: a key for %v of %v (-want +got):\n%s", seed, some, inv.Spaces, diff)
		}
		f.indexed(x, "acme", inv.Devices...)
		if diff := cmp.Diff(everything, ask(unlimited)); diff != "" {
			t.Fatalf("seed %d: once the index has the devices (-before +after):\n%s", seed, diff)
		}
		if diff := cmp.Diff(want, ask(limited)); diff != "" {
			t.Fatalf("seed %d: a key for %v of %v, once the index has the devices (-want +got):\n%s", seed, some, inv.Spaces, diff)
		}
		if want != everything {
			hidden++
		}
	}
	if hidden < rounds/2 || places == 0 || tags == 0 {
		t.Errorf("there was something to hide in %d of %d inventories, and there were %d switch ports and %d tags", hidden, rounds, places, tags)
	}
}

// A laptop is in the LAN, and at times in the lab.
func TestIntegrationLookupTellsNothingOfOtherSpaces(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'cellar', 'The secret cellar', 'lab')`)
	for _, id := range []string{"laptop", "lan-switch", "lab-switch"} {
		f.device("acme", id, "active")
	}
	f.exec(`UPDATE devices SET site_id = 'cellar' WHERE device_id = 'laptop'`) // where it was last
	f.exec(`INSERT INTO device_tags (org_id, device_id, tag) VALUES ('acme', 'laptop', 'finance')`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id) VALUES
		('acme', 'sw1', 'lan-switch', '192.0.2.250', 'hq', 'lan', 'east', 'lan-switch'), ('acme', 'sw2', 'secret-switch', '192.0.2.251', 'cellar', 'lab', 'east', 'lab-switch')`)
	seen := func(space, site string, ago time.Duration) string {
		return fmt.Sprintf(`{"space": %q, "site": %q, "site_at": %q, "first_seen": %q, "last_seen": %q}`, space, site,
			noon.Add(-ago).Format(time.RFC3339), noon.Add(-9*time.Hour).Format(time.RFC3339), noon.Add(-ago).Format(time.RFC3339))
	}
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor, presence) VALUES
		('acme', '00:00:5e:00:53:01', 'laptop', 'Example Inc', $1::text::jsonb), ('acme', '00:00:5e:00:53:02', 'laptop', 'Secret Docks', $2::text::jsonb)`,
		"["+seen("lab", "cellar", time.Minute)+","+seen("lan", "hq", time.Hour)+"]", "["+seen("lab", "cellar", time.Minute)+"]")
	f.exec(`INSERT INTO device_names (org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen) VALUES
		('acme', 'laptop', 'user', '00:00:00:00:00:00', '', 'Kim''s laptop', '', $1, $1),
		('acme', 'laptop', 'rdns', '00:00:00:00:00:00', '', 'kim.secret.example', 'east', $1, $1),
		('acme', 'laptop', 'dhcp', '00:00:5e:00:53:01', 'lan', 'kim-lan', 'east', $1, $1),
		('acme', 'laptop', 'dhcp', '00:00:5e:00:53:01', 'lab', 'kim-secret', 'east', $1, $1)`, noon)
	f.exec(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES
		('acme', '00:00:5e:00:53:01', 10, 'sw1', 'lan-switch', '0/1', $1, $1, true), ('acme', '00:00:5e:00:53:01', 20, 'sw2', 'lab-switch', '0/2', $1, $1, true)`, noon)
	f.bind("acme", "laptop", "lab", "192.0.2.1", noon.Add(-time.Hour), "", time.Time{})
	f.bind("acme", "laptop", "lan", "192.0.2.7", noon.Add(-time.Hour), "", time.Time{})
	f.exec(`UPDATE bindings SET lookups = jsonb_build_array(jsonb_build_object('reporter', 'east', 'at', $1::timestamptz, 'names',
		jsonb_build_array(CASE address_space_id WHEN 'lab' THEN 'kim.secret.example' ELSE 'kim.lan.example' END)))`, noon)

	_, lanOnly := f.key("acme", 0, "lan")
	_, wide := f.key("acme", 0, "lan", "lab")
	check := func(when string) {
		t.Helper()
		got := f.ask(lanOnly, "/192.0.2.7", "", nil)
		if got.status != 200 || strings.Contains(strings.ToLower(got.raw), "secret") || strings.Contains(got.raw, "lab") || strings.Contains(got.raw, "53:02") {
			t.Errorf("%s, a key for the LAN gets %d %s", when, got.status, got.raw)
		}
		r := got.body.Results[0]
		if !slices.Equal(r.Hostnames, []string{"Kim's laptop", "kim-lan", "kim.lan.example"}) || !slices.Equal(r.MACs, []string{"00:00:5e:00:53:01"}) || !slices.Equal(r.Vendors, []string{"Example Inc"}) ||
			!slices.Equal(r.Tags, []string{"finance"}) || r.Site == nil || r.Site.ID != "hq" || len(r.Locations) != 1 || r.Locations[0].Switch.Name != "lan-switch" {
			t.Errorf("%s, a key for the LAN gets %+v", when, r)
		}
		r = f.ask(wide, "/192.0.2.7", "", nil).body.Results[0]
		if !slices.Equal(r.Hostnames, []string{"Kim's laptop", "kim-lan", "kim-secret", "kim.secret.example"}) || len(r.MACs) != 2 || r.Site.ID != "cellar" || len(r.Locations) != 2 {
			t.Errorf("%s, a key for both gets %+v", when, r)
		}
	}
	check("without a document")
	f.indexed(x, "acme", "laptop")
	check("with one")
	// The second one did come out of the index.
	f.exec(`UPDATE devices SET known = true WHERE device_id = 'laptop'`)
	if f.ask(wide, "/192.0.2.7", "", nil).body.Results[0].Known || !f.ask(lanOnly, "/192.0.2.7", "", nil).body.Results[0].Known {
		t.Error("a key for both doesn't ask the index, or one for the LAN does")
	}

	// Something new in the lab is nobody's business in the LAN, not even that there is something.
	ask := func(secret, tag string) lookedUp {
		return f.ask(secret, "/192.0.2.7", "", http.Header{"If-None-Match": {tag}})
	}
	narrowTag, wideTag := f.ask(lanOnly, "/192.0.2.7", "", nil).header.Get("ETag"), f.ask(wide, "/192.0.2.7", "", nil).header.Get("ETag")
	f.exec(`UPDATE device_names SET name = 'kim-new' WHERE address_space_id = 'lab'`)
	f.exec(`UPDATE devices SET version = version + 1 WHERE device_id = 'laptop'`)
	if a, b := ask(lanOnly, narrowTag), ask(wide, wideTag); a.status != http.StatusNotModified || b.status != http.StatusOK {
		t.Errorf("after news from the lab, a key for the LAN gets %d, and one for both gets %d", a.status, b.status)
	}
	f.exec(`UPDATE device_names SET name = 'kim-newer' WHERE address_space_id = 'lan'`)
	f.exec(`UPDATE devices SET version = version + 1 WHERE device_id = 'laptop'`)
	if a := ask(lanOnly, narrowTag); a.status != http.StatusOK || !strings.Contains(a.raw, "kim-newer") {
		t.Errorf("after news from the LAN, its key gets %d %s", a.status, a.raw)
	}
}

// A router can know the hosts of an address space that it isn't in itself.
func TestIntegrationLookupOfAWaitingAddressNamesNoOtherRouters(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.annexes()
	f.exec(`UPDATE infrastructure_devices SET address_space_id = 'lab' WHERE org_id = 'acme' AND infrastructure_device_id = 'border-1'`)
	f.exec(`INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id) VALUES ('acme', 'border-1', 'hosts', 'lan')`)
	f.waits("acme", "lan", "10.0.5.9", 40*time.Minute)
	_, lanOnly := f.key("acme", 0, "lan")
	_, wide := f.key("acme", 0, "lan", "lab")
	for secret, want := range map[string]int{lanOnly: 0, wide: 1} {
		got := f.ask(secret, "/10.0.5.9", "", nil)
		if got.status != 404 || len(got.body.Waiting) != 1 || len(got.body.Waiting[0].Routers) != want || strings.Contains(got.raw, "border-1") != (want == 1) || !strings.Contains(got.raw, `"routers":[`) {
			t.Errorf("want %d routers: %d %s", want, got.status, got.raw)
		}
	}
}
