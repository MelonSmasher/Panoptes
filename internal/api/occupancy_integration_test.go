//go:build integration

package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func (b *browser) occupancy() *apiv1.ListOccupancyResponse {
	b.f.t.Helper()
	return call(b.f.t, apiv1connect.NewOccupancyServiceClient(b, b.f.web.URL).ListOccupancy, &apiv1.ListOccupancyRequest{})
}

// arrives adds a device that was first seen so long before noon. Its arrival was news, or it was just
// there when somebody first looked.
func (f *fixture) arrives(org, id, status string, ago time.Duration, news bool) {
	f.t.Helper()
	f.device(org, id, status)
	f.exec(`UPDATE devices SET first_seen = $3 WHERE org_id = $1 AND device_id = $2`, org, id, noon.Add(-ago))
	f.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ($1, 'arrival of ' || $2::text, $3, 'device.new', $2, $4, '')`, org, id, noon.Add(-ago), !news)
}

func (f *fixture) ranged(org, id, space, cidr, iface string) {
	f.t.Helper()
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ($1, $2, 'hq', $3, 'east', 'attached', $4::text::cidr, $5)`, org, id, space, cidr, iface)
}

// filled sums up the parts that aren't empty: "3:in use/new/gone/ports/wrong".
func filled(r *apiv1.RangeOccupancy) string {
	var out []string
	for i := range r.GetPartsInUse() {
		if r.PartsInUse[i]+r.PartsNew[i]+r.PartsGone[i]+r.PartsOpenPorts[i]+r.PartsWrong[i] > 0 {
			out = append(out, fmt.Sprintf("%d:%d/%d/%d/%d/%d", i, r.PartsInUse[i], r.PartsNew[i], r.PartsGone[i], r.PartsOpenPorts[i], r.PartsWrong[i]))
		}
	}
	return strings.Join(out, " ")
}

func marked(r *apiv1.RangeOccupancy) string {
	var out []string
	for _, m := range r.GetMarks() {
		s := fmt.Sprintf("%d %s %s %q", m.GetPart(), m.GetIp(), m.GetDevice().GetId(), m.GetDevice().GetName())
		if m.GetWrong() {
			s += " wrong"
		}
		if m.GetNewToday() {
			s += " new"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func TestIntegrationOccupancy(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	f := newFixtureOn(t, db.App)
	f.networks()
	public := db.Vulndata(t)
	for i := 1; i <= 2; i++ {
		if _, err := public.Exec(t.Context(), `INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, severity, cwes, links, configurations, match_hash)
			VALUES ($1, $2, $2, 'Analyzed', '', 'high', '{}', '{}', '[]', '')`, fmt.Sprintf("CVE-2024-000%d", i), noon); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := public.Exec(t.Context(), `INSERT INTO vuln_kev (cve_id, name, added_on, action, ransomware) VALUES ('CVE-2024-0001', 'x', '2024-05-06', 'Update it', false)`); err != nil {
		t.Fatal(err)
	}
	const day = 24 * time.Hour
	f.ranged("acme", "office", "lan", "192.0.2.0/27", "eth0")
	f.ranged("acme", "campus", "lan", "198.51.100.0/22", "eth1")
	f.ranged("acme", "copy", "lab", "192.0.2.0/27", "eth2")
	f.ranged("acme", "six", "lan", "2001:db8::/64", "eth0")
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, created_at) VALUES ('acme', 'office-too', 'hq', 'lan', 'west', 'attached', '192.0.2.0/27', 'eth0', now() + interval '1 hour')`)
	service := func(space, ip string, port, generation int, protocol, product, access string) {
		f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, access, service, worker_id, first_seen, since, last_seen)
			VALUES ('acme', $1, $2::text::inet, 'tcp', $3, $4, 'old', $5, $6, $7, '', 'w1', $8, $8, $8)`, space, ip, port, generation, protocol, product, access, noon)
	}
	exploited := func(ip string, port, cve int, confidence string) {
		f.exec(`INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, evidence, first_matched_at)
			VALUES ('acme', 'lan', $1::text::inet, 'tcp', $2, 'CVE-2024-000' || $3::int, $4, CASE $4 WHEN 'likely' THEN '{}'::text[] ELSE '{x}' END, '', 'cpe', '{}', 'x', $5)`, ip, port, cve, confidence, noon)
	}
	holds := func(id, space string, ips ...string) {
		for _, ip := range ips {
			f.bind("acme", id, space, ip, noon.Add(-time.Hour), "", time.Time{})
		}
	}
	at := func(n int) string { return fmt.Sprintf("192.0.2.%d", n) }

	f.arrives("acme", "old", "active", 100*day, true)
	f.arrives("acme", "new", "active", 23*time.Hour, true)
	f.arrives("acme", "yesterday", "active", 25*time.Hour, true)
	f.arrives("acme", "always", "active", time.Hour, false)
	f.arrives("acme", "stale", "stale", 100*day, true)
	// An old device that a newcomer turned out to be, and a newcomer that another one turned out to be.
	f.arrives("acme", "laptop", "active", 50*day, false)
	f.arrives("acme", "phone", "active", 2*time.Hour, false)
	for part, whole := range map[string]string{"part1": "laptop", "part2": "phone"} {
		f.merged("acme", part, whole)
		f.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ('acme', $1, $2, 'device.new', $1, false, '')`, part, noon.Add(-time.Hour))
	}
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'new', 'mdns', 'new.local', $1, $1), ('acme', 'new', 'user', 'Kim''s phone', $1, $1)`, noon)

	holds("old", "lan", at(0), at(1), at(2), at(3), at(4), at(5), at(6), "198.51.100.1", "198.51.100.255", "198.51.101.0", "198.51.103.255", "2001:db8::1", "2001:db8::2")
	holds("new", "lan", at(8), "2001:db8::8")
	holds("yesterday", "lan", at(9))
	holds("always", "lan", at(10))
	holds("laptop", "lan", at(11))
	holds("phone", "lan", at(12))
	holds("stale", "lan", at(13))
	holds("old", "lab", at(1))
	holds("old", "lan", "192.0.2.32") // in no range
	f.bind("acme", "old", "lan", at(14), noon.Add(-20*day), "absent", noon.Add(-10*day))
	f.bind("acme", "new", "lan", at(14), noon.Add(-9*day), "absent", noon.Add(-8*day)) // it's still one address
	f.bind("acme", "old", "lan", at(15), noon.Add(-50*day), "absent", noon.Add(-40*day))
	f.bind("acme", "old", "lan", at(16), noon.Add(-2*day), "contested", noon.Add(-day))
	f.bind("acme", "stale", "lan", at(1), noon.Add(-2*day), "taken", noon.Add(-day)) // somebody else has it now
	f.bind("acme", "old", "lan", at(31), noon.Add(-time.Hour), "", time.Time{})
	f.exec(`UPDATE bindings SET device_id = NULL WHERE ip = $1::text::inet`, at(31)) // a virtual gateway
	f.exec(`UPDATE bindings SET contested = true WHERE ip = $1::text::inet`, at(2))
	f.exec(`UPDATE bindings SET generation = 0 WHERE closed_at IS NOT NULL`)

	service("lan", at(1), 22, 1, "ssh", "OpenSSH", "login")
	service("lan", at(1), 80, 1, "http", "nginx", "open")
	service("lan", at(1), 443, 0, "http", "nginx", "open") // of whoever had it before
	service("lan", at(2), 22, 1, "ssh", "", "")            // could be anyone's
	service("lan", at(3), 6379, 1, "redis", "", "open")
	service("lan", at(4), 9200, 1, "http", "Elastic", "open")
	service("lan", at(5), 5432, 1, "postgresql", "", "login")
	service("lan", at(5), 8443, 1, "http", "Web", "open")
	exploited(at(5), 8443, 1, "possible")
	service("lan", at(6), 443, 1, "http", "Web", "")
	exploited(at(6), 443, 2, "likely") // nobody has exploited that
	service("lan", at(0), 443, 1, "http", "Web", "")
	exploited(at(0), 443, 1, "likely")
	service("lan", at(8), 443, 1, "http", "Web", "")
	exploited(at(8), 443, 1, "likely")
	service("lan", at(9), 443, 1, "http", "Web", "")
	exploited(at(9), 443, 1, "likely")
	service("lan", at(13), 80, 1, "http", "", "open")
	service("lan", "198.51.100.1", 80, 1, "http", "", "")
	service("lan", "198.51.100.255", 80, 1, "http", "", "")
	f.exec(`INSERT INTO vuln_suppressions (org_id, suppression_id, device_id, cve_id, reason, created_by, created_at) VALUES ('acme', 's1', 'yesterday', 'CVE-2024-0001', 'accepted', 'acme-member', $1)`, noon)
	// Another organization has none of this.
	f.ranged("other", "office", "lan", "192.0.2.0/27", "eth0")
	f.device("other", "old", "active")
	f.bind("other", "old", "lan", at(20), noon.Add(-time.Hour), "", time.Time{})

	got := f.as("acme-member").occupancy()
	if len(got.GetRanges()) != 4 || got.GetMoreRanges() != 0 {
		t.Fatalf("there are %d ranges, and %d more", len(got.GetRanges()), got.GetMoreRanges())
	}
	for i, want := range []struct {
		id, cidr, space, numbers, parts, marks string
		length                                 uint32
		count                                  int
	}{
		{"office", "192.0.2.0/27", "acme LAN", "12 in use, 2 new, 2 gone, 5 wrong",
			"0:1/0/0/1/1 1:1/0/0/2/0 2:1/0/0/0/1 3:1/0/0/1/1 4:1/0/0/1/1 5:1/0/0/2/0 6:1/0/0/1/0 8:1/1/0/1/1 9:1/0/0/1/0 10:1/0/0/0/0 11:1/0/0/0/0 12:1/1/0/0/0 13:0/0/1/0/0 14:0/0/1/0/0",
			`8 192.0.2.8 new "Kim's phone" wrong new, 0 192.0.2.0 old "" wrong, 2 192.0.2.2 old "" wrong, 3 192.0.2.3 old "" wrong, 4 192.0.2.4 old "" wrong, 12 192.0.2.12 phone "" new`, 32, 32},
		{"campus", "198.51.100.0/22", "acme LAN", "4 in use, 0 new, 0 gone, 0 wrong", "0:2/0/0/2/0 1:1/0/0/0/0 3:1/0/0/0/0", "", 24, 4},
		{"six", "2001:db8::/64", "acme LAN", "3 in use, 1 new, 0 gone, 0 wrong", "", "", 0, 0},
		{"copy", "192.0.2.0/27", "acme Lab", "1 in use, 0 new, 0 gone, 0 wrong", "1:1/0/0/0/0", "", 32, 32},
	} {
		r := got.GetRanges()[i]
		numbers := fmt.Sprintf("%d in use, %d new, %d gone, %d wrong", r.GetInUse(), r.GetNewToday(), r.GetGone(), r.GetWrong())
		if r.GetRangeId() != want.id || r.GetCidr() != want.cidr || r.GetAddressSpace().GetName() != want.space || r.GetSite().GetName() != "acme HQ" || numbers != want.numbers || r.GetPartPrefix() != want.length {
			t.Errorf("%s is %s %s in %s at %s: %s, in /%ds", want.id, r.GetRangeId(), r.GetCidr(), r.GetAddressSpace().GetName(), r.GetSite().GetName(), numbers, r.GetPartPrefix())
		}
		for name, list := range map[string][]uint32{"in use": r.GetPartsInUse(), "new": r.GetPartsNew(), "gone": r.GetPartsGone(), "ports": r.GetPartsOpenPorts(), "wrong": r.GetPartsWrong()} {
			if len(list) != want.count {
				t.Errorf("%s has %d parts for %s", want.id, len(list), name)
			}
		}
		if parts := filled(r); parts != want.parts {
			t.Errorf("%s has\n%s, want\n%s", want.id, parts, want.parts)
		}
		if marks := marked(r); marks != want.marks {
			t.Errorf("%s is marked\n%s, want\n%s", want.id, marks, want.marks)
		}
	}
	if got := f.as("other-member").occupancy().GetRanges(); len(got) != 1 || filled(got[0]) != "20:1/0/0/0/0" {
		t.Errorf("the other organization has %v", got)
	}
	_, err := apiv1connect.NewOccupancyServiceClient(f.browser(), f.web.URL).ListOccupancy(t.Context(), connect.NewRequest(&apiv1.ListOccupancyRequest{}))
	wantCode(t, err, connect.CodeUnauthenticated, "nobody who's signed in")
}

// Of many ranges, it's the ones with the most in them. And a range where everything is wrong doesn't
// name all of it.
func TestIntegrationOccupancyOfManyRanges(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "old", "active")
	f.device("acme", "stale", "stale")
	for i := range 60 {
		f.ranged("acme", fmt.Sprintf("r%02d", i), "lan", fmt.Sprintf("10.0.%d.0/24", i), "eth0")
	}
	bind := func(device string, i, count int) {
		f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval, contested)
			SELECT 'acme', $1 || ' ' || $2::int || ' ' || n, 'lan', '10.0.0.0'::inet + 256 * $2::int + n, $1, 1, $4, $4, '1 minute', true FROM generate_series(1, $3::int) n`, device, i, count, noon)
	}
	bind("old", 57, 30)
	bind("old", 3, 20)
	bind("stale", 5, 200) // that's nobody
	got := f.as("acme-member").occupancy()
	var ids []string
	for _, r := range got.GetRanges() {
		ids = append(ids, r.GetRangeId())
	}
	if len(ids) != 50 || got.GetMoreRanges() != 10 || !slices.Equal(ids[:4], []string{"r57", "r03", "r00", "r01"}) {
		t.Errorf("there are %v, and %d more", ids, got.GetMoreRanges())
	}
	if r := got.GetRanges()[0]; r.GetInUse() != 30 || r.GetWrong() != 30 || len(r.GetMarks()) != 12 || r.GetMarks()[0].GetIp() != "10.0.57.1" {
		t.Errorf("the fullest one has %d in use, %d wrong, and the marks %s", r.GetInUse(), r.GetWrong(), marked(r))
	}
}
