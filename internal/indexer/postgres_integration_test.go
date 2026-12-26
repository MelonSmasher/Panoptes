//go:build integration

package indexer

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/relay"
	"github.com/melonsmasher/panoptes/internal/vulns"
)

func exec(t testing.TB, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// inventory returns a database with two organizations that use the same IDs, down to the
// device "dev".
func inventory(t testing.TB) *pgxpool.Pool {
	t.Helper()
	return inventoryOn(t, dbtest.NewBeside(t, dbtest.Usual).Seen)
}

func inventoryOn(t testing.TB, pool *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	for _, org := range []string{"acme", "other"} {
		exec(t, pool, `INSERT INTO organizations (org_id, name) VALUES ($1, $1)`, org)
		exec(t, pool, `INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ($1, 'lan', $2), ($1, 'lab', $3)`,
			org, org+" LAN", org+" Lab")
		exec(t, pool, `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ($1, 'hq', $2, 'lan')`, org, org+" HQ")
		exec(t, pool, `INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES
			($1, 'east', 'hq', $2, 'lan'), ($1, 'west', 'hq', $3, 'lan'), ($1, 'idle', 'hq', $4, 'lan')`,
			org, org+" East", org+" West", org+" Idle")
	}
	return pool
}

// device adds a row to devices.
func device(t testing.TB, pool *pgxpool.Pool, org, id, kind, status string) {
	t.Helper()
	var into *string
	if status == "merged" {
		into = new(string)
		*into = "dev"
	}
	exec(t, pool, `
		INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at,
			first_seen, last_seen, indexed_last_seen, merged_into)
		VALUES ($1, $2, 3, $3, $4, $5, false, 'hq', $5, $6, $5, $5, $7)`,
		org, id, kind, status, noon, noon.Add(-time.Hour), into)
}

type binding struct {
	org, device, space, ip, closed string // closed is the reason, or "" for an open one
	held                           time.Time
	contested                      bool
	reporter                       string
}

func bind(t testing.TB, pool *pgxpool.Pool, b binding) {
	t.Helper()
	var reason *string
	var closedAt *time.Time
	if b.closed != "" {
		at := b.held.Add(time.Minute)
		reason, closedAt = &b.closed, &at
	}
	exec(t, pool, `
		INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, closed_at, close_reason,
			contested, last_bound, last_observed, source_interval, sources, relevant_until)
		VALUES ($1, $2, $3, $4, '00:00:5e:00:53:01', $5, 1, $6, $7, $8, $9, $10, $10, '15 minutes',
			jsonb_build_array(jsonb_build_object('method', 'arp_sweep', 'reporter', $11::text)), $7)`,
		b.org, b.device+" "+b.space+" "+b.ip+" "+b.held.Format(time.RFC3339), b.space, b.ip, b.device, b.held.Add(-time.Hour),
		closedAt, reason, b.contested, b.held, b.reporter)
}

var sameDevice = cmp.Options{
	cmp.Comparer(func(a, b netip.Addr) bool { return a == b }),
	cmpopts.EquateApproxTime(0),
	cmpopts.EquateEmpty(),
	cmpopts.SortSlices(func(a, b Ref) bool { return a.ID < b.ID }),
	cmpopts.SortSlices(func(a, b string) bool { return a < b }),
	cmpopts.SortSlices(func(a, b Name) bool { return a.Name < b.Name }),
	cmpopts.SortSlices(func(a, b Binding) bool { return a.IP.Less(b.IP) }),
}

// A device has the services at its addresses, as long as those are really its own.
func TestIntegrationPostgresReadsWhatWorkersFound(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	service, err := proto.Marshal(&enrichv1.Service{Protocol: "ssh", Product: "OpenSSH", Data: "SSH-2.0-OpenSSH_9.6",
		Screenshot: &enrichv1.Screenshot{UploadId: "shot", TakenAt: timestamppb.New(noon), OcrText: "Welcome", Hash: 9}})
	if err != nil {
		t.Fatal(err)
	}
	add := func(device, ip string, port, generation int) {
		exec(t, pool, `INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, hash, access, service, worker_id, first_seen, since, last_seen)
			VALUES ('acme', 'lan', $1, 'tcp', $2, $3, $4, 5, 'login', $5, 'w1', $6, $6, $6)`, ip, port, generation, device, service, noon)
	}
	device(t, pool, "acme", "dev", "mac", "active")
	device(t, pool, "acme", "quiet", "mac", "stale")
	device(t, pool, "acme", "old", "mac", "active")
	bind(t, pool, binding{org: "acme", device: "dev", space: "lan", ip: "192.0.2.5", held: noon, reporter: "east"})
	bind(t, pool, binding{org: "acme", device: "dev", space: "lan", ip: "192.0.2.6", held: noon, contested: true, reporter: "east"})
	bind(t, pool, binding{org: "acme", device: "quiet", space: "lan", ip: "192.0.2.7", held: noon, closed: "absent", reporter: "east"})
	bind(t, pool, binding{org: "acme", device: "old", space: "lan", ip: "192.0.2.8", held: noon, closed: "absent", reporter: "east"})
	add("old", "192.0.2.5", 22, 1) // found on a device that has been merged into this one since
	add("dev", "192.0.2.5", 2222, 2)
	add("dev", "192.0.2.6", 22, 1)
	add("quiet", "192.0.2.7", 22, 1)
	add("old", "192.0.2.8", 22, 1)
	add("dev", "192.0.2.9", 22, 1) // it has never had that address
	devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), []Key{{"acme", "dev"}, {"acme", "quiet"}, {"acme", "old"}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, d := range devices {
		got[d.DeviceID] = nil
		for _, s := range d.Services {
			if s.Source != "active" || s.Product != "OpenSSH" || s.Protocol != "ssh" || *s.Hash != 5 || s.Access != "login" || s.SpaceID != "lan" || !s.LastSeen.Equal(noon) {
				t.Errorf("%s has %+v", d.DeviceID, s)
			}
			if diff := cmp.Diff(&Screenshot{Hash: 9, Text: "Welcome", ID: "shot", TakenAt: noon}, s.Screenshot); diff != "" || !*s.HasScreenshot {
				t.Errorf("%s has the screenshot (-want +got):\n%s", d.DeviceID, diff)
			}
			got[d.DeviceID] = append(got[d.DeviceID], fmt.Sprint(s.IP, " ", s.Port))
		}
	}
	want := map[string][]string{"dev": {"192.0.2.5 22"}, "quiet": {"192.0.2.7 22"}, "old": nil}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("the services (-want +got):\n%s", diff)
	}

	// Vulnerabilities are looked for in the same ones.
	for id := range got {
		rows, _ := pool.Query(t.Context(), `SELECT host(ip) || ' ' || port FROM (`+vulns.ServicesOf+`) s ORDER BY 1`, "acme", id)
		same, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(got[id])
		if !slices.Equal(same, got[id]) {
			t.Errorf("%s is found by its services %q, and package vulns looks at %q", id, got[id], same)
		}
	}
}

// Whether others have a server's host key is what package results has written down. How many isn't in the index.
func TestIntegrationPostgresReadsSharedHostKeys(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	device(t, pool, "acme", "dev", "mac", "active")
	bind(t, pool, binding{org: "acme", device: "dev", space: "lan", ip: "192.0.2.5", held: noon, reporter: "east"})
	for port, key := range map[int]string{22: "SHA256:shared", 2222: "SHA256:own", 2223: ""} {
		data := "SSH-2.0-x"
		if key != "" {
			data += "\nFingerprint: " + key
		}
		service, err := proto.Marshal(&enrichv1.Service{Protocol: "ssh", Data: data, Ssh: &enrichv1.Ssh{Type: "ssh-ed25519", Fingerprint: key}})
		if err != nil {
			t.Fatal(err)
		}
		exec(t, pool, `INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, data, service, worker_id, first_seen, since, last_seen)
			VALUES ('acme', 'lan', '192.0.2.5', 'tcp', $1, 1, 'dev', 'ssh', $2, $3, 'w1', $4, $4, $4)`, port, data, service, noon)
	}
	exec(t, pool, `INSERT INTO shared_host_keys (org_id, device_id, fingerprint, others) VALUES ('acme', 'dev', 'SHA256:shared', 3)`)
	p := NewPostgres(dbtest.AppOf(pool))
	for spaces, want := range map[string]string{"": "true 3, false 0, nil", "lan": "false 0, false 0, nil"} { // the others can be anywhere
		var within []string
		if spaces != "" {
			within = []string{spaces}
		}
		devices, err := p.devices(t.Context(), []Key{{"acme", "dev"}}, within)
		if err != nil {
			t.Fatal(err)
		}
		doc := Project(devices[0])
		var got []string
		for _, s := range doc.Services {
			if s.SSH.Shared == nil {
				got = append(got, "nil")
				continue
			}
			got = append(got, fmt.Sprint(*s.SSH.Shared, " ", s.SSH.Others))
		}
		if is := strings.Join(got, ", "); is != want {
			t.Errorf("within %q: %s, want %s", spaces, is, want)
		}
		if raw, err := doc.encode(); err != nil || strings.Contains(string(raw), "thers") {
			t.Errorf("the document says how many: %s, %v", raw, err)
		}
	}
}

// Everything that a device can say is more than there's memory for. Its services are there anyway.
func TestIntegrationPostgresLoadsOnlySoMuch(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	device(t, pool, "acme", "dev", "mac", "active")
	device(t, pool, "acme", "quiet", "mac", "active")
	bind(t, pool, binding{org: "acme", device: "dev", space: "lan", ip: "192.0.2.5", held: noon, reporter: "east"})
	bind(t, pool, binding{org: "acme", device: "quiet", space: "lan", ip: "192.0.2.6", held: noon, reporter: "east"})
	const size = 200 << 10
	service, err := proto.Marshal(&enrichv1.Service{Protocol: "http", Product: "nginx", Http: &enrichv1.Http{Html: strings.Repeat("x", size)}})
	if err != nil {
		t.Fatal(err)
	}
	const ports = 2 * maxFound / size
	exec(t, pool, `INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', '192.0.2.5', 'tcp', n, 1, 'dev', 'http', 'nginx', $1, 'w1', $2::timestamptz, $2, $2::timestamptz + n * interval '1 second' FROM generate_series(1, $3::integer) n`, service, noon, ports)
	exec(t, pool, `INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', '192.0.2.6', 'tcp', 80, 1, 'quiet', 'http', 'nginx', $1, 'w1', $2, $2, $2)`, service, noon)
	devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), []Key{{"acme", "dev"}, {"acme", "quiet"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devices {
		whole := 0
		for _, s := range d.Services {
			if s.Protocol != "http" || s.Product != "nginx" {
				t.Fatalf("port %d is %q, %q", s.Port, s.Protocol, s.Product)
			}
			if s.HTTP != nil {
				if whole++; d.DeviceID == "dev" && s.Port <= ports/2 {
					t.Errorf("port %d has its page, though others were seen after it", s.Port)
				}
			}
		}
		if want := map[string][2]int{"dev": {ports, maxFound / (size + 50)}, "quiet": {1, 1}}[d.DeviceID]; len(d.Services) != want[0] || whole != want[1] {
			t.Errorf("%s has %d services, %d with a page, want %v", d.DeviceID, len(d.Services), whole, want)
		}
	}
}

// A certificate is about to expire from the day that package results says so, until it has expired or
// there's another one.
func TestIntegrationPostgresExpiringCertificates(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	service, err := proto.Marshal(&enrichv1.Service{Protocol: "http", Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{SubjectCn: "nas.example"}}})
	if err != nil {
		t.Fatal(err)
	}
	device(t, pool, "acme", "dev", "mac", "active")
	bind(t, pool, binding{org: "acme", device: "dev", space: "lan", ip: "192.0.2.5", held: noon, reporter: "east"})
	exec(t, pool, `INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, service, worker_id, first_seen, since, last_seen, cert_not_after)
		VALUES ('acme', 'lan', '192.0.2.5', 'tcp', 443, 1, 'dev', $1, 'w1', $2, $2, $2, $2)`, service, noon)
	for _, tt := range []struct {
		change string
		want   []string
	}{
		{`cert_warned_for = NULL`, nil},
		{`cert_warned_for = cert_not_after`, []string{TagCertExpiring}},
		{`cert_not_after = cert_not_after + interval '1 year'`, nil},
		{`cert_warned_for = cert_not_after`, []string{TagCertExpiring}},
		{`cert_expired = true`, []string{TagCertExpired}},
	} {
		exec(t, pool, `UPDATE active_services SET `+tt.change)
		devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), []Key{{"acme", "dev"}})
		if err != nil || len(devices) != 1 {
			t.Fatalf("%d devices, %v", len(devices), err)
		}
		if got := Project(devices[0]).RuleTags; !slices.Equal(got, tt.want) {
			t.Errorf("after %s, the tags are %q, want %q", tt.change, got, tt.want)
		}
	}
}

// The vulnerabilities come with the services, and with what somebody has decided about them.
func TestIntegrationPostgresReadsVulnerabilities(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	pool, public := d.App, d.Vulndata(t)
	exec(t, pool, `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(t, pool, `INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	exec(t, pool, `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	exec(t, pool, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	device(t, pool, "acme", "dev", "mac", "active")
	device(t, pool, "acme", "part", "mac", "merged")
	exec(t, pool, `INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'part', 'dev', $1)`, noon)
	bind(t, pool, binding{org: "acme", device: "dev", space: "lan", ip: "192.0.2.5", held: noon})
	for i, severity := range []string{"critical", "unknown", "low", "high"} {
		var score *float32
		if severity != "unknown" {
			v := float32(9.8) - float32(i)
			score = &v
		}
		exec(t, public, `INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, cvss, severity, cwes, links, configurations, match_hash)
			VALUES ($1, $2, $2, 'Analyzed', '', $3, $4, '{}', '{}', '[]', '')`, fmt.Sprintf("CVE-2024-000%d", i+1), noon, score, severity)
	}
	exec(t, public, `INSERT INTO vuln_kev (cve_id, name, added_on, action, ransomware) VALUES ('CVE-2024-0001', '', $1, '', false)`, noon)
	exec(t, public, `INSERT INTO vuln_epss (cve_id, score, percentile) VALUES ('CVE-2024-0001', 0.25, 1)`)
	for _, port := range []int{80, 443} {
		exec(t, pool, `INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, service, worker_id, first_seen, since, last_seen)
			VALUES ('acme', 'lan', '192.0.2.5', 'tcp', $1, 1, 'dev', '', 'w1', $2, $2, $2)`, port, noon)
	}
	for n, port := range map[int]int{1: 80, 2: 80, 3: 80, 4: 80} {
		exec(t, pool, `INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, evidence, first_matched_at)
			VALUES ('acme', 'lan', '192.0.2.5', 'tcp', $1, $2, 'likely', '{}', '', '', '{}', '', $3)`, port, fmt.Sprintf("CVE-2024-000%d", n), noon)
	}
	// One by its old ID, one for another port, and one that has run out.
	for i, x := range []struct {
		device string
		port   any
		until  any
	}{{"part", nil, nil}, {"dev", 443, nil}, {"dev", 80, time.Now().Add(-time.Minute)}} {
		exec(t, pool, `INSERT INTO vuln_suppressions (org_id, suppression_id, device_id, cve_id, port, reason, created_by, created_at, expires_at)
			VALUES ('acme', $1, $2, $3, $4, 'accepted', 'u1', $5, $6)`, fmt.Sprint("s", i), x.device, fmt.Sprintf("CVE-2024-000%d", i+2), x.port, noon.AddDate(-1, 0, 0), x.until)
	}

	devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), []Key{{"acme", "dev"}})
	if err != nil || len(devices) != 1 {
		t.Fatalf("reading the device: %v, %v", devices, err)
	}
	doc := Project(devices[0])
	if len(doc.Services) != 2 || len(doc.Services[1].Vulns) != 0 || !doc.HasVuln {
		t.Fatalf("the services are %+v, and has_vuln is %t", doc.Services, doc.HasVuln)
	}
	number := func(v float64) *float64 { return &v }
	want := []Vulnerability{
		{ID: "CVE-2024-0001", KEV: true, EPSS: number(0.25), CVSS: number(9.8), Severity: "critical", Confidence: "likely"},
		{ID: "CVE-2024-0002", Severity: "unknown", Confidence: "likely", Suppressed: true},
		{ID: "CVE-2024-0003", CVSS: number(7.8), Severity: "low", Confidence: "likely"},
		{ID: "CVE-2024-0004", CVSS: number(6.8), Severity: "high", Confidence: "likely"},
	}
	if diff := cmp.Diff(want, doc.Services[0].Vulns, cmpopts.EquateApprox(0, 0.001)); diff != "" {
		t.Errorf("the vulnerabilities (-want +got):\n%s", diff)
	}
}

func TestIntegrationPostgresReadsADevice(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	for _, org := range []string{"other", "acme"} {
		device(t, pool, org, "dev", "mac", "active")
		exec(t, pool, `UPDATE devices SET randomized = true, known = true, notes = 'spare of ' || $1, version = $2 WHERE org_id = $1`, org, len(org))
		exec(t, pool, `INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES
			($1, '00:00:5e:00:53:01', 'dev', $2), ($1, '02:00:5E:00:53:02', 'dev', '')`, org, org+" Inc")
		exec(t, pool, `INSERT INTO probable_makers (org_id, device_id, mac, maker, because) VALUES
			($1, 'dev', '02:00:5e:00:53:02', $2, 'routes'), ($1, 'dev', '02:00:5e:00:53:99', 'whose address it had once', 'routes')`, org, org+" Networks")
		exec(t, pool, `INSERT INTO device_names (org_id, device_id, source, name, reporter, first_seen, last_seen) VALUES
			($1, 'dev', 'user', $2, '', $3, $3), ($1, 'dev', 'mdns', 'dev.local', 'west', $3, $3)`, org, org+" name", noon)
		exec(t, pool, `INSERT INTO device_tags (org_id, device_id, tag) VALUES ($1, 'dev', 'iot'), ($1, 'dev', $1)`, org)
		exec(t, pool, `INSERT INTO dhcp_clients (org_id, mac, address_space_id, vendor_class, vendor_class_at, fingerprint, fingerprint_at) VALUES
			($1, '00:00:5e:00:53:01', 'lan', 'old', $2, '1,3', $3),
			($1, '02:00:5e:00:53:02', 'lab', $1, $3, '6,15', $2),
			($1, '00:00:5e:00:53:99', 'lab', 'someone else', $3, '9', $3)`, org, noon.Add(-time.Hour), noon)
		bind(t, pool, binding{org: org, device: "dev", space: "lan", ip: "192.0.2.5", held: noon, contested: true, reporter: "east"})
		bind(t, pool, binding{org: org, device: "dev", space: "lab", ip: "2001:db8::5", held: noon, reporter: "a-switch"})
		bind(t, pool, binding{org: org, device: "dev", space: "lab", ip: "198.51.100.5", held: noon, closed: "taken", reporter: "east"})
		exec(t, pool, `INSERT INTO passive_services (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen) VALUES
			($1, 'dev', 'mdns', 'tcp', 631, 'a', 'lan', '192.0.2.5', $1, '{"service": "_ipp._tcp", "name": "Desk", "txt": ["x"]}', 'west', $2, $2),
			($1, 'dev', 'netbios', 'udp', 137, '', 'lan', '192.0.2.5', '', '{"name": "DEV", "workgroup": "WG"}', 'west', $2, $2),
			($1, 'dev', 'upnp', 'udp', 1900, 'u', 'lan', '192.0.2.5', '', '{"nt": "n", "usn": "u", "server": "s", "location": "l"}', 'west', $2, $2),
			($1, 'dev', 'upnp', 'udp', 1900, 'v', 'lan', '192.0.2.5', '', '{"nt": 5, "usn": null}', 'west', $2, $2)`, org, noon)
	}
	src := NewPostgres(dbtest.AppOf(pool))
	got, err := src.Devices(t.Context(), []Key{{"acme", "dev"}, {"acme", "nobody"}})
	if err != nil {
		t.Fatal(err)
	}
	service := func(protocol, transport string, port int, data string) Service {
		return Service{Protocol: protocol, Transport: transport, Port: port, Source: "passive", Data: data, FirstSeen: noon, LastSeen: noon}
	}
	printer, computer, media, odd := service("mdns", "tcp", 631, "acme"), service("netbios", "udp", 137, ""), service("upnp", "udp", 1900, ""), service("upnp", "udp", 1900, "")
	printer.MDNS = &MDNS{"_ipp._tcp", "Desk"}
	computer.NetBIOS = &NetBIOS{"DEV", "WG"}
	media.UPnP = &UPnP{NT: "n", USN: "u", Server: "s", Location: "l"}
	odd.UPnP = &UPnP{}
	want := []Device{{
		State: State{Key{"acme", "dev"}, 4, false}, Randomized: true, Known: true, Note: "spare of acme",
		MACs: []string{"00:00:5e:00:53:01", "02:00:5e:00:53:02"}, Vendors: []string{"acme Inc"}, ProbableVendors: []string{"acme Networks"},
		Site: &Ref{"hq", "acme HQ"}, Eyes: []Ref{{"east", "acme East"}, {"west", "acme West"}}, Tags: []string{"acme", "iot"},
		FirstSeen: noon.Add(-time.Hour), LastSeen: noon,
		Names: []Name{{"acme name", "user", noon}, {"dev.local", "mdns", noon}},
		DHCP:  DHCP{VendorClass: "acme", Fingerprint: "1,3"},
		Bindings: []Binding{
			{Space: Ref{"lan", "acme LAN"}, IP: netip.MustParseAddr("192.0.2.5"), Open: true, Contested: true, FirstSeen: noon.Add(-time.Hour), LastSeen: noon, Rank: 2},
			{Space: Ref{"lab", "acme Lab"}, IP: netip.MustParseAddr("2001:db8::5"), Open: true, FirstSeen: noon.Add(-time.Hour), LastSeen: noon, Rank: 7},
		},
		Services: []Service{computer, printer, media, odd},
	}}
	if diff := cmp.Diff(want, got, sameDevice); diff != "" {
		t.Errorf("wrong device (-want +got):\n%s", diff)
	}
	if got, err := src.Devices(t.Context(), nil); err != nil || len(got) != 0 {
		t.Errorf("no keys find %v, %v", got, err)
	}
}

func TestIntegrationPostgresStates(t *testing.T) {
	t.Parallel()
	pool := inventoryOn(t, dbtest.New(t).App) // it goes through everybody's devices
	src := NewPostgres(dbtest.AppOf(pool))
	for _, d := range []struct{ id, kind, status string }{
		{"dev", "mac", "active"}, {"ghost", "provisional", "active"}, {"stale", "mac", "stale"}, {"switch", "infrastructure", "active"},
		{"merged", "mac", "merged"}, {"retired", "mac", "retired"},
	} {
		device(t, pool, "acme", d.id, d.kind, d.status)
	}
	device(t, pool, "other", "dev", "mac", "active")
	exec(t, pool, `UPDATE devices SET version = 9 WHERE org_id = 'other'`)

	keys := []Key{{"acme", "retired"}, {"acme", "merged"}, {"acme", "dev"}, {"acme", "nobody"}, {"other", "dev"}, {"other", "stale"}}
	want := []State{{Key{"acme", "dev"}, 3, false}, {Key{"acme", "merged"}, 3, true}, {Key{"acme", "retired"}, 3, true}, {Key{"other", "dev"}, 9, false}}
	states, err := src.States(t.Context(), keys)
	if err != nil {
		t.Fatal(err)
	}
	devices, err := src.Devices(t.Context(), keys)
	if err != nil {
		t.Fatal(err)
	}
	var same []State
	for _, d := range devices {
		same = append(same, d.State)
		if d.Site == nil {
			t.Errorf("%s has no site, so not all of it was read", d.DeviceID)
		}
	}
	order := cmpopts.SortSlices(func(a, b State) bool { return DocumentID(a.Key) < DocumentID(b.Key) })
	for name, got := range map[string][]State{"States": states, "Devices": same} {
		if diff := cmp.Diff(want, got, order); diff != "" {
			t.Errorf("%s (-want +got):\n%s", name, diff)
		}
	}

	// Pages have everything that belongs in the index, once, in order.
	for _, size := range []int{1, 2, 5, 100} {
		var got []string
		for after := (Key{}); ; {
			page, err := src.Page(t.Context(), after, size)
			if err != nil {
				t.Fatal(err)
			}
			if len(page) == 0 {
				break
			}
			if len(page) > size {
				t.Fatalf("a page of %d has %d devices", size, len(page))
			}
			for _, d := range page {
				got = append(got, DocumentID(d.Key)+" "+Project(d).Status)
			}
			after = page[len(page)-1].Key
		}
		want := []string{"acme.dev active", "acme.ghost provisional", "acme.stale stale", "acme.switch active", "other.dev active"}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("pages of %d (-want +got):\n%s", size, diff)
		}
	}
}

func TestIntegrationPostgresLastKnownAddresses(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	for _, id := range []string{"stale", "active"} {
		device(t, pool, "acme", id, "mac", id)
		for _, b := range []binding{
			{space: "lan", ip: "192.0.2.1", held: noon.Add(-3 * time.Hour), closed: "absent"},
			{space: "lan", ip: "192.0.2.2", held: noon.Add(-2 * time.Hour), closed: "absent"},
			{space: "lan", ip: "192.0.2.3", held: noon.Add(-1 * time.Hour), closed: "contested"}, // never really its own
			{space: "lan", ip: "2001:db8::1", held: noon.Add(-1 * time.Hour), closed: "taken"},
			{space: "lab", ip: "198.51.100.1", held: noon.Add(-9 * time.Hour), closed: "absent"},
		} {
			b.org, b.device, b.reporter = "acme", id, "east"
			bind(t, pool, b)
		}
	}
	devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), []Key{{"acme", "stale"}, {"acme", "active"}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, d := range devices {
		for _, b := range Project(d).Bindings {
			got[d.DeviceID] = append(got[d.DeviceID], b.Space.ID+" "+b.IP+" "+b.State)
		}
	}
	want := map[string][]string{"stale": {"lan 192.0.2.2 last_known", "lab 198.51.100.1 last_known", "lan 2001:db8::1 last_known"}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

// A user can split a cloned MAC: then one device has it in one address space, and another
// device everywhere else.
func TestIntegrationPostgresSplitMAC(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	device(t, pool, "acme", "dev", "mac", "active")
	device(t, pool, "acme", "clone", "mac", "active")
	exec(t, pool, `INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES
		('acme', '00:00:5e:00:53:01', '', 'dev'), ('acme', '00:00:5e:00:53:01', 'lab', 'clone')`)
	exec(t, pool, `INSERT INTO dhcp_clients (org_id, mac, address_space_id, fingerprint, fingerprint_at) VALUES
		('acme', '00:00:5e:00:53:01', 'lan', '1,3', $1), ('acme', '00:00:5e:00:53:01', 'lab', '6,15', $2)`, noon, noon.Add(time.Hour))
	devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), []Key{{"acme", "clone"}, {"acme", "dev"}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range devices {
		got[d.DeviceID] = d.DHCP.Fingerprint
	}
	if diff := cmp.Diff(map[string]string{"dev": "1,3", "clone": "6,15"}, got); diff != "" {
		t.Errorf("fingerprints (-want +got):\n%s", diff)
	}
}

// If the version and the rest came from different moments, a document could be stuck with
// old content at a new version.
// A location goes by MAC address, and belongs to whoever has the address where the switch is.
func TestIntegrationPostgresReadsLocations(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	for _, org := range []string{"acme", "other"} {
		for _, id := range []string{"dev", "clone", "switch"} {
			device(t, pool, org, id, map[bool]string{true: "infrastructure", false: "mac"}[id == "switch"], "active")
		}
		exec(t, pool, `INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ($1, '00:00:5e:00:53:01', '', 'dev'),
			($1, '00:00:5e:00:53:02', '', 'dev'), ($1, '00:00:5e:00:53:03', '', 'dev'), ($1, '00:00:5e:00:53:03', 'lan', 'clone')`, org)
		exec(t, pool, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id)
			VALUES ($1, 'sw1', $2, '192.0.2.1', 'hq', 'lan', 'switch')`, org, org+" core")
		exec(t, pool, `INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, description, location, contact, answered_at)
			VALUES ($1, 'sw1', 'core-1', 'Example Switch 8', 'rack 4', $1, $2)`, org, noon)
		exec(t, pool, `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, lag) VALUES
			($1, 'sw1', '0/1', 1, 6, true, NULL), ($1, 'sw1', '0/2', 2, 6, true, 'lag1'), ($1, 'sw1', 'lag1', 50, 161, false, NULL)`, org)
		exec(t, pool, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current) VALUES
			($1, 'sw1', '0/1', 'lldp', 'a', '1', 'phone-20', '{telephone,bridge}', $2, $2, true), ($1, 'sw1', '0/1', 'cdp', 'a', '1', 'phone-20', '{telephone}', $2, $2, true),
			($1, 'sw1', '0/1', 'lldp', 'b', '1', 'phone-19', '{router}', $2, $2, false), ($1, 'sw1', '0/2', 'lldp', 'c', '1', 'nas', '{}', $2, $2, true)`, org, noon)
		exec(t, pool, `INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES
			($1, '00:00:5e:00:53:01', 30, 'sw1', 'switch', '0/1', $2, $2, true), ($1, '00:00:5e:00:53:02', 0, 'sw1', 'switch', 'lag1', $2, $2, false),
			($1, '00:00:5e:00:53:03', 30, 'sw1', 'switch', '0/1', $2, $2, true), ($1, '00:00:5e:00:53:09', 30, 'sw1', 'switch', '0/1', $2, $2, true)`, org, noon)
	}
	devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), []Key{{"acme", "dev"}, {"acme", "clone"}, {"acme", "switch"}})
	if err != nil {
		t.Fatal(err)
	}
	phone := Location{Switch: SwitchPort{"switch", "acme core", "0/1"}, VLAN: vlan(30), LLDP: &LLDP{[]string{"phone-20"}, []string{"bridge", "telephone"}}, Since: noon}
	want := map[string][]Location{
		"dev": {phone, {Switch: SwitchPort{"switch", "acme core", "lag1"}, LLDP: &LLDP{Names: []string{"nas"}}, Since: noon}}, "clone": {phone}, "switch": nil,
	}
	got := map[string][]Location{}
	for _, d := range devices {
		got[d.DeviceID] = Project(d).Locations
		if snmp := (SNMP{"core-1", "Example Switch 8", "rack 4", "acme", time.Time{}}); (d.DeviceID == "switch") != (d.SNMP == snmp) {
			t.Errorf("%s says %+v", d.DeviceID, d.SNMP)
		}
		if names := Project(d).Hostnames; d.DeviceID == "switch" && !slices.Equal(names, []string{"acme core", "core-1"}) {
			t.Errorf("the switch is called %v, want the name from the settings, and then its own", names)
		}
	}
	if diff := cmp.Diff(want, got, sameDevice); diff != "" {
		t.Errorf("the locations (-want +got):\n%s", diff)
	}
}

// How a port runs is about whoever is connected to it right now, and is plugged in there itself.
func TestIntegrationPostgresReadsHowPortsRun(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	const org = "acme"
	device(t, pool, org, "switch", "infrastructure", "active")
	device(t, pool, org, "ap-read", "infrastructure", "active")
	exec(t, pool, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES
		($1, 'sw1', 'core', '192.0.2.1', 'hq', 'lan', 'switch'), ($1, 'ap1', 'loft', '192.0.2.2', 'hq', 'lan', 'ap-read')`, org)
	exec(t, pool, `INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at, started_at, carries) VALUES ($1, 'sw1', 'core-1', $2, $3, '{}'), ($1, 'ap1', 'loft', $2, NULL, '{}')`, org, noon, noon.AddDate(-2, 0, 0))
	exec(t, pool, `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, lag, oper_status, speed_bps, duplex, alias) VALUES
		($1, 'sw1', 'plain', 1, 6, true, NULL, 'up', 100000000, 'half', 'Room 2.114'), ($1, 'sw1', 'waits', 2, 6, true, NULL, 'dormant', 2500000000, 'unknown', ''),
		($1, 'sw1', 'down', 3, 6, true, NULL, 'down', 1000000000, 'full', 'Copy room'), ($1, 'sw1', 'reused', 4, 6, true, NULL, 'up', 10000000, 'full', ''),
		($1, 'sw1', 'lag', 5, 161, false, NULL, 'up', 0, '', ''), ($1, 'sw1', 'm1', 6, 6, true, 'lag', 'up', 1000000000, 'full', 'backup b'), ($1, 'sw1', 'm2', 7, 6, true, 'lag', 'up', 1000000000, 'half', 'backup a'),
		($1, 'sw1', 'm3', 8, 6, true, 'lag', 'down', 1000000000, '', 'backup a'), ($1, 'sw1', 'slow', 9, 6, true, NULL, 'up', 64000, '', ''),
		($1, 'sw1', 'point', 10, 6, true, NULL, 'up', 1000000000, 'full', 'Hall'), ($1, 'sw1', 'several', 11, 6, true, NULL, 'up', 1000000000, 'full', 'Attic'), ($1, 'sw1', 'phone', 12, 6, true, NULL, 'up', 100000000, 'full', 'Desk'),
		($1, 'sw1', 'shelf', 13, 6, true, NULL, 'up', 1000000000, 'full', 'Workshop'), ($1, 'sw1', 'crowd', 14, 6, true, NULL, 'up', 1000000000, 'full', 'Lab')`, org)
	exec(t, pool, `UPDATE infrastructure_interfaces SET leads_on = name IN ('shelf', 'crowd') WHERE org_id = $1`, org)
	exec(t, pool, `INSERT INTO port_states (org_id, infrastructure_device_id, port, status, link, link_by, link_basis, first_read)
		SELECT org_id, infrastructure_device_id, name, oper_status, CASE oper_status WHEN 'down' THEN 'down' ELSE 'up' END, $2, '', $2 FROM infrastructure_interfaces WHERE physical AND org_id = $1`, org, noon)
	exec(t, pool, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, mac, capabilities, first_seen, last_seen, current) VALUES
		($1, 'sw1', 'point', 'lldp', 'a', '1', 'ap-hall', '00:00:5e:00:53:20', '{wlan_access_point,bridge}', $2, $2, true),
		($1, 'sw1', 'several', 'lldp', 'b', '1', 'ap-attic', NULL, '{wlan_access_point}', $2, $2, true), ($1, 'sw1', 'several', 'lldp', 'c', '1', 'plastic', NULL, '{bridge}', $2, $2, true),
		($1, 'sw1', 'shelf', 'lldp', 'e', '1', 'shelf-1', '00:00:5e:00:53:21', '{bridge}', $2, $2, true),
		($1, 'sw1', 'phone', 'lldp', 'd', '1', 'phone-20', NULL, '{telephone,bridge}', $2, $2, true)`, org, noon)
	want := map[string]*PortRuns{
		"plain": {100, "half", "Room 2.114", 0}, "waits": {2500, "", "", 0}, "down": {0, "", "Copy room", 0}, "lag": {2000, "half", "backup a, backup b", 0}, "slow": nil, "phone": {100, "full", "Desk", 0}, "several": nil,
		// Whoever is behind an access point has another connection than its cable.
		"point": nil, "ap-hall": {1000, "full", "Hall", 0},
		// Somebody else has the port since.
		"reused": {10, "full", "", 0}, "unplugged": nil, "quiet": {10, "full", "", 0},
		// So has whoever is behind a switch that nobody reads, or was when they got there.
		"shelf-1": {1000, "full", "Workshop", 0}, "shelf": nil, "crowd": nil, "was-behind": nil, "was-there": {100, "half", "Room 2.114", 0},
	}
	var keys []Key
	n := 0
	for _, x := range []struct {
		id, port, mac string
		seen          time.Time
		current       bool
		exact         any
	}{
		{id: "shelf-1", port: "shelf", mac: "00:00:5e:00:53:21"}, {id: "shelf"}, {id: "crowd", exact: true}, {id: "was-behind", port: "plain", exact: false}, {id: "was-there", port: "plain", exact: true},
		{id: "ap-hall", port: "point", mac: "00:00:5e:00:53:20"}, {id: "unplugged", port: "reused", seen: noon.Add(-time.Minute)}, {id: "quiet", port: "reused", seen: noon},
		{id: "plain"}, {id: "waits"}, {id: "down"}, {id: "lag"}, {id: "slow"}, {id: "phone"}, {id: "several"}, {id: "point"}, {id: "reused", current: true, seen: noon.Add(-time.Hour)},
	} {
		n++
		if x.mac == "" {
			x.mac = fmt.Sprintf("00:00:5e:00:53:%02x", 0x40+n)
		}
		if x.port == "" {
			x.port = x.id
		}
		if x.seen.IsZero() {
			x.seen = noon
		}
		device(t, pool, org, x.id, "mac", "active")
		exec(t, pool, `INSERT INTO device_macs (org_id, mac, device_id) VALUES ($1, $2::text::macaddr, $3)`, org, x.mac, x.id)
		exec(t, pool, `INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current, exact) VALUES ($1, $2::text::macaddr, 30, 'sw1', 'switch', $3, $4, $4, $5, $6)`,
			org, x.mac, x.port, x.seen, x.current, x.exact)
		keys = append(keys, Key{org, x.id})
	}
	for _, spaces := range [][]string{nil, {"lan"}} {
		p := NewPostgres(dbtest.AppOf(pool))
		devices, err := p.devices(t.Context(), append(keys, Key{org, "switch"}, Key{org, "ap-read"}), spaces)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]*PortRuns{}
		for _, d := range devices {
			switch doc := Project(d); {
			case d.DeviceID == "switch":
				if !doc.SNMP.StartedAt.Equal(noon.AddDate(-2, 0, 0)) {
					t.Errorf("the switch has been running since %v", doc.SNMP.StartedAt)
				}
			case d.DeviceID == "ap-read":
				if !doc.SNMP.StartedAt.IsZero() {
					t.Errorf("one that doesn't say has been running since %v", doc.SNMP.StartedAt)
				}
			case len(doc.Locations) != 1:
				t.Errorf("%s is at %+v", d.DeviceID, doc.Locations)
			default:
				got[d.DeviceID] = doc.Locations[0].Port
			}
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("how the ports run, for %v (-want +got):\n%s", spaces, diff)
		}
	}
}

// The errors of a port are those of the last seven days, and they're only about whoever is plugged in there itself.
func TestIntegrationPostgresReadsErrorsOnPorts(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	const org = "acme"
	device(t, pool, org, "switch", "infrastructure", "active")
	exec(t, pool, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ($1, 'sw1', 'core', '192.0.2.1', 'hq', 'lan', 'switch'), ($1, 'sw2', 'edge', '192.0.2.2', 'hq', 'lan', NULL)`, org)
	exec(t, pool, `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, lag, oper_status, speed_bps, duplex, alias) VALUES
		($1, 'sw1', 'worn', 1, 6, true, NULL, 'up', 1000000000, 'full', ''), ($1, 'sw1', 'old', 2, 6, true, NULL, 'up', 1000000000, 'full', ''), ($1, 'sw1', 'loose', 3, 6, true, NULL, 'down', 0, '', ''),
		($1, 'sw1', 'lag', 5, 161, false, NULL, 'up', 0, '', ''), ($1, 'sw1', 'm1', 6, 6, true, 'lag', 'up', 1000000000, 'full', ''), ($1, 'sw1', 'm2', 7, 6, true, 'lag', 'up', 1000000000, 'full', ''),
		($1, 'sw1', 'point', 8, 6, true, NULL, 'up', 1000000000, 'full', ''), ($1, 'sw1', 'reused', 9, 6, true, NULL, 'up', 1000000000, 'full', ''), ($1, 'sw1', 'broken', 10, 6, true, NULL, 'up', 1000000000, 'full', '')`, org)
	exec(t, pool, `INSERT INTO port_states (org_id, infrastructure_device_id, port, status, link, link_by, link_basis, first_read) VALUES ($1, 'sw1', 'reused', 'up', 'up', $2, '', $2)`, org, noon)
	exec(t, pool, `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, mac, capabilities, first_seen, last_seen, current) VALUES
		($1, 'sw1', 'point', 'lldp', 'a', '1', 'ap-hall', '00:00:5e:00:53:20', '{wlan_access_point,bridge}', $2, $2, true)`, org, noon)
	exec(t, pool, `INSERT INTO port_errors (org_id, infrastructure_device_id, port, day, errors, damaged)
		SELECT $1, e.device, e.port, (now() AT TIME ZONE 'UTC')::date - e.ago, e.errors, 0 FROM (VALUES ('sw1', 'worn', 0, 5), ('sw1', 'worn', 6, 10), ('sw1', 'worn', 7, 100), ('sw1', 'old', 7, 100), ('sw1', 'old', 40, 100),
			('sw1', 'loose', 1, 3), ('sw1', 'm1', 0, 7), ('sw1', 'm2', 2, 4), ('sw1', 'point', 0, 50), ('sw1', 'reused', 0, 60), ('sw1', 'broken', 0, 4000000000), ('sw1', 'broken', 1, 4000000000), ('sw2', 'worn', 0, 1000)) AS e (device, port, ago, errors)`, org)
	want := map[string]int64{"worn": 15, "old": 0, "loose": 3, "lag": 11, "ap-hall": 50, "point": 0, "reused": 60, "unplugged": 0, "broken": math.MaxInt32}
	var keys []Key
	for n, x := range []struct {
		id, port, mac string
		seen          time.Time
	}{
		{id: "worn"}, {id: "old"}, {id: "loose"}, {id: "lag"}, {id: "point"}, {id: "ap-hall", port: "point", mac: "00:00:5e:00:53:20"}, {id: "reused"}, {id: "broken"},
		{id: "unplugged", port: "reused", seen: noon.Add(-time.Hour)}, // somebody else has the port since
	} {
		if x.mac == "" {
			x.mac = fmt.Sprintf("00:00:5e:00:53:%02x", 0x40+n)
		}
		if x.port == "" {
			x.port = x.id
		}
		if x.seen.IsZero() {
			x.seen = noon
		}
		device(t, pool, org, x.id, "mac", "active")
		exec(t, pool, `INSERT INTO device_macs (org_id, mac, device_id) VALUES ($1, $2::text::macaddr, $3)`, org, x.mac, x.id)
		exec(t, pool, `INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ($1, $2::text::macaddr, 30, 'sw1', 'switch', $3, $4, $4, false)`, org, x.mac, x.port, x.seen)
		keys = append(keys, Key{org, x.id})
	}
	devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), keys)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, d := range devices {
		got[d.DeviceID] = 0
		for _, l := range Project(d).Locations {
			if l.Port != nil {
				got[d.DeviceID] += l.Port.Errors
			}
		}
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("errors on their ports (-want +got):\n%s", diff)
	}
}

// Of two MAC addresses in one place, one can have been unplugged. The other one still says how the port runs.
func TestTwoAddressesOnAPort(t *testing.T) {
	t.Parallel()
	at := func(since time.Time, runs *PortRuns) Location {
		return Location{Switch: SwitchPort{"sw", "core", "0/1"}, Port: runs, Since: since}
	}
	written, runs := at(noon, &PortRuns{Description: "Hall"}), at(noon.Add(-time.Hour), &PortRuns{Speed: 100, Description: "Hall"})
	for _, list := range [][]Location{{written, runs}, {runs, written}, {at(noon, nil), runs}} {
		if got := Project(Device{Locations: list}).Locations; len(got) != 1 || got[0].Port != runs.Port {
			t.Errorf("of %+v, the document has %+v", list, got)
		}
	}
}

// What a user says comes before what the rules say.
func TestIntegrationPostgresTypes(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	for _, id := range []string{"both", "rules", "unknown", "none"} {
		device(t, pool, "acme", id, "mac", "active")
	}
	exec(t, pool, `INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES
		('acme', 'both', 'printer', 0.9, 'r', '[]', 1, now()), ('acme', 'rules', 'webcam', 0.9, 'r', '[]', 1, now()), ('acme', 'unknown', '', 0.3, '', '[]', 1, now())`)
	exec(t, pool, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'typist', 'typist', 'admin', '$argon2id$x')`)
	exec(t, pool, `INSERT INTO device_type_choices (org_id, device_id, type, chosen_by, chosen_at) VALUES ('acme', 'both', 'router', 'typist', now())`)
	devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), []Key{{"acme", "both"}, {"acme", "none"}, {"acme", "rules"}, {"acme", "unknown"}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range devices {
		got[d.DeviceID] = ""
		if kind := Project(d).Kind; kind != nil {
			got[d.DeviceID] = kind.Type
		}
	}
	if diff := cmp.Diff(map[string]string{"both": "router", "rules": "webcam", "unknown": "", "none": ""}, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

// What a device says about itself is in its document for display, always in the same order.
func TestIntegrationPostgresFacts(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	for _, org := range []string{"acme", "other"} {
		device(t, pool, org, "stack", "mac", "active")
	}
	device(t, pool, "acme", "none", "mac", "active")
	exec(t, pool, `INSERT INTO device_facts (org_id, device_id, fact, value, several, confidence, probably, version, clue, rule, reasons) VALUES
		('acme', 'stack', 'os', 'linux', '{}', 0.7, true, '6.1', 'snmp', 'r', '[]'), ('acme', 'stack', 'maker', 'Example', '{}', 0.95, false, '', 'snmp', 'r', '[]'),
		('acme', 'stack', 'model', '', '{EX-24,EX-48}', 0.95, false, '', 'units', '', '[]'), ('other', 'stack', 'maker', 'Somebody else', '{}', 0.95, false, '', 'snmp', 'r', '[]')`)
	devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), []Key{{"acme", "none"}, {"acme", "stack"}})
	if err != nil || len(devices) != 2 {
		t.Fatalf("%v, %v", devices, err)
	}
	want := []Fact{{Fact: "maker", Value: "Example"}, {Fact: "model", Several: []string{"EX-24", "EX-48"}}, {Fact: "os", Value: "linux", Version: "6.1", Probably: true}}
	if diff := cmp.Diff(want, Project(devices[1]).Facts, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	if got := Project(devices[0]).Facts; len(got) != 0 {
		t.Errorf("a device that says nothing has %v", got)
	}
	// What people said comes first, whatever is stored besides.
	exec(t, pool, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	exec(t, pool, `INSERT INTO device_fact_choices (org_id, device_id, fact, value, chosen_by, chosen_at) VALUES ('acme', 'stack', 'model', 'EX-99', 'u1', now()), ('acme', 'stack', 'os', 'debian', 'u1', now())`)
	if devices, err = NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), []Key{{"acme", "stack"}}); err != nil || len(devices) != 1 {
		t.Fatalf("%v, %v", devices, err)
	}
	want = []Fact{{Fact: "maker", Value: "Example"}, {Fact: "model", Value: "EX-99"}, {Fact: "os", Value: "debian"}}
	if diff := cmp.Diff(want, Project(devices[0]).Facts, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestIntegrationPostgresReadsOneMoment(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	device(t, pool, "acme", "dev", "mac", "active")
	exec(t, pool, `INSERT INTO device_tags (org_id, device_id, tag) VALUES ('acme', 'dev', '3')`)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		for ctx.Err() == nil {
			err := pgx.BeginFunc(context.Background(), pool, func(tx pgx.Tx) error {
				if _, err := tx.Exec(context.Background(), `UPDATE devices SET version = version + 1 WHERE device_id = 'dev'`); err != nil {
					return err
				}
				_, err := tx.Exec(context.Background(), `UPDATE device_tags SET tag = (tag::int + 1)::text WHERE device_id = 'dev'`)
				return err
			})
			if err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	src := NewPostgres(dbtest.AppOf(pool))
	last := int64(0)
	for range 300 {
		devices, err := src.Devices(t.Context(), []Key{{"acme", "dev"}})
		if err != nil || len(devices) != 1 {
			t.Fatalf("%d devices, %v", len(devices), err)
		}
		d := devices[0]
		if !slices.Equal(d.Tags, []string{strconv.FormatInt(d.Version, 10)}) {
			t.Fatalf("version %d has the tags %v", d.Version, d.Tags)
		}
		last = d.Version
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if last < 5 {
		t.Errorf("the device only got to version %d, so this shows little", last)
	}
}

// From a change in the database to a document, with nothing standing in for anything.
func TestIntegrationFromOutboxToIndex(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	pool := r.db.Seen
	exec(t, pool, `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(t, pool, `INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	exec(t, pool, `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	device(t, pool, "acme", "dev", "mac", "active")

	log := slog.New(slog.NewTextHandler(t.Output(), nil))
	rl, err := relay.New(dbtest.AppOf(pool), r.nc, relay.Config{Poll: 10 * time.Millisecond}, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	relayed := make(chan error, 1)
	go func() { relayed <- rl.Run(ctx) }()
	t.Cleanup(func() {
		stop()
		if err := <-relayed; err != nil {
			t.Error(err)
		}
	})

	cfg := quick
	cfg.Alias = r.alias
	x, err := New(NewPostgres(dbtest.AppOf(pool)), dbtest.AppOf(pool), r.client(r.gate), r.nc, cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	r.run(x)
	r.ensured(x)

	change := func(sql string) {
		t.Helper()
		err := pgx.BeginFunc(t.Context(), pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), `UPDATE devices SET version = version + 1 WHERE device_id = 'dev'`); err != nil {
				return err
			}
			if _, err := tx.Exec(t.Context(), sql); err != nil {
				return err
			}
			var out outbox.Batch
			out.IndexDevice("acme", "dev")
			return out.Write(t.Context(), tx)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	is := func(want string) func() bool {
		return func() bool {
			docs, err := r.documents(r.alias)
			if err != nil {
				return false
			}
			d, ok := docs["dev"]
			return ok && fmt.Sprintf("%d %s %v", d.Version, d.Status, d.Tags) == want
		}
	}
	r.eventually("the device is there from the start", is("3 active []"))
	change(`INSERT INTO device_tags (org_id, device_id, tag) VALUES ('acme', 'dev', 'iot')`)
	r.eventually("its tag is there", is("4 active [iot]"))
	change(`UPDATE devices SET status = 'retired' WHERE device_id = 'dev'`)
	r.eventually("it's gone", func() bool {
		docs, err := r.documents(r.alias)
		return err == nil && len(docs) == 0
	})
	change(`UPDATE devices SET status = 'stale' WHERE device_id = 'dev'`)
	r.eventually("it's back", is("6 stale [iot]"))

	// An administrator can delete one that's in the lists. Then nothing in the database says any more what it was, and its
	// document goes all the same. A trigger from before that, which comes late, doesn't bring it back.
	exec(t, pool, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'boss', 'boss', 'admin', '$argon2id$x')`)
	exec(t, pool, `INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, now())`)
	if err := pgx.BeginFunc(t.Context(), pool, func(tx pgx.Tx) error {
		why, err := deletion.Delete(t.Context(), tx, deletion.Order{Org: "acme", Device: "dev", How: deletion.ByHand, By: "boss"})
		if why != "" {
			t.Errorf("it isn't deleted: %s", why)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	nothing := func() bool {
		docs, err := r.documents(r.alias)
		return err == nil && len(docs) == 0
	}
	r.eventually("it's deleted", nothing)
	if err := pgx.BeginFunc(t.Context(), pool, func(tx pgx.Tx) error {
		var out outbox.Batch
		out.IndexDevice("acme", "dev")
		return out.Write(t.Context(), tx)
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if !nothing() {
		t.Error("a late trigger brought it back")
	}
}

// A device arrived if somebody was told about it, however long ago.
func TestIntegrationPostgresReadsArrivals(t *testing.T) {
	t.Parallel()
	const ages = 90 * 24 * time.Hour
	pool := inventory(t)
	for id, news := range map[string]bool{"news": true, "always": false, "silent": false, "veteran": true, "furniture": false} {
		device(t, pool, "acme", id, "mac", "active") // first seen an hour before noon
		at := noon.Add(-time.Hour)
		if id == "veteran" || id == "furniture" {
			at = at.Add(-ages)
			exec(t, pool, `UPDATE devices SET first_seen = $2 WHERE device_id = $1`, id, at)
		}
		if id != "silent" {
			exec(t, pool, `INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ('acme', $1, $2, 'device.new', $1, $3, '')`, id, at, !news)
		}
	}
	devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), []Key{{"acme", "news"}, {"acme", "always"}, {"acme", "silent"}, {"acme", "veteran"}, {"acme", "furniture"}})
	if err != nil || len(devices) != 5 {
		t.Fatalf("%d devices, %v", len(devices), err)
	}
	for _, d := range devices {
		var want time.Time
		switch d.DeviceID {
		case "news":
			want = noon.Add(-time.Hour)
		case "veteran":
			want = noon.Add(-time.Hour - ages)
		}
		if got := Project(d).ArrivedAt; !got.Equal(want) {
			t.Errorf("%s arrived at %v, want %v", d.DeviceID, got, want)
		}
	}
}

// A visitor is one until it has been somewhere else, and that's when it arrives.
func TestIntegrationPostgresReadsVisitors(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	long, joined := noon.AddDate(0, 0, -20), noon.Add(-2*time.Hour)
	for _, id := range []string{"guest", "tv", "joined", "ours"} {
		device(t, pool, "acme", id, "mac", "active")
		exec(t, pool, `UPDATE devices SET first_seen = $2, visitor_since = CASE WHEN device_id IN ('guest', 'tv') THEN $2::timestamptz END, joined_at = CASE device_id WHEN 'joined' THEN $3::timestamptz END,
			known = device_id = 'tv' WHERE device_id = $1`, id, long, joined)
		exec(t, pool, `INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ('acme', $1, $2, 'device.new', $1, true, '')`, id, long)
	}
	exec(t, pool, `INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ('acme', 'again', $1, 'device.new', 'joined', false, '')`, joined)
	devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), []Key{{"acme", "guest"}, {"acme", "tv"}, {"acme", "joined"}, {"acme", "ours"}})
	if err != nil || len(devices) != 4 {
		t.Fatalf("%d devices, %v", len(devices), err)
	}
	for _, d := range devices {
		doc := Project(d)
		var want time.Time
		if d.DeviceID == "joined" {
			want = joined
		}
		if doc.Visitor != (d.DeviceID == "guest") || !doc.ArrivedAt.Equal(want) {
			t.Errorf("%s: a visitor: %v, arrived at %v", d.DeviceID, doc.Visitor, doc.ArrivedAt)
		}
	}
}

// Whose a device is, as somebody has said it, or else as the sign-ins do. Somebody who may only see a part of the network doesn't get it.
func TestIntegrationPostgresReadsWhose(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	for _, id := range []string{"phone", "room", "printer"} {
		device(t, pool, "acme", id, "mac", "active")
	}
	exec(t, pool, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'whose', 'whose', 'admin', '$argon2id$') ON CONFLICT DO NOTHING`)
	exec(t, pool, `INSERT INTO device_whose (org_id, device_id, ownership, use, person, account, at_least, points, days, computer, computers, maybe_anew, policies, barred, unsure, changed_at)
		VALUES ('acme', 'phone', 'personal', 'main', 'S-1', 'EXAMPLE\sam', false, 5, 5, '', 0, false, '[]', false, false, now()), ('acme', 'room', 'unknown', 'shared', '', '', false, 0, 9, '', 0, false, '[]', false, false, now())`)
	exec(t, pool, `INSERT INTO device_whose_choices (org_id, device_id, fact, value, chosen_by, chosen_at) VALUES ('acme', 'room', 'person', 'Room 12', 'whose', now()), ('acme', 'room', 'ownership', 'company', 'whose', now())`)
	// What a directory says about somebody who isn't named here stays out.
	exec(t, pool, `INSERT INTO directory_computer_sources (org_id, source_id, name, config, secret) VALUES ('acme', 'ad', 'Office AD', '{}', 'x')`)
	exec(t, pool, `INSERT INTO directory_people (org_id, identity_key, source_id, full_name, department, asked_at, found_at) VALUES ('acme', 'S-1', 'ad', 'Sam Rivers', 'Library', now(), now()), ('acme', 'S-2', 'ad', 'Lee Novak', 'Registrar', now(), now())`)
	keys := []Key{{"acme", "phone"}, {"acme", "room"}, {"acme", "printer"}}
	devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), keys)
	if err != nil || len(devices) != 3 {
		t.Fatalf("%d devices, %v", len(devices), err)
	}
	want := map[string][6]string{"phone": {`EXAMPLE\sam`, "S-1", "personal", "main", "Sam Rivers", "Library"}, "room": {"Room 12", "Room 12", "company", "main"}, "printer": {}}
	for _, d := range devices {
		if got := [6]string{d.Person, d.PersonID, d.Ownership, d.Use, d.PersonName, d.PersonDepartment}; got != want[d.DeviceID] {
			t.Errorf("%s: %q, want %q", d.DeviceID, got, want[d.DeviceID])
		}
	}
}

// Why nobody got into the network from a device. A computer at its login screen is ordinary, and with two devices of one address, nobody can tell which it was.
func TestIntegrationPostgresReadsRefusals(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	for i, id := range []string{"phone", "laptop", "clone", "printer"} {
		device(t, pool, "acme", id, "mac", "active")
		exec(t, pool, `INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, fmt.Sprintf("02:00:5e:00:54:%02x", i), id)
	}
	exec(t, pool, `INSERT INTO device_macs (org_id, mac, device_id, address_space_id) VALUES ('acme', '02:00:5e:00:54:02', 'printer', 'lab')`)
	exec(t, pool, `INSERT INTO signin_servers (org_id, server_id, name) VALUES ('acme', 'one', 'One')`)
	exec(t, pool, `INSERT INTO signin_refusals (org_id, server_id, day, mac, kind, identity_key, account, reason, code, nas, nas_address, port, wifi, nas_port, first_at, last_at, total)
		SELECT 'acme', 'one', date '2026-12-01' + n, mac::macaddr, kind, CASE kind WHEN 'person' THEN 'S-1' ELSE '' END, CASE kind WHEN 'unknown' THEN '' ELSE 'x' END, reason, 0, '', '', 'Wi-Fi', '', 0, timestamptz '2026-12-01T12:00:00Z' + n * interval '1 day', timestamptz '2026-12-01T12:00:00Z' + n * interval '1 day', 1
		FROM (VALUES (1, '02:00:5e:00:54:00', 'person', 'wrong password'), (3, '02:00:5e:00:54:00', 'unknown', 'password expired'), (2, '02:00:5e:00:54:00', 'person', 'wrong password'),
			(9, '02:00:5e:00:54:00', 'computer', 'not allowed'), (4, '02:00:5e:00:54:01', 'computer', 'not allowed'), (5, '02:00:5e:00:54:02', 'person', 'wrong password')) v (n, mac, kind, reason)`)
	devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), []Key{{"acme", "phone"}, {"acme", "laptop"}, {"acme", "clone"}, {"acme", "printer"}})
	if err != nil || len(devices) != 4 {
		t.Fatalf("%d devices, %v", len(devices), err)
	}
	for _, d := range devices {
		got := strings.Join(d.SigninReasons, ", ")
		if !d.SigninRefused.IsZero() {
			got += " " + d.SigninRefused.UTC().Format(time.DateOnly)
		}
		if want := map[string]string{"phone": "password expired, wrong password 2026-12-04"}[d.DeviceID]; got != want {
			t.Errorf("%s: %q, want %q", d.DeviceID, got, want)
		}
	}
}

// What the index lacks of a device is there for as long as that's so.
func TestIntegrationGaps(t *testing.T) {
	t.Parallel()
	pool := dbtest.NewBeside(t, dbtest.Usual).Seen
	exec(t, pool, `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	for _, id := range []string{"a", "b"} {
		exec(t, pool, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, 'mac', 'active', $2, false, $2, $2, $2)`, id, noon)
	}
	src := NewPostgres(dbtest.AppOf(pool))
	put := func(want string, gaps ...Gap) {
		t.Helper()
		if err := src.PutGaps(t.Context(), gaps); err != nil {
			t.Fatal(err)
		}
		var got string
		if err := pool.QueryRow(t.Context(), `SELECT coalesce(string_agg(device_id || ' ' || version || ' ' || lacks || ' ' || services, ', ' ORDER BY device_id), '') FROM search_gaps`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("after %v there's %q, want %q", gaps, got, want)
		}
	}
	a, b := Key{"acme", "a"}, Key{"acme", "b"}
	put("", Gap{Key: a, Version: 1})
	put("a 2 some 7", Gap{a, 2, Some, 7}, Gap{Key: b, Version: 1})
	put("a 2 some 7", Gap{a, 3, Some, 7}) // since when it's so stays
	put("a 4 details 9, b 2 all 0", Gap{a, 4, Details, 9}, Gap{b, 2, All, 0})
	put("a 4 details 9, b 2 all 0", Gap{Key: a, Version: 3}, Gap{b, 1, Some, 5}) // another indexer that's behind
	put("b 2 all 0", Gap{Key: a, Version: 4})
	put("b 5 all 0", Gap{b, 5, All, 0}) // refused again, so nobody has to wait for that one either
	put("b 5 all 0", Gap{b, 3, All, 0})
	put("", Gap{Key: b, Version: 9})
}

// Somebody who may only see some address spaces gets told whether what they see is made up. That goes by what the
// organization says about its addresses, and not by what another one does.
func TestIntegrationWhatIsMadeUp(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	for _, org := range []string{"other", "acme"} {
		device(t, pool, org, "dev", "mac", "active")
		exec(t, pool, `INSERT INTO device_macs (org_id, mac, address_space_id, device_id, vendor, presence) VALUES ($1, '06:00:5e:00:53:01', 'lan', 'dev', '', '[{"space": "lan"}]')`, org)
		bind(t, pool, binding{org: org, device: "dev", space: "lan", ip: "192.0.2.5", held: noon, reporter: "east"})
	}
	exec(t, pool, `INSERT INTO probable_makers (org_id, device_id, mac, maker, because) VALUES ('acme', 'dev', '06:00:5e:00:53:01', 'Example Networks', 'title "Example"')`)
	madeUp := func() (all [2]bool) {
		t.Helper()
		got, err := NewPostgres(dbtest.AppOf(pool)).DevicesWithin(t.Context(), []Key{{"acme", "dev"}, {"other", "dev"}}, []string{"lan"})
		if err != nil || len(got) != 2 {
			t.Fatalf("there are %v, %v", got, err)
		}
		if got[0].ProbableVendors != nil {
			t.Errorf("somebody who may not see everything gets %v, by evidence that may be from elsewhere", got[0].ProbableVendors)
		}
		return [2]bool{got[0].Randomized, got[1].Randomized}
	}
	if got := madeUp(); got != [2]bool{true, true} {
		t.Errorf("at first, made up are %v", got)
	}
	exec(t, pool, `INSERT INTO mac_conventions (org_id, prefix) VALUES ('acme', '06:00:5e'), ('other', '02:00:5e')`)
	if got := madeUp(); got != [2]bool{false, true} {
		t.Errorf("with a convention of acme's, made up are %v", got)
	}
}

// A router has addresses in many networks. The first one is the one that people know it by.
func TestIntegrationTheFirstAddress(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	exec(t, pool, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r', 'hq', 'lan', 'east', 'attached', '10.50.0.0/24', 'eth0')`)
	device(t, pool, "acme", "router", "infrastructure", "active")
	exec(t, pool, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', 'r1', 'Way out', '10.70.0.1', 'hq', 'lan', 'router')`)
	for _, ip := range []string{"10.1.0.1", "2001:db8:5::1", "198.51.100.7", "10.60.0.1", "10.50.0.1", "fe80::1", "10.70.0.1"} {
		bind(t, pool, binding{org: "acme", device: "router", space: "lan", ip: ip, held: noon, reporter: "east"})
	}
	// Only the router itself says that it has these, and an eye has met it at 10.60.0.1.
	exec(t, pool, `UPDATE bindings SET sources = '[{"method": "snmp_addresses", "reporter": "r1"}]' WHERE ip NOT IN ('10.60.0.1')`)
	first := func(what string, want ...string) {
		t.Helper()
		devices, err := NewPostgres(dbtest.AppOf(pool)).Devices(t.Context(), []Key{{"acme", "router"}})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, b := range Project(devices[0]).Bindings {
			got = append(got, b.IP)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", what, got, want)
		}
	}
	first("polled", "10.70.0.1", "10.50.0.1", "10.60.0.1", "10.1.0.1", "198.51.100.7", "2001:db8:5::1", "fe80::1")
	exec(t, pool, `DELETE FROM infrastructure_devices`)
	first("not polled", "10.50.0.1", "10.60.0.1", "10.1.0.1", "10.70.0.1", "198.51.100.7", "2001:db8:5::1", "fe80::1")
}

// Whoever may not know about vulnerabilities gets everything else, and nobody looks for them: that would take longer if there
// are many.
func TestIntegrationDevicesWithoutVulnerabilities(t *testing.T) {
	t.Parallel()
	looks := 0
	for _, p := range parts {
		left := withoutVulns(p.sql)
		if (left == "") != (p.sql == deviceVulnsSQL) {
			t.Errorf("only the device vulnerability query should be skipped: %s", p.sql)
		}
		if strings.Contains(p.sql, "vuln_") {
			looks++
		}
		if strings.Contains(left, "vuln_") || strings.Contains(left, "device_last_") {
			t.Errorf("a restricted query still looks for vulnerabilities: %s", left)
		}
	}
	if looks != 2 {
		t.Errorf("%d queries look for vulnerabilities, want 2 (vulnsOf and deviceVulnsSQL)", looks)
	}
	pool := inventory(t)
	device(t, pool, "acme", "dev", "mac", "active")
	bind(t, pool, binding{org: "acme", device: "dev", space: "lan", ip: "192.0.2.5", held: noon, reporter: "east"})
	exec(t, pool, `INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, product, version, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', '192.0.2.5', 'tcp', 80, generation, 'dev', 'Web', '1.4', '', 'w1', $1, $1, $1 FROM bindings WHERE device_id = 'dev'`, noon)
	src := NewPostgres(dbtest.AppOf(pool))
	all, err := src.Devices(t.Context(), []Key{{"acme", "dev"}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := src.DevicesWithoutVulns(t.Context(), []Key{{"acme", "dev"}})
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(all, got, sameDevice); diff != "" || len(got) != 1 || len(got[0].Services) != 1 {
		t.Errorf("without them, it's another device (-want +got):\n%s", diff)
	}
}
