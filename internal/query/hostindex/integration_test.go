//go:build integration

package hostindex

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	mathrand "math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/internal/corpus"
)

// These tests ask a real OpenSearch which devices each query finds, because a search can
// look right and still match across two services or two addresses of one device.

// A testIndex is an index of its own for one test, removed when the test ends.
type testIndex struct {
	t   *testing.T
	url string
}

func newIndex(t *testing.T, phase int) *testIndex {
	t.Helper()
	base := os.Getenv("PANOPTES_TEST_OS")
	if base == "" {
		t.Fatal("integration tests need PANOPTES_TEST_OS, the address of a test OpenSearch")
	}
	prefix := os.Getenv("PANOPTES_TEST_PREFIX")
	if prefix == "" {
		prefix = "panoptes_test"
	}
	name := strings.ToLower(prefix + "_hosts_" + rand.Text())
	x := &testIndex{t, strings.TrimSuffix(base, "/") + "/" + name}
	body := Index(query.Default(), phase)
	body["settings"].(Object)["index.number_of_shards"] = 1
	body["settings"].(Object)["index.number_of_replicas"] = 0
	t.Cleanup(func() {
		if _, err := x.send(context.WithoutCancel(t.Context()), http.MethodDelete, "", nil); err != nil {
			t.Errorf("removing %s: %v", name, err)
		}
	})
	if _, err := x.send(t.Context(), http.MethodPut, "", JSON(body)); err != nil {
		t.Fatalf("creating the index: %v", err)
	}
	return x
}

func (x *testIndex) send(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, x.url+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	reply, err := io.ReadAll(resp.Body)
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("%s: %.2000s", resp.Status, reply)
	}
	return reply, err
}

// store writes documents by ID, and makes them searchable.
func (x *testIndex) store(docs map[string]json.RawMessage) {
	x.t.Helper()
	var b bytes.Buffer
	for id, doc := range docs {
		fmt.Fprintf(&b, "{\"index\":{\"_id\":%q}}\n", id)
		if err := json.Compact(&b, doc); err != nil {
			x.t.Fatal(err)
		}
		b.WriteByte('\n')
	}
	reply, err := x.send(x.t.Context(), http.MethodPost, "/_bulk?refresh=true", b.Bytes())
	if err != nil {
		x.t.Fatalf("storing documents: %v", err)
	}
	var result struct{ Errors bool }
	if err := json.Unmarshal(reply, &result); err != nil || result.Errors {
		x.t.Fatalf("storing documents: %v: %.2000s", err, reply)
	}
}

type response struct {
	Hits struct {
		Total struct {
			Value int `json:"value"`
		} `json:"total"`
		Hits []struct {
			ID string `json:"_id"`
			Hit
		} `json:"hits"`
	} `json:"hits"`
	Aggregations map[string]json.RawMessage `json:"aggregations"`
}

func (x *testIndex) search(body Object) (response, error) {
	var r response
	reply, err := x.send(x.t.Context(), http.MethodPost, "/_search", JSON(body))
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(reply, &r)
}

// find lists the IDs of the devices that match, in alphabetical order.
func (x *testIndex) find(q Object) ([]string, error) {
	r, err := x.search(Object{"query": q, "size": 1000, "_source": false})
	ids := []string{}
	for _, h := range r.Hits.Hits {
		ids = append(ids, h.ID)
	}
	slices.Sort(ids)
	return ids, err
}

func (x *testIndex) run(text string, opts query.Options) ([]string, error) {
	q := query.Parse(text, opts)
	s, err := Compile(q, Options{Now: now})
	if err != nil {
		return nil, err
	}
	return x.find(s.Query)
}

func devices(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile("testdata/devices.json")
	if err != nil {
		t.Fatal(err)
	}
	var docs map[string]json.RawMessage
	if err := json.Unmarshal(raw, &docs); err != nil {
		t.Fatal(err)
	}
	return docs
}

func TestIntegrationSearch(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	docs := devices(t)
	x.store(docs)

	// everyone lists every device but the ones named.
	everyone := func(but ...string) string {
		ids := slices.Sorted(maps.Keys(docs))
		return strings.Join(slices.DeleteFunc(ids, func(id string) bool { return slices.Contains(but, id) }), " ")
	}
	for _, tt := range []struct {
		text   string
		want   string // IDs in alphabetical order
		window int
	}{
		{text: "", want: everyone()},

		// Matching across two addresses of one device would find "mixed", which has an
		// address in the range and one in main, but not the same one.
		{text: "net:192.0.2.0/24 aspace:main", want: "nas web workstation"},
		{text: "net:192.0.2.0/24 aspace:guest", want: "mixed"},
		{text: "net:192.0.2.0/24 -aspace:main", want: "mixed"},
		{text: "net:192.0.2.0/24 net:198.51.100.0/24", want: "mixed workstation"},
		{text: "net:192.0.2.0/24 -net:198.51.100.0/24", want: "nas web"},
		{text: "ip:192.0.2.30", want: "nas web"},
		{text: "ip:192.0.2.30 ip:192.0.2.31", want: "web"},
		{text: "ip:192.0.2.30 -ip:192.0.2.31", want: "nas"},
		{text: "net:192.0.2.0/24 -net:192.0.2.0/28", want: "mixed nas web"},
		{text: "-net:192.0.2.0/24", want: "accepted mail phone printer vulnerable"},
		{text: "net:2001:db8::/32", want: "phone"},
		{text: "net:::/0", want: "phone"},
		{text: "net:0.0.0.0/0", want: everyone("phone")},
		{text: "net:::/0,203.0.113.0/28", want: "phone printer"},
		{text: "ip:2001:DB8:0::7", want: "phone"},
		{text: "aspace:a-2", want: "mixed phone workstation"},

		// Matching across two services would find "mixed" here, and "web" below.
		{text: "port:22 product:openssh", want: "workstation"},
		{text: "product:openssh port:22", want: "workstation"},
		{text: "port:22 port:2222 product:openssh", want: "mixed"},
		{text: "port:443 product:apache", want: ""},
		{text: "port:443 product:nginx OR product:apache", want: "web"},
		{text: "port:80 product:nginx OR product:apache", want: "web"},
		{text: "port:22 port:3389", want: "workstation"},
		{text: "port:22,3389", want: "mixed vulnerable workstation"},
		{text: "port:>1024 port:<3000", want: "mixed"},
		{text: "port:>1024,<3000", want: "mixed"},
		{text: "port:>=22,<=80 -port:22", want: "printer web"},
		{text: "mdns.service:_ipp._tcp mdns.service:_http._tcp", want: "printer"},
		{text: "mdns.service:_ipp._tcp port:80", want: ""},
		{text: "http.title:staff http.title:login", want: "web"},
		{text: "http.title:login http.title:welcome", want: ""},
		{text: "http.status:200 http.title:welcome", want: ""},

		// Exclusions.
		{text: "port:22 -product:openssh", want: "mixed vulnerable"},
		{text: "-product:openssh port:22", want: "mixed vulnerable"},
		{text: "ssh -port:22", want: "mixed"},
		{text: "-port:22 ssh", want: "mixed"},
		{text: "port:3389 -port:22", want: ""},
		{text: "port:443 -port:22", want: "accepted web"},
		{text: "-port:22 port:443", want: "accepted web"},
		{text: "-port:22", want: everyone("mixed", "vulnerable", "workstation")},
		{text: "-port:22 -product:nginx", want: "accepted mail nas phone printer"},
		{text: "-port:22,443", want: "mail nas phone printer"},
		{text: "port:443 -http.title:login", want: "accepted vulnerable"},
		{text: "port:80 -http.title:login", want: "printer web"},
		{text: "vendor:acme -port:3389", want: "web"},
		{text: "-vendor:acme -tag:approved -port:80,443", want: "mail mixed phone"},

		// Free text is about one service's banner, and ignores punctuation.
		{text: "openssh", want: "mixed workstation"},
		// One service says OpenSSH on 2222. Another on the same device uses port 22.
		{text: "openssh -port:22", want: "mixed"},
		{text: query.Parse("openssh -port:22", query.Options{Phase: 7}).ToNarrow(), want: "mixed"},
		{text: "OpenSSH_9.6p1", want: "workstation"},
		{text: "openss", want: ""},
		{text: `"remote desktop"`, want: "workstation"},
		{text: `"desktop remote"`, want: ""},
		{text: "desktop remote", want: "workstation"},
		{text: "ssh remote", want: "workstation"}, // two services say it
		{text: "service.text:ssh service.text:remote", want: ""},
		{text: "HTTP/1.1 nginx", want: "web"},
		{text: "password", want: "mail"}, // read from a screenshot
		{text: "acme", want: ""},         // a vendor isn't in a banner

		// all: looks everywhere, at any part of the device.
		{text: "all:acme", want: "mixed web workstation"},
		{text: "all:acme all:office", want: "web workstation"},
		{text: "all:acme all:openssh", want: "mixed workstation"},
		{text: `all:"front desk"`, want: "printer"},
		{text: "all:welcome", want: "web"},
		{text: `all:"root ca"`, want: "mail"},
		{text: "all:password", want: "mail"},
		{text: "all:CVE-2014-0160", want: ""}, // it might be suppressed
		{text: "-all:http", want: "nas phone workstation"},

		// Words, whole values and case.
		{text: "vendor:apple", want: ""},
		{text: "vendor:ACME", want: "web workstation"},
		{text: "vendor.probably:corvid", want: "phone"},
		{text: "vendor:corvid", want: ""}, // that's only for what's certain
		{text: "all:corvid", want: "phone"},
		{text: "randomized:true -vendor.probably:corvid", want: ""},
		{text: `vendor:"acme inc"`, want: "workstation"},
		{text: "tag:iot", want: "mixed workstation"},
		{text: "tag:IOT -tag:approved", want: "mixed"},
		{text: "tag:io", want: ""},
		{text: `tag:"*"`, want: ""},
		// Those that Panoptes gave them count too.
		{text: "tag:self-signed", want: "vulnerable workstation"},
		{text: "tag:database tag:iot", want: "workstation"},
		{text: "tag:Self-Signed -tag:approved", want: "vulnerable"},
		{text: "all:self-signed all:openssh", want: "workstation"},
		{text: "site:office", want: "printer web workstation"},
		{text: "site:S-2", want: "mixed nas"},
		{text: "eye:eye-north", want: "workstation"},
		{text: "mac:00-00-5E-00-53-01", want: "workstation"},
		{text: "53:01", want: "workstation"},
		{text: "·00:53:01", want: "workstation"},
		{text: "·00:00:5e", want: ""}, // that's its beginning
		{text: "mac:00005e", want: "workstation"},
		{text: "mac:5301", want: "workstation"},
		{text: "mac:0053", want: ""}, // without colons, these would be its last four
		{text: "vendor:acme -53:01", want: "web"},
		{text: "netbios.name:nas", want: "nas"},
		{text: "http.component:bootstrap", want: "web"},
		{text: `http.component:"bootstrap 5.3.2"`, want: "web"},
		{text: `http.component:"Bootstrap 5"`, want: "web"},
		{text: `http.component:"bootstrap 4",php`, want: "web"},
		{text: `http.component:"bootstrap 4"`, want: ""},
		{text: `http.component:"php 8"`, want: ""}, // nobody knows its version
		{text: `http.component_version:"Bootstrap 5.3.2"`, want: "web"},
		{text: `http.component_version:"bootstrap 5.3"`, want: "web"},
		{text: `http.component_version:"bootstrap 5.30"`, want: ""},
		{text: `http.component_version:"bootstrap 5.3.2.1"`, want: ""},
		{text: "http.component_version:bootstrap", want: "web"},
		{text: "http.component_version:php", want: ""},
		{text: "http.component_version:jquery", want: ""}, // jQuery UI is something else
		{text: `http.component_version:"jquery ui"`, want: "web"},
		{text: "http.favicon.hash:-573771547", want: "web"},
		{text: "dhcp.fingerprint:1,3,6,15", want: "phone"},
		{text: "dhcp.vendor_class:android", want: "phone"},
		{text: "device.type:printer", want: "printer"},
		{text: "randomized:true", want: "phone"},
		{text: "has_ipv6:false", want: "workstation"},
		{text: "new:true", want: "phone"},
		{text: "new:true first_seen:>1d", want: ""},
		{text: "arrived:<24h", want: "phone"},
		{text: "arrived:<=7d", want: "phone printer"}, // mixed was there at the first look
		{text: "arrived:>=2026-12-04,<2026-12-05", want: "printer"},
		{text: "first_seen:<7d -arrived:<7d", want: "mixed"},
		{text: "new:false site:office", want: "printer web workstation"},
		{text: "-new:true site:office", want: "printer web workstation"},

		// Names match by domain or by their first label.
		{text: "hostname:nas", want: "nas"},
		{text: "hostname:home.arpa", want: "nas"},
		{text: "hostname:nas.home.arpa", want: "nas"},
		{text: "hostname:local", want: "nas printer"},
		{text: "hostname:example.com", want: "mail vulnerable web workstation"},
		{text: "hostname:EXAMPLE.com.", want: "mail vulnerable web workstation"},
		{text: "hostname:corp", want: ""},
		{text: "hostname:ample.com", want: ""},
		{text: "hostname:example", want: "web"}, // the first label of example.org
		{text: "hostname:example.com -hostname:mail,old", want: "web workstation"},
		{text: "dhcp.hostname:pixel", want: "phone"},
		{text: "ssl.cert.subject.cn:example.com", want: "mail"},
		{text: "ssl.cert.subject.cn:example.com -HTTP", want: "mail"},
		{text: "ssl.cert.subject.cn:www.example.com -HTTP", want: ""},
		{text: "version:9.6", want: "workstation"}, // it's 9.6p1
		{text: "version:9.6P1", want: "workstation"},
		{text: `version:"9.6"`, want: ""},
		{text: "version:9", want: "workstation"},
		{text: "version:9.6p", want: ""},
		{text: "product:openssh -version:9.6", want: "mixed"}, // nobody knows its version
		{text: "ssl.version:sslv2 -ssl.version:tlsv1,tlsv1.2,tlsv1.3", want: "mail"},
		{text: "ssl.version:sslv2 -ssl.version:tlsv1,tlsv1.2,tlsv1.3 port:993", want: ""},
		{text: "ssl.version:sslv2 ssl.version:tlsv1.2 port:8443", want: ""},
		{text: "ssl.cert.expired:true port:993", want: ""},
		{text: "ssl.cert.expires:<30d", want: "mail"}, // now is 2026-12-10
		{text: "ssl.cert.expires:<30d port:993", want: "mail"},
		{text: "ssl.cert.expires:<20d port:993", want: ""},
		{text: "ssl.cert.expires:<0d port:993", want: ""},
		{text: "ssl.cert.expires:<0d port:8443", want: "mail"},
		{text: "ssl.cert.expires:>4w port:993", want: ""},
		{text: "ssl.cert.expires:>3w port:993", want: "mail"},
		{text: "ssl.cert.expires:>2027-01-01", want: "mail"},
		{text: "has_screenshot:true password", want: "mail"},
		{text: "has_screenshot:false imap4", want: "mail"},

		// Switch ports.
		{text: "switch:core-1 vlan:30", want: "printer"},
		{text: "switch:core-1 vlan:10", want: ""},
		{text: `switch:sw-1 switch.port:"Gi1/0/12"`, want: "printer"},
		{text: "switch:core-1 switch.port:gi1/0/3", want: ""},
		{text: "vlan:30 vlan:10", want: "printer"},
		{text: `ap:"front desk ap" vlan:30`, want: "printer"},
		{text: "ap:ap-1", want: "printer"},
		{text: "ap:ap-loft", want: "printer"}, // it isn't polled, so it has no ID
		{text: "ap:ap-loft vlan:30", want: ""},
		{text: "vlan:30 -vlan:10", want: ""},
		{text: "mdns.service:_ipp._tcp vlan:30", want: "printer"},

		// Vulnerabilities of one service, and one vulnerability at a time.
		{text: "vuln:CVE-2014-0160", want: "vulnerable"},
		{text: "vuln:cve-2014-0160", want: "vulnerable"},
		{text: "-vuln:CVE-2014-0160", want: everyone("vulnerable")},
		{text: "vuln:CVE-2014-0160 vuln.suppressed:true", want: "accepted"},
		{text: "vuln:CVE-2014-0160 vuln.suppressed:true,false", want: "accepted vulnerable"},
		{text: "-vuln:CVE-2014-0160 vuln.suppressed:true", want: everyone("accepted")},
		{text: "vuln.kev:true vuln.severity:high", want: "vulnerable"},
		{text: "vuln.kev:true vuln.severity:critical", want: ""},
		{text: "vuln:CVE-2014-0160 vuln:CVE-2014-0224", want: "vulnerable"},
		{text: "vuln:CVE-2014-0160 vuln:CVE-2016-0777", want: "vulnerable"},
		{text: "port:443 vuln:CVE-2014-0160 vuln:CVE-2016-0777", want: ""},
		{text: "port:22 vuln.kev:true", want: ""},
		{text: "port:22 vuln.severity:medium", want: "vulnerable"},
		{text: "port:443 -vuln:CVE-2014-0160", want: "accepted web"},
		{text: "port:443 vuln.epss:>0.5", want: "vulnerable"},
		{text: "vuln.cvss:>=9.8", want: "vulnerable"},
		{text: "vuln.cvss:9.8,1", want: "vulnerable"},
		{text: "has_vuln:true", want: "vulnerable"},
		{text: "vuln.unchecked:true", want: "vulnerable"},
		{text: "port:443 vuln.unchecked:true", want: ""},
		{text: "vuln.unchecked:false", want: "accepted vulnerable"},
		{text: "port:22 vuln.unchecked:true", want: "vulnerable"},

		// Time, and the default window.
		{text: "first_seen:<24h", want: "phone"},
		{text: "first_seen:<7d", want: "mixed phone printer"},
		{text: "first_seen:<7d,>1d", want: "mixed printer"},
		{text: "port:2222 service.first_seen:<7d", want: "mixed"},
		{text: "port:22 service.first_seen:<7d", want: ""}, // another service of the same device
		{text: "service.first_seen:<2026-12-08", want: ""},
		{text: "first_seen:2026-12-01", want: "mail"},
		{text: "first_seen:>2026-12-01", want: "mixed phone printer"},
		{text: "first_seen:>=2026-12-01", want: "mail mixed phone printer"},
		{text: "first_seen:<2026-06-01", want: "nas"},
		{text: "first_seen:<=2026-06-01", want: "nas workstation"},
		{text: "before:2026-12-01", want: "nas"},
		{text: "", want: everyone("nas"), window: 30},
		{text: "site:lab", want: "mixed", window: 30},
		{text: "status:stale net:192.0.2.0/24", want: "nas", window: 30},
		{text: "last_seen:>60d", want: "nas", window: 30},
		{text: "status:stale OR site:office", want: "nas printer web workstation", window: 30},
		{text: "(status:stale OR vendor:example) site:lab,office", want: "nas printer", window: 30},

		// Alternatives.
		{text: "ssl.cert.expired:true OR (port:22 -tag:approved)", want: "mail mixed vulnerable"},
		{text: "port:631 OR port:137 port:80 OR transport:udp", want: "nas printer"},
	} {
		t.Run(tt.text, func(t *testing.T) {
			opts := query.Options{Phase: 7, WindowDays: tt.window}
			want := strings.Fields(tt.want)
			got, err := x.run(tt.text, opts)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
			// The normalized form finds the same devices.
			normalized := query.Parse(tt.text, opts).Normalized
			again, err := x.run(normalized, opts)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(want, again); diff != "" {
				t.Errorf("as %s (-want +got):\n%s", normalized, diff)
			}
		})
	}
}

func TestIntegrationMatches(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	x.store(devices(t))
	for text, want := range map[string][]string{
		"port:22":                       {"mixed: services 0", "vulnerable: services 1", "workstation: services 0"},
		"openssh":                       {"mixed: services 1 SSH-2.0-<<OpenSSH>>_8.9", "workstation: services 0 SSH-2.0-<<OpenSSH>>_9.6p1 Ubuntu-3ubuntu13"},
		"port:443 product:nginx":        {"web: services 0 <<nginx>>", "web: services 1 <<nginx>>"},
		"net:198.51.100.0/24 port:3389": {"workstation: bindings 1", "workstation: services 1"},
		"vuln.severity:critical":        {"vulnerable: services 0", "vulnerable: services 0 services.vulns 1"},
		"vendor:printers":               nil,

		// "web" has a service that fits the second alternative, but not the device's site.
		"product:apache OR (port:443 site:lab)": {"web: services 2 <<Apache>> httpd"},
	} {
		q := query.Parse(text, query.Options{Phase: 7})
		s, err := Compile(q, Options{Now: now, Highlight: &Highlight{"<<", ">>"}})
		if err != nil {
			t.Fatal(err)
		}
		r, err := x.search(Object{"query": s.Query, "size": 100, "_source": false})
		if err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		var got []string
		var list func(string, []Match)
		list = func(prefix string, matches []Match) {
			for _, m := range matches {
				line := fmt.Sprintf("%s %s %d", prefix, m.Group.Path, m.Offset)
				list(line, m.Inside)
				for _, field := range slices.Sorted(maps.Keys(m.Highlight)) {
					line += " " + strings.Join(m.Highlight[field], " ")
				}
				got = append(got, line)
			}
		}
		for _, h := range r.Hits.Hits {
			list(h.ID+":", s.Matches(h.Hit))
		}
		slices.Sort(got)
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", text, diff)
		}
	}
}

// Whoever acts on what matches gets all of it, even from a device with as much as a document holds.
func TestIntegrationEveryMatch(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	docs, want := map[string]json.RawMessage{}, map[string]int{"few": 3, "more": maxMatches + 1, "most": MaxEvery}
	for id, n := range want {
		var services []Object
		for i := range n {
			services = append(services, Object{"port": i + 1, "transport": "tcp", "source": "active"})
		}
		if n < MaxEvery {
			services = append(services, Object{"port": 9, "transport": "udp", "source": "passive"})
		}
		docs[id] = JSON(Object{"org_id": "acme", "device_id": id, "status": "active", "last_seen": now, "services": services})
	}
	x.store(docs)
	q := query.Parse("source:active", query.Options{Phase: 7})
	for _, every := range []*query.Group{nil, query.Service} {
		s, err := Compile(q, Options{Now: now, Every: every})
		if err != nil {
			t.Fatal(err)
		}
		r, err := x.search(Object{"query": s.Query, "size": 10, "_source": false})
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Hits.Hits) != len(want) {
			t.Fatalf("it finds %d devices", len(r.Hits.Hits))
		}
		for _, h := range r.Hits.Hits {
			n := want[h.ID]
			if every == nil {
				n = min(n, maxMatches)
			}
			got := s.Matches(h.Hit)
			if len(got) != n || got[0].Offset != 0 || got[n-1].Offset != n-1 {
				t.Errorf("of %s, it reports %d services, want %d", h.ID, len(got), n)
			}
		}
	}
}

func TestIntegrationFacets(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	x.store(devices(t))
	for _, tt := range []struct {
		text, facet string
		want        []Bucket
	}{
		// "web" has two services on 443, but it's one device.
		{"", "port:4", []Bucket{{"22", 3}, {"443", 3}, {"80", 2}, {"137", 1}}},
		{"product:nginx", "port", []Bucket{{"443", 1}}},
		{"port:443", "product", []Bucket{{"Jetty", 1}, {"nginx", 1}, {"Tomcat", 1}}},
		{"port:22 port:2222", "product", []Bucket{{"OpenSSH", 1}}}, // a product is about the service that's named last
		{"port:2222 port:22", "product", []Bucket{{"Acme Httpd", 1}}},
		{"tag:iot", "tag", []Bucket{{"IoT", 2}, {"approved", 1}, {"database", 1}, {"self-signed", 1}}},
		{"", "tag", []Bucket{{"approved", 2}, {"IoT", 2}, {"self-signed", 2}, {"database", 1}}},
		{"", "site", []Bucket{{"Office", 3}, {"Lab", 2}}},
		{"", "status", []Bucket{{"active", 8}, {"stale", 1}}},
		{"randomized:true,false", "randomized", []Bucket{{"false", 1}, {"true", 1}}},
		{"net:192.0.2.0/24", "aspace", []Bucket{{"main", 3}, {"guest", 1}}},
		{"hostname:nas", "ip", []Bucket{{"192.0.2.30", 1}}},
		{"", "vuln", []Bucket{{"CVE-2014-0160", 1}, {"CVE-2014-0224", 1}, {"CVE-2016-0777", 1}}},
		{"port:443", "vuln.severity", []Bucket{{"critical", 1}, {"high", 1}}},
		{"vuln.kev:true vuln.suppressed:true", "vuln", []Bucket{{"CVE-2014-0160", 1}}},
		// Nothing has to be there, but what's counted is what the query is about.
		{"-vuln:CVE-2016-0777 vuln.suppressed:true", "vuln", []Bucket{{"CVE-2014-0160", 1}}},
		{"-vuln:CVE-2016-0777 vuln.suppressed:true", "vuln.kev", []Bucket{{"true", 1}}},
		{"", "http.favicon.hash", []Bucket{{"-573771547", 1}}},
		{"vendor:nobody", "port", nil},
	} {
		opts := query.Options{Phase: 7}
		q := query.Parse(tt.text, opts)
		facets, issues := query.ParseFacets(tt.facet, 10, opts)
		if len(issues) > 0 {
			t.Fatal(issues)
		}
		s, err := Compile(q, Options{Now: now})
		if err != nil {
			t.Fatal(err)
		}
		aggs, err := Facets(q, facets, Options{Now: now})
		if err != nil {
			t.Fatal(err)
		}
		r, err := x.search(Object{"query": s.Query, "size": 0, "aggs": aggs})
		if err != nil {
			t.Errorf("%s by %s: %v", tt.text, tt.facet, err)
			continue
		}
		got, err := Buckets(r.Aggregations[facets[0].Field.Name])
		if err != nil {
			t.Errorf("%s by %s: %v", tt.text, tt.facet, err)
		}
		if diff := cmp.Diff(tt.want, got); diff != "" {
			t.Errorf("%s by %s (-want +got):\n%s", tt.text, tt.facet, diff)
		}
	}
}

// Each number of a facet is how many devices there are once its value is added to the query, also if that's about several
// services. A click on it does that.
func TestIntegrationFacetsCountWhatAClickFinds(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	x.store(devices(t))
	opts := query.Options{Phase: 7}
	run := func(q *query.Query, facets []query.Facet) response {
		t.Helper()
		s, err := Compile(q, Options{Now: now})
		if err != nil {
			t.Fatal(err)
		}
		aggs, err := Facets(q, facets, Options{Now: now})
		if err != nil {
			t.Fatal(err)
		}
		r, err := x.search(Object{"query": s.Query, "size": 0, "track_total_hits": true, "aggs": aggs})
		if err != nil {
			t.Fatal(q.Text, err)
		}
		return r
	}
	rows := 0
	for _, text := range []string{
		"", "port:443", "port:443 port:22", "port:22 port:443", "port:80,443 port:22", "port:22 port:80,443", "port:443 transport:tcp port:22", "transport:tcp port:443 port:22",
		"port:443 OR port:22", "port:22 port:443 OR port:80", "port:22 port:80 port:443", "port:22,80,443 port:22,2222", "port:443 vuln.kev:true port:22", "port:22 port:443 vuln.kev:true", "tag:iot",
		"-product:nginx", "-product:openssh tag:iot", "-port:22", "-port:443 -product:openssh", "-transport:udp", "-vuln.kev:true", "port:443 -product:nginx", "-product:nginx OR port:22",
		"-(product:nginx)", "port:443 -(product:nginx)", "-(product:nginx port:443)", "-openssh", "-openssh -port:22", "tag:iot -openssh",
	} {
		q := query.Parse(text, opts)
		if err := q.Err(); err != nil {
			t.Fatal(text, err)
		}
		// Before the new filter goes on, the link must still find the same devices.
		if base := q.ToNarrow(); base != text {
			want, err := x.run(text, opts)
			if err != nil {
				t.Fatal(text, err)
			}
			got, err := x.run(base, opts)
			if err != nil || !slices.Equal(got, want) {
				t.Errorf("%q rewritten as %q: %v, got %v, want %v", text, base, err, got, want)
			}
		}
		// Searches for words find more than the one value, so the others say more here.
		facets, issues := query.ParseFacets("port,transport,protocol,tag,site,ip,vuln,vuln.severity", 100, opts)
		if len(issues) > 0 {
			t.Fatal(issues)
		}
		r := run(q, facets)
		for _, f := range facets {
			buckets, err := Buckets(r.Aggregations[f.Field.Name])
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range buckets {
				rows++
				narrower := query.Parse(q.Narrow(f.Field.With(b.Value)), opts)
				if err := narrower.Err(); err != nil {
					t.Fatal(narrower.Text, err)
				}
				if got := run(narrower, nil).Hits.Total.Value; got != b.Devices {
					t.Errorf("%q by %s: %s has %d, but %q finds %d", text, f.Field.Name, b.Value, b.Devices, narrower.Text, got)
				}
			}
		}
	}
	if rows < 100 {
		t.Errorf("only %d numbers were checked", rows)
	}
}

// How something is written in capitals or not makes no difference to a search, so it makes none to a facet. It shows the spelling
// that most devices have.
func TestIntegrationFacetsOfSpellings(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	all := map[string]json.RawMessage{}
	for i, tags := range [][]string{{"nas"}, {"NAS", "Attic"}, {"NAS", "nas", "Attic"}, {"NAS", "Attic"}, {"Ärger", "attic"}, {"ärger"}, {"ärger", "Zoo", "Attic"}} {
		all[fmt.Sprint("s", i)] = JSON(Object{"org_id": "acme", "device_id": fmt.Sprint("s", i), "tag": tags})
	}
	x.store(all)
	q := query.Parse("", query.Options{Phase: 7})
	facets, _ := query.ParseFacets("tag:5", 5, query.Options{Phase: 7})
	aggs, err := Facets(q, facets, Options{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	r, err := x.search(Object{"size": 0, "aggs": aggs})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Buckets(r.Aggregations["tag"])
	if want := []Bucket{{"Attic", 5}, {"NAS", 4}, {"ärger", 3}, {"Zoo", 1}}; err != nil || !slices.Equal(got, want) {
		t.Errorf("the tags are %v (%v), want %v", got, err, want)
	}
}

// Suppressed vulnerabilities are left out anyway. Whoever says so finds and counts the same.
func TestIntegrationFacetsWithoutSuppressed(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	x.store(devices(t))
	opts := query.Options{Phase: 7}
	for _, text := range []string{"-vuln:CVE-2016-0777", "-vuln.kev:true", "vuln.severity:critical,high", "port:443 -vuln:CVE-2016-0777"} {
		count := func(text string) string {
			t.Helper()
			q := query.Parse(text, opts)
			facets, issues := query.ParseFacets("vuln", 10, opts)
			if err := q.Err(); err != nil || len(issues) > 0 {
				t.Fatal(text, err, issues)
			}
			s, err := Compile(q, Options{Now: now})
			if err != nil {
				t.Fatal(err)
			}
			aggs, err := Facets(q, facets, Options{Now: now})
			if err != nil {
				t.Fatal(err)
			}
			r, err := x.search(Object{"query": s.Query, "size": 0, "aggs": aggs})
			if err != nil {
				t.Fatal(err)
			}
			got, err := Buckets(r.Aggregations["vuln"])
			if err != nil {
				t.Fatal(err)
			}
			return fmt.Sprint(got)
		}
		want := count(text)
		for _, says := range []string{" vuln.suppressed:false", " -vuln.suppressed:true"} {
			if got := count(text + says); got != want {
				t.Errorf("%s%s has %s, want %s", text, says, got, want)
			}
		}
	}
}

// How long the stretches are is up to the index, but every device is in the right number of them.
func TestIntegrationFacetOfTimesInServices(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	x.store(devices(t))
	opts := query.Options{Phase: 7}
	for text, want := range map[string]int{"": 2, "port:993": 1} {
		q := query.Parse(text, opts)
		facets, issues := query.ParseFacets("ssl.cert.expires", 10, opts)
		if len(issues) > 0 {
			t.Fatal(issues)
		}
		aggs, err := Facets(q, facets, Options{Now: now})
		if err != nil {
			t.Fatal(err)
		}
		r, err := x.search(Object{"size": 0, "aggs": aggs})
		if err != nil {
			t.Fatal(err)
		}
		got, err := Buckets(r.Aggregations["ssl.cert.expires"])
		if err != nil {
			t.Fatal(err)
		}
		total := 0
		for _, b := range got {
			total += b.Devices
		}
		if total != want {
			t.Errorf("%q: %v, want %d in all", text, got, want)
		}
	}
}

// The same stretches for several queries, whatever they find.
func TestIntegrationWithinStretches(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	x.store(devices(t))
	opts, o := query.Options{Phase: 7}, Options{Now: now}
	ask := func(text string, aggs Object) json.RawMessage {
		t.Helper()
		s, err := Compile(query.Parse(text, opts), o)
		if err != nil {
			t.Fatal(err)
		}
		r, err := x.search(Object{"query": s.Query, "size": 0, "aggs": aggs})
		if err != nil {
			t.Fatal(err)
		}
		for _, result := range r.Aggregations {
			return result
		}
		return nil
	}
	for _, name := range []string{"first_seen", "ssl.cert.expires"} {
		f := query.Default().Lookup(name)
		var first, last time.Time
		queries := []string{"", "port:993", "port:1"}
		for _, text := range queries {
			aggs, err := Extent(query.Parse(text, opts), f, o)
			if err != nil {
				t.Fatal(err)
			}
			from, until, ok, err := Times(ask(text, aggs))
			if err != nil || ok != (text != "port:1") {
				t.Fatalf("%s of %q: %v, %v", name, text, ok, err)
			}
			if text == "" {
				first, last = from, until
			} else if ok && (from.Before(first) || until.After(last)) {
				t.Errorf("%s of %q goes from %v to %v, and that of everything from %v to %v", name, text, from, until, first, last)
			}
		}
		limits := Stretches(first, last, 5)
		for _, text := range queries {
			q := query.Parse(text, opts)
			aggs, err := Within(q, f, limits, o)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Buckets(ask(text, aggs))
			if err != nil || len(got) != len(limits)-1 {
				t.Fatalf("%s of %q: %v, %v", name, text, got, err)
			}
			for i, b := range got {
				if b.Value != limits[i].Format(timeLayout) {
					t.Errorf("%s of %q has the stretch %v, want it from %v on", name, text, b, limits[i])
				}
				// It's what a query for it finds.
				narrower := query.Parse(q.Narrow(name+":>="+b.Value+",<"+limits[i+1].Format(timeLayout)), opts)
				if narrower.Err() != nil {
					t.Fatal(narrower.Err())
				}
				s, err := Compile(narrower, o)
				if err != nil {
					t.Fatal(err)
				}
				if found, err := x.find(s.Query); err != nil || len(found) != b.Devices {
					t.Errorf("%s of %q: %v, and there are %v, %v", name, text, b, found, err)
				}
			}
		}
	}
	q := query.Parse("", opts)
	if _, err := Within(q, query.Default().Lookup("first_seen"), []time.Time{now}, o); err == nil {
		t.Error("one limit makes a stretch")
	}
	if _, err := Extent(q, query.Default().Lookup("port"), o); err == nil {
		t.Error("a port is a time")
	}
}

// Certificates that never expire, or did long ago, are among ordinary ones. Every stretch has as many
// devices as a query for it finds, whichever of them a query is about.
func TestIntegrationDuringOpenStretches(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	docs := map[string]json.RawMessage{}
	device := func(id string, expires ...string) {
		var services []any
		for i, at := range expires {
			services = append(services, map[string]any{"port": 443 + i, "transport": "tcp", "protocol": "http", "source": "active", "ssl": map[string]any{"cert": map[string]any{"expires": at}}})
		}
		docs[id] = JSON(Object{"org_id": "acme", "device_id": id, "status": "active", "first_seen": "2026-12-01T00:00:00Z", "last_seen": "2026-12-10T10:00:00Z", "services": services})
	}
	device("soon", "2027-01-05T00:00:00Z")
	device("later", "2027-03-31T23:59:59Z", "2027-02-01T00:00:00Z")
	device("both", "2027-01-20T00:00:00Z", "9999-12-31T23:59:59Z")
	device("never", "9999-12-31T23:59:59Z")
	device("old", "1970-01-01T00:00:00Z")
	device("older", "1950-01-01T00:00:00Z")
	device("last", "9998-12-31T00:00:00Z")
	device("none")
	x.store(docs)
	f, opts, o := query.Default().Lookup("ssl.cert.expires"), query.Options{Phase: 7}, Options{Now: now}
	ask := func(q *query.Query, aggs Object, err error) json.RawMessage {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		s, err := Compile(q, o)
		if err != nil {
			t.Fatal(err)
		}
		r, err := x.search(Object{"query": s.Query, "size": 0, "aggs": aggs})
		if err != nil {
			t.Fatal(err)
		}
		return r.Aggregations[f.Name]
	}
	for text, want := range map[string]string{
		"":         "..2027 2 | 2027..2027-02-01 2 | 2027-02-01..2027-03-01 1 | 2027-03-01..2027-04-01 1 | 2027-04-01.. 3",
		"port:444": "2027-02-01..2027-02-01T00:01 1 | 2027-02-01T00:01.. 1",
		"ssl.cert.expires:<1970-01-01 OR ssl.cert.expires:>=9998-12-31": "..1970 1 | 9998-12-31.. 3",
		"port:1": "",
	} {
		q := query.Parse(text, opts)
		if q.Err() != nil {
			t.Fatal(q.Err())
		}
		aggs, err := Extent(q, f, o)
		reach, err := ReadReach(ask(q, aggs, err))
		if err != nil {
			t.Fatal(err)
		}
		stretches := reach.Stretches(4)
		if len(stretches) == 0 {
			if want != "" {
				t.Errorf("%q: there are no stretches", text)
			}
			continue
		}
		aggs, err = During(q, f, stretches, o)
		got, err := Buckets(ask(q, aggs, err))
		if err != nil || len(got) != len(stretches) {
			t.Fatalf("%q: %v, %v", text, got, err)
		}
		var parts []string
		for i, s := range stretches {
			parts = append(parts, fmt.Sprintf("%s %d", describe([]Stretch{s}), got[i].Devices))
			narrower := query.Parse(q.Narrow(s.Clause(f)), opts)
			if narrower.Err() != nil {
				t.Fatal(narrower.Err())
			}
			c, err := Compile(narrower, o)
			if err != nil {
				t.Fatal(err)
			}
			if found, err := x.find(c.Query); err != nil || len(found) != got[i].Devices {
				t.Errorf("%q: %s has %d devices, and there are %v, %v", text, describe([]Stretch{s}), got[i].Devices, found, err)
			}
		}
		if got := strings.Join(parts, " | "); got != want {
			t.Errorf("%q: got  %s\nwant %s", text, got, want)
		}
	}
	for _, bad := range [][]Stretch{nil, {{}}} {
		if _, err := During(query.Parse("", opts), f, bad, o); err == nil {
			t.Errorf("%v are stretches", bad)
		}
	}
}

func TestIntegrationHolders(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 3)
	x.store(devices(t))
	// "web" took over an address that "nas" had before it went stale.
	addr := netip.MustParseAddr("192.0.2.30")
	for state, want := range map[string][]string{StateOpen: {"web"}, StateLastKnown: {"nas"}} {
		got, err := x.find(Holders(addr, state))
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", state, diff)
		}
	}
}

// TestIntegrationWhatItsCalled looks at what the index knows about names, tags and notes, apart from
// what the filters for them ask.
func TestIntegrationWhatItsCalled(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	named := func(names ...string) json.RawMessage { return JSON(Object{"hostname": names}) }
	x.store(map[string]json.RawMessage{
		"ap":      named("uswPro24.local"),
		"book":    named("MacBookPro-3.home.arpa", "macbookpro-3"),
		"nb":      named("nb01-finance-042.corp.example.com"),
		"phone":   named("iPhone"),
		"printer": named("Printer v2.1 upstairs"),
		"server":  named("dynastar.example.com."),
		"note":    JSON(Object{"note": "Spare for the kitchen", "tag": []string{"Front desk"}, "rule_tags": []string{"self-signed"}}),
	})
	begins := func(path string) func(string) Object {
		return func(s string) Object { return Object{"match_phrase_prefix": Object{path: s}} }
	}
	has := func(path string) func(string) Object {
		return func(s string) Object { return Object{"match_phrase": Object{path: s}} }
	}
	inside := func(s string) Object { return Object{"prefix": Object{"hostname." + insidePath: s}} }
	for _, tt := range []struct {
		how  string
		ask  func(string) Object
		want map[string]string
	}{
		{"has the words", has("hostname." + wordsPath), map[string]string{
			"uswpro24": "ap", "macbookpro": "book", "macbookpro-3": "book", "iphone": "phone", "v2.1": "printer", "printer upstairs": "",
			"nb01-finance-042": "nb", "nb01-finance-042.corp.example.com": "nb", "finance": "nb", "example": "nb server",
			"local": "", "arpa": "", "pro": "", "star": "",
		}},
		{"has words that begin with it", begins("hostname." + startsPath), map[string]string{
			"usw": "ap", "pro": "ap book", "24": "ap", "us": "ap", "macb": "book", "book": "book", "MacBookP": "book",
			"iph": "phone", "iPh": "phone", "ip": "phone", "up": "printer", "v2.1 up": "printer", "nb": "nb", "nb01-fin": "nb", "nb-01": "nb", "042": "nb", "01": "nb",
			"exam": "", "corp": "", "lo": "", "ho": "", "hone": "",
		}},
		{"has it somewhere", inside, map[string]string{
			"star": "server", "ance": "nb", "macbookpro": "book", "hon": "phone", "pro24": "ap", "uswpro2": "ap", "stairs": "printer",
			"ample": "", "ocal": "", "arpa": "", "tar.": "",
		}},
		{"has a tag with the words", has(tagWordsPath), map[string]string{"desk": "note", "front desk": "note", "signed": "", "des": ""}},
		{"has a tag with words that begin with it", begins(tagWordsPath), map[string]string{"des": "note", "front d": "note", "sel": ""}},
		{"has a note with words that begin with it", begins(notePath), map[string]string{"kit": "note", "the kit": "note", "itch": ""}},
		{"has it anywhere", has(allPath), map[string]string{"desk": "note", "signed": "note", "kitchen": "", "iphone": "phone"}},
	} {
		for s, want := range tt.want {
			got, err := x.find(tt.ask(s))
			if err != nil {
				t.Fatalf("%s: %v", s, err)
			}
			if diff := cmp.Diff(strings.Fields(want), got); diff != "" {
				t.Errorf("%s %q (-want +got):\n%s", tt.how, s, diff)
			}
		}
	}
}

// TestIntegrationNamesAndNotes asks for parts of names and notes as people do.
func TestIntegrationNamesAndNotes(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	named := func(names ...string) json.RawMessage { return JSON(Object{"hostname": names}) }
	docs := map[string]json.RawMessage{
		"ap": named("uswPro24.local"), "book": named("MacBookPro-3.home.arpa"), "nb": named("nb-finance-042.corp.example.com"), "phone": named("iPhone"),
		"server": named("dynastar.example.com."), "nas": named("nas.example.com"), "nas2": named("nas-2"), "core": named("core-1"), "score": named("score-pc"),
		"two": named("kitchen", "tv.lan"), "note": JSON(Object{"hostname": "x1", "note": "Spare for the kitchen, ask Finance"}), "none": JSON(Object{}),
		"tagged": JSON(Object{"tag": []string{"Front desk"}, "rule_tags": []string{"self-signed"}}), "coffee": JSON(Object{"mac": []string{"00:00:5e:00:ca:fe"}, "vendor": []string{"Acme"}}),
		"latte": JSON(Object{"services": []Object{{"port": 80, "data": "Welcome to the cafe"}}}),
		"says":  JSON(Object{"services": []Object{{"port": 22, "data": "nas SSH-2.0"}}}),
	}
	for i := range 300 { // the last word of several can be the beginning of any of these
		docs[fmt.Sprintf("z%03d", i)] = named(fmt.Sprintf("desk-%03d", i))
	}
	x.store(docs)
	for text, want := range map[string]string{
		"name:nas": "nas nas2", "name:NAS": "nas nas2", `name:"nas"`: "nas nas2", "name:star": "server", "name:sta": "", "name:dyna": "server",
		"name:core": "core score", `name:"core"`: "core", `name:"cor"`: "", "name:core-1": "core", "name:co": "core", // and nothing in example.com
		"name:fin": "nb", "name:ance": "nb", "name:042": "nb z042", "name:nb-fin": "nb", "name:nb-finance-042": "nb", "name:finance-0": "nb",
		"name:nb-finance-042.corp.example.com": "nb", "name:example": "nas nb server", "name:exam": "", "name:local": "", "name:pro": "ap book", "name:uswpro2": "ap",
		"name:iph": "phone", "name:p": "", "name:2": "nas2", "name:kitchen": "two", "name:kitchen name:tv": "two", "name:kitchen,iphone": "phone two",
		"name:x1 -name:kitchen": "note", "name:desk-299": "z299", "name:desk-29 -name:desk-290": "z291 z292 z293 z294 z295 z296 z297 z298 z299",
		"note:kitch": "note", "note:itchen": "", "note:sp": "", "note:spa": "note", `note:"spa"`: "", `note:"ask finance"`: "note", "note:ask-fin": "note",
		"all:spare": "", "name:spare": "",
		"service.text:nas": "says", "service.text:nas -port:22": "", "-service.text:nas name:nas": "nas nas2",
		// A bare word finds all of it.
		"nas": "nas nas2 says", `"nas"`: "nas nas2 says", "nas -port:22": "nas nas2", "nas port:22": "says", "nas ssh": "says", "-nas -ssh name:nas": "", "kitch": "note two", "kitchen": "note two", "itchen": "two",
		"kitchen finance": "note", "kitchen tv": "two", "core": "core score", `"core"`: "core", "front": "tagged", "desk fron": "tagged", "signed": "", "cafe": "coffee latte", "cafe0": "", "00005e00cafe": "coffee", "0000.5e00": "coffee",
		"00-00-5e": "coffee", "00-5e": "", "spa": "note", "sp": "", "acme": "", // a vendor isn't what it's called
	} {
		normalized := query.Parse(text, query.Options{Phase: 7}).Normalized
		for _, s := range []string{text, normalized} {
			got, err := x.run(s, query.Options{Phase: 7})
			if err != nil {
				t.Errorf("%s: %v", s, err)
				continue
			}
			if diff := cmp.Diff(strings.Fields(want), got); diff != "" {
				t.Errorf("%s, as %s (-want +got):\n%s", text, s, diff)
			}
		}
	}
}

// The port that a device is on: how it runs, and what somebody has written on it.
func TestIntegrationPorts(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	at := func(sw string, port Object) Object {
		return Object{"switch": Object{"id": "id-" + sw, "name": sw, "port": "0/1"}, "port": port}
	}
	on := func(locations ...Object) json.RawMessage { return JSON(Object{"locations": locations}) }
	x.store(map[string]json.RawMessage{
		"badge":  on(at("core", Object{"speed": 10, "duplex": "half", "description": "Lobby B2.114-A"})),
		"camera": on(at("edge", Object{"speed": 100, "duplex": "full", "description": "roomLobby3 / jack 2.114"})),
		"server": on(at("core", Object{"speed": 10_000, "duplex": "full"}), at("edge", Object{"speed": 2500, "description": "uplift"})),
		"lobby":  JSON(Object{"hostname": []string{"lobby-tv"}, "locations": []Object{at("edge", Object{"speed": 1000, "duplex": "full"})}}),
		"desk":   on(at("edge", Object{"description": "C3.207-northeast"})), // it looks like a name with a domain
		"off":    on(Object{"switch": Object{"id": "id-edge", "name": "edge", "port": "0/9"}}),
		"old":    JSON(Object{"snmp": Object{"name": "old", "started_at": now.AddDate(0, 0, -800)}}),
		"young":  JSON(Object{"snmp": Object{"name": "young", "started_at": now.AddDate(0, 0, -3)}}),
		"says":   JSON(Object{"services": []Object{{"port": 80, "data": "Welcome to the lobby"}}}),
	})
	for text, want := range map[string]string{
		"port.speed:10": "badge", "port.speed:<1000": "badge camera", "port.speed:100M,2.5G": "camera server", "port.speed:>=1G": "lobby server",
		"port.speed:<1g port.duplex:full": "camera", "port.duplex:half": "badge", "-port.duplex:half port.speed:<=100": "camera",
		// It's one port that has to be all of it.
		"switch:edge port.speed:10G": "", "switch:core port.speed:10G": "server", "port.duplex:full port.speed:2500": "",
		"port.description:lobby": "badge camera", "port.description:LOB": "badge camera", "port.description:obby": "badge camera", "port.description:bby": "",
		// Nothing in there is a domain.
		"port.description:114": "badge camera", "port.description:2.114": "badge camera", "port.description:b2": "badge", "port.description:20": "desk", "port.description:theast": "desk", "207": "desk", `port.description:"lob"`: "", `port.description:"jack 2"`: "camera",
		"port.description:lobby switch:edge": "camera", "-port.description:lobby port.speed:>1": "lobby server",
		"lobby": "badge camera lobby says", "lob": "badge camera lobby", "lobby port:80": "says", "lobby -port:80": "badge camera lobby", "jack": "camera", "all:jack": "camera", "-jack -lobby port.speed:>1": "server",
		"uptime:>730": "old", "uptime:<7": "young", "uptime:>=1w": "old", "uptime:>1 uptime:<100d": "young", "uptime:>900": "",
	} {
		got, err := x.run(text, query.Options{Phase: 7})
		if diff := cmp.Diff(strings.Fields(want), got); err != nil || diff != "" {
			t.Errorf("%s: %v (-want +got):\n%s", text, err, diff)
		}
	}
	// What's called so comes before what's only on such a port.
	if rank := string(JSON(Object{"rank": Rank(query.Parse("lobby", query.Options{Phase: 7}))})); strings.Contains(rank, "locations") {
		t.Errorf("a port's description makes a device come first: %s", rank)
	}
	q := query.Parse("", query.Options{Phase: 7})
	facets, issues := query.ParseFacets("port.speed,port.duplex", 10, query.Options{Phase: 7})
	aggs, err := Facets(q, facets, Options{Now: now})
	if err != nil || len(issues) > 0 {
		t.Fatal(issues, err)
	}
	r, err := x.search(Object{"query": Object{"match_all": Object{}}, "size": 0, "aggs": aggs})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][]Bucket{
		"port.speed": {{"10", 1}, {"100", 1}, {"1000", 1}, {"2500", 1}, {"10000", 1}}, "port.duplex": {{"full", 3}, {"half", 1}},
	} {
		if got, err := Buckets(r.Aggregations[name]); err != nil || !cmp.Equal(want, got) {
			t.Errorf("%s: %v, %v, want %v", name, got, err, want)
		}
	}
}

// Whoever looks for https trusts that nothing in the list goes without encryption, and that nothing that does is missing from the others.
func TestIntegrationProtocolsOverTLS(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	at := func(port int, protocol string, tls bool) Object {
		return Object{"port": port, "protocol": protocol, "has_ssl": tls, "source": "active"}
	}
	of := func(services ...Object) json.RawMessage { return JSON(Object{"services": services}) }
	x.store(map[string]json.RawMessage{
		"open":    of(at(80, "http", false)),
		"secure":  of(at(443, "http", true)),
		"either":  of(at(80, "http", false), at(443, "http", true)),
		"crossed": of(at(443, "http", false), at(993, "imap", true)), // neither of them is https
		"heard":   of(Object{"port": 5353, "protocol": "mdns", "source": "passive"}),
		"mail":    of(at(143, "imap", false)),
	})
	for text, want := range map[string]string{
		"protocol:https": "either secure", "protocol:HTTPS port:443": "either secure", "protocol:http": "crossed either open secure",
		"-protocol:https": "crossed heard mail open", "port:443 -protocol:https": "crossed", "protocol:http -protocol:https": "crossed either open", "-(protocol:https) protocol:http": "crossed open",
		"protocol:imaps": "crossed", `protocol:"Mail over TLS"`: "crossed", "protocol:mail": "crossed mail", "protocol:https,imaps": "crossed either secure", "protocol:https,mdns": "either heard secure",
		"protocol:https -protocol:http": "",
	} {
		got, err := x.run(text, query.Options{Phase: 7})
		if diff := cmp.Diff(strings.Fields(want), got); err != nil || diff != "" {
			t.Errorf("%s: %v (-want +got):\n%s", text, err, diff)
		}
	}
}

// A facet on services counts those that say the word. If none does, the devices are only called so, and all of theirs count.
func TestIntegrationFacetsOfABareWord(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	x.store(map[string]json.RawMessage{
		"called": JSON(Object{"hostname": []string{"kitchen-tv"}, "services": []Object{{"port": 80, "data": "hello"}, {"port": 443, "data": "hello"}}}),
		"says":   JSON(Object{"services": []Object{{"port": 22, "data": "ssh in the kitchen"}, {"port": 8080, "data": "hello"}}}),
	})
	opts := query.Options{Phase: 7}
	for text, want := range map[string][]Bucket{
		"kitchen": {{"22", 1}}, "tv": {{"80", 1}, {"443", 1}}, "kitchen hello": {{"22", 1}, {"80", 1}, {"443", 1}, {"8080", 1}}, "-kitchen": nil,
		"kitchen port:80": {{"80", 1}}, "kitchen port:22": {{"22", 1}},
	} {
		q := query.Parse(text, opts)
		s, err := Compile(q, Options{Now: now})
		if err != nil {
			t.Fatal(err)
		}
		facets, _ := query.ParseFacets("port", 10, opts)
		aggs, err := Facets(q, facets, Options{Now: now})
		if err != nil {
			t.Fatal(err)
		}
		r, err := x.search(Object{"query": s.Query, "size": 0, "aggs": aggs})
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		got, err := Buckets(r.Aggregations["port"])
		if diff := cmp.Diff(want, got); diff != "" || err != nil {
			t.Errorf("the ports of %q, %v (-want +got):\n%s", text, err, diff)
		}
	}
}

// TestIntegrationPartsOfMACs asks for parts of many addresses, in the ways to write them.
func TestIntegrationPartsOfMACs(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 3)
	r := mathrand.New(mathrand.NewPCG(1, 2)) //nolint:gosec // a test has to be repeatable
	const few = "05e"                        // so that parts of one address are in others as well
	macs := map[string]string{}              // by the device's ID, without separators
	docs := map[string]json.RawMessage{}
	for i := range 500 {
		digits := make([]byte, 12)
		for j := range digits {
			digits[j] = few[r.IntN(len(few))]
		}
		id := fmt.Sprintf("d%03d", i)
		macs[id] = string(digits)
		docs[id] = JSON(Object{"mac": []string{pairsOf(string(digits), ":")}})
	}
	x.store(docs)
	ids := slices.Sorted(maps.Keys(macs))
	for range 300 {
		whose := macs[ids[r.IntN(len(ids))]]
		n := 4 + r.IntN(8)
		end := n < 6 || r.IntN(2) == 0
		var digits, typed string
		if end {
			digits = whose[12-n:]
			typed = "mac:·" + digits
			if n%2 == 0 {
				typed = "·" + pairsOf(digits, ":")
			}
		} else {
			at := 2 * r.IntN((12-n)/2+1)
			digits = whose[at : at+n]
			typed = "mac:" + digits
			if n%2 == 0 {
				typed = pairsOf(digits, ":")
			}
		}
		want := []string{}
		for _, id := range ids {
			for at := range macs[id] {
				if strings.HasPrefix(macs[id][at:], digits) && (end && at == 12-n || !end && at%2 == 0) {
					want = append(want, id)
					break
				}
			}
		}
		got, err := x.run(typed, query.Options{Phase: 3})
		if err != nil {
			t.Fatalf("%s: %v", typed, err)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", typed, diff)
		}
	}
}

func pairsOf(digits, sep string) string {
	var pairs []string
	for i := 0; i < len(digits); i += 2 {
		pairs = append(pairs, digits[i:i+2])
	}
	return strings.Join(pairs, sep)
}

// TestIntegrationOldAddress looks for an address that nobody has held for more than a month.
// Two devices had it, so there's no single page to show, and the search has to list them.
func TestIntegrationOldAddress(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 3)
	device := func(mac, lastSeen, ip, aspace, state string, tags ...string) json.RawMessage {
		return JSON(Object{
			"mac": []string{mac}, "last_seen": lastSeen, "tag": tags,
			"bindings": []Object{{"ip": ip, "aspace": Object{"id": aspace, "name": aspace}, "state": state}},
		})
	}
	x.store(map[string]json.RawMessage{
		"old-main":  device("00:00:5e:00:53:01", "2026-10-01T00:00:00Z", "192.0.2.99", "main", StateLastKnown, "lab"),
		"old-guest": device("00:00:5e:00:53:02", "2026-11-01T00:00:00Z", "192.0.2.99", "guest", StateLastKnown),
		"recent":    device("00:00:5e:00:53:03", "2026-12-10T00:00:00Z", "192.0.2.98", "main", StateOpen, "lab"),
	})
	addr := netip.MustParseAddr("192.0.2.99")
	for state, want := range map[string][]string{StateOpen: {}, StateLastKnown: {"old-guest", "old-main"}} {
		got, err := x.find(Holders(addr, state))
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s holders (-want +got):\n%s", state, diff)
		}
	}
	opts := query.Options{WindowDays: 30}
	for text, want := range map[string]string{
		"":                          "recent",
		"192.0.2.99":                "old-guest old-main",
		"ip:192.0.2.99":             "old-guest old-main",
		"ip:192.0.2.99 aspace:main": "old-main",
		"192.0.2.98,192.0.2.99":     "old-guest old-main recent",
		"00:00:5e:00:53:01":         "old-main",
		"mac:00:00:5e:00:53:01,00:00:5e:00:53:03": "old-main recent",

		// A range, or excluding an address, doesn't ask for a particular device.
		"net:192.0.2.99":         "",
		"net:192.0.2.0/24":       "recent",
		"-ip:192.0.2.98":         "",
		"-ip:192.0.2.97":         "recent",
		"-mac:00:00:5e:00:53:03": "",

		// Each alternative is limited on its own.
		"tag:lab":                                     "recent",
		"tag:lab ip:192.0.2.99":                       "old-main",
		"tag:lab OR ip:192.0.2.97":                    "recent",
		"tag:lab OR 192.0.2.99":                       "old-guest old-main recent",
		"tag:lab (ip:192.0.2.99 OR net:192.0.2.0/24)": "old-main recent",
	} {
		normalized := query.Parse(text, opts).Normalized
		for _, s := range []string{text, normalized} {
			got, err := x.run(s, opts)
			if err != nil {
				t.Errorf("%s: %v", s, err)
				continue
			}
			if diff := cmp.Diff(strings.Fields(want), got); diff != "" {
				t.Errorf("%q, as %q (-want +got):\n%s", text, s, diff)
			}
		}
	}
}

// TestIntegrationAccepts checks that OpenSearch takes everything the compiler makes: every
// query the package's other tests use, every field, every facet, and the most demanding
// queries the parser allows.
func TestIntegrationAccepts(t *testing.T) {
	t.Parallel()
	for _, phase := range []int{3, 7} {
		t.Run(fmt.Sprintf("phase %d", phase), func(t *testing.T) {
			t.Parallel()
			x := newIndex(t, phase)
			x.store(devices(t))
			var texts []string
			files, err := corpus.Read("../testdata/queries")
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range files {
				for _, cq := range file.Queries {
					texts = append(texts, cq.Text)
				}
			}
			for _, f := range query.Default().Fields(phase) {
				texts = append(texts, f.Name+":"+f.Example)
			}
			var names, ranges []string
			for i := range 390 {
				names = append(names, fmt.Sprintf("h%d", i))
				ranges = append(ranges, fmt.Sprintf("10.%d.0.0/16", i%256))
			}
			texts = append(texts,
				"hostname:"+strings.Join(names, ","),
				"net:"+strings.Join(ranges[:256], ","),
				strings.Repeat("(hostname:a OR hostname:b) ", 5),
				strings.Repeat("(tag:a OR tag:b) ", 6),
				strings.Repeat("all:a ", 120),
				strings.Repeat("-port:1 ", 390),
				strings.Repeat("a ", 700),
				`"`+strings.Repeat("a ", 700)+`"`,
			)
			ran := 0
			for _, text := range texts {
				q := query.Parse(text, query.Options{Phase: phase, WindowDays: 30})
				if q.Err() != nil {
					continue // most of these are in the other tests for their mistakes
				}
				ran++
				s, err := Compile(q, Options{Now: now, Highlight: &Highlight{"<", ">"}})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := x.search(Object{"query": s.Query, "size": 100}); err != nil {
					t.Errorf("%.200s: %.1000v", text, err)
				}
			}
			if ran < 100 {
				t.Errorf("only %d of %d queries ran", ran, len(texts))
			}

			var facets []query.Facet
			for _, f := range query.Default().Fields(phase) {
				if f.CanFacet() {
					facets = append(facets, query.Facet{Field: f, Size: 5})
				}
			}
			aggs, err := Facets(query.Parse("port:443", query.Options{Phase: phase}), facets, Options{Now: now})
			if err != nil {
				t.Fatal(err)
			}
			r, err := x.search(Object{"size": 0, "aggs": aggs})
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range facets {
				if _, err := Buckets(r.Aggregations[f.Field.Name]); err != nil {
					t.Errorf("%s: %v", f.Field.Name, err)
				}
			}
		})
	}
}

// TestIntegrationHostileText checks that nothing a device sends can keep it out of the
// index, where it would be invisible.
func TestIntegrationHostileText(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 3)
	for name, text := range map[string]string{
		"long":        strings.Repeat("x", 100_000),
		"dots inside": strings.Repeat(".", 100_000) + "x",
		"dots":        strings.Repeat(".", 100_000),
		"labels":      strings.Repeat("a.", 50_000),
		"wide":        strings.Repeat("\U0001F5A8", 20_000),
		"unprintable": "\x00\x1b[2J\u202e<script>\"'\\",
		"empty":       "",
	} {
		doc, err := json.Marshal(Object{
			"vendor": text, "hostname": []string{text, "found.example.com"}, "tag": []string{text},
			"dhcp":     Object{"hostname": text, "vendor_class": text, "fingerprint": text},
			"services": []Object{{"port": 80, "data": text + " banner", "mdns": Object{"service": text, "name": text}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		x.store(map[string]json.RawMessage{name: doc})
	}
	want := []string{"dots", "dots inside", "empty", "labels", "long", "unprintable", "wide"}
	for _, text := range []string{"hostname:found.example.com", "port:80", "banner"} {
		got, err := x.run(text, query.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", text, diff)
		}
	}
}

// TestIntegrationMovedDeviceSearchAndFacets verifies that a moved device with zero services and
// top-level vulns is found by vulnerability queries, negated service filters, and bare-word/negated
// vulnerability facets in OpenSearch.
func TestIntegrationMovedDeviceSearchAndFacets(t *testing.T) {
	t.Parallel()
	x := newIndex(t, 7)
	moved, err := json.Marshal(Object{
		"status": "stale", "last_seen": now, "maker": "ExampleNet", "has_vuln": true,
		"services": []Object{},
		"vulns": []Object{{
			"id": "CVE-2026-0001", "kev": true, "severity": "critical", "confidence": "likely", "suppressed": false,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	live, err := json.Marshal(Object{
		"status": "active", "last_seen": now, "maker": "ExampleNet", "has_vuln": true,
		"services": []Object{{
			"port": 22, "transport": "tcp",
			"vulns": []Object{{
				"id": "CVE-2026-0002", "kev": false, "severity": "high", "confidence": "likely", "suppressed": false,
			}},
		}},
		"vulns": []Object{{
			"id": "CVE-2026-0002", "kev": false, "severity": "high", "confidence": "likely", "suppressed": false,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	x.store(map[string]json.RawMessage{"moved": moved, "live": live})

	for text, want := range map[string][]string{
		"vuln:CVE-2026-0001":            {"moved"},
		"vuln.kev:true":                 {"moved"},
		"has_vuln:true":                 {"live", "moved"},
		"-port:22 has_vuln:true":        {"moved"},
		"-cisco vuln.kev:true":          {"moved"},
		"examplenet vuln:CVE-2026-0001": {"moved"},
		"port:22 vuln:CVE-2026-0001":    {},
	} {
		got, err := x.run(text, query.Options{Phase: 7})
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", text, diff)
		}
	}

	// Facets with a bare word or negated service filter must still aggregate over top-level vulns so moved counts.
	facets, issues := query.ParseFacets("vuln:5", 5, query.Options{Phase: 7})
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	for _, text := range []string{"", "examplenet", "-port:22"} {
		q := query.Parse(text, query.Options{Phase: 7})
		s, err := Compile(q, Options{Now: now, Silent: true})
		if err != nil {
			t.Fatalf("%s compile: %v", text, err)
		}
		aggs, err := Facets(q, facets, Options{Now: now})
		if err != nil {
			t.Fatalf("%s facets: %v", text, err)
		}
		r, err := x.search(Object{"query": s.Query, "size": 0, "aggs": aggs})
		if err != nil {
			t.Fatalf("%s search: %v", text, err)
		}
		buckets, err := Buckets(r.Aggregations["vuln"])
		if err != nil {
			t.Fatalf("%s buckets: %v", text, err)
		}
		foundMoved := slices.ContainsFunc(buckets, func(b Bucket) bool { return b.Value == "CVE-2026-0001" && b.Devices == 1 })
		if !foundMoved {
			t.Errorf("query %q: vuln facet dropped moved device: %+v", text, buckets)
		}
	}
}
