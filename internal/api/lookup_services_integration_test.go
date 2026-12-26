//go:build integration

package api

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

func TestIntegrationLookupServices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	service := func(org, space, ip, transport string, port, generation int, protocol, cpes string) {
		f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, data, cpes, service, worker_id, first_seen, since, last_seen)
			VALUES ($1, $2, $3::text::inet, $4, $5, $6, 'web', $7, 'Web', 'a secret banner', $8::text::text[], '', 'w1', $9, $9, $9)`, org, space, ip, transport, port, generation, protocol, cpes, noon)
	}
	for _, org := range []string{"acme", "other"} {
		f.device(org, "web", "active")
		f.device(org, "next", "active")
		f.bind(org, "web", "lan", "192.0.2.1", noon.Add(-time.Hour), "", time.Time{})
	}
	f.bind("acme", "web", "lab", "192.0.2.1", noon.Add(-time.Hour), "", time.Time{})
	f.bind("acme", "next", "lan", "192.0.2.2", noon.Add(-time.Hour), "", time.Time{})
	service("acme", "lan", "192.0.2.1", "tcp", 443, 1, "https", `{cpe:2.3:a:example:web:1.4:*:*:*:*:*:*:*,cpe:2.3:o:example:os:*:*:*:*:*:*:*:*}`)
	service("acme", "lan", "192.0.2.1", "udp", 53, 1, "", "{}")
	service("acme", "lan", "192.0.2.1", "tcp", 53, 1, "dns", "{}")
	service("acme", "lan", "192.0.2.1", "tcp", 22, 0, "ssh", "{}") // whoever had the address before
	service("acme", "lab", "192.0.2.1", "tcp", 8080, 1, "http", "{}")
	service("other", "lan", "192.0.2.1", "tcp", 23, 1, "telnet", "{}")

	keys := f.as("acme-admin").keys()
	create := func(spaces []string, groups ...apiv1.LookupGroup) string {
		t.Helper()
		resp, err := keys.CreateLookupKey(t.Context(), connect.NewRequest(&apiv1.CreateLookupKeyRequest{Name: "siem", AddressSpaceIds: spaces, Groups: groups}))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(resp.Msg.GetKey().GetGroups(), groups) {
			t.Errorf("a key for %v is for %v", groups, resp.Msg.GetKey().GetGroups())
		}
		return resp.Msg.GetSecret()
	}
	const services, vulnerabilities = apiv1.LookupGroup_LOOKUP_GROUP_SERVICES, apiv1.LookupGroup_LOOKUP_GROUP_VULNERABILITIES
	lan, wide := []string{"lan"}, []string{"lan", "lab"}
	with, without, onlyVulns, all, everywhere := create(lan, services), create(lan), create(lan, vulnerabilities), create(lan, services, vulnerabilities), create(wide, services)

	// Nobody gets them who wasn't meant to.
	for what, secret := range map[string]string{"without any group": without, "for vulnerabilities": onlyVulns} {
		if got := f.ask(secret, "/192.0.2.1", "", nil); got.status != http.StatusOK || strings.Contains(got.raw, "services") || strings.Contains(got.raw, "443") {
			t.Errorf("a key %s gets %s", what, got.raw)
		}
	}
	show := func(r result) string {
		t.Helper()
		if r.Services == nil {
			t.Fatalf("there are no services in %+v", r)
		}
		var out []string
		for _, p := range *r.Services {
			out = append(out, fmt.Sprintf("%d/%s %s %d", p.Port, p.Transport, p.Protocol, len(p.CPEs)))
		}
		return strings.Join(out, ", ")
	}
	got := f.ask(with, "/192.0.2.1", "", nil)
	if want := "53/tcp dns 0, 53/udp  0, 443/tcp https 2"; show(got.body.Results[0]) != want {
		t.Errorf("192.0.2.1 has %q, want %q", show(got.body.Results[0]), want)
	}
	if strings.Contains(got.raw, "banner") || strings.Contains(got.raw, "vulns") {
		t.Errorf("there's more in it than that: %s", got.raw)
	}
	var raw struct {
		Results []struct{ Services []map[string]any }
	}
	if err := json.Unmarshal([]byte(got.raw), &raw); err != nil || len(raw.Results[0].Services) != 3 || len(raw.Results[0].Services[0]) != 4 || raw.Results[0].Services[0]["cpes"] == nil {
		t.Errorf("a service is %v, %v; want a port, a transport, a protocol and a list of CPEs", raw, err)
	}
	if r := f.ask(all, "/192.0.2.1", "", nil); r.body.Results[0].Services == nil || r.body.Results[0].Vulns == nil || r.header.Get("Cache-Control") != "no-store" {
		t.Errorf("a key for both gets %s, with %v", r.raw, r.header)
	}

	// It can be kept for as long as it's the same, and that's about the services too.
	tag := http.Header{"If-None-Match": got.header.Values("ETag")}
	if got.header.Get("Cache-Control") != "private, no-cache" || len(tag["If-None-Match"]) != 1 {
		t.Errorf("the answer comes with %v", got.header)
	}
	if again := f.ask(with, "/192.0.2.1", "", tag); again.status != http.StatusNotModified {
		t.Errorf("the same again: %d", again.status)
	}
	if other := f.ask(without, "/192.0.2.1", "", tag); other.status != http.StatusOK {
		t.Errorf("another key's answer passes for this one's: %d", other.status)
	}
	f.exec(`DELETE FROM active_services WHERE org_id = 'acme' AND transport = 'udp'`)
	if again := f.ask(with, "/192.0.2.1", "", tag); again.status != http.StatusOK || show(again.body.Results[0]) != "53/tcp dns 0, 443/tcp https 2" {
		t.Errorf("after a port was closed: %d %s", again.status, again.raw)
	}

	data, err := proto.Marshal(&enrichv1.Service{Protocol: "http", Data: "HTTP/1.1 200 OK\nX-Varnish: 123"})
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE active_services SET service = $1 WHERE org_id = 'acme' AND address_space_id = 'lab' AND port = 8080`, data)
	if r := f.ask(everywhere, "/192.0.2.1?aspace=all", "", nil); strings.Count(r.raw, `"passed_on":true`) != 1 || !(*r.body.Results[1].Services)[0].PassedOn || strings.Contains(r.raw, "X-Varnish") {
		t.Errorf("the answer should mark just the forwarded service and omit its banner: %s", r.raw)
	}

	// Each address space has its own, and a key only has some of them.
	if r := f.ask(everywhere, "/192.0.2.1?aspace=all", "", nil).body.Results; len(r) != 2 || show(r[1]) != "8080/tcp http 0" {
		t.Errorf("in all address spaces: %+v", r)
	}
	if r := f.ask(with, "/192.0.2.1?aspace=all", "", nil); len(r.body.Results) != 1 || strings.Contains(r.raw, "8080") {
		t.Errorf("a key for the LAN gets %s", r.raw)
	}

	many := f.ask(with, "", `{"ips": ["192.0.2.2", "192.0.2.9", "192.0.2.1"]}`, nil).body.Lookups
	if len(many) != 3 || show(many[0].Results[0]) != "" || len(many[1].Results) != 0 || !strings.HasPrefix(show(many[2].Results[0]), "53/tcp") {
		t.Errorf("several at once: %+v", many)
	}

	// A host that accepts every connection doesn't fill the answer.
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', '192.0.2.2', 'tcp', p, 1, 'next', '', 'w1', $1, $1, $1 FROM generate_series(1, 3000) p`, noon)
	if r := f.ask(with, "/192.0.2.2", "", nil).body.Results[0]; len(*r.Services) != maxOpenPorts || (*r.Services)[0].Port != 1 {
		t.Errorf("a host that's open everywhere has %d ports", len(*r.Services))
	}

	list, err := keys.ListLookupKeys(t.Context(), connect.NewRequest(&apiv1.ListLookupKeysRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range list.Msg.GetKeys() {
		if len(k.GetGroups()) == 2 && !slices.Equal(k.GetGroups(), []apiv1.LookupGroup{services, vulnerabilities}) {
			t.Errorf("the groups are listed as %v", k.GetGroups())
		}
	}
}

// ruleTags returns every tag that Panoptes can give a device by itself, out of the source: that's the
// one place where nobody can forget to add a new one.
func ruleTags(t *testing.T) []string {
	t.Helper()
	const file = "../indexer/ruletags.go"
	source, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	for _, d := range source.Decls {
		consts, ok := d.(*ast.GenDecl)
		if !ok || consts.Tok != token.CONST {
			continue
		}
		for _, spec := range consts.Specs {
			for _, v := range spec.(*ast.ValueSpec).Values {
				text, ok := v.(*ast.BasicLit)
				if !ok || text.Kind != token.STRING {
					t.Fatalf("%s has a constant that isn't a plain text, so this test can't tell which tags there are", file)
				}
				tag, err := strconv.Unquote(text.Value)
				if err != nil {
					t.Fatal(err)
				}
				tags = append(tags, tag)
			}
		}
	}
	slices.Sort(tags)
	return tags
}

// A tag like "database" says what runs on a device. A key that doesn't get to see its services
// doesn't get to know it that way either.
func TestIntegrationLookupRuleTagsNeedServices(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	f.device("acme", "dev", "active")
	f.bind("acme", "dev", "lan", "192.0.2.7", noon.Add(-time.Hour), "", time.Time{})
	f.exec(`INSERT INTO device_tags (org_id, device_id, tag, created_at) VALUES ('acme', 'dev', 'approved', $1)`, noon)
	// Between them, these have to give the device every tag that there is.
	for i, s := range []struct {
		service       *enrichv1.Service
		warned, ended bool
	}{
		{service: &enrichv1.Service{Protocol: "redis"}},
		{service: &enrichv1.Service{Protocol: "http", Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{SelfSigned: true}}}},
		{service: &enrichv1.Service{Protocol: "http", Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{}}}, warned: true},
		{service: &enrichv1.Service{Protocol: "http", Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{}}}, ended: true},
	} {
		raw, err := proto.Marshal(s.service)
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, service, worker_id, first_seen, since, last_seen, cert_not_after, cert_warned_for, cert_expired)
			SELECT org_id, address_space_id, ip, 'tcp', $1, generation, device_id, $2, 'w1', $3, $3, $3, $4, CASE WHEN $5 THEN $4::timestamptz END, $6 FROM bindings WHERE device_id = 'dev'`,
			8000+i, raw, noon, noon.Add(240*time.Hour), s.warned, s.ended)
	}
	every := ruleTags(t)
	if len(every) == 0 {
		t.Fatal("there are no tags to go through")
	}

	keys := f.as("acme-admin").keys()
	const services, vulnerabilities = apiv1.LookupGroup_LOOKUP_GROUP_SERVICES, apiv1.LookupGroup_LOOKUP_GROUP_VULNERABILITIES
	groups := map[string][]apiv1.LookupGroup{"nothing more": nil, "vulnerabilities": {vulnerabilities}, "services": {services}, "both": {services, vulnerabilities}}
	secrets := map[string]string{}
	for what, spaces := range map[string][]string{"the LAN": {"lan"}, "everything": {"lan", "lab"}} {
		for group, g := range groups {
			resp, err := keys.CreateLookupKey(t.Context(), connect.NewRequest(&apiv1.CreateLookupKeyRequest{Name: "siem", AddressSpaceIds: spaces, Groups: g}))
			if err != nil {
				t.Fatal(err)
			}
			secrets[what+", "+group] = resp.Msg.GetSecret()
		}
	}
	check := func(when string) {
		t.Helper()
		for what, secret := range secrets {
			got := f.ask(secret, "/192.0.2.7", "", nil)
			if got.status != http.StatusOK || len(got.body.Results) != 1 {
				t.Fatalf("%s, a key for %s gets %d %s", when, what, got.status, got.raw)
			}
			r := got.body.Results[0]
			if !slices.Equal(r.Tags, []string{"approved"}) {
				t.Errorf("%s, a key for %s gets the user's tags as %q", when, what, r.Tags)
			}
			if strings.HasSuffix(what, "services") || strings.HasSuffix(what, "both") {
				if !slices.Equal(r.RuleTags, every) {
					t.Errorf("%s, a key for %s gets the tags %q, but Panoptes makes %q. If one is new, give the device above what it takes, and if it isn't made from services, decide who gets to see it", when, what, r.RuleTags, every)
				}
				continue
			}
			if !strings.Contains(got.raw, `"rule_tags":[]`) {
				t.Errorf("%s, a key for %s gets %s, want an empty list of rule tags", when, what, got.raw)
			}
			for _, tag := range every {
				if strings.Contains(got.raw, tag) {
					t.Errorf("%s, a key for %s learns that it's %q: %s", when, what, tag, got.raw)
				}
			}
		}
	}
	check("out of the database")
	f.indexed(x, "acme", "dev")
	check("out of the index")
}
