//go:build integration

package api

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
)

func (b *browser) programs() apiv1connect.ProgramServiceClient {
	return apiv1connect.NewProgramServiceClient(b, b.f.web.URL)
}

const tryCall = "/panoptes.api.v1.ProgramService/TryCall"

// allAndBare are a device with everything that a program can get, and one with nothing.
func allAndBare() (all, bare indexer.Device) {
	vlan := 30
	cve := indexer.Vulnerability{ID: "CVE-2024-0001", KEV: true, Severity: "critical", Confidence: "likely"}
	return searchable("acme", "all", 0, func(d *indexer.Device) {
		d.Names = []indexer.Name{{Name: "printer", Source: "dhcp"}, {Name: "<b>printer</b>", Source: "mdns"}}
		d.Site = &indexer.Ref{ID: "hq", Name: "acme HQ"}
		d.Tags, d.Note = []string{"spare"}, "in the cellar"
		d.DeviceVulns = []indexer.Vulnerability{cve}
		d.Locations = []indexer.Location{{Switch: indexer.SwitchPort{ID: "core", Name: "core-1", Port: "0/7"}, VLAN: &vlan}}
		d.Services = []indexer.Service{{
			Port: 443, Transport: "tcp", Protocol: "https", Source: "active", IP: "192.0.2.7", Product: "Web", Version: "1.4", Data: "HTTP/1.1 200 OK", FirstSeen: noon, LastSeen: noon,
			Vulns: []indexer.Vulnerability{cve}, Unchecked: ptr(false),
		}, {Port: 5353, Transport: "udp", Source: "passive", LastSeen: noon}}
	}), searchable("acme", "bare", time.Hour, nil)
}

// What the file says is what's sent, also when something is wrong. Programs are made from it.
func TestIntegrationAnswersAreLikeTheFileSays(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	all, bare := allAndBare()
	x.store(all, bare)
	f.device("acme", "dev", "active")
	f.device("acme", "before", "active")
	f.exec(`UPDATE devices SET notes = 'spare' WHERE device_id = 'dev'`)
	f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id, vendor) VALUES ('acme', '00:00:5e:00:53:01', '', 'dev', 'Example Inc')`)
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'dev', 'mdns', '<script>', $1, $1)`, noon)
	f.bind("acme", "before", "lan", "192.0.2.1", noon.Add(-9*time.Hour), "taken", noon.Add(-5*time.Hour))
	f.bind("acme", "dev", "lan", "192.0.2.1", noon.Add(-5*time.Hour), "", time.Time{})
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, data, cpes, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', '192.0.2.1', 'tcp', 443, 1, 'dev', 'https', 'Web', '', '{cpe:2.3:a:example:web:1.4:*:*:*:*:*:*:*}', '', 'w1', $1, $1, $1)`, noon)

	file := openAPI(t)
	_, plain := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	_, more := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{Vulnerabilities: true, Notes: true})
	script := func(id, secret, path string, form url.Values, status int, code string) {
		t.Helper()
		got := f.script(secret, path, form)
		if got.status != status || got.body.Error.Code != code {
			t.Errorf("%s %s: %d %.300s, want %d %s", path, form.Encode(), got.status, got.raw, status, code)
		}
		file.fits(id, got.status, got.header.Get("Content-Type"), []byte(got.raw))
	}
	for _, secret := range []string{plain, more} {
		script("search", secret, "search", asking(""), http.StatusOK, "")
		script("search", secret, "search", asking("port:22 port:22", "limit", "1"), http.StatusOK, "")
		script("search", secret, "search", asking("", "limit", "1"), http.StatusOK, "")
		script("count", secret, "count", asking("port:443"), http.StatusOK, "")
		script("device", secret, "devices/dev", nil, http.StatusOK, "")
		script("export", secret, "search/export", asking("", "end", "1"), http.StatusOK, "")
		script("export", secret, "search/export", asking("", "per", "service"), http.StatusOK, "")
	}
	for id, path := range map[string]string{"search": "search", "count": "count", "export": "search/export"} {
		script(id, plain, path, asking("port:"), http.StatusBadRequest, "bad_query")
		script(id, plain, path, asking("has_vuln:true"), http.StatusForbidden, "filter_not_allowed")
	}
	script("search", plain, "search", asking("", "limit", "0"), http.StatusBadRequest, "bad_limit")
	script("search", plain, "search", asking("", "cursor", "x"), http.StatusBadRequest, "bad_cursor")
	script("export", plain, "search/export", asking("", "per", "port"), http.StatusBadRequest, "bad_per")
	script("export", plain, "search/export", asking("", "end", "yes"), http.StatusBadRequest, "bad_end")
	script("export", plain, "search/export", asking("", "cut", "yes"), http.StatusBadRequest, "bad_cut")
	script("device", plain, "devices/nobody", nil, http.StatusNotFound, "no_device")
	for id, path := range map[string]string{"search": "search", "count": "count", "device": "devices/dev", "export": "search/export"} {
		script(id, "", path, nil, http.StatusUnauthorized, "no_key")
	}
	f.clock.advance(time.Hour)
	for range scriptsPerMinute {
		f.script(plain, "devices/nobody", nil)
	}
	for id, path := range map[string]string{"search": "search", "count": "count", "device": "devices/dev", "export": "search/export"} {
		script(id, plain, path, nil, http.StatusTooManyRequests, "too_many_requests")
	}

	_, narrow := f.key("acme", 0, "lan")
	resp, err := f.as("acme-admin").keys().CreateLookupKey(t.Context(), connect.NewRequest(&apiv1.CreateLookupKeyRequest{
		Name: "siem", AddressSpaceIds: []string{"lan", "lab"}, PerMinute: 1000,
		Groups: []apiv1.LookupGroup{apiv1.LookupGroup_LOOKUP_GROUP_SERVICES, apiv1.LookupGroup_LOOKUP_GROUP_VULNERABILITIES},
	}))
	if err != nil {
		t.Fatal(err)
	}
	wide := resp.Msg.GetSecret()
	look := func(secret, path, body string, status int) {
		t.Helper()
		got := f.ask(secret, path, body, nil)
		if got.status != status {
			t.Errorf("%s %.100s: %d %.300s, want %d", path, body, got.status, got.raw, status)
		}
		id := "lookup"
		if body != "" {
			id = "lookupMany"
		}
		file.fits(id, got.status, got.header.Get("Content-Type"), []byte(got.raw))
	}
	earlier := "at=" + url.QueryEscape(noon.Add(-6*time.Hour).Format(time.RFC3339))
	for _, secret := range []string{narrow, wide} {
		look(secret, "/192.0.2.1", "", http.StatusOK)
		look(secret, "/192.0.2.1?"+earlier, "", http.StatusOK)
		look(secret, "/192.0.2.9", "", http.StatusNotFound)
		look(secret, "/nas", "", http.StatusBadRequest)
		look(secret, "", `{"ips": ["192.0.2.1", "192.0.2.9"], "aspace": "all"}`, http.StatusOK)
		look(secret, "", `{"ips": []}`, http.StatusBadRequest)
		look(secret, "/192.0.2.1?aspace=elsewhere", "", http.StatusForbidden)
		look(secret, "", `{"ips": ["192.0.2.1"], "aspace": "elsewhere"}`, http.StatusForbidden)
	}
	look("", "/192.0.2.1", "", http.StatusUnauthorized)
	look("", "", `{"ips": ["192.0.2.1"]}`, http.StatusUnauthorized)
	look(wide, "", `{"ips": ["`+strings.Repeat("x", maxLookupRequest)+`"]}`, http.StatusRequestEntityTooLarge)
	thousand := `{"ips": ["192.0.2.1"` + strings.Repeat(`, "192.0.2.1"`, 999) + `]}`
	f.clock.advance(time.Hour)
	f.ask(wide, "", thousand, nil)
	look(wide, "", thousand, http.StatusTooManyRequests)
	look(wide, "/192.0.2.1", "", http.StatusTooManyRequests)

	// Without a search, and while others are searching.
	quiet := newFixture(t)
	quiet.organizations()
	_, secret := quiet.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	for id, path := range map[string]string{"search": "search", "count": "count", "export": "search/export"} {
		got := quiet.script(secret, path, nil)
		if got.status != http.StatusServiceUnavailable {
			t.Errorf("%s without a search: %d %s", id, got.status, got.raw)
		}
		file.fits(id, got.status, got.header.Get("Content-Type"), []byte(got.raw))
	}
}

// The file is for everybody, and so it's the same everywhere.
func TestIntegrationTheFileAboutTheCalls(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	golden, err := os.ReadFile(openAPIGolden)
	if err != nil {
		t.Fatal(err)
	}
	for who, b := range map[string]*browser{"nobody": f.browser(), "an administrator": f.as("acme-admin")} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.web.URL+"/api/v1/openapi.json", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := b.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("X-Content-Type-Options") != "nosniff" || string(raw) != string(golden) {
			t.Errorf("%s gets %d, %v, %d bytes of %d, %v", who, resp.StatusCode, resp.Header, len(raw), len(golden), err)
		}
	}
}

// Whoever tries a call sees what a program would, with a key that has the same ticks.
func TestIntegrationTryCall(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	all, bare := allAndBare()
	x.store(all, bare)
	f.device("acme", "dev", "active")
	f.exec(`UPDATE devices SET notes = 'spare' WHERE device_id = 'dev'`)
	f.bind("acme", "dev", "lan", "192.0.2.1", noon.Add(-time.Hour), "", time.Time{})
	f.bind("acme", "dev", "lab", "192.0.2.1", noon.Add(-time.Hour), "", time.Time{})
	admin := f.as("acme-admin")
	keys := map[bool]string{}
	for _, ticks := range []bool{false, true} {
		_, keys[ticks] = f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{Vulnerabilities: ticks, Notes: ticks})
	}
	lookups := map[bool]string{}
	for _, ticks := range []bool{false, true} {
		r := &apiv1.CreateLookupKeyRequest{Name: "siem", AddressSpaceIds: []string{"lab", "lan"}} // by name, as for a trial
		if ticks {
			r.Groups = []apiv1.LookupGroup{apiv1.LookupGroup_LOOKUP_GROUP_SERVICES, apiv1.LookupGroup_LOOKUP_GROUP_VULNERABILITIES}
		}
		lookups[ticks] = call(t, admin.keys().CreateLookupKey, r).GetSecret()
	}
	var before int
	count := func() (n int) {
		t.Helper()
		if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM lookup_keys`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before = count()

	const many = `{"ips": ["192.0.2.1", "192.0.2.9"], "aspace": "all"}`
	for _, one := range []struct {
		call   string
		params map[string]string
		body   string
		status int
	}{
		{"search", map[string]string{"q": "", "limit": "5"}, "", 200},
		{"search", map[string]string{"q": "has_vuln:true"}, "", 0}, // 403 without the ticks
		{"search", map[string]string{"limit": "x"}, "", 400},
		{"count", map[string]string{"q": "printer & more=1&limit=2"}, "", 0},
		{"count", nil, "", 200},
		{"device", map[string]string{"id": "dev"}, "", 200},
		{"device", map[string]string{"id": "../count?q="}, "", 404},
		{"export", map[string]string{"end": "1"}, "", 200},
		{"export", map[string]string{"per": "service"}, "", 200},
		{"lookup", map[string]string{"ip": "192.0.2.1"}, "", 200},
		{"lookup", map[string]string{"ip": "192.0.2.1", "aspace": "all"}, "", 200},
		{"lookup", map[string]string{"ip": "192.0.2.9"}, "", 404},
		{"lookup", map[string]string{"ip": "192.0.2.1/24"}, "", 400},
		{"lookupMany", nil, many, 200},
		{"lookupMany", nil, `{"ips": 1}`, 400},
	} {
		for _, ticks := range []bool{false, true} {
			f.clock.advance(time.Minute) // for the limit
			got := call(t, admin.programs().TryCall, &apiv1.TryCallRequest{Call: one.call, Parameters: one.params, Body: one.body, Vulnerabilities: ticks, Notes: ticks, Services: ticks})
			form := url.Values{}
			for k, v := range one.params {
				form.Set(k, v)
			}
			var status int
			var raw, kind string
			switch one.call {
			case "lookup":
				form.Del("ip")
				r := f.ask(lookups[ticks], "/"+url.PathEscape(one.params["ip"])+"?"+form.Encode(), "", nil)
				status, raw, kind = r.status, r.raw, r.header.Get("Content-Type")
			case "lookupMany":
				r := f.ask(lookups[ticks], "", one.body, nil)
				status, raw, kind = r.status, r.raw, r.header.Get("Content-Type")
			default:
				path := map[string]string{"search": "search", "count": "count", "device": "devices/" + url.PathEscape(one.params["id"]), "export": "search/export"}[one.call]
				form.Del("id")
				r := f.script(keys[ticks], path, form)
				status, raw, kind = r.status, r.raw, r.header.Get("Content-Type")
			}
			if int(got.GetStatus()) != status || got.GetBody() != raw || got.GetContentType() != kind || got.GetCut() || one.status != 0 && status != one.status {
				t.Errorf("%s %v, with ticks %v:\n%d %s %s\nand a program gets\n%d %s %s", one.call, one.params, ticks, got.GetStatus(), got.GetContentType(), got.GetBody(), status, kind, raw)
			}
			if ticks && one.call == "device" && status == 200 && !strings.Contains(raw, "spare") {
				t.Errorf("there's nothing to hide: %s", raw)
			}
		}
	}
	// The header that a program would go by is there, too.
	f.clock.advance(time.Minute)
	if got := call(t, admin.programs().TryCall, &apiv1.TryCallRequest{Call: "export"}).GetHeaders(); got["Panoptes-Devices"] != "2" || got["Panoptes-Found"] != "2" {
		t.Errorf("a file comes with %v", got)
	}

	for what, r := range map[string]*apiv1.TryCallRequest{
		"a call that there isn't":       {Call: "DELETE /api/v1/devices/dev"},
		"one for our own senders":       {Call: networkPostPattern},
		"a parameter that it hasn't":    {Call: "count", Parameters: map[string]string{"limit": "1"}},
		"a header":                      {Call: "lookup", Parameters: map[string]string{"ip": "192.0.2.1", "If-None-Match": "x"}},
		"a path without its part":       {Call: "device"},
		"a body for one that has none":  {Call: "count", Body: "{}"},
		"a look-up with something else": {Call: "lookup", Parameters: map[string]string{"ip": "192.0.2.1", "vulnerabilities": "1"}},
	} {
		want := connect.CodeInvalidArgument
		if !slices.Contains([]string{"device", "count", "lookup"}, r.GetCall()) {
			want = connect.CodeNotFound
		}
		refused(t, what, admin.programs().TryCall, r, want, "")
	}
	if n := count(); n != before {
		t.Errorf("there are %d keys, and there were %d", n, before)
	}

	// It's all written down, with who it was.
	var asked, looked, others int
	if err := f.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM script_log WHERE org_id = 'acme' AND key_id = 'user:acme-admin' AND client = '127.0.0.1'),
		(SELECT count(*) FROM lookup_log WHERE org_id = 'acme' AND key_id = 'user:acme-admin' AND client = '127.0.0.1'),
		(SELECT count(*) FROM script_log WHERE key_id NOT LIKE 'user:%')`).Scan(&asked, &looked, &others); err != nil {
		t.Fatal(err)
	}
	if asked != others+1 || asked < 10 || looked != 8 {
		t.Errorf("the logs have %d searches of theirs and %d of keys, and %d look-ups", asked, others, looked)
	}
}

// As often as a key, and then no more. A key goes on meanwhile.
func TestIntegrationTryCallHasItsLimits(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	_, secret := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	admin := f.as("acme-admin")
	try := func(r *apiv1.TryCallRequest) *apiv1.TryCallResponse {
		t.Helper()
		return call(t, admin.programs().TryCall, r)
	}
	device := &apiv1.TryCallRequest{Call: "device", Parameters: map[string]string{"id": "dev"}}
	for n := range scriptsPerMinute {
		if got := try(device); got.GetStatus() != http.StatusOK {
			t.Fatalf("try %d: %d %s", n+1, got.GetStatus(), got.GetBody())
		}
	}
	if got := try(device); got.GetStatus() != http.StatusTooManyRequests || got.GetHeaders()["Retry-After"] == "" || !strings.Contains(got.GetBody(), "too_many_requests") {
		t.Errorf("one more: %d %v %s", got.GetStatus(), got.GetHeaders(), got.GetBody())
	}
	if got := f.script(secret, "devices/dev", nil); got.status != http.StatusOK {
		t.Errorf("a key meanwhile: %d %s", got.status, got.raw)
	}
	thousand := &apiv1.TryCallRequest{Call: "lookupMany", Body: `{"ips": ["192.0.2.1"` + strings.Repeat(`, "192.0.2.1"`, 999) + `]}`}
	for n := range defaultPerMinute / 1000 {
		if got := try(thousand); got.GetStatus() != http.StatusOK {
			t.Fatalf("a thousand addresses, %d: %d %.300s", n+1, got.GetStatus(), got.GetBody())
		}
	}
	if got := try(thousand); got.GetStatus() != http.StatusTooManyRequests {
		t.Errorf("a thousand more: %d %.300s", got.GetStatus(), got.GetBody())
	}
}

// Somebody who's signed in can be led to another site, which then has their browser ask here.
func TestIntegrationNobodyElseCanTryCalls(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.viewer()
	f.device("acme", "dev", "active")
	admin := f.as("acme-admin")
	const body = `{"call": "device", "parameters": {"id": "dev"}}`
	written := func() (n int) {
		t.Helper()
		if err := f.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM script_log) + (SELECT count(*) FROM lookup_log)`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for what, header := range map[string]http.Header{
		"another site":              {"Sec-Fetch-Site": {"cross-site"}, "Origin": {"https://evil.example"}},
		"another subdomain":         {"Sec-Fetch-Site": {"same-site"}, "Origin": {"https://other.example.com"}},
		"an old browser":            {"Origin": {"https://evil.example"}},
		"a form":                    {"Content-Type": {"text/plain"}},
		"a form with a file":        {"Content-Type": {"multipart/form-data; boundary=x"}},
		"one that asks nothing":     {"Connect-Protocol-Version": nil},
		"a form of another site":    {"Content-Type": {"application/x-www-form-urlencoded"}, "Sec-Fetch-Site": {"cross-site"}},
		"a page without an address": {"Origin": {"null"}, "Sec-Fetch-Site": {"cross-site"}},
	} {
		if status, _ := admin.post(tryCall, body, header); status < 400 || status > 499 {
			t.Errorf("%s gets %d", what, status)
		}
	}
	for who, b := range map[string]*browser{"nobody": f.browser(), "a member": f.as("acme-member"), "a viewer": f.as("acme-viewer")} {
		if status, _ := b.post(tryCall, body, nil); status != http.StatusUnauthorized && status != http.StatusForbidden {
			t.Errorf("%s gets %d", who, status)
		}
	}
	// A link, a picture or a script can only have the browser get something, and send its cookies along. That's worth nothing, here
	// or at the addresses themselves, whatever else the request says.
	for _, header := range []http.Header{
		nil,
		{"Authorization": {"Bearer user:acme-admin"}},
		{"Authorization": {"user:acme-admin"}, "X-Panoptes-User": {"acme-admin"}, "Connect-Protocol-Version": {"1"}},
	} {
		for _, path := range []string{
			tryCall + "?connect=v1&encoding=json&message=" + url.QueryEscape(body),
			"/api/v1/search", "/api/v1/count", "/api/v1/devices/dev", "/api/v1/search/export", "/api/v1/lookup/192.0.2.1",
		} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.web.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range header {
				req.Header[k] = v
			}
			resp, err := admin.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if want := map[bool]int{true: http.StatusMethodNotAllowed, false: http.StatusUnauthorized}[strings.HasPrefix(path, tryCall)]; resp.StatusCode != want {
				t.Errorf("%s with the cookie of an administrator and %v: %d, want %d", path, header, resp.StatusCode, want)
			}
		}
	}
	if n := written(); n != 0 {
		t.Errorf("%d of them got as far as the log", n)
	}
	if status, _ := admin.post(tryCall, body, http.Header{"Sec-Fetch-Site": {"same-origin"}, "Origin": {f.web.URL}}); status != http.StatusOK || written() != 1 {
		t.Errorf("the page itself gets %d", status)
	}
}

// Whoever is signed out, turned off or no administrator any more by the time that the answer is there doesn't get it.
func TestIntegrationShutOutWhileTrying(t *testing.T) {
	t.Parallel()
	for what, one := range map[string]struct {
		sql  string
		code connect.Code
	}{
		"signed out":       {`DELETE FROM sessions WHERE user_id = 'acme-admin'`, connect.CodeUnauthenticated},
		"turned off":       {`UPDATE users SET disabled_at = now() WHERE user_id = 'acme-admin'`, connect.CodeUnauthenticated},
		"no administrator": {`UPDATE users SET role = 'member' WHERE user_id = 'acme-admin'`, connect.CodePermissionDenied},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			var f *fixture
			var asked atomic.Bool
			fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if _, err := f.pool.Exec(r.Context(), one.sql); err != nil {
					t.Error(err)
				}
				asked.Store(true)
				_, _ = io.WriteString(w, `{"docs": [], "pit_id": "x", "timed_out": false, "hits": {"total": {"value": 0}, "hits": []}}`)
			}))
			t.Cleanup(fake.Close)
			client, err := opensearch.New(opensearch.Config{URLs: []string{fake.URL}})
			if err != nil {
				t.Fatal(err)
			}
			for name, params := range map[string]map[string]string{"search": nil, "count": nil, "export": nil, "lookup": {"ip": "192.0.2.1", "aspace": "all"}} {
				asked.Store(false)
				f = newFixture(t, func(c *Config) { c.Search, c.Index = client, "x" })
				f.networks()
				f.device("acme", "dev", "active")
				f.bind("acme", "dev", "lan", "192.0.2.1", noon.Add(-time.Hour), "", time.Time{})
				_, err := f.as("acme-admin").programs().TryCall(t.Context(), connect.NewRequest(&apiv1.TryCallRequest{Call: name, Parameters: params}))
				if !asked.Load() {
					t.Errorf("%s never asked the index, so nothing has happened meanwhile", name)
				}
				wantCode(t, err, one.code, name+" for somebody who's "+what+" meanwhile")
				var n int
				if err := f.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM script_log) + (SELECT count(*) FROM lookup_log)`).Scan(&n); err != nil || n != 0 {
					t.Errorf("%s: the logs have %d rows, %v", name, n, err)
				}
			}
		})
	}
}

// A page can't show a file of 50,000 devices. It gets the beginning, and whoever is next needn't wait for the rest.
func TestIntegrationTryCallCutsAFile(t *testing.T) {
	t.Parallel()
	pages := 0
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "point_in_time") {
			_, _ = io.WriteString(w, `{"pit_id": "x"}`)
			return
		}
		pages++
		hits := []string{}
		for n := range exportPage {
			hits = append(hits, fmt.Sprintf(`{"_source": {"org_id": "acme", "device_id": "%d-%d-%s"}, "sort": [1, "x"]}`, pages, n, strings.Repeat("é", 200)))
		}
		_, _ = fmt.Fprintf(w, `{"timed_out": false, "hits": {"total": {"value": %d}, "hits": [%s]}}`, 20*exportPage, strings.Join(hits, ","))
	}))
	t.Cleanup(fake.Close)
	client, err := opensearch.New(opensearch.Config{URLs: []string{fake.URL}})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, func(c *Config) { c.Search, c.Index = client, "x" })
	f.organizations()
	for n := range 3 { // each gives back its place
		got := call(t, f.as("acme-admin").programs().TryCall, &apiv1.TryCallRequest{Call: "export", Parameters: map[string]string{"end": "1"}})
		if body := got.GetBody(); !got.GetCut() || got.GetStatus() != http.StatusOK || len(body) > trialFile || len(body) < trialFile/2 || !strings.HasSuffix(body, "\n") || strings.Contains(body, "\nend,") || strings.Contains(body, "\uFFFD") {
			t.Fatalf("try %d: %d, cut %v, %d bytes that end in %q", n+1, got.GetStatus(), got.GetCut(), len(body), body[max(0, len(body)-20):])
		}
	}
	if pages > 9 {
		t.Errorf("the index was asked for %d pages", pages)
	}
	if n := len(f.srv.scriptSearches); n != 0 {
		t.Errorf("%d places aren't given back", n)
	}
}

// It's a way to a file like the one on the search page. So an administrator can't get more of them here, and the others see each of them.
func TestIntegrationATriedExportIsLogged(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x), func(c *Config) { c.ExportLimit = 2 })
	f.organizations()
	x.store(searchable("acme", "a", 0, nil), searchable("acme", "b", 0, nil))
	admin := f.as("acme-admin")
	export := &apiv1.TryCallRequest{Call: "export", Parameters: map[string]string{"per": "service"}}
	rows := func(want int) {
		t.Helper()
		var n, like int
		if err := f.pool.QueryRow(t.Context(), `SELECT count(*), count(*) FILTER (WHERE details->>'per' = 'service' AND details->>'format' = 'csv' AND details->>'devices' = '2') FROM audit_log WHERE action = 'export.made'`).Scan(&n, &like); err != nil || n != want || like != want {
			t.Errorf("the log of changes has %d exports, %d of them like that, %v; want %d", n, like, err, want)
		}
	}
	_, secret := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	if got := f.script(secret, "search/export", nil); got.status != http.StatusOK {
		t.Fatalf("a script's export: %d %s", got.status, got.raw)
	}
	rows(0) // a key's exports are only in its own log
	for n := range 30 {
		if got := call(t, admin.programs().TryCall, export); got.GetStatus() != http.StatusOK {
			t.Fatalf("try %d: %d %s", n+1, got.GetStatus(), got.GetBody())
		}
	}
	rows(30)
	refused(t, "one more", admin.programs().TryCall, export, connect.CodeResourceExhausted, "too many exports")
	if got := f.script(secret, "search/export", nil); got.status != http.StatusOK {
		t.Errorf("a script meanwhile: %d %s", got.status, got.raw)
	}
	// What isn't a file leaves no row.
	f.clock.advance(time.Hour)
	x.store(searchable("acme", "c", 0, nil))
	if got := call(t, admin.programs().TryCall, export); got.GetStatus() != http.StatusBadRequest || !strings.Contains(got.GetBody(), "too_many") {
		t.Errorf("more than fit: %d %s", got.GetStatus(), got.GetBody())
	}
	rows(30)
}
