//go:build integration

package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
)

func (b *browser) keys() apiv1connect.LookupKeyServiceClient {
	return apiv1connect.NewLookupKeyServiceClient(b, b.f.web.URL)
}

// key makes a lookup key of an organization, and returns its secret.
func (f *fixture) key(org string, perMinute uint32, spaces ...string) (id, secret string) {
	f.t.Helper()
	resp, err := f.as(org+"-admin").keys().CreateLookupKey(f.t.Context(), connect.NewRequest(&apiv1.CreateLookupKeyRequest{
		Name: "firewall", AddressSpaceIds: spaces, PerMinute: perMinute,
	}))
	if err != nil {
		f.t.Fatal(err)
	}
	return resp.Msg.GetKey().GetKeyId(), resp.Msg.GetSecret()
}

type lookedUp struct {
	status int
	header http.Header
	body   struct {
		Schema int `json:"schema_version"`
		answer
		Lookups []answer
		Error   string
	}
	raw string
}

// who sums the results up: address space, device, and whether it's stale or contested.
func who(results []result) string {
	var out []string
	for _, r := range results {
		s := r.Space.ID + "=" + r.DeviceID
		if r.Stale {
			s += " stale"
		}
		if r.Contested {
			s += " contested"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

// ask sends a request to the lookup API: a GET, or a POST if there's a body.
func (f *fixture) ask(secret, path, body string, header http.Header) lookedUp {
	f.t.Helper()
	method := http.MethodGet
	if body != "" {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(f.t.Context(), method, f.web.URL+"/api/v1/lookup"+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := f.web.Client().Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	got := lookedUp{status: resp.StatusCode, header: resp.Header, raw: string(raw)}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &got.body); err != nil && resp.StatusCode != http.StatusMethodNotAllowed {
			f.t.Fatalf("%s: %v: %s", path, err, raw)
		}
	}
	return got
}

func (f *fixture) wantLookup(got lookedUp, status int, want, what string) {
	f.t.Helper()
	if got.status != status || who(got.body.Results) != want {
		f.t.Errorf("%s: %d %q, want %d %q\n%s", what, got.status, who(got.body.Results), status, want, got.raw)
	}
}

func TestIntegrationLookup(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	h := time.Hour
	for _, org := range []string{"other", "acme"} {
		for _, id := range []string{"now", "before", "gone", "fought"} {
			f.device(org, id, "active")
		}
	}
	f.exec(`UPDATE devices SET status = 'stale' WHERE device_id = 'before'`)
	f.exec(`UPDATE devices SET status = 'retired' WHERE device_id = 'gone'`)
	f.merged("acme", "part", "now")
	// The lease of 192.0.2.1 went to another device.
	f.bind("acme", "before", "lan", "192.0.2.1", noon.Add(-9*h), "taken", noon.Add(-5*h))
	f.bind("acme", "now", "lan", "192.0.2.1", noon.Add(-5*h), "", time.Time{})
	// Nobody has 192.0.2.2 now. The last one of these held it, and the others say nothing.
	f.bind("acme", "now", "lan", "192.0.2.2", noon.Add(-9*h), "absent", noon.Add(-8*h))
	f.bind("acme", "before", "lan", "192.0.2.2", noon.Add(-7*h), "absent", noon.Add(-6*h))
	f.bind("acme", "now", "lan", "192.0.2.2", noon.Add(-5*h), "contested", noon.Add(-4*h))
	f.bind("acme", "now", "lan", "192.0.2.2", noon.Add(-3*h), "merged", noon.Add(-2*h))
	// Others.
	f.bind("acme", "fought", "lan", "192.0.2.3", noon.Add(-h), "", time.Time{})
	f.exec(`UPDATE bindings SET contested = true WHERE device_id = 'fought'`)
	f.bind("acme", "gone", "lan", "192.0.2.4", noon.Add(-9*h), "absent", noon.Add(-8*h))
	f.bind("acme", "before", "lan", "192.0.2.5", noon.Add(-9*h), "taken", noon.Add(-8*h))
	f.bind("acme", "now", "lan", "192.0.2.5", noon.Add(-8*h), "", time.Time{})
	f.exec(`UPDATE bindings SET device_id = NULL WHERE ip = '192.0.2.5' AND closed_at IS NULL`) // a virtual gateway
	f.bind("acme", "part", "lan", "192.0.2.6", noon.Add(-h), "", time.Time{})
	f.bind("acme", "now", "lan", "2001:db8::1", noon.Add(-h), "", time.Time{})
	f.bind("acme", "before", "lab", "192.0.2.1", noon.Add(-h), "", time.Time{})
	f.bind("other", "now", "lan", "192.0.2.9", noon.Add(-h), "", time.Time{})

	_, secret := f.key("acme", 0, "lan", "lab")
	for path, want := range map[string]struct {
		status int
		who    string
	}{
		"/192.0.2.1":                    {200, "lan=now"},
		"/192.0.2.2":                    {200, "lan=before stale"},
		"/192.0.2.3":                    {200, "lan=fought contested"},
		"/192.0.2.4":                    {404, ""},
		"/192.0.2.5":                    {404, ""},
		"/192.0.2.6":                    {200, "lan=now"},
		"/192.0.2.9":                    {404, ""}, // another organization's
		"/2001:DB8:0::1":                {200, "lan=now"},
		"/::ffff:192.0.2.1":             {200, "lan=now"},
		"/192.0.2.1?aspace=lab":         {200, "lab=before"},
		"/192.0.2.1?aspace=acme%20Lab":  {200, "lab=before"},
		"/192.0.2.1?aspace=all":         {200, "lan=now, lab=before"},
		"/192.0.2.1?aspace=elsewhere":   {403, ""},
		"/192.0.2.1?aspace=other%20LAN": {403, ""},
		"/192.0.2.256":                  {400, ""},
		"/192.0.2.0%2F24":               {400, ""},
		"/fe80::1%25eth0":               {400, ""},
		"/nas":                          {400, ""},
	} {
		f.wantLookup(f.ask(secret, path, "", nil), want.status, want.who, path)
	}

	got := f.ask(secret, "", `{"ips": ["192.0.2.3", "192.0.2.4", " 192.0.2.1 ", "192.0.2.3"], "aspace": "all"}`, nil)
	var all []string
	for _, a := range got.body.Lookups {
		all = append(all, a.IP+": "+who(a.Results))
	}
	want := []string{"192.0.2.3: lan=fought contested", "192.0.2.4: ", "192.0.2.1: lan=now, lab=before", "192.0.2.3: lan=fought contested"}
	if diff := cmp.Diff(want, all); diff != "" || got.status != 200 || got.body.Schema != 1 {
		t.Errorf("many at once: %d (-want +got):\n%s", got.status, diff)
	}
	for body, status := range map[string]int{
		`{}`: 400, `{"ips": []}`: 400, `{"ips": ["x"]}`: 400, `[]`: 400, `{"ips": ["192.0.2.1"], "space": "x"}`: 400, `{"ips": ["192.0.2.1"]} x`: 400,
		`{"ips": ["192.0.2.1"], "aspace": "x"}`:                               403,
		`{"ips": ["192.0.2.1"` + strings.Repeat(`, "192.0.2.1"`, 1000) + `]}`: 400,
		`{"ips": ["` + strings.Repeat("x", maxLookupRequest) + `"]}`:          413,
		`{"ips": ["192.0.2.1"` + strings.Repeat(`, "192.0.2.1"`, 999) + `]}`:  200,
	} {
		if got := f.ask(secret, "", body, nil); got.status != status || (status != 200) != (got.body.Error != "") {
			t.Errorf("%.60s: %d %.200s, want %d", body, got.status, got.raw, status)
		}
	}
}

func TestIntegrationLookupAnswer(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	f.device("acme", "dev", "active")
	f.bind("acme", "dev", "lan", "192.0.2.1", noon.Add(-time.Hour), "", time.Time{})
	f.exec(`UPDATE devices SET version = 5 WHERE device_id = 'dev'`)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', '00:00:5e:00:53:01', 'dev', 'Example Inc')`)
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'dev', 'mdns', '<script>', $1, $1)`, noon)
	_, secret := f.key("acme", 0, "lan", "lab") // one for only some address spaces never asks the index
	const want = `{"schema_version":1,"ip":"192.0.2.1","results":[{"aspace":{"id":"lan","name":"acme LAN"},"stale":false,"contested":false,` +
		`"address_last_seen":"2026-12-22T12:00:00Z","device_id":"dev","status":"active","hostnames":["\u003cscript\u003e"],"macs":["00:00:5e:00:53:01"],` +
		`"vendors":["Example Inc"],"randomized":false,"site":{"id":"hq","name":"acme HQ"},"tags":[],"rule_tags":[],"known":false,` +
		`"first_seen":"2026-12-21T12:00:00Z","last_seen":"2026-12-22T12:00:00Z","locations":[]}]}` + "\n"
	got := f.ask(secret, "/192.0.2.1", "", nil)
	if got.raw != want {
		t.Errorf("the answer is\n%s\nwant\n%s", got.raw, want)
	}
	for name, value := range map[string]string{
		"Cache-Control": "private, no-cache", "Vary": "Authorization", "Content-Type": "application/json", "X-Content-Type-Options": "nosniff",
	} {
		if got.header.Get(name) != value {
			t.Errorf("%s is %q", name, got.header.Get(name))
		}
	}

	// The index has older news than the database, so its document isn't used. Once it has
	// caught up, it is.
	stored := func(version int64, tag string) {
		vlan := 30
		x.store(searchable("acme", "dev", 0, func(d *indexer.Device) {
			d.Version, d.Tags = version, []string{tag}
			d.Locations = []indexer.Location{{Switch: indexer.SwitchPort{ID: "core", Name: "core-1", Port: "0/7"}, VLAN: &vlan}}
		}))
	}
	stored(4, "old")
	if got := f.ask(secret, "/192.0.2.1", "", nil); got.raw != want {
		t.Errorf("with an outdated document, the answer is\n%s", got.raw)
	}
	stored(5, "from the index")
	const plugged = `"locations":[{"switch":{"id":"core","name":"core-1"},"port":"0/7","vlan":30}]`
	if got := f.ask(secret, "/192.0.2.1", "", nil); !strings.Contains(got.raw, "from the index") || !strings.Contains(got.raw, plugged) {
		t.Errorf("with a current document, the answer is\n%s", got.raw)
	}
}

// A firewall that remembers answers can't act on one that's about the device before.
func TestIntegrationLookupCaching(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "a", "active")
	f.device("acme", "b", "active")
	f.bind("acme", "a", "lan", "192.0.2.1", noon.Add(-time.Hour), "", time.Time{})
	_, secret := f.key("acme", 0, "lan", "lab")
	tag := f.ask(secret, "/192.0.2.1", "", nil).header.Get("ETag")
	ask := func() lookedUp { return f.ask(secret, "/192.0.2.1", "", http.Header{"If-None-Match": {tag}}) }
	if got := ask(); got.status != http.StatusNotModified || got.raw != "" || got.header.Get("Vary") != "Authorization" || got.header.Get("ETag") != tag {
		t.Fatalf("nothing changed, and the answer is %d %q %v", got.status, got.raw, got.header)
	}
	for _, change := range []struct{ what, sql, want string }{
		{"the device changed", `UPDATE devices SET version = version + 1 WHERE device_id = 'a'`, "lan=a"},
		{"another host uses the address too", `UPDATE bindings SET contested = true`, "lan=a contested"},
		{"it went away", `UPDATE bindings SET contested = false, closed_at = last_observed, close_reason = 'absent', relevant_until = last_observed`, "lan=a stale"},
		{"another device has it", `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
			VALUES ('acme', 'next', 'lan', '192.0.2.1', 'b', 2, now(), now(), '1 minute')`, "lan=b"},
	} {
		f.exec(change.sql)
		got := ask()
		f.wantLookup(got, 200, change.want, change.what)
		tag = got.header.Get("ETag")
		if got := ask(); got.status != http.StatusNotModified {
			t.Errorf("%s: asking again gets %d", change.what, got.status)
		}
	}
	f.exec(`DELETE FROM bindings`)
	if got := ask(); got.status != 404 || got.header.Get("ETag") != "" {
		t.Errorf("nobody has it: %d, %v", got.status, got.header)
	}
}

func TestIntegrationLookupKeys(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.device("other", "theirs", "active")
	for _, space := range []string{"lan", "lab"} {
		f.bind("acme", "dev", space, "192.0.2.1", noon.Add(-time.Hour), "", time.Time{})
		f.bind("other", "theirs", space, "192.0.2.1", noon.Add(-time.Hour), "", time.Time{})
	}
	id, lanOnly := f.key("acme", 0, "lan")
	_, theirs := f.key("other", 0, "lab", "lan")
	f.wantLookup(f.ask(lanOnly, "/192.0.2.1", "", nil), 200, "lan=dev", "one's own")
	f.wantLookup(f.ask(lanOnly, "/192.0.2.1?aspace=all", "", nil), 200, "lan=dev", "all that the key may look in")
	f.wantLookup(f.ask(lanOnly, "/192.0.2.1?aspace=lab", "", nil), 403, "", "another address space")
	f.wantLookup(f.ask(theirs, "/192.0.2.1", "", nil), 200, "lab=theirs", "the other organization's default")
	f.wantLookup(f.ask(theirs, "/192.0.2.1?aspace=all", "", nil), 200, "lab=theirs, lan=theirs", "all of the other organization's")
	if a, b := f.ask(lanOnly, "/192.0.2.1?aspace=lab", "", nil), f.ask(lanOnly, "/192.0.2.1?aspace=nil", "", nil); strings.ReplaceAll(a.raw, "lab", "nil") != b.raw {
		t.Errorf("the errors tell which address spaces exist: %s, %s", a.raw, b.raw)
	}

	for what, secret := range map[string]string{
		"no key": "", "a made-up one": newSecret(keyPrefix), "a cut-off one": lanOnly[:len(lanOnly)-1], "a session token": strings.Repeat("A", 43),
	} {
		got := f.ask(secret, "/192.0.2.1", "", nil)
		if got.status != 401 || got.header.Get("WWW-Authenticate") == "" || got.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d, %v", what, got.status, got.header)
		}
	}
	if got := f.ask("", "/192.0.2.1?key="+lanOnly, "", nil); got.status != 401 {
		t.Errorf("a key in the address works: %d", got.status)
	}
	// Signing in is no key, and a key is no session.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.web.URL+"/api/v1/lookup/192.0.2.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := f.as("acme-admin").Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Errorf("a session looks addresses up: %d", resp.StatusCode)
	}
	if status, _ := f.browser().post("/panoptes.api.v1.UserService/ListUsers", "{}", http.Header{"Authorization": {"Bearer " + lanOnly}}); status != 401 {
		t.Errorf("a key lists users: %d", status)
	}

	admin := f.as("acme-admin")
	list := func() []*apiv1.LookupKey {
		t.Helper()
		resp, err := admin.keys().ListLookupKeys(t.Context(), connect.NewRequest(&apiv1.ListLookupKeysRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg.GetKeys()
	}
	keys := list()
	if len(keys) != 1 || keys[0].GetKeyId() != id || keys[0].GetName() != "firewall" || keys[0].GetPerMinute() != defaultPerMinute ||
		len(keys[0].GetAddressSpaces()) != 1 || keys[0].GetAddressSpaces()[0].GetName() != "acme LAN" || !keys[0].GetLastUsedAt().AsTime().Equal(noon) || keys[0].GetRevokedAt() != nil {
		t.Errorf("the keys are %v", keys)
	}
	if strings.Contains(fmt.Sprint(keys), lanOnly) {
		t.Error("the list has the secret")
	}
	_, err = f.as("other-admin").keys().RevokeLookupKey(t.Context(), connect.NewRequest(&apiv1.RevokeLookupKeyRequest{KeyId: id}))
	wantCode(t, err, connect.CodeNotFound, "revoking another organization's key")
	if _, err := admin.keys().RevokeLookupKey(t.Context(), connect.NewRequest(&apiv1.RevokeLookupKeyRequest{KeyId: id})); err != nil {
		t.Fatal(err)
	}
	if got := f.ask(lanOnly, "/192.0.2.1", "", nil); got.status != 401 {
		t.Errorf("a revoked key gets %d", got.status)
	}
	if keys := list(); keys[0].GetRevokedAt() == nil {
		t.Error("the list doesn't say that it's revoked")
	}
}

func TestIntegrationCreateLookupKey(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('other', 'secret', 'Secret')`)
	keys := f.as("acme-admin").keys()
	for what, tt := range map[string]struct {
		req  *apiv1.CreateLookupKeyRequest
		code connect.Code
	}{
		"no name":                    {&apiv1.CreateLookupKeyRequest{AddressSpaceIds: []string{"lan"}}, connect.CodeInvalidArgument},
		"no address space":           {&apiv1.CreateLookupKeyRequest{Name: "x"}, connect.CodeInvalidArgument},
		"one twice":                  {&apiv1.CreateLookupKeyRequest{Name: "x", AddressSpaceIds: []string{"lan", "lab", "lan"}}, connect.CodeInvalidArgument},
		"one that doesn't exist":     {&apiv1.CreateLookupKeyRequest{Name: "x", AddressSpaceIds: []string{"lan", "nope"}}, connect.CodeNotFound},
		"another organization's":     {&apiv1.CreateLookupKeyRequest{Name: "x", AddressSpaceIds: []string{"secret"}}, connect.CodeNotFound},
		"more than anybody looks up": {&apiv1.CreateLookupKeyRequest{Name: "x", AddressSpaceIds: []string{"lan"}, PerMinute: maxPerMinute + 1}, connect.CodeInvalidArgument},
	} {
		_, err := keys.CreateLookupKey(t.Context(), connect.NewRequest(tt.req))
		wantCode(t, err, tt.code, what)
	}
	resp, err := keys.CreateLookupKey(t.Context(), connect.NewRequest(&apiv1.CreateLookupKeyRequest{Name: " x ", AddressSpaceIds: []string{"lab", "lan"}}))
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, s := range resp.Msg.GetKey().GetAddressSpaces() {
		order = append(order, s.GetName())
	}
	if diff := cmp.Diff([]string{"acme Lab", "acme LAN"}, order); diff != "" || resp.Msg.GetKey().GetName() != "x" {
		t.Errorf("the key is %v", resp.Msg.GetKey())
	}
	var left, stored int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*), count(*) FILTER (WHERE secret_hash = sha256(convert_to($1, 'UTF8'))) FROM lookup_keys`, resp.Msg.GetSecret()).
		Scan(&left, &stored); err != nil || left != 1 || stored != 1 {
		t.Errorf("%d keys are stored, %d of them as a hash, %v", left, stored, err)
	}
}

func TestIntegrationLookupLimits(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	_, secret := f.key("acme", 10, "lan")
	_, another := f.key("acme", 10, "lan")
	f.wantLookup(f.ask(secret, "", `{"ips": ["192.0.2.1","192.0.2.2","192.0.2.3","192.0.2.4","192.0.2.5","192.0.2.6","192.0.2.7","192.0.2.8"]}`, nil), 200, "", "eight")
	f.wantLookup(f.ask(secret, "/192.0.2.1", "", nil), 404, "", "a ninth")
	got := f.ask(secret, "", `{"ips": ["192.0.2.1","192.0.2.2"]}`, nil)
	if got.status != 429 || got.header.Get("Retry-After") != "6" || got.header.Get("Cache-Control") != "no-store" {
		t.Errorf("an eleventh: %d, %v", got.status, got.header)
	}
	f.wantLookup(f.ask(secret, "/192.0.2.1", "", nil), 404, "", "a tenth")
	f.wantLookup(f.ask(another, "/192.0.2.1", "", nil), 404, "", "another key")
	f.clock.advance(6 * time.Second)
	f.wantLookup(f.ask(secret, "/192.0.2.1", "", nil), 404, "", "one more, after six seconds")
	f.wantLookup(f.ask(secret, "/192.0.2.1", "", nil), 429, "", "but only one")
	if got := f.ask(another, "", `{"ips": ["`+strings.Repeat(`192.0.2.1","`, 10)+`192.0.2.1"]}`, nil); got.status != 400 {
		t.Errorf("more than there ever can be: %d", got.status)
	}
}

func TestIntegrationLookupLog(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.bind("acme", "dev", "lab", "192.0.2.1", noon.Add(-time.Hour), "", time.Time{})
	id, secret := f.key("acme", 0, "lan", "lab")
	f.ask(secret, "", `{"ips": ["::ffff:192.0.2.1","2001:db8::1"], "aspace": "all"}`, nil)
	f.ask(secret, "/nonsense", "", nil)
	var rows, found int
	var key, client, spaces, ips string
	if err := f.pool.QueryRow(t.Context(), `
		SELECT count(*) OVER (), key_id, client, address_space_ids::text, ips::text, found FROM lookup_log WHERE org_id = 'acme' AND looked_up_at = $1`, noon).
		Scan(&rows, &key, &client, &spaces, &ips, &found); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || key != id || client != "127.0.0.1" || spaces != "{lan,lab}" || ips != "{192.0.2.1,2001:db8::1}" || found != 1 {
		t.Errorf("%d rows: %s from %s in %s for %s found %d", rows, key, client, spaces, ips, found)
	}
	if _, err := f.pool.Exec(t.Context(), `DELETE FROM lookup_log`); err == nil {
		t.Error("the log can be erased")
	}
}

// Lookups go on without the index, because the database knows everything they need.
func TestIntegrationLookupWithoutAnIndex(t *testing.T) {
	t.Parallel()
	down, err := opensearch.New(opensearch.Config{URLs: []string{"http://127.0.0.1:9"}})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, func(cfg *Config) { cfg.Search = down })
	f.networks()
	f.device("acme", "dev", "active")
	f.bind("acme", "dev", "lan", "192.0.2.1", noon.Add(-time.Hour), "", time.Time{})
	_, secret := f.key("acme", 0, "lan")
	f.wantLookup(f.ask(secret, "/192.0.2.1", "", nil), 200, "lan=dev", "with the index down")
}
