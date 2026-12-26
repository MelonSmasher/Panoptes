//go:build integration

package api

import (
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
)

func (b *browser) scripts() apiv1connect.ScriptKeyServiceClient {
	return apiv1connect.NewScriptKeyServiceClient(b, b.f.web.URL)
}

// scriptKey makes a key for scripts of an organization, and returns its secret.
func (f *fixture) scriptKey(org string, r *apiv1.CreateScriptKeyRequest) (id, secret string) {
	f.t.Helper()
	r.Name = "report"
	resp, err := f.as(org+"-admin").scripts().CreateScriptKey(f.t.Context(), connect.NewRequest(r))
	if err != nil {
		f.t.Fatal(err)
	}
	return resp.Msg.GetKey().GetKeyId(), resp.Msg.GetSecret()
}

type scriptReply struct {
	status int
	header http.Header
	raw    string
	body   struct {
		Query, Cursor string
		Found         int
		More          bool
		Devices       []scriptedHost
		Device        scriptedHost
		Error         scriptError
		Warnings      []scriptError
	}
}

func (r scriptReply) ids() string {
	var ids []string
	for _, d := range r.body.Devices {
		ids = append(ids, d.ID)
	}
	return strings.Join(ids, " ")
}

// script asks as a script does.
func (f *fixture) script(secret, path string, form url.Values) scriptReply {
	f.t.Helper()
	got, err := f.tryScript(secret, path, form)
	if err != nil {
		f.t.Fatalf("%s: %v", path, err)
	}
	return got
}

func (f *fixture) tryScript(secret, path string, form url.Values) (got scriptReply, err error) {
	req, err := http.NewRequestWithContext(f.t.Context(), http.MethodGet, f.web.URL+"/api/v1/"+path+"?"+form.Encode(), nil)
	if err != nil {
		return got, err
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := f.web.Client().Do(req)
	if err != nil {
		return got, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	got.status, got.header, got.raw = resp.StatusCode, resp.Header, string(raw)
	if err == nil && strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		err = json.Unmarshal(raw, &got.body)
	}
	return got, err
}

func asking(q string, more ...string) url.Values {
	v := url.Values{"q": {q}}
	for i := 0; i < len(more); i += 2 {
		v.Set(more[i], more[i+1])
	}
	return v
}

// everyScriptCall is each call that takes a key for scripts.
var everyScriptCall = []string{"search", "count", "devices/dev", "search/export"}

func TestIntegrationWhichKeysScriptsCanUse(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	f.device("acme", "dev", "active")
	id, secret := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	_, lookup := f.key("acme", 0, "lan")
	_, ending := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{ExpiresAt: timestamp(ptr(f.clock.now().Add(time.Hour)))})
	want := func(what, secret, code string) {
		t.Helper()
		for _, path := range everyScriptCall {
			got := f.script(secret, path, asking(""))
			if code == "" && got.status != http.StatusOK || code != "" && (got.status != http.StatusUnauthorized || got.body.Error.Code != code || got.header.Get("WWW-Authenticate") == "") {
				t.Errorf("%s, %s: %d %s", what, path, got.status, got.raw)
			}
		}
	}
	want("a key", secret, "")
	want("a key that ends in an hour", ending, "")
	want("no key", "", "no_key")
	want("a made-up key", newSecret(scriptKeyPrefix), "no_key")
	want("a lookup key", lookup, "no_key")
	if got := f.ask(secret, "/192.0.2.1", "", nil); got.status != http.StatusUnauthorized {
		t.Errorf("a key for scripts can look up addresses: %d %s", got.status, got.raw)
	}
	for _, path := range []string{"export", "export/ports", "export/addresses", "screenshots/x"} {
		if got := f.script(secret, path, url.Values{"format": {"csv"}}); got.status != http.StatusUnauthorized {
			t.Errorf("a key for scripts at %s: %d %s", path, got.status, got.raw)
		}
	}
	for _, name := range procedures() {
		if calls[name].least == anybody {
			continue
		}
		if status, code := f.browser().post(name, "{}", http.Header{"Authorization": {"Bearer " + secret}}); status != http.StatusUnauthorized || code != "unauthenticated" {
			t.Errorf("a key for scripts at %s: %d %s", name, status, code)
		}
	}

	f.clock.advance(2 * time.Hour)
	want("a key whose time is over", ending, "no_key")
	// It falls asleep by itself, and only an administrator can wake it.
	f.clock.advance(scriptKeySleeps)
	want("a key that nobody has used", secret, "key_asleep")
	admin := f.as("acme-admin")
	key := call(t, admin.scripts().WakeScriptKey, &apiv1.WakeScriptKeyRequest{KeyId: id}).GetKey()
	if at := key.GetSleepsAt().AsTime(); !at.Equal(f.clock.now().Add(scriptKeySleeps).Truncate(time.Microsecond)) {
		t.Errorf("it would sleep again at %s", at)
	}
	want("a key that was woken", secret, "")
	f.clock.advance(scriptKeySleeps - time.Hour)
	want("a key that was used in time", secret, "")
	f.clock.advance(2 * time.Hour) // more than that since it was woken
	want("a key that was used after it was woken", secret, "")

	admin = f.as("acme-admin")
	refused(t, "another organization's key", f.as("other-admin").scripts().RevokeScriptKey, &apiv1.RevokeScriptKeyRequest{KeyId: id}, connect.CodeNotFound, "")
	refused(t, "a script key as a lookup key", admin.keys().RevokeLookupKey, &apiv1.RevokeLookupKeyRequest{KeyId: id}, connect.CodeNotFound, "")
	if list := call(t, admin.keys().ListLookupKeys, &apiv1.ListLookupKeysRequest{}).GetKeys(); len(list) != 1 {
		t.Errorf("there are %d lookup keys, want 1", len(list))
	}
	var over string
	if err := f.pool.QueryRow(t.Context(), `SELECT key_id FROM lookup_keys WHERE expires_at IS NOT NULL`).Scan(&over); err != nil {
		t.Fatal(err)
	}
	refused(t, "waking a key whose time is over", admin.scripts().WakeScriptKey, &apiv1.WakeScriptKeyRequest{KeyId: over}, connect.CodeFailedPrecondition, "")
	call(t, admin.scripts().RevokeScriptKey, &apiv1.RevokeScriptKeyRequest{KeyId: id})
	want("a revoked key", secret, "no_key")
	refused(t, "waking a revoked key", admin.scripts().WakeScriptKey, &apiv1.WakeScriptKeyRequest{KeyId: id}, connect.CodeFailedPrecondition, "")
}

func ptr[T any](v T) *T { return &v }

// Whatever a key isn't for makes no difference to anything that it's told: not to what's found, how many, in which order,
// or what a mistake says.
func TestIntegrationScriptsCantTellWhatTheyArentFor(t *testing.T) {
	t.Parallel()
	bare := func(id string, ago time.Duration) indexer.Device {
		return searchable("acme", id, ago, func(d *indexer.Device) {
			d.Names = []indexer.Name{{Name: id, Source: "user"}}
			d.Services = []indexer.Service{{Port: 22, Transport: "tcp", Protocol: "ssh", Source: "active", IP: "192.0.2.7", Product: "OpenSSH", Version: "9.6", Data: "SSH-2.0-OpenSSH_9.6", FirstSeen: noon, LastSeen: noon}}
		})
	}
	worlds := []*fixture{}
	keys := []string{}
	for hidden := range 2 {
		x := newIndex(t)
		f := newFixture(t, withIndex(x))
		f.organizations()
		a, b := bare("a", 0), bare("b", time.Hour)
		if hidden == 1 {
			a.Note = "the password is swordfish"
			a.Person, a.PersonID, a.Ownership, a.Use = `EXAMPLE\swordfish`, "S-1-5-21-1-1-1-7", "personal", "main"
			a.PersonName, a.PersonDepartment = "Sam Swordfish", "Department of swordfish"
			sv := &a.Services[0]
			sv.Vulns = []indexer.Vulnerability{{ID: "CVE-2024-0001", KEV: true, Severity: "critical", Confidence: "likely"}}
			for n := range 10_000 { // more than fit
				sv.Vulns = append(sv.Vulns, indexer.Vulnerability{ID: fmt.Sprintf("CVE-2023-%05d", n), Severity: "low", Confidence: "likely"})
			}
			sv.Unchecked = ptr(true)
			sv.HasScreenshot, sv.Screenshot = ptr(true), &indexer.Screenshot{ID: "shot", Text: "swordfish on the screen", Labels: []string{"login"}}
		}
		x.store(a, b)
		_, secret := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
		worlds, keys = append(worlds, f), append(keys, secret)
	}
	type try struct {
		form   url.Values
		status int
	}
	tries := []try{{asking("", "limit", "1"), http.StatusOK}, {asking(""), http.StatusOK}, {asking("", "per", "service", "end", "1"), http.StatusOK}}
	for status, queries := range map[int][]string{
		http.StatusOK: {"swordfish", "-swordfish", "ssh", "service.text:swordfish", "-service.text:swordfish", "data:swordfish", "tag:login", "ocr"},
		http.StatusForbidden: {
			"note:password", "-note:password", "all:swordfish", "all:cve", "has_vuln:true", "has_vuln:false", "-has_vuln:true", "vuln:CVE-2024-0001", "vuln.kev:true", "vuln.unchecked:true", "vuln.suppressed:true",
			"person:swordfish", "-person:swordfish", "person.id:S-1-5-21-1-1-1-7", "department:swordfish", "ownership:personal", "-use:main", "port:22 OR use:main",
			"has_screenshot:true", "screenshot.label:login", "screenshot.ocr_text:swordfish", "port:22 OR has_vuln:true",
		},
		http.StatusBadRequest: {"has_vulm:true", "vulns:x"},
	} {
		for _, q := range queries {
			tries = append(tries, try{asking(q), status})
		}
	}
	for _, one := range tries {
		form := one.form
		for _, path := range []string{"search", "count", "search/export"} {
			var got [2]scriptReply
			for i, f := range worlds {
				got[i] = f.script(keys[i], path, form)
				got[i].header.Del("Date")
				f.clock.advance(time.Second) // for the limit
			}
			if got[0].status != one.status {
				t.Errorf("%s %s: %d %s, want %d", path, form.Encode(), got[0].status, got[0].raw, one.status)
			}
			if got[0].status != got[1].status || got[0].raw != got[1].raw || fmt.Sprint(got[0].header) != fmt.Sprint(got[1].header) {
				t.Errorf("%s %s tells that there's something:\n%d %s\n%d %s", path, form.Encode(), got[0].status, got[0].raw, got[1].status, got[1].raw)
			}
		}
	}

	// With the ticks, it's all there, except for what's from pictures.
	f := worlds[1]
	_, all := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{Vulnerabilities: true, Notes: true})
	_, vulns := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{Vulnerabilities: true})
	if a := f.script(vulns, "search", asking("")).body.Devices; !a[0].Incomplete || a[1].Incomplete || a[0].Notes != nil {
		t.Errorf("with too many vulnerabilities, it's incomplete %v, and the other one %v; the notes are %v", a[0].Incomplete, a[1].Incomplete, a[0].Notes)
	}
	for q, want := range map[string]string{"note:swordfish": "a", "has_vuln:true": "a", "vuln.kev:true": "a", "swordfish": "a", "\"swordfish on\"": "", "-note:swordfish": "b"} {
		if got := f.script(all, "search", asking(q)); got.ids() != want {
			t.Errorf("%s finds %q, want %q: %s", q, got.ids(), want, got.raw)
		}
	}
	got := f.script(all, "search", asking("")).body.Devices[0]
	if got.Notes == nil || *got.Notes != "the password is swordfish" || got.Vulnerabilities == nil || got.Services[0].Vulnerabilities == nil ||
		len(*got.Services[0].Vulnerabilities) < 4000 || len(*got.Vulnerabilities)+len(*got.Services[0].Vulnerabilities) < 9000 ||
		got.Services[0].VulnerabilitiesChecked == nil || *got.Services[0].VulnerabilitiesChecked {
		t.Errorf("with everything ticked, a device has the notes %v and %d services", got.Notes, len(got.Services))
	}
	for _, q := range []string{"all:swordfish", "screenshot.ocr_text:swordfish"} {
		if got := f.script(all, "count", asking(q)); got.status != http.StatusForbidden || got.body.Error.Code != "filter_not_allowed" {
			t.Errorf("%s: %d %s", q, got.status, got.raw)
		}
	}
}

// Whoever goes through all pages gets each device once, also if they're seen again meanwhile.
func TestIntegrationScriptsGoThroughAllPages(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	device := func(n int, ago time.Duration, version int64) indexer.Device {
		d := searchable("acme", fmt.Sprintf("d%02d", n), ago, nil)
		d.Version = version
		return d
	}
	var want []string
	for n := range 23 {
		x.store(device(n, time.Duration(n)*time.Hour, 1))
		want = append(want, fmt.Sprintf("d%02d", n))
	}
	x.store(searchable("other", "d05", 0, nil), searchable("other", "foreign", 0, nil), searchable("acme", "old", 1000*time.Hour, nil))
	_, secret := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	var seen []string
	form := asking("", "limit", "5")
	for page := 0; ; page++ {
		got := f.script(secret, "search", form)
		if got.status != http.StatusOK || got.body.Found != 23 || got.body.Query != "last_seen:<30d" || got.body.More != (page < 4) || (got.body.Cursor != "") != got.body.More {
			t.Fatalf("page %d: %d %s", page, got.status, got.raw)
		}
		seen = append(seen, strings.Fields(got.ids())...)
		if !got.body.More {
			break
		}
		x.store(device(22-page, 0, int64(page+2)), device(page, 0, int64(page+2))) // some on both sides have just been seen
		f.clock.advance(time.Minute)
		form.Set("cursor", got.body.Cursor)
	}
	if !slices.Equal(seen, want) {
		t.Errorf("the pages have %v, want %v", seen, want)
	}

	for what, form := range map[string]url.Values{
		"another query": asking("port:22", "cursor", form.Get("cursor")), "nonsense": asking("", "cursor", "x"),
	} {
		if got := f.script(secret, "search", form); got.status != http.StatusBadRequest || got.body.Error.Code != "bad_cursor" {
			t.Errorf("a cursor with %s: %d %s", what, got.status, got.raw)
		}
	}
	// Somebody else's IDs in a cursor lead nowhere else.
	raw, _ := json.Marshal(cursor{f.clock.now().Unix(), "other.d00", digestOf("")})
	if got := f.script(secret, "search", asking("", "cursor", base64.RawURLEncoding.EncodeToString(raw))); got.status != http.StatusOK || got.ids() != "" || got.body.Found != 23 {
		t.Errorf("a cursor among another organization's devices: %d %s", got.status, got.raw)
	}
	// A page that ends with the last device is the last one.
	if got := f.script(secret, "search", asking("", "limit", "23")); got.body.More || got.body.Cursor != "" || len(got.body.Devices) != 23 {
		t.Errorf("a page with all of them: more %v, %d devices", got.body.More, len(got.body.Devices))
	}
	f.clock.advance(cursorLasts)
	if got := f.script(secret, "search", form); got.body.Error.Code != "bad_cursor" {
		t.Errorf("a cursor from yesterday: %d %s", got.status, got.raw)
	}
	for _, limit := range []string{"0", "101", "x"} {
		if got := f.script(secret, "search", asking("", "limit", limit)); got.body.Error.Code != "bad_limit" {
			t.Errorf("limit %s: %d %s", limit, got.status, got.raw)
		}
	}
	for _, path := range []string{"search", "count"} {
		if got := f.script(secret, path, asking("name:web*")); len(got.body.Warnings) != 1 || got.body.Warnings[0].Code != "wildcard" || got.body.Warnings[0].At == nil {
			t.Errorf("a warning at %s: %d %s", path, got.status, got.raw)
		}
	}
	got := f.script(secret, "count", asking("port:x"))
	if got.status != http.StatusBadRequest || got.body.Error.Code != "bad_query" || got.body.Error.At == nil || *got.body.Error.At != [2]int{5, 6} {
		t.Errorf("a mistake: %d %s", got.status, got.raw)
	}

	// Everything is written down, with what was asked and where it came from.
	var rows, clients int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*), count(DISTINCT client) FROM script_log WHERE org_id = 'acme' AND call = 'search' AND query = 'last_seen:<30d' AND found = 23`).Scan(&rows, &clients); err != nil || rows != 7 || clients != 1 {
		t.Errorf("the log has %d pages from %d clients: %v", rows, clients, err)
	}
	f.clock.advance(time.Hour)
	for n := range scriptsPerMinute {
		if got := f.script(secret, "count", asking("")); got.status != http.StatusOK {
			t.Fatalf("request %d: %d %s", n, got.status, got.raw)
		}
	}
	if got := f.script(secret, "count", asking("")); got.status != http.StatusTooManyRequests || got.header.Get("Retry-After") != "1" {
		t.Errorf("one more: %d %s", got.status, got.raw)
	}
}

func TestIntegrationScriptsExport(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	db := dbtest.New(t)
	f := newFixtureOn(t, db.App, withIndex(x), func(c *Config) { c.ExportLimit = 1500 })
	f.organizations()
	var all []indexer.Device
	for n := range 1200 {
		all = append(all, searchable("acme", fmt.Sprintf("d%04d", n), 0, func(d *indexer.Device) {
			d.Services = []indexer.Service{{Port: 22, Transport: "tcp", Source: "active", Data: "=1+1"}, {Port: 80, Transport: "tcp", Source: "active"}}
		}))
	}
	x.store(all...)
	x.store(searchable("other", "foreign", 0, nil))
	id, secret := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	read := func(r scriptReply) [][]string {
		t.Helper()
		c := csv.NewReader(strings.NewReader(r.raw))
		rows, err := c.ReadAll()
		if err != nil || r.status != http.StatusOK {
			t.Fatalf("%d, %v: %.300s", r.status, err, r.raw)
		}
		return rows
	}
	devices := f.script(secret, "search/export", asking("", "end", "1"))
	rows := read(devices)
	last := func(columns []string, rows, found string) []string {
		return append([]string{"end", rows, found}, make([]string, len(columns)-3)...)
	}
	if len(rows) != 1202 || !slices.Equal(rows[0], deviceColumns) || !slices.Equal(rows[1201], last(deviceColumns, "1200", "1200")) || devices.header.Get("Panoptes-Devices") != "1200" {
		t.Errorf("the file has %d lines, from %v to %v; %v", len(rows), rows[0], rows[len(rows)-1], devices.header)
	}
	rows = read(f.script(secret, "search/export", asking("port:22", "per", "service", "end", "1")))
	if len(rows) != 1202 || !slices.Equal(rows[1201], last(serviceColumns, "1200", "1200")) || !slices.Equal(rows[0], serviceColumns) || rows[1][14] != "'=1+1" {
		t.Errorf("the file of services has %d lines, from %v to %v", len(rows), rows[0], rows[1])
	}

	f.srv.cfg.ExportLimit = 1000
	if got := f.script(secret, "search/export", asking("")); got.status != http.StatusBadRequest || got.body.Error.Code != "too_many" {
		t.Errorf("more than fit: %d %.200s", got.status, got.raw)
	}
	cut := f.script(secret, "search/export", asking("", "cut", "1", "end", "1"))
	if rows := read(cut); len(rows) != 1002 || !slices.Equal(rows[1001], last(deviceColumns, "1000", "1200")) || cut.header.Get("Panoptes-Found") != "1200" || cut.header.Get("Panoptes-Devices") != "1000" {
		t.Errorf("the first ones are %d lines; %v", len(rows), cut.header)
	}

	// While it runs, nobody else gets one, and if its key is revoked, it breaks off.
	f.srv.scriptExports <- struct{}{}
	if got := f.script(secret, "search/export", asking("", "cut", "1")); got.status != http.StatusTooManyRequests || got.body.Error.Code != "busy" {
		t.Errorf("a second export: %d %.200s", got.status, got.raw)
	}
	<-f.srv.scriptExports
	// One that has begun waits, however long others search.
	for range scriptsSearching {
		f.srv.scriptSearches <- struct{}{}
	}
	if got := f.script(secret, "count", asking("")); got.status != http.StatusTooManyRequests || got.body.Error.Code != "busy" {
		t.Errorf("a count while others search: %d %.200s", got.status, got.raw)
	}
	for range scriptsSearching {
		<-f.srv.scriptSearches
	}
	// If its key is revoked while it waits for its first page, there's no file at all. If there are too many devices for
	// one, it isn't told how many.
	for _, form := range []url.Values{asking("", "cut", "1"), asking("")} {
		for range scriptsSearching {
			f.srv.scriptSearches <- struct{}{}
		}
		waits, waiting := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
		answer := make(chan scriptReply, 1)
		go func() {
			got, err := f.tryScript(waiting, "search/export", form)
			if err != nil {
				got.raw = err.Error()
			}
			answer <- got
		}()
		f.asked("acme "+waits, 1)
		f.exec(`UPDATE lookup_keys SET revoked_at = now() WHERE key_id = $1`, waits)
		for range scriptsSearching {
			<-f.srv.scriptSearches
		}
		if got := <-answer; got.status != http.StatusUnauthorized || got.body.Error.Code != "no_key" {
			t.Errorf("an export (%s) whose key was revoked before it began: %d %.200s", form.Encode(), got.status, got.raw)
		}
	}
	for _, form := range []url.Values{asking("", "end", "true"), asking("", "cut", "yes")} {
		if got := f.script(secret, "search/export", form); got.status != http.StatusBadRequest || !strings.HasPrefix(got.body.Error.Code, "bad_") {
			t.Errorf("%s: %d %.200s", form.Encode(), got.status, got.raw)
		}
	}
	empty := f.script(secret, "search/export", asking("port:9", "end", "1"))
	if rows := read(empty); len(rows) != 2 || !slices.Equal(rows[1], last(deviceColumns, "0", "0")) {
		t.Errorf("a file of nothing is %v", rows)
	}
	for _, sql := range []string{
		`CREATE FUNCTION revoke_meanwhile() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN UPDATE public.lookup_keys SET revoked_at = now() WHERE key_id = NEW.key_id; RETURN NEW; END $$`,
		`CREATE TRIGGER revoke_meanwhile AFTER INSERT ON script_log FOR EACH ROW EXECUTE FUNCTION revoke_meanwhile()`,
	} {
		if _, err := db.Owner(t).Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := f.tryScript(secret, "search/export", asking("", "cut", "1")); err == nil {
		t.Errorf("an export went on after its key %s was revoked: %d, %d bytes", id, got.status, len(got.raw))
	}
	if log := f.log.String(); !strings.Contains(log, "a script's export broke off") || !strings.Contains(log, errNoScriptKey.Message) {
		t.Errorf("it broke off for another reason: %s", log)
	}
}

func TestIntegrationScriptsAskForADevice(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.device("acme", "gone", "retired")
	f.device("other", "theirs", "active")
	f.merged("acme", "before", "dev")
	// Two are called the same, and then both are told apart, as on the pages.
	f.device("acme", "twin", "active")
	for id, mac := range map[string]string{"dev": "00:00:5e:00:53:0a", "twin": "00:00:5e:00:53:0b"} {
		f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', $1::text::macaddr, '', $2)`, mac, id)
		f.exec(`INSERT INTO device_names (org_id, device_id, source, name, reporter, first_seen, last_seen) VALUES ('acme', $1, 'dhcp', 'iPhone', 'east', $2, $2)`, id, noon)
	}
	f.exec(`UPDATE devices SET notes = 'spare' WHERE device_id = 'dev'`)
	_, secret := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	_, notes := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{Notes: true})
	for id, want := range map[string]string{"dev": "dev", "before": "dev", "gone": "", "theirs": "", "nobody": "", "%00": "", strings.Repeat("x", 300): ""} {
		got := f.script(secret, "devices/"+id, nil)
		if want == "" && (got.status != http.StatusNotFound || got.body.Error.Code != "no_device") || got.body.Device.ID != want || got.body.Device.Notes != nil {
			t.Errorf("%s: %d %s", id, got.status, got.raw)
		}
	}
	if got := f.script(notes, "devices/dev", nil).body.Device.Notes; got == nil || *got != "spare" {
		t.Errorf("the notes are %v", got)
	}
	if got := f.script(secret, "devices/twin", nil).body.Device; got.Hostname != "iPhone" || !strings.HasPrefix(got.Name, "iPhone ") || !strings.HasSuffix(got.Name, "53:0b") {
		t.Errorf("one of two with the same name is %q, and its hostname %q", got.Name, got.Hostname)
	}
	// Without an index, it's only the search that says so.
	if got := f.script(secret, "count", asking("")); got.status != http.StatusServiceUnavailable || got.body.Error.Code != "search_unavailable" {
		t.Errorf("a search without an index: %d %s", got.status, got.raw)
	}
}

// The same as TestIntegrationScriptsCantTellWhatTheyArentFor, for a device from the database.
func TestIntegrationScriptsCantTellFromADevice(t *testing.T) {
	t.Parallel()
	var got [2]scriptReply
	for hidden := range 2 {
		f, _ := vulnerable(t)
		said := &enrichv1.Service{Protocol: "http", Data: "HTTP/1.1 200 OK", Product: "Web", Version: "1.4", Http: &enrichv1.Http{Status: 200, Title: proto.String("Front desk")}}
		if hidden == 0 {
			f.exec(`DELETE FROM vuln_matches`)
		} else {
			f.exec(`UPDATE devices SET notes = 'the password is swordfish'`)
			f.exec(`INSERT INTO device_whose (org_id, device_id, ownership, use, person, account, at_least, points, days, computer, computers, maybe_anew, policies, barred, unsure, changed_at)
				VALUES ('acme', 'd1', 'personal', 'main', 'S-1-5-21-1-1-1-7', 'EXAMPLE\swordfish', false, 6, 6, '', 0, false, '[]', false, false, now())`)
			said.Screenshot = &enrichv1.Screenshot{OcrText: "swordfish"}
		}
		raw, err := proto.Marshal(said)
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`UPDATE active_services SET service = $1`, raw)
		_, secret := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
		if got[hidden] = f.script(secret, "devices/d1", nil); got[hidden].status != http.StatusOK || len(got[hidden].body.Device.Services) != 2 || got[hidden].body.Device.Services[0].HTTPTitle != "Front desk" {
			t.Fatalf("the device: %d %s", got[hidden].status, got[hidden].raw)
		}
		if hidden == 1 {
			_, all := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{Vulnerabilities: true, Notes: true})
			if d := f.script(all, "devices/d1", nil).body.Device; d.Notes == nil || len(*d.Services[0].Vulnerabilities) == 0 {
				t.Errorf("there's nothing to hide: %+v", d)
			}
		}
	}
	if got[0].raw != got[1].raw {
		t.Errorf("a device tells that there's something:\n%s\n%s", got[0].raw, got[1].raw)
	}
}

// What changes between two pages is there or not, and what stays is there once.
func TestIntegrationWhatChangesBetweenPages(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	ssh := func(id string, version int64, there bool) indexer.Device {
		d := searchable("acme", id, 0, nil)
		if d.Version = version; there {
			d.Services = []indexer.Service{{Port: 22, Transport: "tcp", Source: "active", LastSeen: noon}}
		}
		return d
	}
	for _, id := range []string{"b", "d", "f", "h"} {
		x.store(ssh(id, 1, true))
	}
	x.store(ssh("a", 1, false), ssh("g", 1, false))
	_, secret := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	first := f.script(secret, "search", asking("port:22", "limit", "2"))
	x.store(ssh("a", 2, true), ssh("b", 2, false), ssh("f", 2, false), ssh("g", 2, true))
	second := f.script(secret, "search", asking("port:22", "limit", "2", "cursor", first.body.Cursor))
	if first.ids() != "b d" || second.ids() != "g h" || second.body.More || second.body.Found != 4 {
		t.Errorf("the pages have %q and %q, of %d", first.ids(), second.ids(), second.body.Found)
	}
}

func TestIntegrationScriptsWaitTheirTurn(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	id, secret := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	for range scriptsReading {
		f.srv.scriptReads <- struct{}{}
	}
	if got := f.script(secret, "devices/dev", nil); got.status != http.StatusTooManyRequests || got.body.Error.Code != "busy" {
		t.Errorf("a device while others read: %d %s", got.status, got.raw)
	}
	// Whoever is revoked while they wait gets nothing any more.
	answer := make(chan scriptReply, 1)
	go func() {
		got, err := f.tryScript(secret, "devices/dev", nil)
		if err != nil {
			got.raw = err.Error()
		}
		answer <- got
	}()
	f.asked("acme "+id, 2)
	f.exec(`UPDATE lookup_keys SET revoked_at = now() WHERE key_id = $1`, id)
	<-f.srv.scriptReads
	if got := <-answer; got.status != http.StatusUnauthorized || got.body.Error.Code != "no_key" {
		t.Errorf("an answer to a key that was revoked meanwhile: %d %s", got.status, got.raw)
	}
	<-f.srv.scriptReads
}

// asked waits until a key has made so many requests, which are past the point where it's looked up.
func (f *fixture) asked(key string, times int) {
	f.t.Helper()
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		f.srv.scripts.mu.Lock()
		b := f.srv.scripts.buckets[key]
		there := b != nil && b.left <= float64(scriptsPerMinute-times)
		f.srv.scripts.mu.Unlock()
		if there {
			return
		}
	}
	f.t.Fatal("nobody has asked")
}

// Whoever tries keys has to wait, and a script at the same address that has one goes on.
func TestIntegrationKeysThatDontWork(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	id, secret := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	_, fresh := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	for range 40 { // a key that works doesn't count
		f.script(secret, "devices/dev", nil)
	}
	last := 0
	for n := range 40 {
		if last = f.script(newSecret(scriptKeyPrefix), "devices/dev", nil).status; last == http.StatusTooManyRequests {
			if n != 30 {
				t.Errorf("after %d keys, there are too many", n)
			}
			break
		}
	}
	if last != http.StatusTooManyRequests {
		t.Error("somebody can try keys for as long as they like")
	}
	if got := f.script(secret, "devices/dev", nil); got.status != http.StatusOK {
		t.Errorf("a key that has worked before: %d %s", got.status, got.raw)
	}
	// So does one that runs once a night, and each time it runs counts.
	for night := range 14 {
		f.clock.advance(24 * time.Hour)
		for f.script(newSecret(scriptKeyPrefix), "devices/dev", nil).status != http.StatusTooManyRequests { //nolint:revive // until there are too many
		}
		if got := f.script(secret, "devices/dev", nil); got.status != http.StatusOK {
			t.Fatalf("in night %d, somebody else's bad keys keep it out: %d %s", night+1, got.status, got.raw)
		}
	}
	// Neither does one that has worked, and doesn't any more.
	f.exec(`UPDATE lookup_keys SET revoked_at = now() WHERE key_id = $1`, id)
	if first, second := f.script(secret, "devices/dev", nil).status, f.script(secret, "devices/dev", nil).status; first != http.StatusUnauthorized || second != http.StatusTooManyRequests {
		t.Errorf("a key that was revoked: %d, and then %d", first, second)
	}
	f.clock.advance(time.Minute)
	if got := f.script(fresh, "devices/dev", nil); got.status != http.StatusOK {
		t.Errorf("another key a minute later: %d %s", got.status, got.raw)
	}
}

// An index that has run out of time answers all the same, with some of the devices. That's no answer for anybody.
func TestIntegrationHalfAnAnswer(t *testing.T) {
	t.Parallel()
	pages := 0
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		late := true
		if strings.Contains(r.URL.Path, "point_in_time") {
			_, _ = io.WriteString(w, `{"pit_id": "x"}`)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/_msearch") {
			_, _ = io.WriteString(w, `{"responses": [{"status": 200, "timed_out": true, "hits": {"total": {"value": 1}, "hits": []}, "aggregations": {"site": {"buckets": []}}}]}`)
			return
		}
		hits := []string{}
		if r.URL.Path == "/_search" { // an export: the first page is whole
			if pages++; pages == 1 {
				late = false
				for n := range exportPage {
					hits = append(hits, fmt.Sprintf(`{"_source": {"org_id": "acme", "device_id": "d%d"}, "sort": [1, "x"]}`, n))
				}
			}
		}
		_, _ = fmt.Fprintf(w, `{"timed_out": %v, "hits": {"total": {"value": %d}, "hits": [%s]}}`, late, exportPage+1, strings.Join(hits, ","))
	}))
	t.Cleanup(fake.Close)
	client, err := opensearch.New(opensearch.Config{URLs: []string{fake.URL}})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, func(c *Config) { c.Search, c.Index = client, "x" })
	f.organizations()
	_, secret := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	for _, path := range []string{"search", "count"} {
		if got := f.script(secret, path, asking("")); got.status != http.StatusServiceUnavailable || got.body.Error.Code != "search_unavailable" {
			t.Errorf("%s: %d %s", path, got.status, got.raw)
		}
	}
	if got, err := f.tryScript(secret, "search/export", asking("", "end", "1")); err == nil || strings.Contains(got.raw, "\nend,") {
		t.Errorf("an export went on without its second page: %d, %.100s", got.status, got.raw)
	}
	if _, err := f.as("acme-member").search().Count(t.Context(), connect.NewRequest(&apiv1.CountRequest{})); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("people get half an answer: %v", err)
	}
	if _, err := f.as("acme-member").search().Report(t.Context(), connect.NewRequest(&apiv1.ReportRequest{Filters: []string{"site"}})); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("a report is half an answer: %v", err)
	}
}

// However long others search, an export that has begun goes on after that. It takes longer than anybody else would wait.
func TestIntegrationAnExportWaitsForItsNextPage(t *testing.T) {
	t.Parallel()
	var f *fixture
	page := 0
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "point_in_time") {
			_, _ = io.WriteString(w, `{"pit_id": "x"}`)
			return
		}
		hits := []string{}
		if page++; page == 1 {
			for n := range exportPage {
				hits = append(hits, fmt.Sprintf(`{"_source": {"org_id": "acme", "device_id": "d%d"}, "sort": [1, "x"]}`, n))
			}
			// All other turns are taken, and this one as soon as the export gives it back.
			for range scriptsSearching - 1 {
				f.srv.scriptSearches <- struct{}{}
			}
			go func() {
				f.srv.scriptSearches <- struct{}{}
				time.Sleep(scriptWait + time.Second)
				for range scriptsSearching {
					<-f.srv.scriptSearches
				}
			}()
			time.Sleep(50 * time.Millisecond) // so that it's the first in line
		} else if page == 2 {
			hits = append(hits, `{"_source": {"org_id": "acme", "device_id": "last"}, "sort": [1, "y"]}`)
		}
		_, _ = fmt.Fprintf(w, `{"timed_out": false, "hits": {"total": {"value": %d}, "hits": [%s]}}`, exportPage+1, strings.Join(hits, ","))
	}))
	t.Cleanup(fake.Close)
	client, err := opensearch.New(opensearch.Config{URLs: []string{fake.URL}})
	if err != nil {
		t.Fatal(err)
	}
	f = newFixture(t, func(c *Config) { c.Search, c.Index = client, "x" })
	f.organizations()
	_, secret := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	started := time.Now()
	got, err := f.tryScript(secret, "search/export", asking("", "end", "1"))
	if err != nil || !strings.Contains(got.raw, fmt.Sprintf("\nend,%d,%d,", exportPage+1, exportPage+1)) {
		t.Errorf("an export that had to wait: %d, %v, %d bytes", got.status, err, len(got.raw))
	}
	if took := time.Since(started); took < scriptWait {
		t.Errorf("it only took %s, so it didn't wait", took)
	}
}

// A key that's revoked while the index is busy with the next page gets nothing of that page, and no end either.
func TestIntegrationRevokedDuringAPage(t *testing.T) {
	t.Parallel()
	for name, during := range map[string]int{"a page in the middle": 2, "the last page": 3} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var f *fixture
			var id string
			page := 0
			fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if strings.Contains(r.URL.Path, "point_in_time") {
					_, _ = io.WriteString(w, `{"pit_id": "x"}`)
					return
				}
				page++
				if page == during {
					if _, err := f.pool.Exec(r.Context(), `UPDATE lookup_keys SET revoked_at = now() WHERE key_id = $1`, id); err != nil {
						t.Error(err)
					}
				}
				hits := []string{}
				for n := range map[int]int{1: exportPage, 2: exportPage, 3: 1}[page] {
					hits = append(hits, fmt.Sprintf(`{"_source": {"org_id": "acme", "device_id": "page%d-%d"}, "sort": [1, "x"]}`, page, n))
				}
				_, _ = fmt.Fprintf(w, `{"timed_out": false, "hits": {"total": {"value": %d}, "hits": [%s]}}`, 2*exportPage+1, strings.Join(hits, ","))
			}))
			t.Cleanup(fake.Close)
			client, err := opensearch.New(opensearch.Config{URLs: []string{fake.URL}})
			if err != nil {
				t.Fatal(err)
			}
			f = newFixture(t, func(c *Config) { c.Search, c.Index = client, "x" })
			f.organizations()
			var secret string
			id, secret = f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
			got, err := f.tryScript(secret, "search/export", asking("", "end", "1"))
			if err == nil || !strings.Contains(got.raw, fmt.Sprintf("page%d-", during-1)) || strings.Contains(got.raw, fmt.Sprintf("page%d-", during)) || strings.Contains(got.raw, "\nend,") {
				t.Errorf("it got %d bytes, the page itself %v, an end %v: %v", len(got.raw), strings.Contains(got.raw, fmt.Sprintf("page%d-", during)), strings.Contains(got.raw, "\nend,"), err)
			}
		})
	}
}

// A script's file about services has the same lines as people's: with a bare word, those that say it.
func TestIntegrationScriptExportsServicesThatSayIt(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	x.store(searchable("acme", "web", 0, func(d *indexer.Device) {
		d.Services = []indexer.Service{{Port: 443, Transport: "tcp", Protocol: "http", Product: "nginx", Data: "it says hello", Source: "active"}, {Port: 22, Transport: "tcp", Protocol: "ssh", Product: "OpenSSH", Source: "active"}}
	}))
	_, secret := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	for q, want := range map[string]int{"hello": 1, "port:22": 1, "": 2} {
		people := strings.Count(f.as("acme-member").file(q, "csv", "service"), "\n") - 1
		script := strings.Count(f.script(secret, "search/export", asking(q, "per", "service")).raw, "\n") - 1
		if people != want || script != want {
			t.Errorf("%q: people get %d services and scripts %d, want %d", q, people, script, want)
		}
	}
}
