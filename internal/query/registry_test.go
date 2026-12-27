package query

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/classify"
)

func TestDefaultRegistry(t *testing.T) {
	t.Parallel()
	r := Default() // panics if the tables contradict each other
	for _, f := range r.Fields(99) {
		if got := r.Lookup(strings.ToUpper(f.Name)); got != f {
			t.Errorf("Lookup(%q) = %v", strings.ToUpper(f.Name), got)
		}
		for _, a := range f.Aliases {
			if got := r.Lookup(a); got != f {
				t.Errorf("Lookup(%q) = %v, want %s", a, got, f.Name)
			}
		}
		if f.Example == "" {
			t.Errorf("%s has no example", f.Name)
			continue
		}
		text := f.Name + ":" + exampleValue(f)
		if f.Always != "" {
			text += " vuln:CVE-2014-0160" // it needs something to apply to
		}
		q := Parse(text, Options{Phase: 99})
		if err := q.Err(); err != nil {
			t.Errorf("the example for %s doesn't parse: %v", f.Name, err)
		}
	}
	for name := range dateFilters {
		if r.Lookup(name) != nil || r.Dropped(name) != nil {
			t.Errorf("%s is both a date filter and something else", name)
		}
	}
}

func exampleValue(f *Field) string {
	if f.Type.Comparable() {
		return f.Example
	}
	return quote(f.Example)
}

func TestFieldsByPhase(t *testing.T) {
	t.Parallel()
	r := Default()
	names := func(gs []*Group) []string {
		var out []string
		for _, g := range gs {
			out = append(out, g.Name)
		}
		return out
	}
	for phase, want := range map[int][]string{
		3: {"binding", "service"},
		4: {"binding", "service", "location"},
		6: {"binding", "service", "location", "vulnerability"},
	} {
		if got := names(r.Groups(phase)); !slices.Equal(got, want) {
			t.Errorf("Groups(%d) = %v, want %v", phase, got, want)
		}
	}
	for _, f := range r.Fields(3) {
		if f.Phase > 3 {
			t.Errorf("Fields(3) has %s, from phase %d", f.Name, f.Phase)
		}
	}
	free := func(phase int) (out []string) {
		for _, f := range r.FreeTextFields(phase) {
			out = append(out, f.Name)
		}
		return out
	}
	if got := free(3); !slices.Equal(got, []string{"data"}) {
		t.Errorf("free text in phase 3 searches %v", got)
	}
	if got := free(7); !slices.Equal(got, []string{"data", "screenshot.ocr_text"}) {
		t.Errorf("free text in phase 7 searches %v", got)
	}
}

// Each phase has the filters of those before it. A search for one that comes later says so.
func TestFiltersComeByPhase(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]map[int]bool{
		"product:nginx": {3: false, 4: false, 5: true, 6: true},
		"vlan:30":       {3: false, 4: true, 5: true, 6: true},
		"port:22":       {3: true, 4: true, 5: true, 6: true},
	} {
		name, _, _ := strings.Cut(text, ":")
		for phase, available := range want {
			q := Parse(text, Options{Phase: phase})
			_, issues := ParseFacets(name, 5, Options{Phase: phase})
			listed := slices.Contains(Default().Fields(phase), Default().Lookup(name))
			if (q.Err() == nil) != available || (len(issues) == 0) != available || listed != available {
				t.Errorf("%s in phase %d: %v, as a facet %v, and listed %v; want available %v", text, phase, q.Err(), issues, listed, available)
			}
			if !available && q.Errors[0].Code != CodeNotAvailable {
				t.Errorf("%s in phase %d fails with %s", text, phase, q.Errors[0].Code)
			}
		}
	}
}

// The page with all filters lists them one below the other, and nobody reads a paragraph there.
func TestEachFilterIsDescribedInOneSentence(t *testing.T) {
	t.Parallel()
	for _, f := range Default().Fields(99) {
		if strings.Contains(f.Doc, ". ") || len(f.Doc) > 160 {
			t.Errorf("%s takes more than a sentence: %q", f.Name, f.Doc)
		}
	}
}

// Where the pages show people's words for a filter's values, its description doesn't explain the stored names.
func TestFilterDocsUsePeoplesWords(t *testing.T) {
	t.Parallel()
	for _, f := range Default().Fields(99) {
		if f.Spellings == nil {
			continue
		}
		for _, v := range f.Values {
			words := f.Spellings(v)
			if len(words) == 0 || words[0] == v {
				continue
			}
			if regexp.MustCompile(`\b` + regexp.QuoteMeta(v) + `\b`).MatchString(f.Doc) {
				t.Errorf("%s doc names stored value %q instead of %q: %q", f.Name, v, words[0], f.Doc)
			}
		}
	}
	if doc := Default().Lookup("ip").Doc; strings.Contains(doc, "stale") {
		t.Errorf("ip doc still says stale: %q", doc)
	}
}

func TestIndexPath(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"vendor":            "vendor",
		"vendor.probably":   "probable_vendor",
		"ip":                "bindings.ip",
		"net":               "bindings.ip",
		"http.favicon.hash": "services.http.favicon.hash",
		"ssl":               "services.ssl.text",
		"switch.port":       "locations.switch.port",
		"port.speed":        "locations.port.speed",
		"uptime":            "snmp.started_at",
		"vuln":              "services.vulns.id",
		"vuln.kev":          "services.vulns.kev",
	} {
		if got := Default().Lookup(name).IndexPath(); got != want {
			t.Errorf("%s is stored in %s, want %s", name, got, want)
		}
	}
}

func TestDropped(t *testing.T) {
	t.Parallel()
	r := Default()
	for _, name := range []string{"org", "Country", "asn", "cloud.region", "telnet.do", "http.waf"} {
		if d := r.Dropped(name); d == nil || d.Hint == "" {
			t.Errorf("Dropped(%q) = %v", name, d)
		}
	}
	for _, name := range []string{"", "port", "cloud", "telnet", "organization"} {
		if d := r.Dropped(name); d != nil {
			t.Errorf("Dropped(%q) = %v", name, d)
		}
	}
}

func TestSuggest(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"prot":         "port",
		"hostnme":      "hostname",
		"frist_seen":   "first_seen",
		"xyz":          "",
		"":             "",
		"prodcut":      "", // it exists, but not in this phase
		"os":           "",
		"completely":   "",
		"mdns.servce":  "mdns.service",
		"shodan.modul": "protocol",
	} {
		if got := Default().suggest(name, 3); got != want {
			t.Errorf("suggest(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestNewRegistryRejects(t *testing.T) {
	t.Parallel()
	data := &Field{Name: "text", Group: Service, Type: Text, Phase: 3, FreeText: true, Doc: "x"}
	field := func(change func(*Field)) *Field {
		f := &Field{Name: "thing", Type: Keyword, Phase: 3, Doc: "x"}
		change(f)
		return f
	}
	for want, fields := range map[string][]*Field{
		"no field takes free text": {},
		"no phase":                 {data, field(func(f *Field) { f.Phase = 0 })},
		"no description":           {data, field(func(f *Field) { f.Doc = "" })},
		"before its group":         {data, field(func(f *Field) { f.Group = Location })},
		"no range":                 {data, field(func(f *Field) { f.Type = Int })},
		"fixed set":                {data, field(func(f *Field) { f.Type, f.Values = Words, []string{"a"} })},
		"every clause":             {data, field(func(f *Field) { f.Always = "a" })},
		"true for some time":       {data, field(func(f *Field) { f.Within = time.Hour })},
		"can't be single-valued":   {data, field(func(f *Field) { f.Type, f.Single = Text, true })},
		"used twice":               {data, field(func(*Field) {}), field(func(f *Field) { f.Name, f.Aliases = "other", []string{"thing"} })},
		"isn't a valid name":       {data, field(func(f *Field) { f.Name = "Thing" })},
		"within one group":         {data, field(func(f *Field) { f.Type, f.FreeText = Text, true })},
		"inside the value":         {data, field(func(*Field) {}), field(func(f *Field) { f.Name = "thing.part" })},
		"store different things":   {data, field(func(*Field) {}), field(func(f *Field) { f.Name, f.Path, f.Type = "other", "thing", Words })},
		"no versions of it":        {data, field(func(f *Field) { f.Versions = "text" })},
		"only a plain keyword":     {data, field(func(f *Field) { f.Named, f.Dotted = true, true })},
		"has to be the device's":   {data, field(func(f *Field) { f.Admins, f.Group = true, Service })},
		"in days":                  {data, field(func(f *Field) { f.Days = true })},
		"or as a speed":            {data, field(func(f *Field) { f.Type, f.Max, f.Speed = Float, 1, true })},
		"a bare word can't look":   {data, field(func(f *Field) { f.Group, f.InPlain, f.Phase = Location, true, 4 })},
		"in thing":                 {data, field(func(f *Field) { f.Type = Bool }), field(func(f *Field) { f.Name, f.Path, f.Type, f.Within = "other", "thing", Bool, time.Hour })},
	} {
		if _, err := NewRegistry(fields, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got error %v, want one with %q", err, want)
		}
	}
	// A name made only of hexadecimal digits could be the start of an address.
	for _, name := range []string{"cafe", "fe80", "abc.port", "a..b", "trailing.", "sp ace", ""} {
		if validName(name) {
			t.Errorf("validName(%q) = true", name)
		}
	}
	// A Ref keeps its name and ID below its path, and leaves the rest of it free.
	for path, ok := range map[string]bool{"thing.port": true, "thing.id": false, "thing.name": false} {
		_, err := NewRegistry([]*Field{data,
			field(func(f *Field) { f.Type = Ref }),
			field(func(f *Field) { f.Name, f.Path = "other", path }),
		}, nil)
		if (err == nil) != ok {
			t.Errorf("a field stored in %s next to a Ref: %v", path, err)
		}
	}
}

// Whether a device is new depends on the time, so nobody has counted those that are.
func TestNewIsOnlyAFilter(t *testing.T) {
	t.Parallel()
	f := Default().Lookup("new")
	if f == nil || f.Type != Bool || f.Within != 24*time.Hour || f.CanFacet() {
		t.Errorf("new is %+v", f)
	}
}

// For how many days something has been running isn't in the index, so nobody has counted that. Dates would only say it
// the other way round.
func TestUptimeIsOnlyAFilter(t *testing.T) {
	t.Parallel()
	if f := Default().Lookup("uptime"); f == nil || !f.Days || f.CanFacet() {
		t.Errorf("uptime is %+v", f)
	}
}

// It would be true of no vulnerability at all if it were about one.
func TestUncheckedIsAboutTheService(t *testing.T) {
	t.Parallel()
	if f := Default().Lookup("vuln.unchecked"); f == nil || f.Group != Service || f.Type != Bool {
		t.Errorf("vuln.unchecked is %+v", f)
	}
}

// The types that people can search for are the ones that devices get.
func TestDeviceTypes(t *testing.T) {
	t.Parallel()
	f := Default().Lookup("device")
	if f == nil || f.Name != "device.type" || !slices.Equal(f.Values, classify.Types()) || !f.CanFacet() {
		t.Errorf("device is %+v", f)
	}
	if g := Default().Lookup("type"); g != f {
		t.Errorf("type is %+v", g)
	}
}

// Each value is found by every word for it, in any case, and a kind of thing by several of what that's a word for.
func TestSpellings(t *testing.T) {
	t.Parallel()
	several := map[string]string{"protocol:Mail": "imap,pop3,smtp", "protocol:Mail over TLS": "imap+ssl,pop3+ssl,smtp+ssl"} // all others are for one
	tested := 0
	for _, f := range Default().Fields(99) {
		if f.Spellings == nil {
			continue
		}
		tested++
		for _, v := range f.Values {
			words := f.Spellings(v)
			if len(words) == 0 && f.Name != "reverse_proxy" {
				t.Errorf("%s: there's no word for %s", f.Name, v)
			}
			for _, w := range append([]string{v}, words...) {
				spelled := []string{w, strings.ToUpper(w), strings.ToLower(w), " " + w + " ", strings.ReplaceAll(w, "-", " ")}
				if f.Countable {
					spelled = append(spelled, w+"s", w+"es")
				}
				for _, s := range spelled {
					q := Parse(f.Name+":"+quote(s), Options{Phase: lastPhase})
					want := f.With(v)
					if all := several[f.Name+":"+w]; all != "" {
						want = f.Name + ":" + all
					}
					if q.Err() != nil || q.Normalized != want {
						t.Errorf("%s:%q is %q, %v, want %s", f.Name, s, q.Normalized, q.Err(), want)
					}
				}
			}
		}
	}
	if tested != 7 {
		t.Errorf("%d filters have words for their values", tested)
	}
}

func TestClosest(t *testing.T) {
	t.Parallel()
	for typed, want := range map[string]string{
		"camra": "camera", "pritner": "printer", "Acces Point": "access point", "webcm": "webcam", "swich": "switch", "batery backup": "battery backup",
		// Without quotes, only the first word is the filter's.
		"access": "access point", "proxy": "proxy server", "Battery": "battery backup", "power": "power equipment", "voip": "VoIP phone",
		"toaster": "", "watch": "", "x": "", "qq": "", strings.Repeat("camera", 100): "",
	} {
		if got := Default().Lookup("type").closest(typed); got != want {
			t.Errorf("%q is most like %q, want %q", typed, got, want)
		}
	}
	for query, want := range map[string]string{
		"protocol:htpp": "did you mean http?", "protocol:remote": `did you mean "Remote Desktop"?`, "protocol:remot-desktop": `did you mean "Remote Desktop"?`, "protocol:nonsense": "", "protocol:ldaps": "", "protocol:mqtt": "",
		"os:windoes": "did you mean Windows?", "os:cisco": `did you mean "Cisco ASA"?`, "status:activ": "did you mean active?", "source:anounced": "did you mean announced?", //nolint:misspell // it is what somebody has mistyped
		"reverse_proxy:nginx": `did you mean "Nginx Proxy Manager"?`, "transport:tcq": "",
	} {
		q := Parse(query, Options{Phase: lastPhase})
		if len(q.Errors) != 1 || q.Errors[0].Code != CodeBadValue || q.Errors[0].Hint != want {
			t.Errorf("%s has the mistakes %+v, want one with the hint %q", query, q.Errors, want)
		}
	}
}

// That words look among the names of sites as well makes no query longer, and none too complex.
func TestSitesAreOneMorePlace(t *testing.T) {
	t.Parallel()
	for _, text := range []string{"wiki", "-wiki", "front desk hp printer room", "port:22 front desk hp", "port:22 -wiki"} {
		without, with := Parse(text, Options{Phase: lastPhase, WindowDays: 30}), Parse(text, Options{Phase: lastPhase, WindowDays: 30, Sites: true})
		if with.Err() != nil || !with.Sites || with.Normalized != without.Normalized || len(with.Alternatives) != len(without.Alternatives) {
			t.Errorf("%s is %q in %d ways, %v, and without %q in %d", text, with.Normalized, len(with.Alternatives), with.Err(), without.Normalized, len(without.Alternatives))
		}
		if ParseStored(with.Normalized, lastPhase).Sites {
			t.Errorf("%s has sites once it's stored", text)
		}
	}
}
