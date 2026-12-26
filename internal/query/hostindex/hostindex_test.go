package hostindex

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/internal/corpus"
)

// paths lists every path in an index's mapping that can be searched, with its type. A part
// of a field that's only stored for facets has the type "facet", the one for parts of hardware
// addresses "mac ends", and those for parts of names "beginnings".
func paths(phase int) map[string]string {
	out := map[string]string{}
	var walk func(props Object, prefix string)
	walk = func(props Object, prefix string) {
		for name, p := range props {
			prop, path := p.(Object), prefix+name
			if inner, ok := prop["properties"].(Object); ok {
				walk(inner, path+".")
			}
			if typ, ok := prop["type"].(string); ok {
				out[path] = typ
			}
			if parts, ok := prop["fields"].(Object); ok {
				for part, pp := range parts {
					typ := pp.(Object)["type"].(string)
					switch pp.(Object)["analyzer"] {
					case "mac_ends":
						typ = "mac ends"
					case "starts", "inside":
						typ = "beginnings"
					}
					if pp.(Object)["index"] == false {
						typ = "facet"
					}
					out[path+"."+part] = typ
				}
			}
		}
	}
	walk(Index(query.Default(), phase)["mappings"].(Object)["properties"].(Object), "")
	return out
}

// checkQuery checks that a search is made only of the parts the compiler means to use, on
// fields the index has, with the user's text nowhere but in values. It returns the number
// of conditions, counted at least as strictly as the index does.
func checkQuery(v any, mapped map[string]string) (int, error) {
	q, ok := v.(map[string]any)
	if !ok || len(q) != 1 {
		return 0, fmt.Errorf("not a query: %s", oneLine(v))
	}
	for kind, body := range q {
		b, ok := body.(map[string]any)
		if !ok {
			return 0, fmt.Errorf("%s has no body", kind)
		}
		switch kind {
		case "match_all":
			return 1, nil
		case "bool":
			n := 0
			for key, clauses := range b {
				switch key {
				case "_name", "minimum_should_match":
					continue
				case "filter", "must_not", "should":
				default:
					return 0, fmt.Errorf("unexpected %q in a bool", key)
				}
				for _, c := range clauses.([]any) {
					m, err := checkQuery(c, mapped)
					if err != nil {
						return 0, err
					}
					n += m
				}
			}
			return n, nil
		case "nested":
			if path, _ := b["path"].(string); mapped[path] != "nested" {
				return 0, fmt.Errorf("%q isn't nested", path)
			}
			for key := range b {
				if !slices.Contains([]string{"path", "query", "score_mode", "inner_hits"}, key) {
					return 0, fmt.Errorf("unexpected %q in a nested query", key)
				}
			}
			n, err := checkQuery(b["query"], mapped)
			return n + 1, err
		case "term", "terms", "match", "match_phrase", "match_phrase_prefix", "range", "prefix":
			if len(b) != 1 {
				return 0, fmt.Errorf("a %s on %d fields", kind, len(b))
			}
			for path, value := range b {
				want := map[string][]string{
					"term":   {"keyword", "integer", "double", "boolean", "ip"},
					"terms":  {"keyword", "integer", "double", "boolean", "ip", "mac ends"},
					"prefix": {"mac ends", "beginnings", "text"},

					"match_phrase_prefix": {"beginnings", "text"},
					"match":               {"text"},
					"match_phrase":        {"text"},
					"range":               {"integer", "double", "date"},
				}[kind]
				if !slices.Contains(want, mapped[path]) {
					return 0, fmt.Errorf("a %s on %q, which is %q", kind, path, mapped[path])
				}
				if m, ok := value.(map[string]any); ok != (kind == "range" || kind == "match_phrase_prefix") {
					return 0, fmt.Errorf("a %s for %s", kind, oneLine(value))
				} else if ok && kind == "range" {
					for key := range m {
						if !slices.Contains([]string{"gt", "gte", "lt", "lte"}, key) {
							return 0, fmt.Errorf("unexpected %q in a range", key)
						}
					}
				}
				// A list of addresses is one condition, but each range in one is another.
				if l, ok := value.([]any); ok && mapped[path] == "ip" {
					return 1 + strings.Count(oneLine(l), "/"), nil
				}
			}
			return 1, nil
		case "regexp":
			for path, value := range b {
				m, _ := value.(map[string]any)
				if pattern, _ := m["value"].(string); len(b) != 1 || len(m) != 2 || m["flags"] != "NONE" || pattern == "" || len(pattern) > 1000 || mapped[path] != "keyword" {
					return 0, fmt.Errorf("a regexp for %s on %q, which is %q", oneLine(value), path, mapped[path])
				}
			}
			return 1, nil
		default:
			return 0, fmt.Errorf("unexpected query %q", kind)
		}
	}
	return 0, nil
}

func decode(t testing.TB, o Object) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(JSON(o), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// FuzzCompile checks that whatever the user types, the search keeps the shape it should
// have and stays within the index's limits.
func FuzzCompile(f *testing.F) {
	files, err := corpus.Read("../testdata/queries")
	if err != nil {
		f.Fatal(err)
	}
	for _, file := range files {
		for _, cq := range file.Queries {
			f.Add(cq.Text, cq.Phase, cq.Window)
		}
	}
	for _, field := range query.Default().Fields(7) {
		f.Add("vuln:CVE-2014-0160 "+field.With(field.Example), 7, 0)
		f.Add("vuln:CVE-2014-0160 "+field.Name+":"+field.Example, 7, 0)
	}
	f.Add(`"\"}}]}" -"{\"match_all\":{}}" vendor:"*" tag:"/.*/"`, 3, 30)
	f.Fuzz(func(t *testing.T, text string, phase, window int) {
		phase = min(max(phase, 3), 7)
		q := query.Parse(text, query.Options{Phase: phase, WindowDays: window})
		if q.Err() != nil {
			return
		}
		s, err := Compile(q, Options{Now: now})
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		n, err := checkQuery(decode(t, s.Query), paths(phase))
		if err != nil {
			t.Errorf("%q: %v", text, err)
		}
		if n > 1024 {
			t.Errorf("%q comes to %d conditions", text, n)
		}
	})
}

// TestEveryFieldIsStored checks that each field's search and facet use what the index has.
func TestEveryFieldIsStored(t *testing.T) {
	t.Parallel()
	for phase := 3; phase <= 7; phase++ {
		mapped := paths(phase)
		for _, f := range query.Default().Fields(phase) {
			if !f.CanFacet() {
				if _, err := Facets(query.Parse("", query.Options{}), []query.Facet{{Field: f, Size: 5}}, Options{Now: now}); err == nil {
					t.Errorf("%s was accepted as a facet", f.Name)
				}
				continue
			}
			typ := mapped[facetPath(f)]
			if !slices.Contains([]string{"facet", "keyword", "integer", "double", "boolean", "ip", "date"}, typ) {
				t.Errorf("phase %d: values of %s can't be counted: %s is %q", phase, f.Name, facetPath(f), typ)
			}
		}
	}
}

func TestCompileRefusesErrors(t *testing.T) {
	t.Parallel()
	q := query.Parse("prot:22", query.Options{})
	if _, err := Compile(q, Options{Now: now}); err == nil || err.Error() != q.Err().Error() {
		t.Errorf("Compile returned %v, want %v", err, q.Err())
	}
	if _, err := Facets(q, nil, Options{Now: now}); err == nil {
		t.Error("Facets accepted a query with errors")
	}
}

func TestWideNetworks(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"net:0.0.0.0/0":                     `bindings.ip is "0.0.0.0/0"`,
		"net:::/0":                          `{+bindings.ip is "::/0" -bindings.ip is "0.0.0.0/0"}`,
		"net:::/64":                         `{+bindings.ip is "::/64" -bindings.ip is "0.0.0.0/0"}`,
		"net:::/100":                        `bindings.ip is "::/100"`,
		"net:2000::/3":                      `bindings.ip is "2000::/3"`,
		"net:::/0,192.0.2.0/24,fd00::/8":    `({+bindings.ip is "::/0" -bindings.ip is "0.0.0.0/0"} OR bindings.ip in ["192.0.2.0/24", "fd00::/8"])`,
		"net:0.0.0.0/0,::/0 aspace:nowhere": `{+({+bindings.ip is "::/0" -bindings.ip is "0.0.0.0/0"} OR bindings.ip is "0.0.0.0/0") +(bindings.aspace.name is "nowhere" OR bindings.aspace.id is "nowhere")}`,
	} {
		q := query.Parse(text, query.Options{})
		s, err := Compile(q, Options{Now: now, Visitors: true})
		if err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		want = "  {0: +bindings#0.binding.0[" + want + "]}\n"
		if got := sketch(t, s.Query); got != want {
			t.Errorf("%s\n got %s want %s", text, got, want)
		}
	}
}

func TestHolders(t *testing.T) {
	t.Parallel()
	got := sketchQuery(decode(t, Holders(netip.MustParseAddr("::ffff:192.0.2.1"), StateOpen)))
	want := `bindings[{+bindings.ip is "192.0.2.1" +bindings.state is "open"}]`
	if got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestMatches(t *testing.T) {
	t.Parallel()
	q := query.Parse("(port:443 vuln.kev:true ssh) OR (tag:a port:443 http) OR (tag:b port:80)", query.Options{Phase: 6})
	s, err := Compile(q, Options{Now: now, Highlight: &Highlight{"<", ">"}})
	if err != nil {
		t.Fatal(err)
	}
	// The device matches the first two alternatives. OpenSearch also reports what would
	// have matched the third.
	const response = `{
		"matched_queries": ["0", "1"],
		"inner_hits": {
			"0.service.0": {"hits": {"hits": [{
				"_nested": {"field": "services", "offset": 3},
				"highlight": {"services.data": ["<ssh> over http"]},
				"inner_hits": {"0.service.0.vulnerability.0": {"hits": {"hits": [
					{"_nested": {"field": "services", "offset": 3, "_nested": {"field": "vulns", "offset": 2}}},
					{"_nested": {"field": "services", "offset": 3, "_nested": {"field": "vulns", "offset": 0}}}
				]}}}
			}]}},
			"1.service.0": {"hits": {"hits": [
				{"_nested": {"field": "services", "offset": 3}, "highlight": {"services.data": ["ssh over <http>"]}},
				{"_nested": {"field": "services", "offset": 1}, "highlight": {"services.data": ["<http>"]}}
			]}},
			"2.service.0": {"hits": {"hits": [{"_nested": {"field": "services", "offset": 0}}]}},
			"unheard.of": {"hits": {"hits": [{"_nested": {"field": "services", "offset": 9}}]}}
		}
	}`
	var h Hit
	if err := json.Unmarshal([]byte(response), &h); err != nil {
		t.Fatal(err)
	}
	want := []Match{
		{Group: query.Service, Offset: 1, Highlight: map[string][]string{"services.data": {"<http>"}}},
		{Group: query.Service, Offset: 3,
			Highlight: map[string][]string{"services.data": {"<ssh> over http", "ssh over <http>"}},
			Inside:    []Match{{Group: query.Vulnerability, Offset: 0}, {Group: query.Vulnerability, Offset: 2}},
		},
	}
	if diff := cmp.Diff(want, s.Matches(h)); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

// reported lists the parts of a query that report their matches, and how many each does.
func reported(v any) map[string]float64 {
	all := map[string]float64{}
	switch v := v.(type) {
	case map[string]any:
		if ih, ok := v["inner_hits"].(map[string]any); ok {
			all[ih["name"].(string)] = ih["size"].(float64)
		}
		for _, x := range v {
			maps.Copy(all, reported(x))
		}
	case []any:
		for _, x := range v {
			maps.Copy(all, reported(x))
		}
	}
	return all
}

func TestEvery(t *testing.T) {
	t.Parallel()
	q := query.Parse("(port:443 vuln.kev:true ip:192.0.2.1) OR (port:80 -port:23)", query.Options{Phase: 6})
	for _, tt := range []struct {
		every *query.Group
		want  map[string]float64
	}{
		{nil, map[string]float64{"0.service.0": maxMatches, "0.service.0.vulnerability.0": maxMatches, "0.binding.1": maxMatches, "1.service.0": maxMatches}},
		{query.Service, map[string]float64{"0.service.0": MaxEvery, "1.service.0": MaxEvery}},
	} {
		s, err := Compile(q, Options{Now: now, Every: tt.every})
		if err != nil {
			t.Fatal(err)
		}
		var plain any
		if err := json.Unmarshal(JSON(s.Query), &plain); err != nil {
			t.Fatal(err)
		}
		got := reported(plain)
		if !maps.Equal(got, tt.want) || len(s.groups) != len(tt.want) {
			t.Errorf("it reports %v, and knows of %d groups; want %v", got, len(s.groups), tt.want)
		}
	}
}

func TestBuckets(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		result string
		want   []Bucket
	}{
		"device field": {`{"buckets": [{"key": "Acme, Inc.", "doc_count": 7}]}`, []Bucket{{"Acme, Inc.", 7}}},
		"nested field": {
			`{"doc_count": 9, "matched": {"doc_count": 9, "values": {"buckets": [
				{"key": 22, "doc_count": 8, "devices": {"doc_count": 5}},
				{"key": -573771547, "doc_count": 1, "devices": {"doc_count": 1}}]}}}`,
			[]Bucket{{"22", 5}, {"-573771547", 1}}},
		"inside a nested field": {
			`{"matched": {"inner": {"matched": {"values": {"buckets": [
				{"key": 1, "key_as_string": "true", "doc_count": 3, "devices": {"doc_count": 2}}]}}}}}`,
			[]Bucket{{"true", 2}}},
		"time": {`{"interval": "1d", "buckets": [{"key": 1796083200000, "key_as_string": "2026-12-01T00:00:00.000Z", "doc_count": 4}]}`,
			[]Bucket{{"2026-12-01T00:00:00.000Z", 4}}},
		"nothing": {`{"buckets": []}`, nil},
	} {
		got, err := Buckets(json.RawMessage(tt.result))
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if diff := cmp.Diff(tt.want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", name, diff)
		}
	}
	for _, bad := range []string{`{"matched": {}}`, `[]`, ``} {
		if _, err := Buckets(json.RawMessage(bad)); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	var syntax *json.SyntaxError
	if _, err := Buckets(json.RawMessage("{")); !errors.As(err, &syntax) {
		t.Errorf("the cause is lost: %v", err)
	}
}

// TestLongestQueries checks the most demanding queries the parser accepts.
func TestLongestQueries(t *testing.T) {
	t.Parallel()
	var names []string
	for i := range 390 {
		names = append(names, fmt.Sprintf("h%d", i))
	}
	for name, text := range map[string]string{
		"alternatives": strings.Repeat("(hostname:a OR hostname:b) ", 5),
		"names":        "hostname:" + strings.Join(names, ","),
		"everything":   strings.TrimSpace(strings.Repeat("all:a ", 120)),
		"exclusions":   strings.TrimSpace(strings.Repeat("-port:1 ", 390)),
	} {
		q := query.Parse(text, query.Options{Phase: 7, WindowDays: 30})
		if err := q.Err(); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		s, err := Compile(q, Options{Now: now})
		if err != nil {
			t.Fatal(err)
		}
		n, err := checkQuery(decode(t, s.Query), paths(7))
		if err != nil || n > 1024 {
			t.Errorf("%s: %d conditions, %v", name, n, err)
		}
	}
}

func TestOffsets(t *testing.T) {
	t.Parallel()
	var h Hit
	if err := json.Unmarshal([]byte(`{"inner_hits": {
		"exploited": {"hits": {"hits": [{"_nested": {"field": "services", "offset": 3}}, {"_nested": {"field": "services", "offset": 0}}]}},
		"0.service.0": {"hits": {"hits": [{"_nested": {"field": "services", "offset": 1}}]}}
	}}`), &h); err != nil {
		t.Fatal(err)
	}
	if got, want := h.Offsets("exploited"), map[int]bool{0: true, 3: true}; !maps.Equal(got, want) {
		t.Errorf("the positions are %v, want %v", got, want)
	}
	if got := h.Offsets("another"); len(got) != 0 {
		t.Errorf("under another name there are %v", got)
	}
}

// A silent search finds the same devices, and doesn't have the index list what matched.
func TestSilent(t *testing.T) {
	t.Parallel()
	q := query.Parse("port:22 ip:192.0.2.1 vuln.kev:true", query.Options{Phase: 7})
	loud, err := Compile(q, Options{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	silent, err := Compile(q, Options{Now: now, Silent: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(reported(decode(t, loud.Query))) != 3 || len(reported(decode(t, silent.Query))) != 0 {
		t.Errorf("they report %v and %v", reported(decode(t, loud.Query)), reported(decode(t, silent.Query)))
	}
	if diff := cmp.Diff(withoutHits(decode(t, loud.Query)), decode(t, silent.Query)); diff != "" {
		t.Errorf("it isn't the same search (-loud +silent):\n%s", diff)
	}
}

func withoutHits(v any) any {
	switch v := v.(type) {
	case map[string]any:
		delete(v, "inner_hits")
		for k := range v {
			v[k] = withoutHits(v[k])
		}
	case []any:
		for i := range v {
			v[i] = withoutHits(v[i])
		}
	}
	return v
}

// A bare word looks in who made a device and its model, by what a word begins with, and not in what's only probable, or
// in who has its MAC address.
func TestBareWordsFindMakers(t *testing.T) {
	t.Parallel()
	s, err := Compile(query.Parse("syno", query.Options{Phase: 7}), Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := string(JSON(s.Query))
	for _, want := range []string{`{"prefix":{"maker":"syno"}}`, `{"prefix":{"model":"syno"}}`} {
		if !strings.Contains(got, want) {
			t.Errorf("%s isn't in %s", want, got)
		}
	}
	for _, not := range []string{"maker_probably", "model_probably", `"vendor"`} {
		if strings.Contains(got, not) {
			t.Errorf("a bare word looks in %s", not)
		}
	}
}

func TestTopLevelVulnsCompileAndFacets(t *testing.T) {
	t.Parallel()
	// Pure vuln query and negated bare word + vuln query compile against top-level "vulns"
	// (silent mode omits the service inner_hits branch).
	for _, text := range []string{"vuln:CVE-2026-0001", "-vuln:CVE-2026-0001", "vuln.kev:true vuln.severity:critical", "-cisco vuln.kev:true"} {
		s, err := Compile(query.Parse(text, query.Options{Phase: 7}), Options{Now: now, Silent: true})
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		got := string(JSON(s.Query))
		if !strings.Contains(got, `"path":"vulns"`) {
			t.Errorf("%s (silent): expected top-level vulns path, got %s", text, got)
		}
		if strings.Contains(got, `"path":"services.vulns"`) {
			t.Errorf("%s (silent): unexpected services.vulns path, got %s", text, got)
		}
		loud, err := Compile(query.Parse(text, query.Options{Phase: 7}), Options{Now: now})
		if err != nil {
			t.Fatalf("%s (loud): %v", text, err)
		}
		if loudJSON := string(JSON(loud.Query)); !strings.Contains(loudJSON, `"path":"vulns"`) {
			t.Errorf("%s (loud): expected top-level vulns path, got %s", text, loudJSON)
		}
	}
	// Service-scoped query stays on services.vulns, and Exploited stays on services.vulns.
	s, err := Compile(query.Parse("port:443 vuln.kev:true", query.Options{Phase: 7}), Options{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(JSON(s.Query)); !strings.Contains(got, `"path":"services.vulns"`) {
		t.Errorf("port:443 vuln.kev:true: expected services.vulns, got %s", got)
	}
	if got := string(JSON(Exploited("exp"))); !strings.Contains(got, `"path":"services.vulns"`) {
		t.Errorf("Exploited must stay on services.vulns, got %s", got)
	}

	// Unscoped facet uses top-level "vulns"; service-scoped facet stays on "services.vulns".
	facets, issues := query.ParseFacets("vuln:5", 5, query.Options{Phase: 7})
	if len(issues) > 0 {
		t.Fatal(issues)
	}
	unscoped, err := Facets(query.Parse("", query.Options{Phase: 7}), facets, Options{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(JSON(unscoped)); !strings.Contains(got, `"path":"vulns"`) || strings.Contains(got, `"path":"services.vulns"`) {
		t.Errorf("unscoped vuln facet: got %s", got)
	}
	scoped, err := Facets(query.Parse("product:nginx", query.Options{Phase: 7}), facets, Options{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(JSON(scoped)); !strings.Contains(got, `"path":"services.vulns"`) {
		t.Errorf("service-scoped vuln facet: got %s", got)
	}
}
