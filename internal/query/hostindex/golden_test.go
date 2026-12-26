package hostindex

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/internal/corpus"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// now is the time in every test.
var now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// TestGoldenCompile records the search for every query in the query package's testdata that
// has no mistakes in it. Searches are written in a short form; TestGoldenJSON has some in
// full.
func TestGoldenCompile(t *testing.T) {
	files, err := corpus.Read("../testdata/queries")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		t.Run(file.Name, func(t *testing.T) {
			var b strings.Builder
			for _, cq := range file.Queries {
				if cq.Heading != "" {
					fmt.Fprintf(&b, "%s\n\n", cq.Heading)
				}
				q := query.Parse(cq.Text, query.Options{Phase: cq.Phase, WindowDays: cq.Window})
				if q.Err() != nil {
					continue
				}
				s, err := Compile(q, Options{Visitors: true, Now: now})
				if err != nil {
					t.Fatal(err)
				}
				fmt.Fprintf(&b, "> %s\n%s\n", cq.Text, sketch(t, s.Query))
			}
			golden(t, filepath.Join("testdata/compiled", file.Name), b.String())
		})
	}
}

// TestGoldenJSON records some searches exactly as they're sent.
func TestGoldenJSON(t *testing.T) {
	var b strings.Builder
	for _, tt := range []struct {
		text      string
		highlight *Highlight
	}{
		{"", nil},
		{"vendor:acme", nil},
		{"hostname:nas", nil},
		{"port:22", nil},
		{"port:22 port:3389 -port:80 vendor:acme -tag:approved last_seen:<7d", nil},
		{"port:443 product:nginx OR product:apache", nil},
		{"port:443 vuln.kev:true -vuln:CVE-2014-0160", nil},
		{`"\"}}],\"must_not\":[{" -tag:"<script>"`, nil},
		{"ssh port:22", &Highlight{"[[", "]]"}},
		{"product:nginx -http.title:login", &Highlight{"[[", "]]"}},
		{"port:22 vendor:acme", &Highlight{"[[", "]]"}},
	} {
		q := query.Parse(tt.text, query.Options{Phase: 7})
		s, err := Compile(q, Options{Visitors: true, Now: now, Highlight: tt.highlight})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "> %s\n%s\n\n", tt.text, pretty(t, s.Query))
	}
	golden(t, "testdata/json.txt", b.String())
}

func TestGoldenFacets(t *testing.T) {
	var b strings.Builder
	for _, tt := range []struct{ query, facets string }{
		{"", "vendor,site:3,status,hostname,first_seen:12,randomized"},
		{"", "port,ip,aspace,netbios.name"},
		{"product:nginx", "port:5"},
		{"port:22 port:80 vendor:acme -transport:udp", "product:5,vendor:5"},
		{"port:22 OR (port:80 product:nginx)", "product:5"},
		{"port:22 OR vendor:acme", "port:5"},
		{"-port:22", "port:5"},
		{"port:443", "vuln:5"},
		{"port:443 vuln.kev:true", "vuln.severity:5"},
		{"port:443 vuln.kev:true vuln.suppressed:true", "vuln:5,port:5"},
		{"port:443 -vuln.kev:true", "vuln:5"},
		{"port:443 -vuln.kev:true vuln.suppressed:true", "vuln:5"},
		{"-vuln.kev:true vuln.suppressed:true,false OR port:22 OR vuln.epss:>0.9", "vuln:5"},
		{"port:443", "ssl.cert.expires:5"},
	} {
		q := query.Parse(tt.query, query.Options{Phase: 6})
		facets, issues := query.ParseFacets(tt.facets, 5, query.Options{Phase: 6})
		if len(issues) > 0 {
			t.Fatal(issues)
		}
		aggs, err := Facets(q, facets, Options{Visitors: true, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "> %s\n  by %s\n%s\n\n", tt.query, tt.facets, pretty(t, aggs))
	}
	golden(t, "testdata/facets.txt", b.String())
}

// TestGoldenIndex records the index of the first phase that has one, and of the last.
func TestGoldenIndex(t *testing.T) {
	for _, phase := range []int{3, 7} {
		golden(t, fmt.Sprintf("testdata/index-phase%d.json", phase), pretty(t, Index(query.Default(), phase))+"\n")
	}
}

// sketch writes a search in a short form, one alternative to a line. A nested query is
// path[...], or path#name[...] if it reports its matches. Anything it doesn't know is
// written as JSON.
func sketch(t *testing.T, q Object) string {
	t.Helper()
	var plain any
	if err := json.Unmarshal(JSON(q), &plain); err != nil {
		t.Fatal(err)
	}
	top := plain.(map[string]any)
	if b, ok := top["bool"].(map[string]any); ok && b["_name"] == nil {
		var lines string
		for _, way := range b["should"].([]any) {
			lines += "  " + sketchQuery(way) + "\n"
		}
		return lines
	}
	return "  " + sketchQuery(plain) + "\n"
}

func sketchQuery(v any) string {
	q, _ := v.(map[string]any)
	for kind, body := range q {
		b, _ := body.(map[string]any)
		if len(q) != 1 || b == nil {
			break
		}
		switch kind {
		case "match_all":
			return "anything"
		case "term", "terms", "match", "match_phrase", "match_phrase_prefix", "range", "prefix":
			for path, value := range b {
				if len(b) == 1 {
					return path + map[string]string{
						"term": " is ", "terms": " in ", "match": " matches ", "match_phrase": " has ", "range": " ", "prefix": " begins with ", "match_phrase_prefix": " has words that begin with ",
					}[kind] + oneLine(value)
				}
			}
		case "nested":
			name := ""
			if ih, ok := b["inner_hits"].(map[string]any); ok {
				name = "#" + ih["name"].(string)
			}
			return b["path"].(string) + name + "[" + sketchQuery(b["query"]) + "]"
		case "bool":
			if s, ok := b["should"].([]any); ok && len(b) == 2 {
				var ways []string
				for _, w := range s {
					ways = append(ways, sketchQuery(w))
				}
				return "(" + strings.Join(ways, " OR ") + ")"
			}
			var all []string
			if name, ok := b["_name"].(string); ok {
				all = append(all, name+":")
			}
			for _, f := range asList(b["filter"]) {
				all = append(all, "+"+sketchQuery(f))
			}
			for _, n := range asList(b["must_not"]) {
				all = append(all, "-"+sketchQuery(n))
			}
			for _, s := range asList(b["should"]) { // a named list of alternatives
				all = append(all, "|"+sketchQuery(s))
			}
			return "{" + strings.Join(all, " ") + "}"
		}
	}
	return oneLine(v)
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

// pretty writes JSON for people to review: indented, but with anything short on one line.
func pretty(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var plain any
	if err := json.Unmarshal(raw, &plain); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	write(&b, plain, "")
	return b.String()
}

func write(b *strings.Builder, v any, indent string) {
	const width = 100
	short := oneLine(v)
	if len(indent)+len(short) <= width {
		b.WriteString(short)
		return
	}
	deeper := indent + "  "
	switch v := v.(type) {
	case map[string]any:
		b.WriteString("{\n")
		for i, k := range sortedKeys(v) {
			if i > 0 {
				b.WriteString(",\n")
			}
			b.WriteString(deeper + oneLine(k) + ": ")
			write(b, v[k], deeper)
		}
		b.WriteString("\n" + indent + "}")
	case []any:
		b.WriteString("[\n")
		for i, e := range v {
			if i > 0 {
				b.WriteString(",\n")
			}
			b.WriteString(deeper)
			write(b, e, deeper)
		}
		b.WriteString("\n" + indent + "]")
	default:
		b.WriteString(short)
	}
}

func oneLine(v any) string {
	switch v := v.(type) {
	case map[string]any:
		var parts []string
		for _, k := range sortedKeys(v) {
			parts = append(parts, oneLine(k)+": "+oneLine(v[k]))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case []any:
		var parts []string
		for _, e := range v {
			parts = append(parts, oneLine(e))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	default:
		var b strings.Builder
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		if err := e.Encode(v); err != nil {
			panic(err)
		}
		return strings.TrimSuffix(b.String(), "\n")
	}
}

func sortedKeys(m map[string]any) []string {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func golden(t *testing.T, path, got string) {
	t.Helper()
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Errorf("%s changed (-want +got). If that's right, run: ws golden\n%s", path, diff)
	}
}

// TestStoredQueriesFindTheSame compares what queries come to that were stored with the first meaning with what they came to
// then. The files in testdata/meaning1 are from that time, and stay as they are.
func TestStoredQueriesFindTheSame(t *testing.T) {
	files, err := corpus.Read("../testdata/queries")
	if err != nil {
		t.Fatal(err)
	}
	// Unqualified vulnerability filters now also search records kept on the device.
	// Freeze just the affected plans separately so updating the compiler goldens
	// cannot silently change how stored queries work.
	devicePlans, err := os.ReadFile("testdata/meaning1-device.txt")
	if err != nil {
		t.Fatal(err)
	}
	device := make(map[string]string)
	for _, entry := range strings.Split(strings.TrimSpace(string(devicePlans)), "\n\n") {
		text, plan, ok := strings.Cut(entry, "\n")
		if !ok || !strings.HasPrefix(text, "> ") {
			t.Fatalf("invalid stored query plan: %q", entry)
		}
		device[strings.TrimPrefix(text, "> ")] = plan
	}
	compared, words := 0, 0
	for _, file := range files {
		raw, err := os.ReadFile(filepath.Join("testdata/meaning1", file.Name)) //nolint:gosec // it's one of ours
		if err != nil {
			t.Fatal(err)
		}
		then := strings.Split("\n"+string(raw), "\n> ")[1:]
		for _, cq := range file.Queries {
			// Those that have been added since weren't there, and those with a mistake never were.
			if len(then) == 0 || !strings.HasPrefix(then[0], cq.Text+"\n") {
				continue
			}
			want, _, _ := strings.Cut(strings.TrimPrefix(then[0], cq.Text+"\n"), "\n\n")
			then = then[1:]
			if plan, ok := device[cq.Text]; ok {
				want = plan
			}
			updated := query.Update(cq.Text, 1)
			if compared++; updated != cq.Text {
				words++
			}
			q := query.Parse(updated, query.Options{Phase: cq.Phase, WindowDays: cq.Window})
			if q.Err() != nil {
				t.Errorf("%s: %s, which it is now, has a mistake: %v", cq.Text, updated, q.Err())
				continue
			}
			s, err := Compile(q, Options{Visitors: true, Now: now})
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(strings.TrimRight(want, "\n"), strings.TrimRight(sketch(t, s.Query), "\n")); diff != "" {
				t.Errorf("%s, as %s, finds something else (-then +now):\n%s", cq.Text, updated, diff)
			}
		}
		if len(then) > 0 {
			t.Errorf("%s: %d queries from then aren't compared, the first is %.60s", file.Name, len(then), then[0])
		}
	}
	if compared < 300 || words < 30 {
		t.Errorf("only %d are compared, and %d of them have bare words", compared, words)
	}
}
