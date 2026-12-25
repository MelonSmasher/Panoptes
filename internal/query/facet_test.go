package query

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestParseFacets(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][]string{
		"port":                      {"port 5"},
		"port:10,vendor":            {"port 10", "vendor 5"},
		" Port:1 , title:1000":      {"port 1", "http.title 1000"},
		"":                          {"error 0-0 syntax"},
		"port,,vendor":              {"port 5", "vendor 5", "error 5-5 syntax"},
		"port:0":                    {"error 5-6 bad_value"},
		"port:1001,port:x":          {"error 5-9 bad_value", "error 15-16 bad_value"},
		"prot:5":                    {"error 0-4 unknown_filter"},
		"port,Net:3":                {"port 5", "error 5-8 not_a_facet"},
		"org:5":                     {"error 0-3 dropped_filter"},
		"vendor,vuln:5":             {"vendor 5", "error 7-11 not_available"},
		"all,net":                   {"error 0-3 not_a_facet", "error 4-7 not_a_facet"},
		strings.Repeat("port,", 20): {"error 0-100 too_complex"},
	} {
		facets, issues := ParseFacets(text, 5, Options{Phase: 5})
		var got []string
		for _, f := range facets {
			got = append(got, f.Field.Name+" "+number(float64(f.Size)))
		}
		for _, is := range issues {
			got = append(got, "error "+number(float64(is.Span.Start))+"-"+number(float64(is.Span.End))+" "+string(is.Code))
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%q (-want +got):\n%s", text, diff)
		}
	}
}

// TestFieldWith checks that a value from the network can't change a query it's added to.
func TestFieldWith(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"acme", "Example, Inc.", `a "quoted" name`, `back\slash\`, "x OR port:22", "x) OR (y", ">5", "-x", "a,b",
		"192.0.2.1", "*", "new\nline", "a\r\nb", `C:\new\users`, `\u000a`, `\\u000a`, "\u202eoverride",
	} {
		q := Parse("tag:a "+Default().Lookup("tag").With(value)+" tag:b", Options{})
		if err := q.Err(); err != nil {
			t.Errorf("%q: %v", value, err)
			continue
		}
		d := q.Alternatives[0].Device
		if len(q.Alternatives) != 1 || len(d) != 3 || d[1].Values[0].Str != value {
			t.Errorf("%q became %s", value, q.Normalized)
		}
		// A query is one line, also in the address of a page and in the query bar.
		if strings.ContainsAny(q.Normalized+Default().Lookup("tag").With(value), "\r\n") {
			t.Errorf("%q becomes a query of several lines: %q", value, q.Normalized)
		}
	}
}
