package api

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// Whoever adds a call for programs puts it into programCalls, and then it has its route, its place in the file, and one on the page.
func TestEveryCallForProgramsIsInTheTable(t *testing.T) {
	t.Parallel()
	// These two are for our own senders, which come with Panoptes.
	ours := []string{networkPostPattern, leasesPattern}
	var known, described []string
	for name, c := range calls {
		if c.least == programs && !slices.Contains(ours, name) {
			known = append(known, name)
		}
	}
	for _, c := range programCalls() {
		described = append(described, c.pattern)
	}
	slices.Sort(known)
	slices.Sort(described)
	if diff := cmp.Diff(known, described); diff != "" {
		t.Errorf("the calls that take a key, and those of programCalls (-calls +programCalls):\n%s", diff)
	}
}

// A program goes by the codes, so each one is in the file.
func TestEveryCodeIsInTheTable(t *testing.T) {
	t.Parallel()
	var source []byte
	for _, name := range []string{"script.go", "script_keys.go"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		source = append(source, raw...)
	}
	sent, described := map[string]bool{}, map[string]bool{}
	for _, m := range regexp.MustCompile(`Code: +"(\w+)"|"code":"(\w+)"|(?:deny|scriptIssue)\(http\.\w+, "(bad_")?(\w*)`).FindAllStringSubmatch(string(source), -1) {
		switch {
		case m[3] != "": // "bad_"+name
			for _, name := range []string{"end", "cut"} {
				sent["bad_"+name] = true
			}
		default:
			sent[m[1]+m[2]+m[4]] = true
		}
	}
	for _, c := range programCalls() {
		for _, p := range c.problems {
			if c.key == forSearching {
				described[p.code] = true
			}
		}
	}
	if diff := cmp.Diff(slices.Sorted(maps.Keys(sent)), slices.Sorted(maps.Keys(described))); diff != "" || len(sent) < 10 {
		t.Errorf("the codes that are sent, and those of programCalls (-sent +programCalls):\n%s", diff)
	}
}

// The page's sample has the file as the server sends it.
const openAPIGolden = "../../web/src/pages/api/data/sample/openapi.json"

func TestOpenAPI(t *testing.T) {
	t.Parallel()
	file, err := describeCalls(programCalls())
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.MkdirAll(filepath.Dir(openAPIGolden), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(openAPIGolden, file, 0o644); err != nil { //nolint:gosec // it's a file of the repository
			t.Fatal(err)
		}
	}
	golden, err := os.ReadFile(openAPIGolden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(golden, file) {
		t.Errorf("%s isn't what the server sends. After a change that's meant, run: go test ./internal/api -run '^TestOpenAPI$' -update\n%s", openAPIGolden, cmp.Diff(string(golden), string(file)))
	}

	official := checkerFrom(t, "testdata/openapi-3.1.json")
	whole := asJSON(t, file)
	if wrong := official.check(official.root, whole, "", false).wrong; len(wrong) > 0 {
		t.Errorf("it isn't OpenAPI 3.1:\n%s", strings.Join(wrong, "\n"))
	}
	// What's in "schema" is beyond the official one. Our own checker knows every word that ours have.
	ours := checker{t: t, root: whole.(map[string]any)}
	seen := map[string]bool{}
	for _, c := range programCalls() {
		method, path := c.address()
		call := dig(whole, "paths", path, strings.ToLower(method))
		id := dig(call, "operationId").(string)
		if seen[id] || id != c.id {
			t.Errorf("%s is called %q", c.pattern, id)
		}
		seen[id] = true
		var inPath []string
		params, _ := dig(call, "parameters").([]any)
		for _, p := range params {
			if dig(p, "in") == "path" {
				inPath = append(inPath, "{"+dig(p, "name").(string)+"}")
			}
			for _, of := range []string{"example", "default"} {
				from := p
				if of == "default" {
					from = dig(p, "schema")
				}
				if v := dig(from, of); v != nil {
					if wrong := ours.check(dig(p, "schema"), v, of+" of "+dig(p, "name").(string), true).wrong; len(wrong) > 0 {
						t.Errorf("%s: %s", id, strings.Join(wrong, "\n"))
					}
				}
			}
		}
		if diff := cmp.Diff(regexp.MustCompile(`{\w+}`).FindAllString(path, -1), inPath); diff != "" {
			t.Errorf("%s: the parts of its path, and its parameters:\n%s", path, diff)
		}
		// The page shows it until somebody has an answer of their own.
		if c.file != nil {
			rows, err := csv.NewReader(strings.NewReader(dig(call, "responses", "200", "content", "text/csv", "example").(string))).ReadAll()
			if err != nil || len(rows) != 3 || !slices.Equal(rows[0], c.file.columns["device"]) {
				t.Errorf("%s: the example is %v, %v", id, rows, err)
			}
		} else {
			ours.fits(id, http.StatusOK, "application/json", c.exampleJSON(t))
		}
		if body := dig(call, "requestBody", "content", "application/json"); body != nil {
			if wrong := ours.check(dig(body, "schema"), dig(body, "example"), "example", true).wrong; len(wrong) > 0 {
				t.Errorf("%s: %s", id, strings.Join(wrong, "\n"))
			}
		}
	}
	// Whatever is in a schema is found from an answer, and says what it is.
	raw := string(file)
	for name, s := range dig(whole, "components", "schemas").(map[string]any) {
		if !strings.Contains(raw, `"#/components/schemas/`+name+`"`) {
			t.Errorf("nothing leads to %s", name)
		}
		for field, is := range dig(s, "properties").(map[string]any) {
			if about, _ := dig(is, "description").(string); about == "" || strings.HasSuffix(about, ".") {
				t.Errorf("%s.%s says %q", name, field, about)
			}
		}
	}
}

func (c programCall) exampleJSON(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(c.example)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A checker that finds nothing wrong could also be one that doesn't look.
func TestOpenAPIChecker(t *testing.T) {
	t.Parallel()
	file, err := describeCalls(programCalls())
	if err != nil {
		t.Fatal(err)
	}
	official := checkerFrom(t, "testdata/openapi-3.1.json")
	for what, breaks := range map[string]func(whole map[string]any){
		"another version":          func(w map[string]any) { w["openapi"] = "3.0.0" },
		"no title":                 func(w map[string]any) { delete(w["info"].(map[string]any), "title") },
		"a word that there isn't":  func(w map[string]any) { w["routes"] = map[string]any{} },
		"a path without a slash":   func(w map[string]any) { w["paths"].(map[string]any)["search"] = map[string]any{} },
		"a parameter from nowhere": func(w map[string]any) { first(w)["in"] = "body" },
		"a parameter without one":  func(w map[string]any) { delete(first(w), "schema") },
		"an answer without a word": func(w map[string]any) {
			delete(dig(w, "paths", "/api/v1/count", "get", "responses", "200").(map[string]any), "description")
		},
		"a status that there isn't": func(w map[string]any) {
			dig(w, "paths", "/api/v1/count", "get", "responses").(map[string]any)["ok"] = map[string]any{"description": "x"}
		},
		"a key without a kind": func(w map[string]any) {
			delete(dig(w, "components", "securitySchemes", "searchKey").(map[string]any), "scheme")
		},
		"a name with a space": func(w map[string]any) { dig(w, "components", "schemas").(map[string]any)["A name"] = map[string]any{} },
	} {
		whole := asJSON(t, file).(map[string]any)
		breaks(whole)
		if len(official.check(official.root, whole, "", false).wrong) == 0 {
			t.Errorf("with %s, nothing is wrong", what)
		}
	}
	ours := checker{t: t, root: asJSON(t, file).(map[string]any)}
	for answer, right := range map[string]bool{
		`{"schema_version": 1, "query": "", "found": 3}`:                                                                           true,
		`{"schema_version": 1, "query": "", "found": 3, "warnings": [{"code": "x", "message": "y", "at": [1, 2]}]}`:                true,
		`{"schema_version": 1, "query": "", "found": 3, "warnings": [{"code": "x", "message": "y", "at": [1]}]}`:                   false,
		`{"schema_version": 1, "query": "", "found": 3, "warnings": [{"code": "x"}]}`:                                              false,
		`{"schema_version": 1, "query": "", "found": "3"}`:                                                                         false,
		`{"schema_version": 1, "query": "", "found": 3.5}`:                                                                         false,
		`{"schema_version": 1, "query": ""}`:                                                                                       false,
		`{"schema_version": 1, "query": "", "found": 3, "more": true}`:                                                             false,
		`{"schema_version": 1, "query": "", "found": 3, "warnings": null}`:                                                         false,
		`{"schema_version": 1, "query": "", "found": 3, "warnings": [{"code": "x", "message": "y", "at": [1, 2], "status": 400}]}`: false,
	} {
		schema := map[string]any{"$ref": "#/components/schemas/CountAnswer"}
		if wrong := ours.check(schema, asJSON(t, []byte(answer)), "", true).wrong; (len(wrong) == 0) != right {
			t.Errorf("%s: %q", answer, wrong)
		}
	}
}

func first(whole map[string]any) map[string]any {
	return dig(whole, "paths", "/api/v1/count", "get", "parameters").([]any)[0].(map[string]any)
}

// dig follows names into JSON. There's nil at the end of a way that isn't there.
func dig(v any, way ...string) any {
	for _, name := range way {
		m, _ := v.(map[string]any)
		v = m[name]
	}
	return v
}

func asJSON(t *testing.T, raw []byte) any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		t.Fatalf("%v: %.200s", err, raw)
	}
	return v
}

func checkerFrom(t *testing.T, path string) checker {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // it's a test's own file
	if err != nil {
		t.Fatal(err)
	}
	return checker{t: t, root: asJSON(t, raw).(map[string]any)}
}

// checker holds JSON against a JSON Schema of draft 2020-12. It knows as much of that as the official schema of OpenAPI and our own
// file have, and fails for any other word.
type checker struct {
	t    *testing.T
	root map[string]any
}

type held struct {
	wrong []string
	// seen are the members of an object that some schema was about.
	seen map[string]bool
}

// These say nothing about what's right.
var remarks = []string{"$id", "$schema", "$comment", "$defs", "$dynamicAnchor", "description", "default", "example", "format"}

// check finds what's wrong with a value. If strict, an object may only have what its schema has properties for.
func (c checker) check(schema, value any, at string, strict bool) held {
	c.t.Helper()
	out := held{seen: map[string]bool{}}
	wrong := func(format string, args ...any) {
		out.wrong = append(out.wrong, "at "+at+"/: "+fmt.Sprintf(format, args...))
	}
	if allowed, ok := schema.(bool); ok {
		if !allowed {
			wrong("nothing may be here")
		}
		return out
	}
	s := schema.(map[string]any)
	also := func(v held) {
		out.wrong = append(out.wrong, v.wrong...)
		maps.Copy(out.seen, v.seen)
	}
	fits := func(schema any) bool { return len(c.check(schema, value, at, strict).wrong) == 0 }
	object, isObject := value.(map[string]any)
	list, isList := value.([]any)
	text, isText := value.(string)
	number := func(name string) (n int, ok bool) {
		v, ok := s[name].(json.Number)
		if !ok {
			return 0, false
		}
		i, err := v.Int64()
		if err != nil {
			c.t.Fatalf("%s of %s: %v", name, at, err)
		}
		return int(i), true
	}
	for _, word := range slices.Sorted(maps.Keys(s)) {
		is := s[word]
		n, _ := number(word)
		switch word {
		case "$ref":
			v := c.check(c.at(is.(string)), value, at, strict)
			also(v)
		case "$dynamicRef": // the schema of a schema, which can be anything here
			also(c.check(c.at("#/$defs/schema"), value, at, strict))
		case "type":
			kinds, several := is.([]any)
			if !several {
				kinds = []any{is}
			}
			if !slices.ContainsFunc(kinds, func(k any) bool { return isA(value, k.(string)) }) {
				wrong("%.60v isn't a %v", value, is)
			}
		case "const":
			if !reflect.DeepEqual(is, value) {
				wrong("%.60v isn't %v", value, is)
			}
		case "enum":
			if !slices.ContainsFunc(is.([]any), func(one any) bool { return reflect.DeepEqual(one, value) }) {
				wrong("%.60v isn't one of %v", value, is)
			}
		case "pattern":
			if isText && !regexp.MustCompile(is.(string)).MatchString(text) {
				wrong("%.60q isn't like %s", text, is)
			}
		case "minimum", "maximum":
			if v, ok := value.(json.Number); ok {
				if i, err := v.Int64(); err != nil || word == "minimum" && int(i) < n || word == "maximum" && int(i) > n {
					wrong("%s is beyond the %s of %d", v, word, n)
				}
			}
		case "minItems", "maxItems":
			if isList && (word == "minItems" && len(list) < n || word == "maxItems" && len(list) > n) {
				wrong("there are %d", len(list))
			}
		case "minProperties", "maxProperties":
			if isObject && (word == "minProperties" && len(object) < n || word == "maxProperties" && len(object) > n) {
				wrong("it has %d members", len(object))
			}
		case "not":
			if fits(is) {
				wrong("this may not be")
			}
		case "allOf":
			for _, one := range is.([]any) {
				also(c.check(one, value, at, strict))
			}
		case "anyOf", "oneOf":
			fit := 0
			var why []string
			for _, one := range is.([]any) {
				if v := c.check(one, value, at, strict); len(v.wrong) == 0 {
					fit++
					also(v)
				} else {
					why = append(why, v.wrong...)
				}
			}
			if fit == 0 || word == "oneOf" && fit > 1 {
				wrong("%d of the choices fit: %s", fit, strings.Join(why, "; "))
			}
		case "if":
			if v := c.check(is, value, at, strict); len(v.wrong) == 0 {
				also(v)
				if then, ok := s["then"]; ok {
					also(c.check(then, value, at, strict))
				}
			} else if other, ok := s["else"]; ok {
				also(c.check(other, value, at, strict))
			}
		case "items":
			for i, one := range list {
				also(held{wrong: c.check(is, one, fmt.Sprintf("%s/%d", at, i), strict).wrong})
			}
		case "required":
			for _, name := range is.([]any) {
				if _, there := object[name.(string)]; isObject && !there {
					wrong("%s is missing", name)
				}
			}
		case "propertyNames":
			for name := range object {
				also(held{wrong: c.check(is, name, at+"/"+name, strict).wrong})
			}
		case "dependentSchemas":
			for name, then := range is.(map[string]any) {
				if _, there := object[name]; there {
					also(c.check(then, value, at, strict))
				}
			}
		case "properties", "patternProperties", "additionalProperties":
			for name, v := range object {
				under, about := c.about(s, word, name)
				if about {
					also(held{wrong: c.check(under, v, at+"/"+name, strict).wrong, seen: map[string]bool{name: true}})
				}
			}
		case "then", "else", "unevaluatedProperties": // with "if", and below
		default:
			if !slices.Contains(remarks, word) {
				c.t.Fatalf("the checker doesn't know %q, at %s", word, at)
			}
		}
	}
	rest, limited := s["unevaluatedProperties"]
	if _, has := s["properties"]; !limited && strict && has {
		rest, limited = false, true
	}
	if limited {
		for _, name := range slices.Sorted(maps.Keys(object)) {
			if !out.seen[name] {
				also(held{wrong: c.check(rest, object[name], at+"/"+name, strict).wrong, seen: map[string]bool{name: true}})
			}
		}
	}
	return out
}

// about is what one of the words about members says about the one with a name.
func (c checker) about(s map[string]any, word, name string) (schema any, ok bool) {
	named, _ := s["properties"].(map[string]any)
	like, _ := s["patternProperties"].(map[string]any)
	pattern := slices.IndexFunc(slices.Sorted(maps.Keys(like)), func(p string) bool { return regexp.MustCompile(p).MatchString(name) })
	_, isNamed := named[name]
	switch {
	case word == "properties" && isNamed:
		return named[name], true
	case word == "patternProperties" && pattern >= 0:
		return like[slices.Sorted(maps.Keys(like))[pattern]], true
	case word == "additionalProperties" && !isNamed && pattern < 0:
		return s[word], true
	}
	return nil, false
}

func (c checker) at(ref string) any {
	v := dig(c.root, strings.Split(strings.TrimPrefix(ref, "#/"), "/")...)
	if v == nil {
		c.t.Fatalf("there's no %s", ref)
	}
	return v
}

func isA(value any, kind string) bool {
	switch v := value.(type) {
	case nil:
		return kind == "null"
	case bool:
		return kind == "boolean"
	case string:
		return kind == "string"
	case []any:
		return kind == "array"
	case map[string]any:
		return kind == "object"
	case json.Number:
		_, err := v.Int64()
		return kind == "number" || kind == "integer" && err == nil
	}
	return false
}

// fits holds an answer against what the file says about it.
func (c checker) fits(id string, status int, contentType string, body []byte) {
	c.t.Helper()
	i := slices.IndexFunc(programCalls(), func(p programCall) bool { return p.id == id })
	method, path := programCalls()[i].address()
	response := dig(c.root, "paths", path, strings.ToLower(method), "responses", fmt.Sprint(status))
	if response == nil {
		c.t.Errorf("%s answers with %d, and the file doesn't say so: %.200s", id, status, body)
		return
	}
	kind, _, _ := strings.Cut(contentType, ";")
	content, _ := dig(response, "content", kind).(map[string]any)
	if content == nil {
		c.t.Errorf("%s answers with %d and a %q, and the file doesn't say so", id, status, contentType)
		return
	}
	if kind != "application/json" {
		return
	}
	answer := asJSON(c.t, body)
	if wrong := c.check(content["schema"], answer, id, true).wrong; len(wrong) > 0 {
		c.t.Errorf("an answer of %s with %d isn't like the file says:\n%s\n%.600s", id, status, strings.Join(wrong, "\n"), body)
	}
	codes, _ := dig(response, "x-codes").(map[string]any)
	code, _ := dig(answer, "error", "code").(string)
	if status != http.StatusOK && len(codes) > 0 && codes[code] == nil {
		c.t.Errorf("%s has the code %q with %d, and the file doesn't say so", id, code, status)
	}
}

// openAPI is the file, to hold answers against.
func openAPI(t *testing.T) checker {
	t.Helper()
	file, err := describeCalls(programCalls())
	if err != nil {
		t.Fatal(err)
	}
	return checker{t: t, root: asJSON(t, file).(map[string]any)}
}
