package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/melonsmasher/panoptes/internal/indexer"
)

// GET /api/v1/openapi.json describes the calls for people's own programs. What an answer looks like is read from the Go types that are
// sent, and the words are in the tag doc of their fields. It's the same for every installation, and says nothing about this one, not
// even which version it is.

// apiVersion only changes with a call that a program would misread. Then there's a v2.
const apiVersion = "1"

// serveOpenAPI answers GET /api/v1/openapi.json.
func (s *Server) serveOpenAPI(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-cache")
	_, _ = w.Write(s.openAPI)
}

// object is a JSON object that keeps its order.
type object []member

type member struct {
	name  string
	value any
}

// MarshalJSON implements json.Marshaler.
func (o object) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, m := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		for j, v := range []any{m.name, m.value} {
			if j > 0 {
				b.WriteByte(':')
			}
			e := json.NewEncoder(&b)
			e.SetEscapeHTML(false)
			if err := e.Encode(v); err != nil {
				return nil, err
			}
		}
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// and adds a member, unless there's nothing to say.
func (o object) and(name string, value any) object {
	switch v := value.(type) {
	case string:
		if v == "" {
			return o
		}
	case object:
		if len(v) == 0 {
			return o
		}
	case []any:
		if len(v) == 0 {
			return o
		}
	case nil:
		return o
	}
	return append(o, member{name, value})
}

// describeCalls makes the file.
func describeCalls(all []programCall) (file []byte, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("api: describing the calls for programs: %v", p)
		}
	}()
	types := &schemas{}
	var paths object
	for _, c := range all {
		method, path := c.address()
		paths = append(paths, member{path, object{{strings.ToLower(method), c.describe(types)}}})
	}
	key := func(kind, prefix string) object {
		return object{{"type", "http"}, {"scheme", "bearer"}, {"description", "A key to " + kind + ". It starts with " + prefix}}
	}
	whole := object{
		{"openapi", "3.1.0"},
		{"info", object{{"title", "Panoptes"}, {"version", apiVersion}, {"description", "Search, export and look up the devices of a network."}}},
		{"servers", []any{object{{"url", "/"}}}},
		{"tags", []any{object{{"name", groups[forSearching]}}, object{{"name", groups[forLookingUp]}}}},
		{"paths", paths},
		{"components", object{
			{"securitySchemes", object{{string(forSearching), key("search and export", scriptKeyPrefix)}, {string(forLookingUp), key("look up addresses", keyPrefix)}}},
			{"schemas", types.all},
		}},
	}
	raw, err := whole.MarshalJSON()
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := json.Indent(&out, raw, "", "  "); err != nil {
		return nil, err
	}
	return append(bytes.TrimSpace(out.Bytes()), '\n'), nil
}

var groups = map[keyKind]string{forSearching: "Search and export", forLookingUp: "Look up an address"}

func (c programCall) describe(types *schemas) object {
	refusal := reflect.TypeFor[scriptRefusal]()
	if c.key == forLookingUp {
		refusal = reflect.TypeFor[lookupRefusal]()
	}
	var params []any
	for _, p := range c.params {
		in := "query"
		switch {
		case p.inPath:
			in = "path"
		case p.inHeader:
			in = "header"
		}
		is := types.of(reflect.TypeOf(p.is))
		if p.to > 0 {
			is = append(is, member{"minimum", p.from}, member{"maximum", p.to})
		}
		is = is.and("enum", p.oneOf).and("default", p.otherwise)
		one := object{{"name", p.name}, {"in", in}}
		if p.inPath {
			one = append(one, member{"required", true})
		}
		one = append(one, member{"description", p.about}, member{"schema", is}).and("example", p.example)
		if p.query {
			one = append(one, member{"x-query", true})
		}
		params = append(params, one)
	}
	out := object{{"operationId", c.id}, {"tags", []any{groups[c.key]}}, {"summary", c.about}, {"security", []any{object{{string(c.key), []any{}}}}}}.and("parameters", params)
	content := func(t reflect.Type) object { return object{{"application/json", object{{"schema", types.of(t)}}}} }
	if c.body != nil {
		is := object{{"schema", types.of(c.body)}, {"example", c.sample}}
		out = append(out, member{"requestBody", object{{"required", true}, {"content", object{{"application/json", is}}}}})
	}

	answer := object{{"description", "The answer"}}
	var headers object
	for _, h := range c.headers {
		headers = append(headers, member{h.name, object{{"description", h.about}, {"schema", object{{"type", "string"}}}}})
	}
	answer = answer.and("headers", headers)
	if c.file != nil {
		var columns object
		for _, by := range sortedKeys(c.file.columns) {
			columns = append(columns, member{by, c.file.columns[by]})
		}
		answer = append(answer, member{"content", object{{"text/csv", object{{"schema", object{{"type", "string"}}}, {"example", c.example}}}}},
			member{"x-columns", object{{"by", c.file.by}, {"of", columns}}})
	} else {
		answer = append(answer, member{"content", object{{"application/json", object{{"schema", types.of(c.answers)}, {"example", c.example}}}}})
	}
	responses := object{{strconv.Itoa(http.StatusOK), answer}}
	if c.answers == reflect.TypeFor[oneLookup]() {
		responses = append(responses, member{strconv.Itoa(http.StatusNotModified), object{{"description", "Nothing has changed since the ETag that was sent"}}})
	}
	var statuses []int
	for _, p := range c.problems {
		statuses = append(statuses, p.status)
	}
	slices.Sort(statuses)
	for _, status := range slices.Compact(statuses) {
		var about []string
		var codes object
		for _, p := range c.problems {
			switch {
			case p.status != status:
			case p.code == "":
				about = append(about, p.about+".")
			default:
				about = append(about, p.code+": "+p.about+".")
				codes = append(codes, member{p.code, p.about})
			}
		}
		one := object{{"description", strings.Join(about, " ")}}
		if status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable {
			one = append(one, member{"headers", object{{"Retry-After", object{{"description", "How many seconds to wait, if that's known"}, {"schema", object{{"type", "integer"}}}}}}})
		}
		sent := refusal
		if status == http.StatusNotFound && c.key == forLookingUp {
			sent = c.answers // it's an answer like any other, without a result
		}
		responses = append(responses, member{strconv.Itoa(status), append(one, member{"content", content(sent)}).and("x-codes", codes)})
	}
	return append(out, member{"responses", responses})
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// schemaNames are what the types are called in the file. Generated clients name their own types after them.
var schemaNames = map[reflect.Type]string{
	reflect.TypeFor[searchAnswer](): "SearchAnswer", reflect.TypeFor[countAnswer](): "CountAnswer", reflect.TypeFor[deviceAnswer](): "DeviceAnswer",
	reflect.TypeFor[scriptRefusal](): "Refusal", reflect.TypeFor[scriptError](): "Problem", reflect.TypeFor[scriptedHost](): "Device", reflect.TypeFor[scriptedRef](): "Ref",
	reflect.TypeFor[scriptedName](): "Name", reflect.TypeFor[scriptedAddress](): "Address", reflect.TypeFor[scriptedPort](): "SwitchPort",
	reflect.TypeFor[scriptedService](): "Service", reflect.TypeFor[scriptedVulnerability](): "Vulnerability",
	reflect.TypeFor[oneLookup](): "Lookup", reflect.TypeFor[manyLookups](): "Lookups", reflect.TypeFor[lookupRequest](): "LookupRequest", reflect.TypeFor[lookupRefusal](): "LookupRefusal",
	reflect.TypeFor[answer](): "LookedUp", reflect.TypeFor[result](): "Holder", reflect.TypeFor[waitingLookup](): "Waiting", reflect.TypeFor[lookupLocation](): "HolderPort",
	reflect.TypeFor[openPort](): "OpenPort", reflect.TypeFor[foundVuln](): "FoundVulnerability",
}

// schemas are the types that the answers have, each once.
type schemas struct{ all object }

// of describes a type. It panics for one that nobody has thought of, which describeCalls turns into an error.
func (s *schemas) of(t reflect.Type) object {
	if e, ok := reflect.Zero(t).Interface().(interface{ decoded() reflect.Type }); ok {
		return s.of(e.decoded())
	}
	switch t {
	case reflect.TypeFor[time.Time]():
		return object{{"type", "string"}, {"format", "date-time"}}
	case reflect.TypeFor[indexer.Ref]():
		return s.of(reflect.TypeFor[scriptedRef]()) // it's the same
	}
	switch t.Kind() {
	case reflect.String:
		return object{{"type", "string"}}
	case reflect.Bool:
		return object{{"type", "boolean"}}
	case reflect.Int, reflect.Int64, reflect.Uint32, reflect.Uint64:
		return object{{"type", "integer"}}
	case reflect.Pointer:
		return s.of(t.Elem())
	case reflect.Slice:
		return object{{"type", "array"}, {"items", s.of(t.Elem())}}
	case reflect.Array:
		return object{{"type", "array"}, {"items", s.of(t.Elem())}, {"minItems", t.Len()}, {"maxItems", t.Len()}}
	case reflect.Struct:
		name := schemaNames[t]
		if name == "" {
			panic(fmt.Sprintf("the type %s has no name in schemaNames", t))
		}
		if !slices.ContainsFunc(s.all, func(m member) bool { return m.name == name }) {
			at := len(s.all)
			// It's there before those that it has in it, one of which can be the same. They're added meanwhile.
			s.all = append(s.all, member{name, nil})
			fields := s.fields(t)
			s.all[at].value = fields
		}
		return object{{"$ref", "#/components/schemas/" + name}}
	}
	panic(fmt.Sprintf("nobody has said what a %s looks like", t))
}

func (s *schemas) fields(t reflect.Type) object {
	var properties object
	var required []any
	var add func(t reflect.Type)
	add = func(t reflect.Type) {
		for i := range t.NumField() {
			f := t.Field(i)
			tag, ok := f.Tag.Lookup("json")
			switch {
			case f.Anonymous && !ok:
				add(f.Type)
				continue
			case !ok && !f.IsExported():
				continue
			}
			name, options, _ := strings.Cut(tag, ",")
			about := f.Tag.Get("doc")
			if name == "" || about == "" {
				panic(fmt.Sprintf("%s.%s needs a name and the tag doc, which says what it is", t, f.Name))
			}
			is := s.of(f.Type)
			if options == "" {
				required = append(required, name)
				if f.Type.Kind() == reflect.Pointer { // it's there, and nobody knows it
					if is[0].name == "type" {
						is[0].value = []any{is[0].value, "null"}
					} else {
						is = object{{"anyOf", []any{is, object{{"type", "null"}}}}}
					}
				}
			}
			properties = append(properties, member{name, append(is, member{"description", about})})
		}
	}
	add(t)
	return object{{"type", "object"}, {"properties", properties}}.and("required", required)
}
