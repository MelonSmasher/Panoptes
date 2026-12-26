package api

import (
	"net/http"
	"reflect"
	"strings"
)

// programCall is a call that people's own programs make, with a key. The routes, /api/v1/openapi.json, and the page that shows
// and tries them all come from this one table.
type programCall struct {
	// id is what it's called in the file, and for TryCall.
	id, pattern string
	answer      func(*Server, http.ResponseWriter, *http.Request)
	key         keyKind
	about       string
	params      []param
	// body is what it takes besides, and sample one of those.
	body   reflect.Type
	sample any
	// answers says what comes back, as JSON or as a file, and example is one of those.
	answers  reflect.Type
	file     *fileAnswer
	example  any
	headers  []header
	problems []problem
}

// keyKind is a kind of key, by its name in the file.
type keyKind string

const (
	forSearching keyKind = "searchKey"
	forLookingUp keyKind = "lookupKey"
)

// param is a part of the address, of what's behind the question mark, or a header.
type param struct {
	name, about string
	inPath      bool
	// inHeader is for one that only makes sense to a program that remembers answers. TryCall doesn't take it.
	inHeader bool
	// is the type, whose zero value is no example.
	is any
	// from and to are its limits, if there are any, and otherwise is what it is without one.
	from, to  int
	otherwise any
	oneOf     []any
	example   any
	// query means that it's a query like those of the search bar.
	query bool
}

type header struct{ name, about string }

// fileAnswer is a CSV file, with its columns for each value of a parameter.
type fileAnswer struct {
	by      string
	columns map[string][]string
}

// problem is a way to go wrong. Several can have the same status. Calls that look up addresses have no codes.
type problem struct {
	status      int
	code, about string
}

func programCalls() []programCall {
	q := param{name: "q", about: "A query, as on the search page. Without one, it's every device", is: "", example: "port:22", query: true}
	onOff := func(name, about string, example int) param {
		return param{name: name, about: about, is: 0, otherwise: 0, oneOf: []any{0, 1}, example: example}
	}
	asked := []problem{
		{http.StatusBadRequest, "bad_query", "There's a mistake in the query"},
		{http.StatusForbidden, "filter_not_allowed", "The key can't use this filter"},
		{http.StatusServiceUnavailable, "search_unavailable", "The search doesn't answer"},
	}
	always := []problem{
		{http.StatusUnauthorized, "no_key", "There's no key, or it's wrong, revoked or past its end"},
		{http.StatusUnauthorized, "key_asleep", "Nothing has used the key for 180 days"},
		{http.StatusTooManyRequests, "too_many_requests", "A key can make 60 requests in a minute"},
		{http.StatusTooManyRequests, "busy", "Others are still being answered"},
		{http.StatusInternalServerError, "internal", "The server's log says what went wrong"},
		{http.StatusServiceUnavailable, "took_too_long", "It took too long"},
	}
	space := param{name: "aspace", about: "An address space, or all. Without one, it's the first that the key looks in", is: "", example: "all"}
	at := param{name: "at", about: "Who had it at this time, such as 2026-03-01T14:05:00Z. Without it, who has it now", is: ""}
	lookups := []problem{
		{http.StatusBadRequest, "", "It isn't an IP address, or there's a mistake in something else"},
		{http.StatusUnauthorized, "", "There's no key, or it's wrong or revoked"},
		{http.StatusForbidden, "", "The key can't look in this address space"},
		{http.StatusRequestEntityTooLarge, "", "The request or the answer is too long"},
		{http.StatusTooManyRequests, "", "More addresses than the key can look up in a minute"},
		{http.StatusInternalServerError, "", "The server's log says what went wrong"},
		{http.StatusServiceUnavailable, "", "It took too long"},
	}
	and := func(some []problem, more ...problem) []problem { return append(more, some...) }

	return []programCall{
		{
			id: "search", pattern: scriptSearchPattern, answer: (*Server).scriptSearch, key: forSearching,
			about: "The devices that a search finds, a page at a time",
			params: []param{q,
				{name: "limit", about: "How many devices a page has", is: 0, from: 1, to: maxScriptPage, otherwise: defaultScriptPage, example: 5},
				{name: "cursor", about: "The next page, from the answer before", is: ""},
			},
			answers: reflect.TypeFor[searchAnswer](), example: exampleSearch(),
			problems: and(and(asked, always...),
				problem{http.StatusBadRequest, "bad_limit", "The limit isn't from 1 to 100"},
				problem{http.StatusBadRequest, "bad_cursor", "The cursor is from another query, or older than a day"}),
		},
		{
			id: "count", pattern: scriptCountPattern, answer: (*Server).scriptCount, key: forSearching,
			about: "How many devices a search finds", params: []param{q}, answers: reflect.TypeFor[countAnswer](),
			example: countAnswer{Schema: scriptSchema, Query: exampleQuery, Found: 12}, problems: and(asked, always...),
		},
		{
			id: "device", pattern: scriptDevicePattern, answer: (*Server).scriptDevice, key: forSearching,
			about:  "One device",
			params: []param{{name: "id", about: "Its ID, from a search", inPath: true, is: ""}}, answers: reflect.TypeFor[deviceAnswer](), example: deviceAnswer{scriptSchema, exampleHost()},
			problems: and(always, problem{http.StatusNotFound, "no_device", "There's no such device"}),
		},
		{
			id: "export", pattern: scriptExportPattern, answer: (*Server).scriptExport, key: forSearching,
			about: "All devices that a search finds, in one CSV file",
			params: []param{q,
				{name: "per", about: "What a row is", is: "", otherwise: "device", oneOf: []any{"device", "service"}},
				onOff("end", "1 for a last row that starts with end. If it isn't there, the file isn't whole", 1),
				onOff("cut", "1 for only the first ones, if there are more devices than a file has", 0),
			},
			file: &fileAnswer{by: "per", columns: map[string][]string{"device": deviceColumns, "service": serviceColumns}}, example: exampleFile(),
			headers: []header{
				{"Panoptes-Devices", "How many devices are in the file"},
				{"Panoptes-Found", "How many devices the search finds"},
			},
			problems: and(and(asked, always...),
				problem{http.StatusBadRequest, "bad_per", "It's neither device nor service"},
				problem{http.StatusBadRequest, "bad_end", "It's neither 0 nor 1"},
				problem{http.StatusBadRequest, "bad_cut", "It's neither 0 nor 1"},
				problem{http.StatusBadRequest, "too_many", "More devices than a file has"}),
		},
		{
			id: "lookup", pattern: lookupOnePattern, answer: (*Server).lookupOne, key: forLookingUp,
			about: "Who has an address",
			params: []param{{name: "ip", about: "IPv4 or IPv6", inPath: true, is: "", example: "192.0.2.10"}, space, at,
				{name: "If-None-Match", about: "The ETag of an answer, to only get another one if something has changed", inHeader: true, is: ""}},
			answers: reflect.TypeFor[oneLookup](), example: oneLookup{lookupSchema, exampleLookup()}, headers: []header{{"ETag", "Changes with the answer. Send it as If-None-Match"}},
			problems: and(lookups, problem{http.StatusNotFound, "", "Nobody has the address"}),
		},
		{
			id: "lookupMany", pattern: lookupManyPattern, answer: (*Server).lookupMany, key: forLookingUp,
			about: "Who has up to 1,000 addresses", body: reflect.TypeFor[lookupRequest](),
			sample: lookupRequest{IPs: []string{"192.0.2.10", "192.0.2.11"}, Space: allSpaces}, answers: reflect.TypeFor[manyLookups](),
			example: manyLookups{lookupSchema, []answer{exampleLookup(), {IP: "192.0.2.11", Results: []result{}}}}, problems: lookups,
		},
	}
}

// address is the method and the path of a call.
func (c programCall) address() (method, path string) {
	method, path, _ = strings.Cut(c.pattern, " ")
	return method, path
}
