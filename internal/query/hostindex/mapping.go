// Package hostindex describes the OpenSearch index that search runs on. It has one document
// per device. The package makes the index's mapping, and turns parsed queries and facets
// into searches over it. All of them come from the field registry in package query, so they
// can't disagree about where a value is.
//
// The package builds JSON bodies and reads results. It doesn't talk to OpenSearch.
//
// Whoever writes the documents has to follow the mapping:
//   - A filter's value is stored under the filter's name, below its group: "vendor",
//     "services.port", "services.http.title". Default() in package query lists the few
//     exceptions, which have a Path.
//   - A site, eye, address space or switch is an object with an "id" and a "name".
//   - A device's open addresses are in "bindings" with a "state" of StateOpen. A stale
//     device keeps the last one it had in each address space, with StateLastKnown.
//   - The tags that Panoptes itself gives a device are in "rule_tags". "tag" is the users', and so is
//     "note".
//   - A yes-or-no field is written as true or false whenever it applies, because a search
//     for false doesn't find a missing value. One that's only true for some time is written as
//     the time that it began, or not at all.
//   - Vulnerabilities carry "suppressed", always.
//   - Hardware addresses are in lower case with colons, and fixed sets of values are
//     spelled the way the registry has them.
package hostindex

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/query"
)

// An Object is a JSON object.
type Object = map[string]any

// The states of a binding.
const (
	StateOpen      = "open"
	StateLastKnown = "last_known"
)

const (
	// allPath is a copy of every short string in the document, for the all: filter. Long
	// texts are searched where they are instead, so that they aren't indexed twice. Strings
	// in a group with a filter that always applies are left out, because a copy can't be
	// filtered: a suppressed vulnerability would turn up again.
	allPath = "all"

	// tagPath has the tags that users gave a device, and ruleTagsPath the ones that Panoptes did. They
	// stay apart in the document. The filter tag: finds both, because the index adds the second to
	// what it knows about the first.
	tagPath      = "tag"
	ruleTagsPath = "rule_tags"
	// tagWordsPath has the words of the ones that users gave it, and notePath what they wrote about it.
	// Notes aren't in allPath: all: is in searches that people saved before there were any in the index.
	tagWordsPath = "tag_words"
	notePath     = "note"

	// personPath has the account of whoever has a device, and personNamePath their full name. The filter person: looks in both. They stay apart, or
	// whoever counts devices by person would have everybody twice.
	personPath     = "person"
	personNamePath = "person_name"

	// partPath is, below a hardware address, where parts of it are found.
	partPath = "part"

	// Below a string, rawPath has it as it was spelled, and foldedPath in lower case. Facets count the latter, because no
	// search tells spellings apart, and show the most common one of the former.
	rawPath, foldedPath = "raw", "folded"

	// These are below what a device is called, and what's written on its switch port. wordsPath has all of its words, startsPath what words begin
	// with, and insidePath what's in them, from minInside characters. For names, the last two leave the domain out:
	// nearly all devices of a network are in the same one, so a part of it would find them all.
	wordsPath, startsPath, insidePath = "words", "starts", "inside"
	// minInside is less than what a search takes today, so that this can change without a new index.
	minInside = 3

	// maxString is the longest string that's indexed whole, in characters. The index
	// refuses a document with a term over 32766 bytes, and these strings come from the
	// network.
	maxString = 1024
	// maxFacet is the longest text that shows up in a facet, in characters.
	maxFacet = 256

	// maxNested is how many nested objects one device may have, over all groups.
	maxNested = 10000
	// maxMatches is how many matching objects are reported for each part of a query, unless
	// Options.Every asks for all of them.
	maxMatches = 100
	// MaxEvery is how many it reports then. No list in a document may be longer. OpenSearch allows
	// 100 if the index doesn't say otherwise. Asking for this many costs no more than asking for a
	// few if a few match, but a device where all of them do adds hundreds of kilobytes to the answer.
	MaxEvery = 4000
)

// Index returns the body that creates the index, for the fields that exist in a phase. The
// caller adds the number of shards and replicas to its "settings".
func Index(reg *query.Registry, phase int) Object {
	return Object{
		"settings": Object{
			"index.mapping.nested_objects.limit": maxNested,
			"index.max_inner_result_window":      MaxEvery,
			"analysis":                           analysis(),
		},
		"mappings": Object{
			// Anything else in a document is kept for display, but can't be searched.
			"dynamic":    false,
			"properties": properties(reg, phase),
		},
	}
}

func analysis() Object {
	return Object{
		"char_filter": Object{
			// Everything but letters, digits and accents separates words, so that a search
			// for "openssh" finds "SSH-2.0-OpenSSH_9.6p1". query.words has to agree.
			"separators": Object{"type": "pattern_replace", "pattern": `[^\p{L}\p{Nd}\p{M}]+`, "replacement": " "},
			// Looking back keeps a long run of dots in the middle from being tried again
			// from every dot in it.
			// What home networks call themselves isn't what a device is called.
			"home_domains": Object{"type": "pattern_replace", "pattern": `(?i)(?<=.)\.(local|localdomain|lan|home|internal|home\.arpa)\.?$`, "replacement": ""},
			// "Printer v2.1 upstairs" has no domain.
			"any_domain": Object{"type": "pattern_replace", "pattern": `^([^\s.]+)\.\S*$`, "replacement": "$1"},
			"final_dots": Object{"type": "pattern_replace", "pattern": `(?<!\.)\.+$`, "replacement": ""},
		},
		"tokenizer": Object{
			// "a.b.c" becomes "a.b.c", "b.c" and "c".
			"domains":     Object{"type": "path_hierarchy", "delimiter": ".", "reverse": true},
			"first_label": Object{"type": "pattern", "pattern": `^([^.]+)`, "group": 1},
			// "00:00:5e:00:53:01" becomes itself, "00:5e:00:53:01" and so on, down to "01". So its end is
			// one of these, and any other part of it is what one of them begins with.
			"mac_ends": Object{"type": "path_hierarchy", "delimiter": ":", "reverse": true},
		},
		"filter": Object{
			// A name from the network could be nothing but dots.
			"most_labels": Object{"type": "limit", "max_token_count": 128},
			"dns_length":  Object{"type": "length", "min": 1, "max": 255},
			// "uswPro24" becomes "usw", "Pro" and "24", and in the index stays itself as well.
			"split":          Object{"type": "word_delimiter_graph", "preserve_original": false},
			"split_and_keep": Object{"type": "word_delimiter_graph", "preserve_original": true},
			// Between two reversals, what a word begins with is what it ends with: "printer" becomes
			// itself, "rinter" and so on. So whatever is in it is what one of these begins with.
			"beginnings": Object{"type": "edge_ngram", "min_gram": minInside, "max_gram": 64},
		},
		"analyzer": Object{
			"words":       Object{"type": "custom", "char_filter": []string{"separators"}, "tokenizer": "standard", "filter": []string{"lowercase"}},
			"domains":     Object{"type": "custom", "char_filter": []string{"final_dots"}, "tokenizer": "domains", "filter": []string{"most_labels", "dns_length", "lowercase"}},
			"first_label": Object{"type": "custom", "tokenizer": "first_label", "filter": []string{"dns_length", "lowercase"}},
			"mac_ends":    Object{"type": "custom", "tokenizer": "mac_ends", "filter": []string{"lowercase"}},
			"called":      Object{"type": "custom", "char_filter": []string{"home_domains", "separators"}, "tokenizer": "standard", "filter": []string{"lowercase"}},
			"starts": Object{"type": "custom", "char_filter": []string{"any_domain", "separators"}, "tokenizer": "standard",
				"filter": []string{"split_and_keep", "flatten_graph", "lowercase"}},
			"starts_asked": Object{"type": "custom", "char_filter": []string{"separators"}, "tokenizer": "standard", "filter": []string{"split", "lowercase"}},
			"inside": Object{"type": "custom", "char_filter": []string{"any_domain", "separators"}, "tokenizer": "standard",
				"filter": []string{"lowercase", "reverse", "beginnings", "reverse"}},
			// The same for what isn't a name: the 114 in "2.114" is no domain.
			"text_starts": Object{"type": "custom", "char_filter": []string{"separators"}, "tokenizer": "standard",
				"filter": []string{"split_and_keep", "flatten_graph", "lowercase"}},
			"text_inside": Object{"type": "custom", "char_filter": []string{"separators"}, "tokenizer": "standard",
				"filter": []string{"lowercase", "reverse", "beginnings", "reverse"}},
			"whole": Object{"type": "custom", "tokenizer": "keyword", "filter": []string{"lowercase"}},
		},
		"normalizer": Object{
			"lowercase": Object{"type": "custom", "filter": []string{"lowercase"}},
		},
	}
}

func properties(reg *query.Registry, phase int) Object {
	root := Object{
		"org_id": Object{"type": "keyword"},
	}
	for _, g := range reg.Groups(phase) {
		put(root, g.Path, Object{"type": "nested", "properties": Object{}})
		if g == query.Vulnerability {
			put(root, topVulnsPath, Object{"type": "nested", "properties": Object{}})
		}
	}
	always := reg.AlwaysFields(phase)
	for _, f := range reg.Fields(phase) {
		if f.Type == query.Everything {
			put(root, allPath, Object{"type": "text", "analyzer": "words", "norms": false})
		}
		if f.Type == query.Part && f.Group != nil {
			put(root, f.IndexPath(), Object{"type": "text", "analyzer": "words", "norms": false, "copy_to": allPath, "fields": Object{
				wordsPath:  Object{"type": "text", "analyzer": "words", "norms": false},
				startsPath: Object{"type": "text", "analyzer": "text_starts", "search_analyzer": "starts_asked", "norms": false},
				insidePath: Object{"type": "text", "analyzer": "text_inside", "search_analyzer": "whole", "norms": false, "index_options": "docs"},
			}})
		}
		if !f.IsStored() {
			continue
		}
		p := property(f)
		if f.Name == "support" {
			p = Object{"type": "date"}
			put(root, "support_regular", Object{"type": "date"})
		}
		if f.Admins || slices.ContainsFunc(always, func(a *query.Field) bool { return a.Group == f.Group }) {
			delete(p, "copy_to")
		}
		put(root, f.IndexPath(), p)
		if f.Group == query.Vulnerability {
			p2 := property(f)
			if slices.ContainsFunc(always, func(a *query.Field) bool { return a.Group == f.Group }) {
				delete(p2, "copy_to")
			}
			put(root, topVulnFieldPath(f), p2)
		}
	}
	put(root, query.Binding.Path+".state", Object{"type": "keyword"})
	if root[tagPath] != nil {
		put(root, ruleTagsPath, Object{"type": "keyword", "index": false, "doc_values": false, "copy_to": []string{tagPath, allPath}})
		// What's copied to a field isn't copied on, so the ones from Panoptes don't get there.
		root[tagPath].(Object)["copy_to"] = []string{allPath, tagWordsPath}
		put(root, tagWordsPath, Object{"type": "text", "analyzer": "words", "norms": false})
	}
	if root[personPath] != nil {
		put(root, personNamePath, Object{"type": "text", "analyzer": "words", "norms": false})
	}
	put(root, notePath, Object{"type": "text", "analyzer": "words", "norms": false})
	return root
}

// put stores a property at a dotted path, making the objects on the way.
func put(props Object, path string, value Object) {
	first, rest, more := strings.Cut(path, ".")
	if !more {
		props[first] = value
		return
	}
	in, ok := props[first].(Object)
	if !ok {
		in = Object{"properties": Object{}}
		props[first] = in
	}
	put(in["properties"].(Object), rest, value)
}

// property is how a field is stored. The parts of a string are for facets: see forFacets.
func property(f *query.Field) Object {
	switch f.Type {
	case query.Keyword:
		if isFixed(f) {
			return Object{"type": "keyword"}
		}
		return keyword()
	case query.Exact:
		return Object{"type": "keyword", "ignore_above": maxString, "copy_to": allPath}
	case query.MAC:
		return Object{"type": "keyword", "ignore_above": maxString, "copy_to": allPath,
			"fields": Object{partPath: Object{"type": "text", "analyzer": "mac_ends", "norms": false, "index_options": "docs"}}}
	case query.Words:
		return Object{"type": "text", "analyzer": "words", "norms": false, "copy_to": allPath,
			"fields": forFacets()}
	case query.Text:
		return Object{"type": "text", "analyzer": "words", "norms": false,
			"fields": forFacets()}
	case query.Name:
		fields := forFacets()
		fields["label"] = Object{"type": "text", "analyzer": "first_label", "search_analyzer": "whole", "norms": false}
		if f.Called {
			fields[wordsPath] = Object{"type": "text", "analyzer": "called", "norms": false}
			fields[startsPath] = Object{"type": "text", "analyzer": "starts", "search_analyzer": "starts_asked", "norms": false}
			fields[insidePath] = Object{"type": "text", "analyzer": "inside", "search_analyzer": "whole", "norms": false, "index_options": "docs"}
		}
		return Object{"type": "text", "analyzer": "domains", "search_analyzer": "whole", "norms": false, "copy_to": allPath, "fields": fields}
	case query.Ref:
		return Object{"properties": Object{
			"id":   Object{"type": "keyword", "normalizer": "lowercase", "ignore_above": maxString},
			"name": keyword(),
		}}
	case query.Int:
		return Object{"type": "integer"}
	case query.Float:
		return Object{"type": "double"}
	case query.Bool:
		if f.Within > 0 {
			return Object{"type": "date"}
		}
		return Object{"type": "boolean"}
	case query.IP, query.Net:
		return Object{"type": "ip"}
	case query.Time:
		return Object{"type": "date"}
	default:
		panic(fmt.Sprintf("hostindex: %s has no mapping for type %s", f.Name, f.Type))
	}
}

// isFixed reports whether a field only has values of Panoptes' own, which nobody searches for as words.
func isFixed(f *query.Field) bool {
	return len(f.Values) > 0 && !f.InText
}

func keyword() Object {
	return Object{"type": "keyword", "normalizer": "lowercase", "doc_values": false, "ignore_above": maxString,
		"copy_to": allPath, "fields": forFacets()}
}

func forFacets() Object {
	return Object{
		rawPath:    Object{"type": "keyword", "index": false, "ignore_above": maxFacet},
		foldedPath: Object{"type": "keyword", "index": false, "ignore_above": maxFacet, "normalizer": "lowercase"},
	}
}

// stringPath is where a field has strings that people or devices have spelled in any way, or "" if it has none.
func stringPath(f *query.Field) string {
	switch p := f.IndexPath(); {
	case f.Type == query.Ref:
		return p + ".name"
	case f.Type == query.Words, f.Type == query.Text, f.Type == query.Name, f.Type == query.Keyword && !isFixed(f):
		return p
	}
	return ""
}

// facetPath is where a field's values can be counted.
func facetPath(f *query.Field) string {
	if p := stringPath(f); p != "" {
		return p + "." + foldedPath
	}
	return f.IndexPath()
}

// spelledPath is where a field's values are as they were spelled, or "" if there's only one spelling.
func spelledPath(f *query.Field) string {
	if p := stringPath(f); p != "" {
		return p + "." + rawPath
	}
	return ""
}

// JSON encodes a body. The objects this package makes always can be.
func JSON(o Object) []byte {
	b, err := json.Marshal(o)
	if err != nil {
		panic("hostindex: " + err.Error())
	}
	return b
}
