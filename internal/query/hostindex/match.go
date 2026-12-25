package hostindex

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/melonsmasher/panoptes/internal/query"
)

// A Hit is the part of a search hit that says why it matched.
type Hit struct {
	MatchedQueries []string             `json:"matched_queries"`
	InnerHits      map[string]InnerHits `json:"inner_hits"`
}

// InnerHits are the objects that one part of a query matched.
type InnerHits struct {
	Hits struct {
		Hits []InnerHit `json:"hits"`
	} `json:"hits"`
}

// An InnerHit is one matching object.
type InnerHit struct {
	Nested    nestedPosition       `json:"_nested"`
	Highlight map[string][]string  `json:"highlight"`
	InnerHits map[string]InnerHits `json:"inner_hits"`
}

type nestedPosition struct {
	Offset int             `json:"offset"`
	Nested *nestedPosition `json:"_nested"`
}

// A Match is an object of a device that the query was looking for.
type Match struct {
	Group *query.Group
	// Offset is the object's position in its list in the document.
	Offset int
	// Highlight has the marked-up text of the fields that matched, by index path. If several
	// parts of the query matched the object, there's a copy with the marks for each.
	Highlight map[string][]string
	// Inside lists the matching objects inside this one.
	Inside []Match
}

// Offsets returns the positions of the objects under a name, in the list that they're in.
func (h Hit) Offsets(name string) map[int]bool {
	out := map[int]bool{}
	for _, i := range h.InnerHits[name].Hits.Hits {
		out[i.Nested.Offset] = true
	}
	return out
}

// Matches lists the objects that made a device match, in the order the document has them.
func (s *Search) Matches(h Hit) []Match {
	// OpenSearch reports objects for every part of the query that they fit, even in an
	// alternative that the device as a whole doesn't match.
	return s.matches(h.InnerHits, func(name string) bool {
		way, _, _ := strings.Cut(name, ".")
		return slices.Contains(h.MatchedQueries, way)
	})
}

func (s *Search) matches(found map[string]InnerHits, wanted func(string) bool) []Match {
	type key struct {
		group  *query.Group
		offset int
	}
	inside := map[key]map[string]InnerHits{} // every part's name is different
	highlight := map[key]map[string][]string{}
	for name, inner := range found {
		g := s.groups[name]
		if g == nil || !wanted(name) {
			continue
		}
		for _, h := range inner.Hits.Hits {
			pos := h.Nested
			for pos.Nested != nil {
				pos = *pos.Nested
			}
			k := key{g, pos.Offset}
			if inside[k] == nil {
				inside[k] = map[string]InnerHits{}
				highlight[k] = map[string][]string{}
			}
			maps.Copy(inside[k], h.InnerHits)
			for field, text := range h.Highlight {
				highlight[k][field] = append(highlight[k][field], text...)
			}
		}
	}
	var out []Match
	for k, in := range inside {
		m := Match{Group: k.group, Offset: k.offset, Inside: s.matches(in, wanted)}
		for field, text := range highlight[k] {
			if m.Highlight == nil {
				m.Highlight = map[string][]string{}
			}
			slices.Sort(text)
			m.Highlight[field] = slices.Compact(text)
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b Match) int {
		return cmp.Or(strings.Compare(a.Group.Path, b.Group.Path), cmp.Compare(a.Offset, b.Offset))
	})
	return out
}

// alternative is the name of the alternative at a position in the query.
func alternative(i int) string { return strconv.Itoa(i) }
