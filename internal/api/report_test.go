package api

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
)

func TestNarrowed(t *testing.T) {
	t.Parallel()
	with := func(field, value string) string { return query.Default().Lookup(field).With(value) }
	during := func(field string, from, until time.Time) string {
		return hostindex.Stretch{From: from, Until: until}.Clause(query.Default().Lookup(field))
	}
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		text, clause string
		want         string
	}{
		{"", with("port", "22"), "port:22"},
		{"vendor:acme", with("port", "22"), "vendor:acme port:22"},
		{"port:22 OR port:23", with("vendor", "Example Corp"), `(port:22 OR port:23) vendor:"Example Corp"`},
		{"tag:a", with("tag", `x" OR port:1`), `tag:a tag:"x\" OR port:1"`},
		{"", during("first_seen", at, at.AddDate(0, 0, 7)), "first_seen:>=2026-12-01T00:00:00.000Z,<2026-12-08T00:00:00.000Z"},
		{"", during("first_seen", at, time.Time{}), "first_seen:>=2026-12-01T00:00:00.000Z"},
		{"site:hq", during("first_seen", time.Time{}, at), "site:hq first_seen:<2026-12-01T00:00:00.000Z"},
		{"http.title_hash:-5", with("http.title_hash", "-5"), "http.title_hash:-5"},
		// What the service has to have already isn't asked for again.
		{"port:22", with("port", "22"), "port:22"},
		{"port:22 protocol:SSH", with("protocol", "ssh"), "port:22 protocol:SSH"},
		{"port:22 port:23", with("port", "22"), "port:22 port:23"},
		// One of a list is still the same service.
		{"port:22,23", with("port", "22"), "port:22"},
		{"port:80,443 product:nginx", with("port", "80"), "port:80 product:nginx"},
		{"-port:22", with("port", "23"), "-(port:22) port:23"},
		{"status:active", with("status", "active"), "status:active status:active"},
	} {
		q := query.Parse(tt.text, query.Options{Phase: 5})
		q = query.Parse(q.Normalized, query.Options{Phase: 5})
		got := narrowed(q, tt.clause)
		// However it's written, it has to mean this.
		a, b := query.Parse(got, query.Options{Phase: 5}), query.Parse(tt.want, query.Options{Phase: 5})
		if a.Err() != nil || b.Err() != nil || a.Normalized != b.Normalized {
			t.Errorf("%s by %s: %s (%v), want %s (%v)", tt.text, tt.clause, got, a.Err(), tt.want, b.Err())
		}
	}
}
