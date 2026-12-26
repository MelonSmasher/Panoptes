//go:build integration

package rules

import (
	"net/http"
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
	"github.com/melonsmasher/panoptes/internal/query/stored"
)

// A rule on version:1.18 is from before that also found 1.18.0. After the update it finds the same devices as before it, and goes on
// from where it was.
func TestIntegrationRuleFromBeforeVersionsFoundLongerOnes(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	runs := func(d indexer.Device, version string) indexer.Device {
		for i := range d.Services {
			d.Services[i].Product, d.Services[i].Version = "nginx", version
		}
		return d
	}
	g.search("s", `product:nginx version:"1.18"`)
	g.rule("a", "s", New)
	g.store(runs(g.dev("exact", "hq", "192.0.2.7:80"), "1.18"), runs(g.dev("second", "hq", "192.0.2.8:80"), "1.18"))
	g.check()
	g.tells("where it starts")
	// This is what the version before had stored.
	g.exec(`UPDATE saved_searches SET query = 'product:nginx version:1.18', normalized = 'product:nginx version:1.18', meaning = 3`)
	g.exec(`UPDATE alert_rules SET checked_query = 'product:nginx version:1.18', checked_meaning = 3`)
	g.store(runs(g.dev("longer", "hq", "192.0.2.9:80"), "1.18.0"), runs(g.dev("packaged", "hq", "192.0.2.10:80"), "1.18-r2"), runs(g.dev("other", "hq", "192.0.2.11:80"), "1.180"))

	// What that version sent to the index for it.
	var answer struct {
		Hits struct {
			Hits []struct {
				Source struct {
					DeviceID string `json:"device_id"`
				} `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	then := hostindex.Object{"query": hostindex.Object{"nested": hostindex.Object{"path": "services", "query": hostindex.Object{"bool": hostindex.Object{"filter": []hostindex.Object{
		{"match_phrase": hostindex.Object{"services.product": "nginx"}}, {"term": hostindex.Object{"services.version": "1.18"}},
	}}}}}}
	if err := g.r.Index.Client.Do(t.Context(), http.MethodPost, "/"+g.r.Index.Name+"/_search", then, &answer); err != nil {
		t.Fatal(err)
	}
	var before []string
	for _, h := range answer.Hits.Hits {
		before = append(before, h.Source.DeviceID)
	}
	slices.Sort(before)

	finds := func(normalized string) (ids []string) {
		t.Helper()
		found, err := g.r.Index.Find(t.Context(), "acme", Parse(normalized), g.now)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range found {
			ids = append(ids, m.DeviceID)
		}
		slices.Sort(ids)
		return ids
	}
	if _, err := stored.Update(t.Context(), g.r.Pool); err != nil {
		t.Fatal(err)
	}
	var now string
	if err := g.pool.QueryRow(t.Context(), `SELECT normalized FROM saved_searches WHERE search_id = 's'`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	if after := finds(now); !slices.Equal(after, before) || !slices.Equal(before, []string{"exact", "second"}) {
		t.Errorf("before the update it found %q, and as %s it finds %q", before, now, after)
	}
	g.want("what it is now", `SELECT normalized || ' / ' || checked_query FROM alert_rules JOIN saved_searches USING (org_id, search_id)`,
		`product:nginx version:"1.18" / product:nginx version:"1.18"`)
	g.now = g.now.Add(DefaultEvery)
	g.check()
	g.tells("nothing new, although longer versions have come")
	g.store(runs(g.dev("third", "hq", "192.0.2.12:80"), "1.18"))
	g.now = g.now.Add(DefaultEvery)
	g.check()
	g.tells("another one with the same version", "a@hq (third) 1: third 192.0.2.12:80")

	// Typed now, it finds the longer ones as well.
	if got, want := finds("product:nginx version:1.18"), []string{"exact", "longer", "packaged", "second", "third"}; !slices.Equal(got, want) {
		t.Errorf("typed now, it finds %q, want %q", got, want)
	}
}
