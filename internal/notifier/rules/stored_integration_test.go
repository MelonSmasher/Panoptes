//go:build integration

package rules

import (
	"fmt"
	"testing"

	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/stored"
)

// A rule on a word that services say is from before such words also found names. An update that knows the new meaning changes
// nothing about it: it doesn't start over, isn't about devices all of a sudden, and doesn't find anybody by their name.
func TestIntegrationRuleFromBeforeWordsFoundNames(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	says := func(d indexer.Device, text string) indexer.Device {
		for i := range d.Services {
			d.Services[i].Data = text
		}
		return d
	}
	g.search("s", "service.text:kitchen -port:80")
	g.rule("a", "s", New)
	g.exec(`INSERT INTO alert_rule_ignored (org_id, rule_id, ip, port) VALUES ('acme', 'a', '192.0.2.9', 22)`)
	g.store(says(g.dev("old", "hq", "192.0.2.7:22"), "in the kitchen"))
	g.check()
	g.tells("where it starts")
	// That's what the version before had stored.
	g.exec(`UPDATE saved_searches SET query = 'kitchen -port:80', normalized = 'kitchen -port:80', meaning = 1`)
	g.exec(`UPDATE alert_rules SET checked_query = 'kitchen -port:80', checked_meaning = 1`)
	if n, err := stored.Update(t.Context(), g.r.Pool); err != nil || n != 3 {
		t.Fatalf("%d queries were updated, %v", n, err)
	}
	g.store(g.dev("kitchen-tv", "hq", "192.0.2.8:22"), says(g.dev("ignored", "hq", "192.0.2.9:22"), "kitchen"), says(g.dev("old", "hq", "192.0.2.7:22", "192.0.2.7:23"), "in the kitchen"))
	g.now = g.now.Add(DefaultEvery)
	g.check()
	g.tells("another service", "a@hq (old) 1: old 192.0.2.7:23")
	g.want("what it is now", `SELECT normalized || ' / ' || checked_query || ' ' || meaning || checked_meaning FROM alert_rules JOIN saved_searches USING (org_id, search_id)`,
		fmt.Sprintf("service.text:kitchen -port:80 / service.text:kitchen -port:80 %d%d", query.Meaning, query.Meaning))

	// A new one with the same word is about devices, also those that are only called so.
	g.search("n", "kitchen")
	g.exec(`UPDATE saved_searches SET meaning = $1 WHERE search_id = 'n'`, query.Meaning)
	g.rule("b", "n", New)
	g.now = g.now.Add(DefaultEvery)
	g.check()
	g.store(g.dev("kitchen-radio", "hq", "192.0.2.10:22"), says(g.dev("old", "hq", "192.0.2.7:22", "192.0.2.7:23", "192.0.2.7:24"), "in the kitchen"))
	g.now = g.now.Add(DefaultEvery)
	g.check()
	g.tells("a new device by its name, and a new service of an old one", "a@hq (old) 1: old 192.0.2.7:24", "b@hq (kitchen-radio) 1: kitchen-radio")
}
