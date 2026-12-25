//go:build integration

package results

import (
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// A worker decides how many parts a run has, and can say the same of a port in each. What waits for the last part mustn't
// grow with that: all of it is read and written again with every part.
func TestIntegrationPagesOfARunDontPileUp(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("web")
	w.bind("web", "lan", "192.0.2.10")
	w.apply(w.found(w.ask("web", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: site("Old", "", false), 443: site("Old", "", false)}, nil, nil))
	w.step(day)
	for range 2 {
		whole := w.found(w.ask("web", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: site("New", "", false), 443: site("New", "", false)}, nil, nil)
		const parts = 20
		for i := range uint32(parts) {
			r := proto.CloneOf(whole.Result)
			r.Part = i
			if i < parts-1 {
				r.Outcome = more
			}
			for _, s := range r.GetTargets()[0].GetServices() {
				if i < parts-1 {
					title := fmt.Sprintf("Part %s", strings.Repeat("x", int(i)+1))
					s.Http.Title = &title
				}
			}
			w.apply(&contract.Result{Worker: whole.Worker, SentAt: whole.SentAt, Result: r})
			if i < parts-1 {
				w.want("what waits for the last part", `SELECT max(jsonb_array_length(pages)) FROM enrichment_runs WHERE pages IS NOT NULL`, "2")
			}
		}
		w.step(day)
	}
	// What the last part says of a port counts, and it's told as ever.
	if got := pageNews(w.told("web", "service.page_changed")); got != "Old > New" && got != "Old > New; Old > New" {
		t.Errorf("people heard %q", got)
	}
	w.want("nothing left waiting", `SELECT count(*) FROM enrichment_runs WHERE pages IS NOT NULL`, "0")
}
