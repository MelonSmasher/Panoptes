package notifier

import (
	"testing"

	events "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

func TestRetirementDigest(t *testing.T) {
	n := Notifier{cfg: Config{PublicURL: "https://example.org"}}
	what := &alert.Event{Details: map[string]any{}}
	n.aboutGear(&events.GearQuestion{Cause: "retired", Network: "Workshop", SiteId: "hq", Why: "after at least 14 days without a sign", Total: 12}, what)
	if len(what.Facts) != 0 || what.Title.Plain() != "Panoptes took 12 devices out of service after at least 14 days without a sign at Workshop" || what.URL != "https://example.org/settings/switches/out-of-service" || what.Site == nil || what.Site.ID != "hq" || what.Details["total"] != uint32(12) {
		t.Fatalf("retirement digest: %s, %s, %v", what.Title.Plain(), what.URL, what.Details)
	}
}
