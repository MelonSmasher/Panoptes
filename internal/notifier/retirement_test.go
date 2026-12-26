package notifier

import (
	"slices"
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

// What's back says where, and needs nobody to do anything. One that had to take another name says why.
func TestReturnDigest(t *testing.T) {
	n := Notifier{cfg: Config{PublicURL: "https://example.org"}}
	what := &alert.Event{Details: map[string]any{}}
	n.aboutGear(&events.GearQuestion{Cause: "returned", Network: "Workshop", SiteId: "hq", Total: 2, Gear: []*events.GearQuestion_Gear{
		{Address: "192.0.2.10", Name: "attic (2)", Why: "the name attic was taken, so it's now called attic (2)"}, {Address: "192.0.2.11", Name: "cellar"},
	}}, what)
	var facts []string
	for _, f := range what.Facts {
		facts = append(facts, f.Label+": "+f.Value.Plain())
	}
	// What comes from a device or a person is written so that nothing makes a link of it.
	want := []string{"Device: 192[.]0[.]2[.]10, attic (2): the name attic was taken, so it's now called attic (2)", "Device: 192[.]0[.]2[.]11, cellar"}
	if what.Title.Plain() != "Network gear has come back at Workshop" || !slices.Equal(facts, want) || what.Site == nil || what.Site.ID != "hq" || what.URL != "https://example.org/settings/switches" {
		t.Fatalf("what's back: %s, %q, %v, %s", what.Title.Plain(), facts, what.Site, what.URL)
	}
}
