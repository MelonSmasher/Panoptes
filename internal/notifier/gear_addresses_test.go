package notifier

import (
	"maps"
	"slices"
	"strings"
	"testing"

	events "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// Every message about gear writes the addresses that Panoptes knows itself as they are. What a device or a person says can't become a link, also if
// it's where an address should be.
func TestAddressesOfGear(t *testing.T) {
	const moved = "it was read at 192.0.2.7 until now, and nothing of it answers there any more"
	for _, cause := range append(slices.Sorted(maps.Keys(gearTitles)), "retired", "returned", "a cause from a later version") {
		ofSite := cause == "retired" || cause == "returned"
		for _, own := range []bool{false, true} { // each has a reason of its own, or all have the same
			why := "it looks like core.example.com"
			if cause == "moved" {
				why = moved
			}
			ev := &events.GearQuestion{Cause: cause, Network: "192.0.2.0/24", Total: 3, Help: "look at the list", Gear: []*events.GearQuestion_Gear{
				{Address: "192.0.2.10", Name: "attic.example.com"}, {Address: "2001:db8::10", Name: "192.0.2.99"}, {Address: "evil.example.com"},
			}}
			if ofSite {
				ev.Network = "hq.example.com"
			}
			if own {
				ev.Gear[0].Why = why
			} else {
				ev.Why = why
			}
			what := &alert.Event{Details: map[string]any{}}
			(&Notifier{}).aboutGear(ev, what)
			lines := []string{what.Title.Plain()}
			for _, f := range what.Facts {
				lines = append(lines, f.Label+": "+f.Value.Plain())
			}
			got := strings.Join(lines, "\n")

			want := []string{"Device: 192.0.2.10, attic[.]example[.]com", "Device: 2001:db8::10, 192[.]0[.]2[.]99", "Device: evil[.]example[.]com"}
			if ofSite {
				want = append(want, "hq[.]example[.]com")
			} else {
				want = append(want, "the network 192.0.2.0/24")
			}
			if cause == "moved" {
				want = append(want, moved)
			} else if own || cause != "retired" {
				want = append(want, "it looks like core[.]example[.]com")
			}
			for _, w := range want {
				if !strings.Contains(got, w) {
					t.Errorf("%s, with a reason for each %t: %q isn't in\n%s", cause, own, w, got)
				}
			}
		}
	}
}
