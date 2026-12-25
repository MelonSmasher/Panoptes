package notifier

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	events "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

func TestReadingMessage(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, sample := range []struct{ label, value string }{{"Black toner", "14 %"}, {"Archive", "91 % full"}, {"Power", "On battery"}} {
		n := Notifier{cfg: Config{PublicURL: "https://example.org"}}
		what := &alert.Event{Details: map[string]any{}, Device: &alert.Device{ID: "meter"}}
		m := &events.RuleMatched_Match{DeviceId: "meter", ReadingLabel: sample.label, ReadingValue: sample.value, ObservedAt: timestamppb.New(now)}
		want := []string{sample.label, sample.value, "2026-01-02 03:04 UTC"}
		if sample.label == "Power" {
			m.RestoredAt = timestamppb.New(now.Add(time.Minute))
			want = append(want, "power back at 2026-01-02 03:05 UTC")
		}
		if err := n.matched(t.Context(), nil, "acme", &events.RuleMatched{RuleName: "Watch", Total: 1, Matches: []*events.RuleMatched_Match{m}}, nil, what); err != nil {
			t.Fatal(err)
		}
		if what.URL != "https://example.org/device/meter" {
			t.Fatal(what.URL)
		}
		for _, part := range want {
			if !strings.Contains(what.Title.Plain(), part) {
				t.Fatal(what.Title.Plain(), part)
			}
		}
	}
}
