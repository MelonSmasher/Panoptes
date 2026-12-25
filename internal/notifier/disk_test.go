package notifier

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// The title says whichever is worse.
func TestDiskTitles(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		want string
		ev   *eventsv1.DiskFilling
	}{
		{"The disk is 85% full", &eventsv1.DiskFilling{FreeBytes: 15}},
		{"The disk is 85% full", &eventsv1.DiskFilling{FreeBytes: 15, DaysLeft: proto.Uint32(400)}},
		{"The disk will be full in 13 days", &eventsv1.DiskFilling{FreeBytes: 60, DaysLeft: proto.Uint32(13)}},
		{"Urgent: the disk is 95% full", &eventsv1.DiskFilling{FreeBytes: 5, Urgent: true, DaysLeft: proto.Uint32(12)}},
		{"Urgent: the disk will be full in 2 days", &eventsv1.DiskFilling{FreeBytes: 60, Urgent: true, DaysLeft: proto.Uint32(2)}},
		{"Urgent: the disk will be full in a day", &eventsv1.DiskFilling{FreeBytes: 60, Urgent: true, DaysLeft: proto.Uint32(1)}},
		{"Urgent: the disk will be full within a day", &eventsv1.DiskFilling{FreeBytes: 5, Urgent: true, DaysLeft: proto.Uint32(0)}},
	} {
		tt.ev.TotalBytes = 100
		what := &alert.Event{Details: map[string]any{}}
		aboutDisk(tt.ev, what)
		if got := what.Title.Plain(); got != tt.want {
			t.Errorf("the title is %q, want %q", got, tt.want)
		}
	}
}

// After a full disk, NATS needs a restart. No alert gets out by then, so an earlier one has to say it.
func TestUrgentDiskAlertsSayWhatNATSNeeds(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		holds        []string
		urgent, want bool
	}{
		{[]string{"database", "messages"}, true, true},
		{[]string{"database", "messages"}, false, false},
		{[]string{"search"}, true, false},
	} {
		what := &alert.Event{Details: map[string]any{}}
		aboutDisk(&eventsv1.DiskFilling{Holds: tt.holds, TotalBytes: 100, FreeBytes: 5, Urgent: tt.urgent}, what)
		got := slices.ContainsFunc(what.Facts, func(f alert.Fact) bool { return strings.Contains(f.Value.Plain(), "It needs a restart") })
		if got != tt.want {
			t.Errorf("with %v, urgent %t: it says that NATS needs a restart: %t, want %t", tt.holds, tt.urgent, got, tt.want)
		}
	}
}

func TestEveryPartHasARemedy(t *testing.T) {
	t.Parallel()
	for part := range diskParts {
		if remedies[part] == "" {
			t.Errorf("nobody says what to do about %s", part)
		}
	}
}
