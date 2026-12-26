package api

import (
	"strings"
	"testing"
	"unicode"

	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// Every reason mayuse.May can return for a by-hand single device has single-device wording via
// mayuse/words.go (never switch wording or network-gear settings).
func TestSingleHelpCoversAllSingleReasons(t *testing.T) {
	t.Parallel()
	if waits, got := singleWaits(mayuse.Yes); waits != "" || got != "" {
		t.Errorf("singleWaits(Yes) = (%q, %q), want empty", waits, got)
	}
	reasons := []mayuse.Reason{
		mayuse.NotLetIn,
		mayuse.Restored,
		mayuse.Unreachable,
		mayuse.Excluded,
		mayuse.Contested,
		mayuse.ContestedSilent,
		mayuse.NoApprovedMAC,
		mayuse.OtherMAC,
		mayuse.NotSeen,
	}
	for _, r := range reasons {
		waits, got := singleWaits(r)
		if waits == "" || got == "" {
			t.Errorf("singleWaits(%q) = (%q, %q), want non-empty", r, waits, got)
			continue
		}
		if strings.Contains(strings.ToLower(got), "switch") || strings.Contains(strings.ToLower(got), "network gear") {
			t.Errorf("singleWaits(%q) mentions switches or network gear: %q", r, got)
		}
		if strings.Contains(strings.ToLower(got), "approve ") {
			t.Errorf("singleWaits(%q) uses switch MAC-approval wording: %q", r, got)
		}
		runes := []rune(got)
		if !unicode.IsUpper(runes[0]) {
			t.Errorf("singleWaits(%q) does not start with an uppercase letter: %q", r, got)
		}
		if strings.HasSuffix(got, ".") {
			t.Errorf("singleWaits(%q) ends with a period: %q", r, got)
		}
	}
}
