package inventory

import (
	"testing"
	"time"
)

// When a merge was is known without a record of it, too.
func TestMergedAt(t *testing.T) {
	t.Parallel()
	merged, now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	tx := &Tx{}
	if !tx.MergedAt().IsZero() {
		t.Error("nothing is being undone")
	}
	for name, r := range map[string]*Record{"with a record": {}, "without one": nil} {
		tx.Undoing(r, merged, now)
		if got := tx.MergedAt(); !got.Equal(merged) {
			t.Errorf("%s: %v", name, got)
		}
	}
	tx.Undoing(nil, time.Time{}, time.Time{})
	if !tx.MergedAt().IsZero() {
		t.Error("it's over")
	}
}
