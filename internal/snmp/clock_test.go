package snmp

import (
	"testing"
	"time"
)

// A computer that has slept for an hour has an old answer, though Go's clock says that it was just now.
func TestAMomentBeforeSleeping(t *testing.T) {
	t.Parallel()
	now := Now()
	if !now.Within(time.Minute) {
		t.Error("this moment is over a minute ago")
	}
	if slept := (Moment{now.at, now.boot - time.Hour}); slept.Within(time.Minute) {
		t.Error("what was looked up before an hour of sleep is less than a minute old")
	}
	if old := (Moment{now.at.Add(-time.Hour), now.boot}); old.Within(time.Minute) {
		t.Error("an hour ago was less than a minute ago")
	}
	if (Moment{}).Within(time.Minute) {
		t.Error("never was less than a minute ago")
	}
}
