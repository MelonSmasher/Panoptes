package boottime

import "testing"

func TestReadBootClock(t *testing.T) {
	t.Parallel()
	first, err := Now()
	if err != nil {
		t.Fatal(err)
	}
	second, err := Now()
	if err != nil {
		t.Fatal(err)
	}
	if first.Boot == "" || first.Boot != second.Boot {
		t.Fatalf("boot IDs %q and %q", first.Boot, second.Boot)
	}
	if first.Time.IsZero() || second.Time.IsZero() || first.Uptime <= 0 || second.Uptime < first.Uptime {
		t.Fatalf("invalid clock readings %+v and %+v", first, second)
	}
}
