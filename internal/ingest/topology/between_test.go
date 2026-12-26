package topology

import (
	"testing"
	"time"
)

// Three switches in a row, a to b to c. Each has a port 9 to the one before it, and a port 8 to the next one.
func TestBetween(t *testing.T) {
	t.Parallel()
	row := site{
		roles: map[Place]Role{{"a", "8"}: Uplink, {"b", "9"}: Uplink, {"b", "8"}: Uplink, {"c", "9"}: Uplink, {"d", "7"}: Uplink, {"e", "1"}: Unknown},
		leads: map[Place]string{{"a", "8"}: "b", {"b", "9"}: "a", {"b", "8"}: "c", {"c", "9"}: "b", {"d", "7"}: "x"},
	}
	for name, c := range map[string]struct {
		runs []Run
		want string // the port, or nothing
	}{
		"the other one never had it":            {[]Run{seen("a", "8", 30, 0, 100)}, "a 8"},
		"both have it on the way to each other": {[]Run{seen("a", "8", 30, 0, 100), seen("b", "9", 30, 10, 100)}, "a 8"},
		"behind the second one":                 {[]Run{seen("a", "8", 30, 0, 100), seen("b", "8", 30, 0, 100)}, "b 8"},
		"the third one has it on its way back":  {[]Run{seen("a", "8", 30, 0, 100), seen("b", "8", 30, 0, 100), seen("c", "9", 30, 0, 100)}, "b 8"},
		"it's plugged in at the last one":       {[]Run{seen("a", "8", 30, 0, 100), seen("b", "8", 30, 0, 100), seen("c", "1", 30, 0, 100)}, "c 1"},
		"it has only just come":                 {[]Run{seen("a", "8", 30, 50, 100)}, ""},
		"the other one had it a moment ago":     {[]Run{seen("a", "8", 30, 0, 100), seen("b", "8", 30, 0, 90)}, ""},
		"the other one had it long ago":         {[]Run{seen("a", "8", 30, 0, 100), seen("b", "8", 30, 0, 20)}, "a 8"},
		"it's gone from there":                  {[]Run{seen("a", "8", 30, 0, 95)}, ""},
		"it could be in two places":             {[]Run{seen("a", "8", 30, 0, 100), seen("d", "7", 30, 0, 100)}, ""},
		"somebody doesn't know yet":             {[]Run{seen("a", "8", 30, 0, 100), seen("e", "1", 30, 0, 100)}, ""},
	} {
		found, _ := Locate(c.runs, row)
		got := ""
		if len(found) > 0 {
			got = found[0].Device + " " + found[0].Port
		}
		if got != c.want || len(found) > 1 {
			t.Errorf("%s: it's at %v, want %q", name, found, c.want)
		}
	}
	for since, want := range map[int]int{30: 1, 50: 0, 100: 0} { // minutes, when the port became an uplink
		row.since = map[Place]time.Time{{"a", "8"}: at(since)}
		if found, _ := Locate([]Run{seen("a", "8", 30, 0, 100)}, row); len(found) != want {
			t.Errorf("on an uplink since %d: %v, want %d", since, found, want)
		}
	}
	row.since = map[Place]time.Time{{"b", "9"}: at(80)}
	if found, _ := Locate([]Run{seen("a", "8", 30, 0, 100), seen("b", "9", 30, 0, 100)}, row); len(found) != 0 {
		t.Errorf("until a moment ago, it was plugged in at the other end: %v", found)
	}
	row.since = nil
	if found, _ := Locate([]Run{seen("a", "8", 30, 0, 100), seen("a", "8", 40, 0, 100)}, row); len(found) != 2 {
		t.Errorf("in two VLANs behind one port: %v", found)
	}
}

// The switches p and q share a LAG on their ports 1, which leads to c. Its port 9 leads back to p.
func TestLocateOnASharedLAG(t *testing.T) {
	t.Parallel()
	pair := site{
		roles:    map[Place]Role{{"p", "1"}: Uplink, {"q", "1"}: Uplink, {"c", "9"}: Uplink},
		leads:    map[Place]string{{"p", "1"}: "c", {"q", "1"}: "c", {"c", "9"}: "p"},
		lags:     map[Place]Place{{"q", "1"}: {"p", "1"}},
		partners: map[Place]string{{"p", "1"}: "q", {"q", "1"}: "p"},
	}
	away := pair
	away.unread = map[string]bool{"q": true}
	for name, c := range map[string]struct {
		view View
		runs []Run
		want int
	}{
		"both have it":                         {pair, []Run{seen("p", "1", 30, 0, 100), seen("q", "1", 30, 0, 100)}, 1},
		"the other one had it a moment ago":    {pair, []Run{seen("p", "1", 30, 0, 100), seen("q", "1", 30, 0, 80)}, 1},
		"only one has it":                      {pair, []Run{seen("p", "1", 30, 0, 100)}, 0},
		"only the other one has it":            {pair, []Run{seen("q", "1", 30, 0, 100)}, 0},
		"the other one hasn't been asked":      {away, []Run{seen("p", "1", 30, 0, 100)}, 1},
		"and the switch behind it, on its way": {pair, []Run{seen("p", "1", 30, 0, 100), seen("q", "1", 30, 0, 100), seen("c", "9", 30, 0, 100)}, 1},
		"the switch behind it has it":          {pair, []Run{seen("p", "1", 30, 0, 100), seen("q", "1", 30, 0, 100), seen("c", "3", 30, 0, 100)}, 1},
	} {
		found, _ := Locate(c.runs, c.view)
		if len(found) != c.want {
			t.Errorf("%s: it's at %v, want %d places", name, found, c.want)
		}
	}
	if found, _ := Locate([]Run{seen("p", "1", 30, 0, 100), seen("q", "1", 30, 0, 100), seen("c", "3", 30, 0, 100)}, pair); len(found) != 1 || found[0].Place != (Place{"c", "3"}) {
		t.Errorf("plugged in behind it: %v", found)
	}
}
