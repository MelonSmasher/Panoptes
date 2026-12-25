package hostindex

import (
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/query"
)

func TestVisitorsAreLeftOut(t *testing.T) {
	for text, want := range map[string]int{ // how many of its alternatives leave them out
		"":                               1,
		"vendor:example":                 1,
		"port:22":                        1,
		"vendor:example OR port:22":      2,
		"visitor:true":                   1, // what it asks for itself
		"visitor:false port:22":          0,
		"-visitor:true":                  1, // the same
		"visitor:true OR port:22":        2, // that, and the other way without them
		"192.0.2.7":                      0,
		"ip:192.0.2.7 OR vendor:example": 1,
		"mac:00:00:5e:00:53:01":          0,
		"mac:00:00:5e":                   1, // a part of one can be many devices'
		"-ip:192.0.2.7":                  1,
		"net:192.0.2.0/24":               1,
	} {
		q := query.Parse(text, query.Options{Phase: 8})
		s, err := Compile(q, Options{Now: now})
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if got := strings.Count(string(JSON(s.Query)), `{"term":{"visitor":true}}`); got != want {
			t.Errorf("%s: %d alternatives leave visitors out, want %d: %s", text, got, want, JSON(s.Query))
		}
		all, err := Compile(q, Options{Now: now, Visitors: true})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(text, "visitor") && strings.Contains(string(JSON(all.Query)), "visitor") {
			t.Errorf("%s, with visitors: %s", text, JSON(all.Query))
		}
	}
}
