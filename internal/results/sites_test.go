package results

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

func TestEverySiteGetsItsTurn(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	for _, tc := range []struct {
		what                 string
		known, others, hangs int // the first ones of the known ones hang, or else of the others
	}{
		{"14 of 32 new names hang", 0, 32, 14}, {"14 of 32 known sites hang", 32, 0, 14}, {"14 known sites hang beside new names", 16, 16, 14},
		{"more than a job takes", 0, 100, 14}, {"more known ones than a job takes", 60, 40, 14}, {"all of them hang", 16, 16, 32},
	} {
		// A device can be looked at each day, or each week. As many days as there are names would come back to the same place, if each day moved on by one.
		for _, every := range []time.Duration{time.Hour, day, 7 * day, 32 * day} {
			t.Run(fmt.Sprintf("%s, every %v", tc.what, every), func(t *testing.T) {
				t.Parallel()
				now, known, others, hangs, asked := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC), []string{}, []string{}, map[string]bool{}, map[string]time.Time{}
				for i := range tc.known {
					known = append(known, fmt.Sprintf("k%03d.example.com", i))
				}
				for i := range tc.others {
					others = append(others, fmt.Sprintf("n%03d.example.com", i))
				}
				for _, name := range slices.Concat(known, others)[:tc.hangs] {
					hangs[name] = true
				}
				looks := 0
				for ; len(asked) < tc.known+tc.others && looks < 100; looks++ {
					list := inTurn(known, others, now)
					if len(list) != tc.known+tc.others {
						t.Fatalf("there are %d of them", len(list))
					}
					left := contract.SitesTime
					for _, name := range list[:min(len(list), contract.MaxSites)] {
						if left <= 0 {
							break
						}
						if asked[name] = now; hangs[name] {
							left -= 5 * time.Second
						}
					}
					slices.SortStableFunc(known, func(a, b string) int { return asked[a].Compare(asked[b]) })
					now = now.Add(every)
				}
				if most := 12; len(asked) < tc.known+tc.others || looks > most {
					t.Errorf("after %d looks, %d have had a turn: %s", looks, len(asked), strings.Join(slices.Sorted(maps.Keys(asked)), " "))
				}
			})
		}
	}
	if got := inTurn([]string{"b", "a"}, []string{"a", "b"}, time.Now()); !slices.Equal(got, []string{"b", "a"}) {
		t.Errorf("names that are known are there twice: %q", got)
	}
}
