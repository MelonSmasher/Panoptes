package ingest

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

// Members that restart in turn don't make a LAG's link a new one. If all of them have got theirs since the reading before, it is one,
// even if no reading has seen the LAG without a link.
func TestLinkLAGsInTurn(t *testing.T) {
	t.Parallel()
	at := func(minutes int) time.Time {
		return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(minutes) * time.Minute)
	}
	yes, no := true, false
	for name, c := range map[string]struct {
		up           *bool
		third, forth int
		want         int
	}{
		"in turn":                     {&yes, 20, 32, 0},
		"in turn, the other way":      {&yes, 32, 20, 0},
		"both between two readings":   {&yes, 31, 32, 31},
		"none had one at the reading": {&no, 20, 32, 20},
		"nobody has looked before":    {nil, 20, 32, 20},
	} {
		lag := interfaceState{device: "a", port: topology.Port{Name: "lag"}, lagUp: c.up, lagSince: at(0), readBefore: at(30)}
		list := []interfaceState{lag}
		for i, since := range []int{c.third, c.forth} {
			list = append(list, interfaceState{device: "a", port: topology.Port{Name: string(rune('3' + i)), LAG: "lag"}, hasLink: true, linkUp: true, linkSince: at(since), readBefore: at(30)})
		}
		// The second time, nothing has been read in between.
		for range 2 {
			for _, x := range linkLAGs(list, nil) {
				up := x.linkUp
				x.lagUp, x.lagSince = &up, x.linkSince
			}
			if got := list[0]; !got.linkUp || !got.linkSince.Equal(at(c.want)) {
				t.Errorf("%s: it has had its link since %v, want %v", name, got.linkSince, at(c.want))
			}
			list[1].linkSince, list[2].linkSince = at(c.third), at(c.forth)
		}
	}
}
