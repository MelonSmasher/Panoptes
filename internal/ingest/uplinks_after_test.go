package ingest

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

func TestFirstPart(t *testing.T) {
	t.Parallel()
	at := func(minutes int) time.Time {
		return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(minutes) * time.Minute)
	}
	times := func(minutes ...int) *switchPolls {
		p := &switchPolls{times: map[string][]time.Time{}}
		for _, m := range minutes {
			p.times[""] = append(p.times[""], at(m))
		}
		return p
	}
	for name, c := range map[string]struct {
		a, b *switchPolls
		want int
	}{
		"its own reading before":                            {times(95, 100, 105), times(), 100},
		"the other one's":                                   {times(105), times(97, 102), 102},
		"the other one failed once":                         {times(105), times(91, 96), 96},
		"it was silent for long":                            {times(105), times(5, 10), 105},
		"every half an hour":                                {times(45, 75, 105), times(), 75},
		"every half an hour, and the other one failed once": {times(45, 75, 105), times(15, 45), 45},
		"it hasn't been read":                               {times(105), nil, 105},
		"what came later doesn't say a thing":               {times(105, 110), times(106), 105},
	} {
		parts := []topology.Place{{Device: "a", Port: "lag"}, {Device: "a", Port: "1"}, {Device: "b", Port: "lag"}}
		if got := firstPart(at(105), parts, map[string]*switchPolls{"a": c.a, "b": c.b}); !got.Equal(at(c.want)) {
			t.Errorf("%s: since %v, want %v", name, got, at(c.want))
		}
	}
}
