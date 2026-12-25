package api

import (
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/trends"
)

func TestChangesThatMatter(t *testing.T) {
	t.Parallel()
	const x, y, z = "port:1", "port:2", "port:3"
	at := func(day trends.Day, q string) trends.Change { return trends.Change{Day: day, Query: q} }
	period := func(from, until trends.Day) [2]trends.Day { return [2]trends.Day{from, until} }
	for _, tt := range []struct {
		what    string
		all     []trends.Change
		periods [][2]trends.Day
		want    []trends.Day
	}{
		{"never", nil, [][2]trends.Day{period(1, 9)}, nil},
		{"what it was all along", []trends.Change{at(0, x)}, [][2]trends.Day{period(1, 9)}, nil},
		{"within", []trends.Change{at(0, x), at(4, y)}, [][2]trends.Day{period(1, 9)}, []trends.Day{4}},
		{"between", []trends.Change{at(0, x), at(12, y), at(14, z)}, [][2]trends.Day{period(20, 29), period(1, 9)}, []trends.Day{14}},
		{"between, and back", []trends.Change{at(0, x), at(12, y), at(14, x)}, [][2]trends.Day{period(20, 29), period(1, 9)}, nil},
		{"on the first day of the second", []trends.Change{at(0, x), at(20, y)}, [][2]trends.Day{period(20, 29), period(1, 9)}, []trends.Day{20}},
		{"in each, and between", []trends.Change{at(0, x), at(5, y), at(15, z), at(25, x)}, [][2]trends.Day{period(20, 29), period(1, 9)}, []trends.Day{5, 15, 25}},
		{"in two that overlap", []trends.Change{at(0, x), at(5, y)}, [][2]trends.Day{period(5, 9), period(1, 7)}, []trends.Day{5}},
		{"tracked since the second", []trends.Change{at(22, x), at(25, y)}, [][2]trends.Day{period(20, 29), period(1, 9)}, []trends.Day{25}},
	} {
		var got []trends.Day
		for _, c := range changesThatMatter(tt.all, tt.periods) {
			got = append(got, c.Day)
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: the changes are on %v, want %v", tt.what, got, tt.want)
		}
	}
}
