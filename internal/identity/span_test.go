package identity

import (
	"math/rand/v2"
	"reflect"
	"testing"
	"time"
)

func TestSpansAreAUnion(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	minute := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Minute) }
	add := func(minutes ...int) (spans []Span) {
		for _, m := range minutes {
			spans = addSpan(spans, minute(m), 10*time.Minute)
		}
		return spans
	}
	span := func(first, last int) Span {
		return Span{First: minute(first), Last: minute(last), From: minute(first - 10), Until: minute(last + 10)}
	}
	for _, tc := range []struct {
		name string
		in   []int
		want []Span
	}{
		{"one", []int{0}, []Span{span(0, 0)}},
		{"windows that touch", []int{0, 20}, []Span{span(0, 20)}},
		{"a gap", []int{0, 21}, []Span{span(0, 0), span(21, 21)}},
		{"a gap that fills later", []int{0, 30, 15}, []Span{span(0, 30)}},
		{"out of order", []int{60, 0, 10}, []Span{span(0, 10), span(60, 60)}},
	} {
		if got := add(tc.in...); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}

	r := rand.New(rand.NewPCG(1, 1))
	for range 200 {
		in := make([]int, 1+r.IntN(10))
		for i := range in {
			in[i] = r.IntN(200)
		}
		want := add(in...)
		r.Shuffle(len(in), func(i, j int) { in[i], in[j] = in[j], in[i] })
		if got := add(in...); !reflect.DeepEqual(got, want) {
			t.Fatalf("%v: %v, want %v", in, got, want)
		}
	}
}

func TestPruneSpans(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	var spans []Span
	for _, day := range []int{0, 5, 10} {
		spans = addSpan(spans, t0.AddDate(0, 0, day), time.Hour)
	}
	got := pruneSpans(spans, 7*24*time.Hour)
	if len(got) != 2 || !got[0].First.Equal(t0.AddDate(0, 0, 5)) {
		t.Errorf("pruneSpans = %v, want the last two", got)
	}
}
