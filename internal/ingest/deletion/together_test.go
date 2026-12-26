package deletion

import (
	"fmt"
	"slices"
	"testing"
)

func TestTogether(t *testing.T) {
	t.Parallel()
	orders := []Order{
		{Device: "a", Groups: []string{"1"}},
		{Device: "b"},
		{Device: "c", Groups: []string{"2"}, Parts: []string{"c-part"}},
		{Device: "d", Groups: []string{"1", "3"}},
		{Device: "e", Links: []string{"c-part", "somebody else"}},
		{Device: "f", Groups: []string{"3"}},
	}
	names := func(all []Order) (list []string) {
		for _, o := range all {
			list = append(list, o.Device)
		}
		return list
	}
	var got []string
	for _, all := range Together(orders) {
		got = append(got, fmt.Sprint(names(all)))
	}
	if want := []string{"[a d f]", "[b]", "[c e]"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := Together(nil); len(got) != 0 {
		t.Errorf("without orders: %v", got)
	}

	// Whoever stays keeps all the others that it goes with, also over another one.
	left := With(orders[0], []Order{orders[5], orders[3], orders[1]})
	if want := []Left{{"d", "it was deleted together with a, which stays"}, {"f", "it was deleted together with d, which stays"}}; !slices.Equal(left, want) {
		t.Errorf("with a, these stay: %v, want %v", left, want)
	}
	if got := With(orders[2], orders[4:5]); len(got) != 1 || got[0].Device != "e" || got[0].Why != hasOthers {
		t.Errorf("with c, these stay: %v", got)
	}
}
