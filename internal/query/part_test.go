package query

import (
	"math/rand/v2"
	"strings"
	"testing"
)

// Quotes decide whether a name has to have whole words, so a query that's written out in full has them where they were
// typed, and nowhere else.
func TestPropertyQuotesOfPartsStay(t *testing.T) {
	t.Parallel()
	pieces := []string{"core", "nb-042", "AT&T", "é", "a.b", ":", "<", "*", "-", "/", "+", "OR", "#", "'", "\\"}
	property(t, 3000, func(t *testing.T, r *rand.Rand) {
		var want []Value
		var typed []string
		for range 1 + r.IntN(3) {
			quoted := r.IntN(2) == 0
			s := "x" // so that there's something to search for, and no comparison
			for range r.IntN(4) {
				s += pieces[r.IntN(len(pieces))]
				if quoted && r.IntN(3) == 0 {
					s += []string{" ", ",", `"`, "(", "\n"}[r.IntN(5)]
				}
			}
			want = addUnique(want, Value{Str: s, Quoted: quoted})
			if quoted {
				s = quote(s)
			}
			typed = append(typed, s)
		}
		text := "name:" + strings.Join(typed, ",")
		for _, s := range []string{text, Parse(text, Options{Phase: 3}).Normalized} {
			q := Parse(s, Options{Phase: 3})
			if q.Err() != nil {
				t.Errorf("%s: %v", s, q.Err())
				return
			}
			got := q.Alternatives[0].Device[0]
			if !got.is(Term{Field: got.Field, Values: want}) {
				t.Errorf("%s, as %s, asks for %+v, want %+v", text, s, got.Values, want)
			}
		}
	})
}
