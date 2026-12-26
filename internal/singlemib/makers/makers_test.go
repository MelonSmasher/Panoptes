package makers_test

import (
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/singlemib/makers"
	"github.com/melonsmasher/panoptes/internal/snmp/oid"
)

func TestPlaces(t *testing.T) {
	t.Parallel()
	for _, maker := range makers.All() {
		if makers.Known(maker) != maker {
			t.Errorf("%s isn't known", maker)
		}
		for _, p := range makers.Of(maker) {
			for _, s := range []string{p.Model, p.Version} {
				if s == "" && p.Version != "" {
					continue
				}
				if o := oid.MustParse(s); o[len(o)-1] != 0 || !slices.Equal(o[:6], oid.OID{1, 3, 6, 1, 4, 1}) {
					t.Errorf("%s: %s isn't a single value of a maker's own", maker, s)
				}
			}
		}
	}
	if makers.Known("Example") != "" || makers.Known("") != "" || len(makers.Of("Example")) != 0 {
		t.Error("there are places for somebody else")
	}
}
