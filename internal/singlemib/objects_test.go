package singlemib

import (
	"strings"
	"testing"
)

func TestPublishedObjects(t *testing.T) {
	counts := map[int32]int{}
	for _, o := range Objects() {
		counts[int32(o.Kind)]++
		if o.Width == 0 && (len(o.Columns) != 1 || o.Columns[o.Name].Kind != Number) {
			t.Fatal(o)
		}
		if o.Name == "hrStorageTable" && o.Columns["hrStorageType"].Kind != OID {
			t.Fatal(o)
		}
		for name, c := range o.Columns {
			if name != c.Name || !strings.HasPrefix(c.OID, "1.3.6.1.2.1.") || (o.Width == 0) != strings.HasSuffix(c.OID, ".0") {
				t.Fatal(c)
			}
			switch name {
			case "prtMarkerSuppliesIndex", "prtMarkerColorantIndex", "prtMarkerIndex":
				t.Fatal(name)
			case "prtMarkerSuppliesMarkerIndex", "prtMarkerSuppliesColorantIndex":
				if !c.Optional {
					t.Fatalf("%s must be optional", name)
				}
			default:
				if c.Optional {
					t.Fatalf("%s must not be optional", name)
				}
			}
		}
		clear(o.Columns)
	}
	if counts[1] != 6 || counts[2] != 7 || counts[3] != 3 {
		t.Fatal(counts)
	}
	for _, o := range Objects() {
		if len(o.Columns) == 0 {
			t.Fatal("shared mutable contract")
		}
	}
}
