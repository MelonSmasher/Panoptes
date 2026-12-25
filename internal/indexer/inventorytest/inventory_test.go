package inventorytest

import (
	"math/rand/v2"
	"reflect"
	"testing"
)

// A seed that fails somewhere is only worth something if it always makes the same inventory.
func TestSeeds(t *testing.T) {
	t.Parallel()
	make := func(seed uint64) *Inventory { return Random(rand.New(rand.NewPCG(seed, 1))) }
	spread, databases := 0, 0
	for seed := range uint64(50) {
		i := make(seed)
		if !reflect.DeepEqual(i, make(seed)) {
			t.Fatalf("seed %d makes two inventories", seed)
		}
		for _, a := range i.active {
			if a.protocol == "postgresql" {
				databases++
			}
		}
		spaces := map[*device]map[string]bool{}
		for _, b := range i.bindings {
			if spaces[b.device] == nil {
				spaces[b.device] = map[string]bool{}
			}
			if spaces[b.device][b.space] = true; len(spaces[b.device]) == 2 {
				spread++
			}
		}
	}
	if databases == 0 {
		t.Error("there's no database, so no device gets a tag for one")
	}
	if spread < 25 {
		t.Errorf("only %d devices in 50 inventories have addresses in several address spaces", spread)
	}
}
