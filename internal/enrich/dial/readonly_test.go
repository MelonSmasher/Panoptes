package dial

import (
	"slices"
	"testing"
)

func TestWhatAMachineIs(t *testing.T) {
	t.Parallel()
	all := Machines()
	for port, want := range map[uint16]struct{ machine, itself bool }{
		502: {true, true}, 104: {true, true}, 11112: {true, true}, 47808: {true, true},
		4001: {true, false}, 2101: {true, false}, 10001: {true, false}, // adapters, with something unknown behind them
		9100: {false, false}, 515: {false, false}, 6101: {false, false}, // printers
		80: {false, false}, 4000: {false, false},
	} {
		if got := Machine(port); got != want.machine {
			t.Errorf("port %d is a machine's: %v", port, got)
		}
		if got := slices.Contains(all, port); got != want.itself {
			t.Errorf("port %d is among those that are always tried: %v", port, got)
		}
	}
	for _, p := range all {
		if !ReadOnly(p) {
			t.Errorf("something could be sent to port %d", p)
		}
	}
}
