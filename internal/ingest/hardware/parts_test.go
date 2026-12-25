package hardware

import "testing"

// The part of a stack that answers at the old address is often only known by its ports, because the interfaces are read before the
// serial numbers. That mustn't be compared with how many chassis are elsewhere.
func TestPartsAreCountedAlike(t *testing.T) {
	t.Parallel()
	all := ports(1, 8)
	stack := Known{Answer: Answer{Facts: made(all, "A", "B", "C")}}
	here := made(all[5:])
	stack.Here = &here
	if stack.KeepsHere([]Facts{made(all[:5], "A", "B")}) {
		t.Error("one of three chassis is here, with 3 ports, and two are elsewhere: this one has the history")
	}
}
