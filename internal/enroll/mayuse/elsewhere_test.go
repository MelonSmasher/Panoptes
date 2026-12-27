package mayuse

import "testing"

// Nothing new is tried while the eye is in another network, whatever else speaks for it. Known gear isn't asked about here: May says nothing of it.
func TestNoFirstLookElsewhere(t *testing.T) {
	good := Try{Asked: Asked{Login: V3, Port: Port, EyeLetIn: true, EyeSaysWhere: true, Marked: true, Network: &Network{HasLogin: true, HasEye: true}}}
	if r := MayTry(good); r != Yes {
		t.Fatalf("at home: %q", r)
	}
	good.Elsewhere = true
	if r := MayTry(good); r != AnotherNetwork {
		t.Errorf("elsewhere: %q", r)
	}
	good.Pressed, good.Proven, good.ByHand = true, true, true
	if r := MayTry(good); r != AnotherNetwork {
		t.Errorf("elsewhere, after a press: %q", r)
	}
}
