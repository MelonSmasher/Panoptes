package api

import (
	"slices"
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// The page says how somebody made themselves known. What's heard over EDP mustn't be called LLDP.
func TestEachProtocolHasItsOwnMark(t *testing.T) {
	t.Parallel()
	by := map[apiv1.GearMark]string{}
	for _, protocol := range []string{"lldp", "cdp", "edp"} { // all that infrastructure_neighbors takes
		var f find
		f.Gear = &apiv1.Gear{}
		f.marked(gearMarks[protocol])
		mark := f.GetMarks()[0]
		if other := by[mark]; mark == apiv1.GearMark_GEAR_MARK_UNSPECIFIED || other != "" {
			t.Errorf("%s is marked as %v, like %q", protocol, mark, other)
		}
		by[mark] = protocol
	}
}

// Hundreds of computers that nobody has recognized must not push a switch out of the list. It stays in its order.
func TestATooLongListKeepsWhatSpeaksForItself(t *testing.T) {
	t.Parallel()
	is := func(ip string, marks ...apiv1.GearMark) *apiv1.Gear {
		return &apiv1.Gear{IpAddresses: []string{ip}, Marks: marks}
	}
	const there, lldp, maker = apiv1.GearMark_GEAR_MARK_IN_NETWORK, apiv1.GearMark_GEAR_MARK_LLDP, apiv1.GearMark_GEAR_MARK_MAC_MAKER
	all := []*apiv1.Gear{is("1", there), is("2", maker), is("3", there), is("4", there), is("5"), is("6", lldp)}
	for most, want := range map[int][]string{6: {"1", "2", "3", "4", "5", "6"}, 4: {"1", "2", "5", "6"}, 2: {"2", "5"}} {
		var got []string
		for _, g := range atMost(most, all) {
			got = append(got, g.GetIpAddresses()[0])
		}
		if !slices.Equal(got, want) {
			t.Errorf("of 6, %d are %v, want %v", most, got, want)
		}
	}
}
