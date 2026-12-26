package api

import (
	"slices"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Many access points are managed by a controller, and don't answer anybody else. Panoptes knows them all the same: they announce themselves
// to the switch that they're plugged into, or behave like one. Nothing has failed there, and there's nothing that a person has to do. So
// that's what is said of them, and nobody gets a message.
//
// It's only about what's said. Whoever sends a login, or offers one for a press, goes by the state from before that.

const usualWithAController = ", as is usual for an access point with a controller"

// knownOnly reports whether something is an access point that has answered nothing it was asked, so that all that's known of it comes from
// the devices around it. What a login for SNMPv3 was tried on has answered before, so something is wrong there, and so it is with what
// somebody wants read. And as long as the network has a community string that it hasn't been asked with, nobody knows.
func (n *gearNetwork) knownOnly(f *find) bool {
	if f.GetState() != apiv1.GearState_GEAR_STATE_UNREACHABLE || f.GetKind() != gearTypes["WAP"] || f.Record != nil || len(f.answers) > 0 || n.choice(f).wanted == "read" {
		return false
	}
	if f.trace != nil || f.home || f.open || f.engineOf != nil || f.other || f.somebodyElse {
		return false // it isn't clear who that is
	}
	asked := !n.hasV2C()
	for _, t := range n.triesOf(f) {
		v3 := slices.ContainsFunc(n.logins, func(l gearLogin) bool { return l.id == t.login && l.v3 })
		if t.signed || v3 || t.state != "silent" && t.state != "dropped" {
			return false
		}
		asked = asked || t.state == "silent"
	}
	return asked
}

// sayKnown says so in a list that's about to be shown.
func (n *gearNetwork) sayKnown(list []*find) {
	for _, f := range list {
		if n.knownOnly(f) {
			f.State, f.Why, f.Help = apiv1.GearState_GEAR_STATE_KNOWN, f.GetWhy()+usualWithAController, ""
		}
	}
}
