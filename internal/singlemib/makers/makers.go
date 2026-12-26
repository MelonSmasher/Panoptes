// Package makers has the places where some makers' devices say over SNMP which version they run, if neither the standard values nor
// the ENTITY-MIB have it. The center and the eyes share the list: the center only tells an eye who made a device if that's in here,
// and the eye asks nobody else for these. It's not in package snmp, because that one reads devices, and the center never does.
package makers

import (
	"maps"
	"slices"
)

// Place is where a system says what it is. Both are single values.
type Place struct {
	// Model is empty if what's there isn't what people call it.
	Model, Version string
	// System is the maker's name for what answers there, if the version doesn't have it in front.
	System string
}

var places = map[string][]Place{
	// Synology's MIB guide: modelName, and version, such as "DSM 7.1-42962".
	"Synology": {{Model: "1.3.6.1.4.1.6574.1.5.1.0", Version: "1.3.6.1.4.1.6574.1.5.3.0"}},
	// QTS-MIB: systemModel and firmwareVersion. QuTS hero has a tree of its own next to it, by QNAP's documentation, built in the
	// same way. Only one of the two answers, and that's how to tell them apart: both run on the same models.
	"QNAP": {
		{Model: "1.3.6.1.4.1.55062.2.12.3.0", Version: "1.3.6.1.4.1.55062.2.12.6.0", System: "QuTS hero"},
		{Model: "1.3.6.1.4.1.55062.1.12.3.0", Version: "1.3.6.1.4.1.55062.1.12.6.0", System: "QTS"},
	},
	// SFOS-FIREWALL-MIB: sfosDeviceFWVersion. Its sfosDeviceType has the revision of the hardware in it.
	"Sophos": {{Version: "1.3.6.1.4.1.2604.5.1.1.3.0", System: "SFOS"}},
}

// Of returns the places for a maker, as people call it. There are none for most.
func Of(maker string) []Place { return places[maker] }

// Known returns the maker if there are places for it, or else nothing.
func Known(maker string) string {
	if len(places[maker]) == 0 {
		return ""
	}
	return maker
}

// All are the makers that there are places for.
func All() []string { return slices.Sorted(maps.Keys(places)) }
