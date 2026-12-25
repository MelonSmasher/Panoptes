package server

import (
	"slices"
	"strings"
	"testing"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A first look goes to a device whose version nobody knows. Some switches crash or restart when they're asked for their
// neighbors over LLDP (Cisco IOS) or EDP (EXOS). So whoever adds a method has to decide here whether a first look has it.
func TestAFirstLookLeavesOutWhatCanHarm(t *testing.T) {
	t.Parallel()
	only := []envelopev1.Method{envelopev1.Method_METHOD_SNMP_SYSTEM, envelopev1.Method_METHOD_SNMP_INTERFACES, envelopev1.Method_METHOD_SNMP_ADDRESSES}
	for number, name := range envelopev1.Method_name {
		m := envelopev1.Method(number)
		if strings.HasPrefix(name, "METHOD_SNMP_") && slices.Contains(notInAFirstLook, m) == slices.Contains(only, m) {
			t.Errorf("%s: it's left out: %v, and it's one of the three of a first look: %v", name, slices.Contains(notInAFirstLook, m), slices.Contains(only, m))
		}
	}
	for _, m := range []envelopev1.Method{envelopev1.Method_METHOD_SNMP_LLDP, envelopev1.Method_METHOD_SNMP_EDP} {
		if !slices.Contains(notInAFirstLook, m) {
			t.Errorf("%v can restart a switch, and a first look asks for it", m)
		}
	}
}
