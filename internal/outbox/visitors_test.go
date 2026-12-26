package outbox

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// A new type of event has to be decided about here: is it only about one device, or about the network?
func TestEveryEventIsAboutOneDeviceOrNot(t *testing.T) {
	aboutTheNetwork := map[protoreflect.Name]bool{
		"switch_port_errors": true, "switch_power_short": true, "switch_power_refused": true,
		"device_conflict": true, "device_ip_conflict": true, "dhcp_rogue_server": true, "gateway_new": true, "switch_claims_host": true,
		"notification_failed": true, "rule_matched": true, "rule_failing": true, "rule_works_again": true, "switch_unread": true, "switch_read_again": true, "switch_on_port": true, "gear_question": true,
		"range_rounds_stopped": true, "signin_guessing": true, "dhcp_network_full": true, "dhcp_network_freed": true,
	}
	fields := (&eventsv1.Event{}).ProtoReflect().Descriptor().Oneofs().ByName("detail").Fields()
	for i := range fields.Len() {
		f := fields.Get(i)
		ev := &eventsv1.Event{}
		ev.ProtoReflect().Set(f, ev.ProtoReflect().NewField(f))
		group, _, _ := strings.Cut(string(f.Name()), "_")
		want := !aboutTheNetwork[f.Name()] && (group == "device" || group == "service" || group == "vuln")
		if known := aboutTheNetwork[f.Name()] || want || strings.Contains(" eye bus worker disk deletion search ", " "+group+" "); !known {
			t.Errorf("nobody has decided about %s", f.Name())
		}
		if got := AboutOneDevice(ev); got != want {
			t.Errorf("%s: %v, want %v", f.Name(), got, want)
		}
	}
}
