package eye

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// An older eye would leave out a switch with a schedule for a method that it doesn't know. So the center never sends one
// for EDP, and the eye reads it as often as LLDP.
func TestEDPRunsAsOftenAsLLDP(t *testing.T) {
	t.Parallel()
	const lldp, edp = envelopev1.Method_METHOD_SNMP_LLDP, envelopev1.Method_METHOD_SNMP_EDP
	for name, test := range map[string]struct {
		schedules []*enrollv1.Schedule
		want      time.Duration
	}{
		"nothing said":  {nil, 0},
		"LLDP":          {[]*enrollv1.Schedule{{Method: lldp, Interval: durationpb.New(time.Hour)}}, time.Hour},
		"its own, then": {[]*enrollv1.Schedule{{Method: edp, Interval: durationpb.New(2 * time.Hour)}, {Method: lldp, Interval: durationpb.New(time.Hour)}}, 2 * time.Hour},
	} {
		if got := followLLDP(test.schedules)[edp]; got != test.want {
			t.Errorf("%s: every %v, want %v", name, got, test.want)
		}
	}
}

// Whoever turns off LLDP at a switch doesn't want its neighbors read in another way.
func TestLLDPOffIsEDPOff(t *testing.T) {
	t.Parallel()
	const cdp, edp = envelopev1.Method_METHOD_SNMP_CDP, envelopev1.Method_METHOD_SNMP_EDP
	for name, test := range map[string]struct{ off, want []envelopev1.Method }{
		"nothing": {nil, nil},
		"LLDP":    {[]envelopev1.Method{snmpLLDP}, []envelopev1.Method{snmpLLDP, edp}},
		"CDP":     {[]envelopev1.Method{cdp}, []envelopev1.Method{cdp}},
		"both":    {[]envelopev1.Method{edp, snmpLLDP}, []envelopev1.Method{edp, snmpLLDP}},
	} {
		d := infra("stack", "192.0.2.1")
		for _, m := range test.off {
			d.Schedules = append(d.Schedules, off(m))
		}
		around := office()
		around.Egress = map[netip.Addr]string{netip.MustParseAddr("192.0.2.1"): "eno1"}
		p := mustPlan(t, &enrollv1.EyeConfig{Version: 1, InfrastructureDevices: []*enrollv1.InfrastructureDevice{d}}, around)
		if len(p.snmp.Devices) != 1 || !slices.Equal(p.snmp.Devices[0].Off, test.want) {
			t.Errorf("%s off: the plan is %+v, want %v off", name, p.snmp.Devices, test.want)
		}
	}
}
