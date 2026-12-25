package enroll

import (
	"slices"

	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Scope returns what a config lets an eye look at, and by which methods, without anything else that's in
// it. The central services keep that for each version, in the table eye_config_scopes. What an eye sends
// can be from a while ago, and then only counts if its config of that time allowed it.
//
// It names every field that it takes. So a secret that's added to configs some day doesn't get in here.
func Scope(config *enrollv1.EyeConfig) *enrollv1.EyeConfig {
	scope := &enrollv1.EyeConfig{}
	for _, r := range config.GetRanges() {
		kept := &enrollv1.Range{RangeId: r.GetRangeId(), AddressSpaceId: r.GetAddressSpaceId(), Prefix: r.GetPrefix(), Schedules: offSwitches(r.GetSchedules())}
		switch reach := r.GetReach().(type) {
		case *enrollv1.Range_Attached:
			kept.Reach = &enrollv1.Range_Attached{Attached: &enrollv1.AttachedRange{Interface: reach.Attached.GetInterface()}}
		case *enrollv1.Range_Routed:
			kept.Reach = &enrollv1.Range_Routed{Routed: &enrollv1.RoutedRange{}}
		}
		scope.Ranges = append(scope.Ranges, kept)
	}
	for _, i := range config.GetInterfaces() {
		scope.Interfaces = append(scope.Interfaces, &enrollv1.Interface{
			Name: i.GetName(), AddressSpaceId: i.GetAddressSpaceId(), Schedules: offSwitches(i.GetSchedules()),
		})
	}
	for _, d := range config.GetInfrastructureDevices() {
		scope.InfrastructureDevices = append(scope.InfrastructureDevices, &enrollv1.InfrastructureDevice{
			InfrastructureDeviceId: d.GetInfrastructureDeviceId(), AddressSpaceId: d.GetAddressSpaceId(), Schedules: offSwitches(d.GetSchedules()),
		})
	}
	for _, d := range config.GetEngineDiscoveries() {
		scope.EngineDiscoveries = append(scope.EngineDiscoveries, &enrollv1.EngineDiscovery{
			DiscoveryId: d.GetDiscoveryId(), AddressSpaceId: d.GetAddressSpaceId(), Prefix: d.GetPrefix(),
		})
	}
	for _, d := range config.GetSingleDevices() {
		if a := d.GetTarget(); a != nil {
			scope.SingleDevices = append(scope.SingleDevices, &enrollv1.SingleDevice{Target: &envelopev1.SingleTarget{
				DeviceId: a.GetDeviceId(), AddressSpaceId: a.GetAddressSpaceId(), Ip: slices.Clone(a.GetIp()), Port: a.GetPort(), ApprovalGeneration: a.GetApprovalGeneration(),
			}})
		}
	}
	return scope
}

// offSwitches returns the methods that are off. Any other runs, at some interval.
func offSwitches(schedules []*enrollv1.Schedule) []*enrollv1.Schedule {
	var off []*enrollv1.Schedule
	for _, s := range schedules {
		if s.GetOff() {
			off = append(off, &enrollv1.Schedule{Method: s.GetMethod(), Off: true})
		}
	}
	return off
}

// Allows is whether an eye whose config has this scope looks at a target by a method. It follows the same
// rules as the eye, which are in the comments of EyeConfig: a method that isn't mentioned runs.
func Allows(scope *enrollv1.EyeConfig, method envelopev1.Method, target *envelopev1.Target) bool {
	runs := func(schedules []*enrollv1.Schedule, methods ...envelopev1.Method) bool {
		return slices.Contains(methods, method) &&
			!slices.ContainsFunc(schedules, func(s *enrollv1.Schedule) bool { return s.GetMethod() == method && s.GetOff() })
	}
	const lldp, edp = envelopev1.Method_METHOD_SNMP_LLDP, envelopev1.Method_METHOD_SNMP_EDP
	switch t := target.GetTarget().(type) {
	case *envelopev1.Target_Range:
		if method == envelopev1.Method_METHOD_ENGINE_DISCOVERY {
			// This one has networks of its own, and runs nowhere else.
			return slices.ContainsFunc(scope.GetEngineDiscoveries(), func(d *enrollv1.EngineDiscovery) bool {
				return d.GetDiscoveryId() == t.Range.GetRangeId() && d.GetAddressSpaceId() == t.Range.GetAddressSpaceId() && samePrefix(d.GetPrefix(), t.Range.GetPrefix())
			})
		}
		return slices.ContainsFunc(scope.GetRanges(), func(r *enrollv1.Range) bool {
			if r.GetRangeId() != t.Range.GetRangeId() || r.GetAddressSpaceId() != t.Range.GetAddressSpaceId() || !samePrefix(r.GetPrefix(), t.Range.GetPrefix()) {
				return false
			}
			if r.GetAttached() != nil {
				return runs(r.GetSchedules(), envelopev1.Method_METHOD_ARP_SWEEP, envelopev1.Method_METHOD_ARP_REFRESH, envelopev1.Method_METHOD_REVERSE_DNS)
			}
			return runs(r.GetSchedules(), envelopev1.Method_METHOD_IP_SWEEP, envelopev1.Method_METHOD_REVERSE_DNS)
		})
	case *envelopev1.Target_Addresses:
		return method == envelopev1.Method_METHOD_ENGINE_DISCOVERY && slices.ContainsFunc(scope.GetEngineDiscoveries(), func(d *enrollv1.EngineDiscovery) bool {
			return d.GetDiscoveryId() == t.Addresses.GetDiscoveryId() && d.GetAddressSpaceId() == t.Addresses.GetAddressSpaceId()
		})
	case *envelopev1.Target_Interface:
		methods := []envelopev1.Method{envelopev1.Method_METHOD_IPV6_PROBE, envelopev1.Method_METHOD_NEIGHBOR_TABLE, envelopev1.Method_METHOD_REVERSE_DNS}
		for _, i := range scope.GetInterfaces() {
			if i.GetName() == t.Interface.GetName() {
				return i.GetAddressSpaceId() == t.Interface.GetAddressSpaceId() && runs(i.GetSchedules(), methods...)
			}
		}
		// Without an entry, everything runs on an interface that a range is on.
		return slices.ContainsFunc(scope.GetRanges(), func(r *enrollv1.Range) bool {
			return r.GetAttached() != nil && r.GetAttached().GetInterface() == t.Interface.GetName() && r.GetAddressSpaceId() == t.Interface.GetAddressSpaceId()
		}) && runs(nil, methods...)
	case *envelopev1.Target_Single:
		return method == envelopev1.Method_METHOD_SINGLE && t.Single.GetApprovalGeneration() != "" &&
			slices.ContainsFunc(scope.GetSingleDevices(), func(d *enrollv1.SingleDevice) bool {
				return proto.Equal(d.GetTarget(), t.Single)
			})
	case *envelopev1.Target_Device:
		return slices.ContainsFunc(scope.GetInfrastructureDevices(), func(d *enrollv1.InfrastructureDevice) bool {
			if method == edp && slices.ContainsFunc(d.GetSchedules(), func(s *enrollv1.Schedule) bool { return s.GetMethod() == lldp && s.GetOff() }) {
				return false // where LLDP is off, EDP is too
			}
			return d.GetInfrastructureDeviceId() == t.Device.GetInfrastructureDeviceId() && runs(d.GetSchedules(),
				envelopev1.Method_METHOD_SNMP_SYSTEM, envelopev1.Method_METHOD_SNMP_INTERFACES, envelopev1.Method_METHOD_SNMP_FDB,
				envelopev1.Method_METHOD_SNMP_NEIGHBORS, envelopev1.Method_METHOD_SNMP_LLDP, envelopev1.Method_METHOD_SNMP_CDP, envelopev1.Method_METHOD_SNMP_ADDRESSES, envelopev1.Method_METHOD_SNMP_EDP)
		})
	}
	return false
}

func samePrefix(a, b *envelopev1.IpPrefix) bool {
	return a.GetLength() == b.GetLength() && slices.Equal(a.GetNetworkIp(), b.GetNetworkIp())
}
