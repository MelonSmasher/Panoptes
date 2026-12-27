package eye

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/singlemib/makers"
	"github.com/melonsmasher/panoptes/internal/snmp"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"
)

const (
	snmpSystem = envelopev1.Method_METHOD_SNMP_SYSTEM

	// testWithin is how long a test of a device can take. The api waits a little longer.
	testWithin = 25 * time.Second
	// configWithin is how much of that can go into waiting for the config that the test is for.
	configWithin = 10 * time.Second
	// maxTests is how many tests there can be at the same time.
	maxTests = 8
)

// switches is what reads infrastructure devices. It's an snmp.Poller, but for tests.
type switches interface {
	Apply(snmp.Config) error
	Stop()
	// Back reads everything that has waited until something could be sent.
	Back()
	PollNow(device string, methods ...envelopev1.Method) (started, already int, err error)
	PollAll(methods ...envelopev1.Method) (started, already int)
	AfterSweep(snmp.Sweep)
	AfterSweepNear(s snmp.Sweep, devices []string)
	Health() []snmp.DeviceHealth
	Test(ctx context.Context, device string) (snmp.TestReport, error)
}

var profiles = map[enrollv1.SnmpProfile]snmp.Profile{
	enrollv1.SnmpProfile_SNMP_PROFILE_AUTO:         snmp.ProfileAuto,
	enrollv1.SnmpProfile_SNMP_PROFILE_STANDARD:     snmp.ProfileStandard,
	enrollv1.SnmpProfile_SNMP_PROFILE_CISCO_IOS:    snmp.ProfileCiscoIOS,
	enrollv1.SnmpProfile_SNMP_PROFILE_EXTREME_EXOS: snmp.ProfileExtremeEXOS,
}

var authProtocols = map[enrollv1.SnmpAuthProtocol]snmp.AuthProtocol{
	enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_MD5:    snmp.AuthMD5,
	enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA1:   snmp.AuthSHA1,
	enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA224: snmp.AuthSHA224,
	enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA256: snmp.AuthSHA256,
	enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA384: snmp.AuthSHA384,
	enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA512: snmp.AuthSHA512,
}

var privProtocols = map[enrollv1.SnmpPrivProtocol]snmp.PrivProtocol{
	enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_NONE:         snmp.PrivNone,
	enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_DES:          snmp.PrivDES,
	enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES128:       snmp.PrivAES128,
	enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES192:       snmp.PrivAES192,
	enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES256:       snmp.PrivAES256,
	enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES192_CISCO: snmp.PrivAES192Cisco,
	enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES256_CISCO: snmp.PrivAES256Cisco,
}

// credentials puts a login in the poller's terms. It's empty for one that's unset, and it returns false for one that the eye
// doesn't know how to use.
func credentials(from *enrollv1.SnmpCredentials) (to snmp.Credentials, known bool) {
	switch c := from.GetKind().(type) {
	case *enrollv1.SnmpCredentials_Community:
		to.Community = snmp.NewSecret(c.Community.GetCommunity())
	case *enrollv1.SnmpCredentials_User:
		auth, knowsAuth := authProtocols[c.User.GetAuthProtocol()]
		priv, knowsPriv := privProtocols[c.User.GetPrivProtocol()]
		if !knowsAuth || !knowsPriv {
			return to, false
		}
		to.User = &snmp.User{
			Name: c.User.GetName(), Auth: auth, AuthPassphrase: snmp.NewSecret(c.User.GetAuthPassphrase()),
			Priv: priv, PrivPassphrase: snmp.NewSecret(c.User.GetPrivPassphrase()),
		}
	}
	return to, true
}

// addDevice puts an infrastructure device in the plan, unless there's something wrong with it.
// Nothing that's said about it may have anything of its credentials in it.
func (p *planner) addDevice(d *enrollv1.InfrastructureDevice, exclusions []*enrollv1.Exclusion) {
	id := d.GetInfrastructureDeviceId()
	if c := d.GetLoginChange().GetChangeId(); c != "" { // also if the device is left out below
		if p.snmp.Changing == nil {
			p.snmp.Changing = map[string]string{}
		}
		p.snmp.Changing[id] = c
	}
	leave := func(format string, args ...any) {
		b := problem{device: id, message: fmt.Sprintf(format, args...)}
		p.problems = append(p.problems, b)
		p.failed[collector{method: snmpSystem, device: id}] = b.message
	}
	address, ok := netip.AddrFromSlice(d.GetIp())
	if address = address.Unmap(); !ok || d.GetPort() > 65535 {
		leave("%x with the port %d isn't an address that a device can have", d.GetIp(), d.GetPort())
		return
	}
	out := snmp.Device{ID: id, Address: netip.AddrPortFrom(address, uint16(d.GetPort())), Intervals: map[envelopev1.Method]time.Duration{}} //nolint:gosec // checked above
	out.EngineID, out.FirstLook, out.PortHealth = d.GetEngineId(), d.GetFirstLook(), d.GetPortHealth()
	out.KnownMaker = makers.Known(d.GetKnownMaker()) // this eye may be older than the center
	if out.FirstLook && d.GetCredentials().GetCommunity() != nil {
		if len(d.GetOnlyMacs()) == 0 || len(d.GetOnlyMacs()[0]) != 6 {
			leave("the daily check needs an approved MAC address")
			return
		}
	} else if out.FirstLook && len(out.EngineID) == 0 {
		leave("the server wants a first look at a device without saying which SNMPv3 engine it is")
		return
	}
	out.Tied = d.GetTied()
	for _, m := range d.GetOwnMacs() {
		out.OwnMACs = append(out.OwnMACs, m)
	}
	switch d.GetCarefulNeighbors() {
	case enrollv1.CarefulNeighbors_CAREFUL_NEIGHBORS_UNSPECIFIED:
	case enrollv1.CarefulNeighbors_CAREFUL_NEIGHBORS_ANYWAY:
		out.Careful = snmp.CarefulAnyway
	default:
		out.Careful = snmp.CarefulNever // or something newer, and not asking can't harm anybody
	}
	out.ShownEngineID = d.GetShownEngineId()
	if macs := d.GetOnlyMacs(); len(macs) > 0 {
		out.MAC = macs[0]
		for _, m := range macs {
			out.MACs = append(out.MACs, m)
		}
	} else if mac := d.GetOnlyMac(); len(mac) > 0 {
		out.MAC = mac
		out.MACs = []net.HardwareAddr{mac}
	}
	for _, x := range exclusions {
		// The poller only knows exclusions for all of its devices, so it gets this address alone.
		prefix, ok := prefixOf(x.GetPrefix())
		if ok && prefix.Contains(address) && (x.AddressSpaceId == nil || x.GetAddressSpaceId() == d.GetAddressSpaceId()) {
			p.snmp.Exclude = append(p.snmp.Exclude, netip.PrefixFrom(address, address.BitLen()))
			break
		}
	}
	out.Ways = waysTo(address, nearIn(p.ranges, d.GetAddressSpaceId(), netip.PrefixFrom(address, address.BitLen())), p.named.elsewhere(d.GetAddressSpaceId()))
	// Without a route, the poller says so. It may only be down for now.
	egress := p.around.Egress[address]
	if egress != "" && !p.around.guarded(egress) {
		leave("the device is reached through an interface where the eye may not collect: %v", notGuarded(egress))
		return
	}
	var known bool
	if out.Credentials, known = credentials(d.GetCredentials()); !known {
		leave("the eye doesn't know how this device authenticates or encrypts; it may have to be upgraded")
		return
	}
	if c := d.GetLoginChange(); c != nil {
		out.Change = &snmp.Change{ID: c.GetChangeId(), OnlyNew: c.GetOnlyNew()}
		if out.Change.New, known = credentials(c.GetNewCredentials()); !known {
			out.Change.New = snmp.Credentials{} // the one that worked last goes on
			if p.unknown == nil {
				p.unknown = map[string]bool{}
			}
			p.unknown[id] = true
		}
		if out.Credentials.User != nil && c.GetNewCredentials().GetCommunity() != nil {
			// The two never go out next to each other, or whoever is silent on SNMPv3 would get the community string.
			out.Credentials, out.Change.New, out.Change.OnlyNew = out.Change.New, snmp.Credentials{}, true
		}
	}
	if d.GetCredentials().GetKind() == nil {
		switch {
		case d.GetCredentialsWithheld():
			leave("the server doesn't send the device's login, because nobody has let in this eye; make a token for the eye and enroll it again")
		case d.GetWithheldBecause() != "":
			leave("the server doesn't send the device's login, because %s", d.GetWithheldBecause())
		case d.GetCredentialsPending():
			p.waiting = append(p.waiting, id) // that's nothing to fix
		default:
			leave("the server couldn't open the device's SNMP credentials; enter them again")
		}
		return
	}
	if out.Profile, ok = profiles[d.GetProfile()]; !ok {
		leave("the eye doesn't know the profile %v; it may have to be upgraded", d.GetProfile())
		return
	}
	for _, v := range d.GetVrfs() {
		out.VRFs = append(out.VRFs, snmp.VRF{Name: v.GetName(), Context: v.GetContext(), Community: snmp.NewSecret(v.GetCommunity())})
	}
	for _, s := range d.GetSchedules() {
		if s.GetOff() {
			out.Off = append(out.Off, s.GetMethod())
			p.off = append(p.off, collector{method: s.GetMethod(), device: id})
		}
	}
	// Whoever turns off LLDP means the neighbors, and the center never says anything about EDP.
	const lldp, edp = envelopev1.Method_METHOD_SNMP_LLDP, envelopev1.Method_METHOD_SNMP_EDP
	if slices.Contains(out.Off, lldp) && !slices.Contains(out.Off, edp) {
		out.Off = append(out.Off, edp)
	}
	maps.Copy(out.Intervals, followLLDP(d.GetSchedules()))
	// One that's wrong would keep the poller from taking any of them.
	with := p.snmp
	with.Devices = append(slices.Clip(with.Devices), out)
	if err := with.Validate(); err != nil {
		leave("%v", err)
		return
	}
	p.snmp = with
	if egress != "" {
		p.uses = append(p.uses, egress)
	}
}

// scannedNear says which networks this eye scans in a device's address space. The poller reads the cache of a router
// for one of those every minute.
func (p *planner) scannedNear(d *enrollv1.InfrastructureDevice) {
	if p.snmp.Scanned == nil {
		p.snmp.Scanned, p.snmp.Anchors = map[string][]netip.Prefix{}, map[string][]netip.Addr{}
	}
	id := d.GetInfrastructureDeviceId()
	for _, r := range p.collect.Ranges {
		if r.AddressSpaceID != d.GetAddressSpaceId() {
			continue
		}
		p.snmp.Scanned[id] = append(p.snmp.Scanned[id], r.Prefix)
		if r.Anchor.IsValid() {
			p.snmp.Anchors[id] = append(p.snmp.Anchors[id], r.Anchor)
		}
	}
}

// loginChanges says how far each device is whose login is being changed. Each one in the config is there, whatever keeps the
// eye from trying it, so that the server can tell this eye from one that's too old to.
func loginChanges(p plan, health []snmp.DeviceHealth) []*eyev1.LoginChange {
	var out []*eyev1.LoginChange
	for _, id := range slices.Sorted(maps.Keys(p.snmp.Changing)) {
		c := &eyev1.LoginChange{InfrastructureDeviceId: id, ChangeId: p.snmp.Changing[id]}
		i := slices.IndexFunc(health, func(h snmp.DeviceHealth) bool { return h.Device == id })
		if i >= 0 && health[i].Change != nil && health[i].Change.ID == c.GetChangeId() {
			h := health[i].Change
			c.Worked, c.ReadsWithOld = h.Worked, h.ReadsWithOld
			if !h.Tried.IsZero() {
				c.TriedAt = timestamppb.New(h.Tried)
			}
			if h.Problem != nil {
				c.Problem = &envelopev1.SnapshotError{Code: h.Problem.GetCode(), Message: limited(h.Problem.GetMessage())}
			}
		}
		if p.unknown[id] {
			c.Problem = &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED, Message: "the eye doesn't know how the new login authenticates or encrypts; it may have to be upgraded"}
		}
		out = append(out, c)
	}
	return out
}

// noCredentials is what's said about a device whose credentials haven't come yet.
const noCredentials = "waiting for credentials"

// deviceStatus says how each infrastructure device is doing, going by the poller.
func deviceStatus(p plan, health []snmp.DeviceHealth, add func(collector, eyev1.CollectorState, string) *eyev1.CollectorStatus) {
	for _, id := range p.waiting {
		add(collector{method: snmpSystem, device: id}, stateWarning, noCredentials)
	}
	for _, h := range health {
		i := slices.IndexFunc(p.snmp.Devices, func(d snmp.Device) bool { return d.ID == h.Device })
		if i < 0 {
			continue // it's from the plan before
		}
		device := &p.snmp.Devices[i]
		if device.FirstLook {
			continue // it isn't one of the eye's devices yet. The server hears how it went from the readings
		}
		system := collector{method: snmpSystem, device: h.Device}
		if h.Excluded {
			add(system, stateDisabled, "the device's address is excluded")
			continue
		}
		methods := h.Methods
		if !slices.ContainsFunc(methods, func(m snmp.MethodHealth) bool { return m.Method == snmpSystem }) {
			methods = append([]snmp.MethodHealth{{Method: snmpSystem}}, methods...)
		}
		for _, m := range methods {
			state, message := methodState(m)
			if h.Failure != nil { // then nothing else that's known about it counts
				state, message = stateError, h.Failure.GetMessage()
			}
			s := add(collector{method: m.Method, device: h.Device}, state, message)
			if m.Method == snmpSystem && h.Failure != nil && h.MACMismatch != snmp.MACMismatchNone {
				switch h.MACMismatch {
				case snmp.MACMismatchOther:
					s.MacMismatch = eyev1.MacMismatch_MAC_MISMATCH_OTHER
				case snmp.MACMismatchMultiple:
					s.MacMismatch = eyev1.MacMismatch_MAC_MISMATCH_MULTIPLE
				}
				for _, mac := range h.AnsweringMACs {
					s.AnsweringMacs = append(s.AnsweringMacs, slices.Clone(mac))
				}
			}
			s.Running = h.Running
			every, ok := device.Intervals[m.Method]
			if !ok {
				every = snmp.DefaultInterval(m.Method)
				if m.Method == envelopev1.Method_METHOD_SNMP_NEIGHBORS && m.Every > 0 {
					every = m.Every // it depends on how quick the router is
				}
			}
			s.Interval = durationpb.New(every)
			if !m.Finished.IsZero() {
				s.LastStartedAt, s.LastFinishedAt = timestamppb.New(m.Started), timestamppb.New(m.Finished)
			}
		}
	}
}

// methodState says how a method did. Hardly any device has all of the tables, so one that's
// missing is worth knowing and nothing to worry about.
func methodState(m snmp.MethodHealth) (eyev1.CollectorState, string) {
	var messages, missing, left []string
	for _, e := range m.Errors {
		if m.Complete && e.GetCode() == unsupported && slices.ContainsFunc([]string{rules.NotAsked, strings.TrimSuffix(rules.ByVLAN, "; "), rules.OnlyVLAN1}, func(how string) bool { return strings.HasPrefix(e.GetMessage(), how) }) {
			left = append(left, e.GetMessage()) // the device may well have it
		} else if m.Complete && e.GetCode() == unsupported {
			missing = append(missing, e.GetSubject())
		} else {
			messages = append(messages, e.GetMessage())
		}
	}
	state := stateOK
	if m.Less != "" {
		return stateWarning, m.Less + "." // it's all that matters, and nobody has to do anything
	}
	switch {
	case !m.Finished.IsZero() && !m.Complete:
		state = stateError
	case len(messages) > 0:
		state = stateWarning
	}
	if len(missing) > 0 {
		messages = append(messages, "the device doesn't have "+strings.Join(missing, ", "))
	}
	messages = append(messages, left...)
	if m.Note != "" {
		messages = append(messages, m.Note)
	}
	return state, strings.Join(messages, "; ")
}

const unsupported = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED

// polled takes what the poller has read.
func (s *service) polled(r snmp.Result) {
	s.runner.complaints.hear(r.Snapshot.GetHeader())
	s.records.snapshot(r.ConfigVersion, r.Snapshot)
}

// collected takes what a run of the engine has found.
func (s *service) collected(configVersion uint64, c *envelopev1.SnapshotChunk) {
	p := s.situation().plan
	h := c.GetHeader()
	target := h.GetTarget().GetRange()
	i := slices.IndexFunc(p.collect.Ranges, func(r collect.Range) bool { return target != nil && r.ID == target.GetRangeId() })
	var tag uint32
	if i >= 0 {
		// The VLAN of a routed range isn't on this host, so nobody here knows its number.
		if tag = p.tags[p.collect.Ranges[i].Interface]; tag > 0 {
			target.VlanId = &tag
		}
	}
	s.records.snapshot(configVersion, c)
	if m := h.GetMethod(); i >= 0 && h.GetComplete() && (m == arpSweep || m == ipSweep) {
		s.switches.AfterSweep(snmp.Sweep{Prefix: p.collect.Ranges[i].Prefix, VLAN: tag, Routed: m == ipSweep})
		if m == arpSweep {
			s.swept(p.collect.Ranges[i].Interface, c)
		}
	}
}

// afterSweep does what's to do after another eye's sweep.
func (s *service) afterSweep(c *eyev1.AfterSweep) *eyev1.CommandReply {
	reply := &eyev1.CommandReply{Outcome: eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED}
	if why := s.situation().idle(); why != "" {
		reply.Outcome, reply.Message = eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, limited(why)
		return reply
	}
	prefix, ok := prefixOf(c.GetPrefix())
	if !ok || !slices.ContainsFunc(s.switches.Health(), func(d snmp.DeviceHealth) bool {
		return !d.Excluded && slices.Contains(c.GetInfrastructureDeviceIds(), d.Device)
	}) {
		reply.Outcome, reply.Message = eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_IN_CONFIG, "the eye polls none of these devices"
		return reply
	}
	s.switches.AfterSweepNear(snmp.Sweep{Prefix: prefix, VLAN: c.GetVlanId(), Routed: c.GetRouted()}, c.GetInfrastructureDeviceIds())
	return reply
}

// pollNow does what a CollectNow asks for on infrastructure devices.
func (s *service) pollNow(c *eyev1.CollectNow, everywhere bool) (started, already int) {
	methods := slices.Clone(c.GetMethods())
	methods = slices.DeleteFunc(methods, func(m envelopev1.Method) bool { return snmp.DefaultInterval(m) == 0 })
	if len(methods) == 0 && len(c.GetMethods()) > 0 {
		return 0, 0 // it's about other methods
	}
	if everywhere {
		return s.switches.PollAll(methods...)
	}
	for _, d := range s.switches.Health() {
		if d.Excluded || !slices.Contains(c.GetInfrastructureDeviceIds(), d.Device) {
			continue
		}
		// The only errors are for a device that's gone since, and for methods that aren't SNMP's.
		if a, b, err := s.switches.PollNow(d.Device, methods...); err == nil {
			started, already = started+a, already+b
		}
	}
	return started, already
}

// testDevice does what a TestDevice asks for.
func (s *service) testDevice(ctx context.Context, c *eyev1.TestDevice) *eyev1.CommandReply {
	ctx, cancel := context.WithTimeout(ctx, testWithin)
	defer cancel()
	refuse := func(outcome eyev1.CommandOutcome, message string) *eyev1.CommandReply {
		return &eyev1.CommandReply{Outcome: outcome, Message: limited(message)}
	}
	select {
	case s.tests <- struct{}{}:
		defer func() { <-s.tests }()
	default:
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, "the eye is testing other devices; try again in half a minute")
	}

	// Someone who has just changed the device's settings wants those tested.
	now, late := s.situation(), time.Now().Add(configWithin)
	for ; now.version < c.GetConfigVersion() && now.unguarded == nil; now = s.situation() {
		if time.Now().After(late) || ctx.Err() != nil {
			return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, "the eye hasn't got the newest settings yet; try again in a moment")
		}
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
	id := c.GetInfrastructureDeviceId()
	if why := now.idle(); why != "" {
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, why)
	}
	if why, ok := now.plan.failed[collector{method: snmpSystem, device: id}]; ok {
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, why)
	}
	if slices.Contains(now.plan.waiting, id) {
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, noCredentials)
	}
	report, err := s.switches.Test(ctx, id)
	switch {
	case errors.Is(err, snmp.ErrExcluded):
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, "the device's address is excluded")
	case err != nil:
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_IN_CONFIG, "the eye's config doesn't have this device")
	}
	return &eyev1.CommandReply{Outcome: eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED, DeviceTest: deviceTest(report)}
}

func (s *service) situation() situation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now
}

var checkStates = map[snmp.CheckState]eyev1.DeviceCheckState{
	snmp.CheckOK:      eyev1.DeviceCheckState_DEVICE_CHECK_STATE_OK,
	snmp.CheckEmpty:   eyev1.DeviceCheckState_DEVICE_CHECK_STATE_EMPTY,
	snmp.CheckMissing: eyev1.DeviceCheckState_DEVICE_CHECK_STATE_MISSING,
	snmp.CheckFailed:  eyev1.DeviceCheckState_DEVICE_CHECK_STATE_FAILED,
	snmp.CheckSkipped: eyev1.DeviceCheckState_DEVICE_CHECK_STATE_SKIPPED,
}

// deviceTest puts a report in the contract's terms.
func deviceTest(r snmp.TestReport) *eyev1.DeviceTest {
	if r.Failure != nil {
		return &eyev1.DeviceTest{Failure: r.Failure}
	}
	out := &eyev1.DeviceTest{System: r.System}
	for name, p := range profiles {
		if p == r.Profile && p != snmp.ProfileAuto {
			out.Profile = name
		}
	}
	for _, c := range r.Checks {
		check := &eyev1.DeviceCheck{Method: c.Method, State: checkStates[c.State], Message: limited(c.Message)}
		if c.VRF != "" {
			check.Vrf = proto.String(c.VRF)
		}
		out.Checks = append(out.Checks, check)
	}
	return out
}

// followLLDP returns how often each method of a device runs, as far as the config says. The center never says that about
// EDP, because older eyes would leave out the device. It's as often as LLDP.
func followLLDP(schedules []*enrollv1.Schedule) map[envelopev1.Method]time.Duration {
	every := map[envelopev1.Method]time.Duration{}
	for _, s := range schedules {
		if !s.GetOff() && s.GetInterval() != nil {
			every[s.GetMethod()] = s.GetInterval().AsDuration()
		}
	}
	const lldp, edp = envelopev1.Method_METHOD_SNMP_LLDP, envelopev1.Method_METHOD_SNMP_EDP
	if _, own := every[edp]; !own && every[lldp] > 0 {
		every[edp] = every[lldp]
	}
	return every
}
