package eye

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/singlemib/makers"
	"github.com/melonsmasher/panoptes/internal/snmp"
)

// singles is what reads explicitly approved single devices (printers, UPSes, storage).
type singles interface {
	Apply(snmp.SingleConfig) error
	PollNow() (started, already int)
	Stop()
	Stopped() map[string]string
}

// singleTestOpener is implemented by client.Eye to open one-shot sealed single-device login tests
// using the eye's current curve key only.
type singleTestOpener interface {
	OpenSingleTest(sealed []byte) (*eyev1.SingleDeviceTestPayload, error)
}

func commandKind(c *eyev1.Command) string {
	switch c.GetCommand().(type) {
	case *eyev1.Command_CollectNow:
		return "collect_now"
	case *eyev1.Command_Reload:
		return "reload"
	case *eyev1.Command_TestDevice:
		return "test_device"
	case *eyev1.Command_AfterSweep:
		return "after_sweep"
	case *eyev1.Command_TestSingleDevice:
		return "test_single_device"
	default:
		return "unknown"
	}
}

func commandRequestID(c *eyev1.Command) string {
	if ts := c.GetTestSingleDevice(); ts != nil {
		return ts.GetRequestId()
	}
	return ""
}

func decodeSnmpCredentials(creds *enrollv1.SnmpCredentials) (snmp.Credentials, error) {
	var out snmp.Credentials
	switch c := creds.GetKind().(type) {
	case *enrollv1.SnmpCredentials_Community:
		out.Community = snmp.NewSecret(c.Community.GetCommunity())
		return out, nil
	case *enrollv1.SnmpCredentials_User:
		auth, knowsAuth := authProtocols[c.User.GetAuthProtocol()]
		priv, knowsPriv := privProtocols[c.User.GetPrivProtocol()]
		if !knowsAuth || !knowsPriv {
			return snmp.Credentials{}, errors.New("the eye doesn't know how this device authenticates or encrypts; it may have to be upgraded")
		}
		out.User = &snmp.User{
			Name:           c.User.GetName(),
			Auth:           auth,
			AuthPassphrase: snmp.NewSecret(c.User.GetAuthPassphrase()),
			Priv:           priv,
			PrivPassphrase: snmp.NewSecret(c.User.GetPrivPassphrase()),
		}
		return out, nil
	default:
		return snmp.Credentials{}, errors.New("SNMP credentials are missing")
	}
}

// addSingleDevice adds one explicitly approved single device to the plan without touching any
// infrastructure-switch tables or switch collectors. Nothing written to singleStopped may include credentials.
func (p *planner) addSingleDevice(d *enrollv1.SingleDevice, exclusions []*enrollv1.Exclusion) {
	t := d.GetTarget()
	id := t.GetDeviceId()
	leave := func(format string, args ...any) {
		if p.singleStopped == nil {
			p.singleStopped = map[string]string{}
		}
		p.singleStopped[id] = strings.TrimRight(fmt.Sprintf(format, args...), ".")
	}
	address, ok := netip.AddrFromSlice(t.GetIp())
	if address = address.Unmap(); !ok || t.GetPort() == 0 || t.GetPort() > 65535 {
		leave("its address or port isn't valid")
		return
	}
	creds, err := decodeSnmpCredentials(d.GetCredentials())
	if err != nil {
		leave("%v", err)
		return
	}
	space := t.GetAddressSpaceId()
	hostPrefix := netip.PrefixFrom(address, address.BitLen())
	for _, x := range exclusions {
		prefix, ok := prefixOf(x.GetPrefix())
		if ok && prefix.Contains(address) && (x.AddressSpaceId == nil || x.GetAddressSpaceId() == space) {
			p.single.Exclude = append(p.single.Exclude, hostPrefix)
			leave("its address is excluded")
			break
		}
	}
	egress := p.around.Egress[address]
	if egress != "" && !p.around.guarded(egress) {
		leave("hostguard doesn't cover interface %s", egress)
		return
	}
	out := snmp.SingleDevice{
		Target:      proto.Clone(t).(*envelopev1.SingleTarget),
		Kind:        d.GetKind(),
		Address:     netip.AddrPortFrom(address, uint16(t.GetPort())), //nolint:gosec // checked above
		Credentials: creds,
		EngineID:    slices.Clone(d.GetEngineId()),
		MAC:         slices.Clone(d.GetOnlyMac()),
		Ways:        waysTo(address, nearIn(p.ranges, space, hostPrefix), p.named.elsewhere(space)),
		KnownMaker:  makers.Known(d.GetKnownMaker()),
	}
	if sec := d.GetIntervalSeconds(); sec > 0 {
		out.Interval = time.Duration(sec) * time.Second
	}
	with := p.single
	with.Devices = append(slices.Clip(with.Devices), out)
	if err := with.Validate(); err != nil {
		leave("%v", err)
		return
	}
	p.single = with
	if egress != "" {
		p.uses = append(p.uses, egress)
	}
}

// polledSingle records a single-device snapshot into the outbox (splitting chunks via chunks.go,
// which preserves SingleRows.Sequence on every chunk).
func (s *service) polledSingle(r snmp.Result) {
	s.records.snapshot(r.ConfigVersion, r.Snapshot)
}

// testSingleDevice handles a one-shot double-sealed TestSingleDevice command asynchronously with
// bounded concurrency. It never caches the request or credentials, accepts each sealed request at
// most once with the eye's current curve key only, and respects exclusions and hostguard egress.
func (s *service) testSingleDevice(ctx context.Context, c *eyev1.TestSingleDevice) *eyev1.CommandReply {
	refuse := func(outcome eyev1.CommandOutcome, message string) *eyev1.CommandReply {
		return &eyev1.CommandReply{Outcome: outcome, Message: limited(message)}
	}
	select {
	case s.tests <- struct{}{}:
		defer func() { <-s.tests }()
	default:
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, "the eye is testing other devices; try again in a moment")
	}

	opener, ok := s.eye.(singleTestOpener)
	if !ok {
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_UNKNOWN_COMMAND, "this eye doesn't support single-device tests")
	}
	payload, err := opener.OpenSingleTest(c.GetSealed())
	if err != nil {
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, "the single-device test request wasn't accepted")
	}

	now := s.situation()
	if why := now.idle(); why != "" {
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, why)
	}
	cfg := s.eye.Config()
	if cfg == nil {
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, "it has no config yet")
	}

	addr, ok := netip.AddrFromSlice(payload.GetIp())
	addr = addr.Unmap()
	if !ok || !addr.IsValid() || payload.GetPort() == 0 || payload.GetPort() > 65535 {
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, "the test address or port isn't valid")
	}
	creds, err := decodeSnmpCredentials(payload.GetCredentials())
	if err != nil {
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, err.Error())
	}

	space := payload.GetAddressSpaceId()
	var excludes []netip.Prefix
	for _, x := range cfg.GetExclusions() {
		prefix, ok := prefixOf(x.GetPrefix())
		if ok && (x.AddressSpaceId == nil || x.GetAddressSpaceId() == space) {
			excludes = append(excludes, prefix)
		}
	}
	around, err := s.around(now.management, []netip.Addr{addr})
	if err != nil {
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, "couldn't check which interface reaches the device")
	}
	around.VLANs = slices.Sorted(slices.Values(now.guard.VLANs))
	if egress := around.Egress[addr]; egress != "" && !around.guarded(egress) {
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, notGuarded(egress).Error())
	}

	hostPrefix := netip.PrefixFrom(addr, addr.BitLen())
	ways := waysTo(addr, nearIn(cfg.GetRanges(), space, hostPrefix), interfacesOf(cfg).elsewhere(space))

	testFn := s.singleTest
	if testFn == nil {
		testFn = snmp.TestSingle
	}
	may := func(ctx context.Context, _ string, to netip.Addr) error {
		if s.home == nil {
			return nil
		}
		return s.home.May(ctx, singleAt(cfg, space, addr), to)
	}
	rep, err := testFn(ctx, snmp.SingleTestOptions{
		May: may,
		Device: snmp.SingleDevice{
			Kind:        payload.GetKind(),
			Address:     netip.AddrPortFrom(addr, uint16(payload.GetPort())), //nolint:gosec // checked above
			Credentials: creds,
			EngineID:    slices.Clone(payload.GetEngineId()),
			MAC:         slices.Clone(payload.GetOnlyMac()),
			Ways:        ways,
		},
		Exclude: excludes,
		Guard:   s.sentry.check,
		WhoHas:  collect.WhoHas,
		Locks:   s.singleLocks,
		Way: func(to netip.Addr, w snmp.Ways) (int, error) {
			way, err := wayOut(s.sentry, collect.WayTo, to, w)
			return way.Index, err
		},
	})
	switch {
	case errors.Is(err, snmp.ErrExcluded):
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, "the device's address is excluded")
	case err != nil:
		return refuse(eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING, "the single-device test couldn't run")
	}
	return &eyev1.CommandReply{
		Outcome: eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED,
		SingleDeviceTest: &eyev1.SingleDeviceTest{
			Failure:    rep.Failure,
			SnmpEngine: rep.Engine,
			Groups:     rep.Groups,
		},
	}
}
