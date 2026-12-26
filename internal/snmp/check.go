package snmp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// ErrExcluded means that the config says to leave the device's address alone.
var ErrExcluded = errors.New("the device's address is excluded")

// TestReport is what a short look at a device found.
type TestReport struct {
	// Failure is why the device can't be read at all. The rest is empty then.
	Failure *envelopev1.SnapshotError
	// System is what the device says it is, and Profile what it's read as.
	System  *envelopev1.SnmpSystemRows
	Profile Profile
	// Checks has one entry for each method that the profile runs, and one more for each VRF.
	Checks []Check
}

// Check is whether a device has what a method reads.
type Check struct {
	Method envelopev1.Method
	// VRF is the one that it's about. It's empty for the device's default context.
	VRF   string
	State CheckState
	// Message is one line for a person to read. It says what to do about it, if that's known.
	Message string
}

// CheckState is how a check went.
type CheckState int

const (
	// CheckOK means that there's something to read.
	CheckOK CheckState = iota + 1
	// CheckEmpty means that the device has the tables, and that there's nothing in them now.
	CheckEmpty
	// CheckMissing means that the device doesn't show such tables. For many devices that's as
	// it should be.
	CheckMissing
	// CheckFailed means that reading them doesn't work.
	CheckFailed
	// CheckSkipped means that there was no time left.
	CheckSkipped
)

// A look is how to tell whether a device has what a method reads.
type look struct {
	// rows are the tables that it reads, any of which will do. If they're empty, the others show
	// that the device has them.
	rows, others []table
	found        string
	empty        string
	missing      string
}

var looks = map[envelopev1.Method]look{
	envelopev1.Method_METHOD_SNMP_INTERFACES: {
		rows: []table{ifTable, ifXTable}, found: "It shows its interfaces.",
		missing: "It shows no interfaces. These credentials may only be allowed to see a part of the device: check its SNMP view.",
	},
	envelopev1.Method_METHOD_SNMP_ADDRESSES: {
		rows: []table{ipAddrTable, ipAddressTable, cIpAddressTable, ipv6AddrTable}, found: "It shows its own addresses.",
		missing: "It doesn't show its own addresses.",
	},
	envelopev1.Method_METHOD_SNMP_LLDP: {
		rows: []table{lldpRemTable}, others: []table{lldpLocPortTable}, found: "It hears neighbors over LLDP.",
		empty:   "It speaks LLDP, and hears no neighbors now.",
		missing: "It shows nothing about LLDP. Without it, Panoptes can't tell which ports lead to other switches: check that it's turned on.",
	},
	envelopev1.Method_METHOD_SNMP_CDP: {
		rows: []table{cdpCacheTable}, others: []table{cdpInterfaceTable}, found: "It hears neighbors over CDP.",
		empty:   "It speaks CDP, and hears no neighbors now.",
		missing: "It shows nothing about CDP. That's fine if it has LLDP.",
	},
	envelopev1.Method_METHOD_SNMP_EDP: {
		rows: []table{extremeEdpTable}, found: "It hears other switches of Extreme's over EDP.",
		missing: "It hears nobody over EDP. That's fine if it has LLDP.",
	},
	envelopev1.Method_METHOD_SNMP_FDB: {
		rows: []table{dot1qTpFdbTable, dot1dTpFdbTable, extremeFdbMacExosFdbTable, extremeFdbMacFdbTable}, others: []table{dot1dBasePortTable},
		found:   "It shows which addresses are on which port.",
		empty:   "It's a switch, and has no addresses in its forwarding table now.",
		missing: "It has no forwarding table. That's normal for a router. On a switch, check its SNMP view.",
	},
	envelopev1.Method_METHOD_SNMP_NEIGHBORS: {
		rows:  []table{ipNetToMediaTable, ipNetToPhysicalTable, atTable, cInetNetToMediaTable, ipv6NetToMediaTable},
		found: "It has an ARP or IPv6 neighbor table.", missing: "It has no ARP table. That's normal for a switch that doesn't route.",
	},
}

// Test takes a short look at a device, and says what's wrong with it, if anything. It takes
// turns with the run that may be in progress, so the device still gets one question at a time.
// If ctx ends, what hasn't been looked at is skipped.
//
// It returns an error only if there's no such device, or it mustn't be touched.
func (p *Poller) Test(ctx context.Context, device string) (TestReport, error) {
	p.mu.Lock()
	d := p.devices[device]
	excluded := d == nil && slices.Contains(p.excluded, device)
	p.mu.Unlock()
	switch {
	case excluded:
		return TestReport{}, fmt.Errorf("snmp: %q: %w", device, ErrExcluded)
	case d == nil:
		return TestReport{}, fmt.Errorf("snmp: %q: %w", device, ErrNoDevice)
	}
	report := d.test(ctx)
	if report.Failure == nil {
		d.recovered()
	}
	return report, nil
}

// recovered lets the poller go on right away with a device that it had given some time.
func (d *polled) recovered() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failure == nil {
		return
	}
	d.retry = time.Time{}
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func (d *polled) test(ctx context.Context) TestReport {
	report := d.testNow(ctx)
	if report.Failure == nil || !d.changing() {
		return report
	}
	// Somebody has changed the login, maybe on the device just now.
	switch err := d.tryNew(ctx, true); {
	case err == nil:
		return d.testNow(ctx)
	case d.device.Change.OnlyNew:
		report.Failure = snapshotError(err)
	}
	return report
}

func (d *polled) testNow(ctx context.Context) TestReport {
	dev, which, err := d.inUse()
	if err != nil {
		return TestReport{Failure: snapshotError(err)}
	}
	s, err := d.open(ctx, &dev, newLimits(dev.MaxRepetitions), newSentry(d.poller.opts.Guard))
	if err != nil {
		return TestReport{Failure: snapshotError(err)}
	}
	defer s.close()
	d.watch(s, which, true)
	s.turn = d.turn
	s.tries = 2 // somebody is waiting
	s.budget.maxCells, s.budget.maxPayload = maxCells/smallPart, maxPayload/smallPart

	chunk, r := s.read(ctx, envelopev1.Method_METHOD_SNMP_SYSTEM, standard{}, place{})
	if r.stopped != nil {
		return TestReport{Failure: snapshotError(r.stopped)}
	}
	report := TestReport{System: chunk.GetSnmpSystem(), Profile: d.device.Profile}
	if report.Profile == ProfileAuto {
		report.Profile = detect(report.System)
	}
	sysOID, _ := oid.Parse(report.System.GetSysObjectId())
	p := d.device.profileOf(report.Profile, s.limits)
	s.limits.knowEXOS(p)
	_, s.exos = p.(extremeEXOS)
	for _, m := range methodsFor(report.Profile, enterpriseOf(sysOID)) {
		if m == envelopev1.Method_METHOD_SNMP_SYSTEM || slices.Contains(d.device.Off, m) {
			continue
		}
		held := d.poller.holds.of(d.device.ID, m)
		s.quiet = held.Quiet
		why := s.notAsked(p, m)
		if why == nil && held.Quiet > 0 && held.Until.After(time.Now()) {
			why = snapshotError(errQuiet)
		}
		if why != nil {
			report.Checks = append(report.Checks, Check{Method: m, State: CheckSkipped, Message: sentence(why.GetMessage())})
			continue
		}
		at, hint := place{}, ""
		if m == envelopev1.Method_METHOD_SNMP_FDB {
			// If there's a table for each VLAN, one of them will do.
			r := s.reading(ctx, place{})
			own := p.fdbPlaces(r)
			if s.soon { // the poller does that in its next round
				r = s.reading(ctx, place{})
				own = p.fdbPlaces(r)
			}
			switch {
			case len(own) > 0 && s.inTurns(p):
				at = place{vlan: s.limits.contexts.proven}
				hint = fmt.Sprintf("The devices of each VLAN are in a table of their own, and it doesn't answer for %v.", at)
			case len(own) > 0:
				at, hint = own[0], s.vlanHint(own[0])
			case r.unsettled && ctx.Err() == nil:
				all, _ := r.errors()
				report.Checks = append(report.Checks, Check{Method: m, State: CheckFailed, Message: sentence(all[0].GetMessage())})
				continue
			}
		}
		c := s.look(ctx, m, at, hint)
		if m == envelopev1.Method_METHOD_SNMP_EDP && s.wentQuiet {
			d.wait(m, d.poller.holds.end(d.device.ID, m, wentQuiet))
			s.wentQuiet = false
		}
		if m == envelopev1.Method_METHOD_SNMP_NEIGHBORS && c.State == CheckMissing && report.Profile == ProfileExtremeEXOS {
			c.Message = noARPOnEXOS(d.device.VRFs)
		}
		if m == envelopev1.Method_METHOD_SNMP_FDB && (c.State == CheckOK || c.State == CheckEmpty) {
			if why := s.onlyVLAN1(); why != "" {
				c.State, c.Message = CheckFailed, sentence(why)
			} else if why := s.limits.contexts.why; why != "" {
				c.Message += " Only the devices of VLAN 1 were looked for, because " + why + "."
			} else if before, is := p.(nexusAsBefore); is {
				c.Message += " Only the devices of VLAN 1 were looked for: " + sentence(before.why)
			}
		}
		report.Checks = append(report.Checks, c)
		if m == envelopev1.Method_METHOD_SNMP_NEIGHBORS {
			for i := range d.device.VRFs {
				at := place{vrf: &d.device.VRFs[i]}
				report.Checks = append(report.Checks, s.look(ctx, m, at, "The context that belongs to this VRF can't be read. Check its name, and on the device, which users or community strings may read it."))
			}
		}
	}
	return report
}

// noARPOnEXOS says that the virtual router that EXOS answers for by itself has no ARP table, and which others were asked.
// By its user guide, that's VR-Default. It doesn't say which others it has.
// https://documentation.extremenetworks.com/exos_32.1/GUID-4BDBC655-3C8F-487D-9910-27643CE7E6BE.shtml
func noARPOnEXOS(others []VRF) string {
	const first = "Its virtual router VR-Default has no ARP table. That's normal for a switch that doesn't route. "
	if len(others) == 0 {
		return first + "No other virtual router was asked. If the switch has some, such as VR-Mgmt, add them as VRFs."
	}
	names := make([]string, 0, len(others))
	for _, v := range others {
		names = append(names, v.Name)
	}
	return first + "Also asked: " + strings.Join(names, ", ") + ". If the switch has more virtual routers, add them as VRFs."
}

// vlanHint says what to do if the tables of a VLAN can't be read. It's what goes wrong most
// often with Cisco's switches.
func (s *session) vlanHint(at place) string {
	if s.client.Version == gosnmp.Version3 {
		return fmt.Sprintf("Its forwarding tables are in a context for each VLAN, and the user can't read the one for %v. On the switch, give the user's group access to them: snmp-server group <group> v3 priv context vlan- match prefix", at)
	}
	return fmt.Sprintf("Its forwarding tables are in a context for each VLAN, and it doesn't answer for %v. It has to accept the community string with @%d after it.", at, at.vlan)
}

// look checks whether a device has what a method reads. hint says what to do if a context of
// its own can't be read.
func (s *session) look(ctx context.Context, m envelopev1.Method, at place, hint string) Check {
	l := looks[m]
	c := Check{Method: m}
	if at.vrf != nil {
		c.VRF = at.vrf.Name
	}
	s.enter(at)
	for i, t := range slices.Concat(l.rows, l.others) {
		edp := t.name == extremeEdpTable.name // whether that can be asked for has been decided
		if !edp && !s.limits.exos.mayAsk(t) {
			continue
		}
		tries := s.tries
		if edp {
			s.tries = 1
		}
		has, err := s.has(ctx, t)
		s.tries = tries
		if edp && silent(err) {
			s.wentQuiet = true
			c.State, c.Message = CheckFailed, sentence(errQuiet.msg)
			return c
		}
		switch {
		case ctx.Err() != nil:
			c.State, c.Message = CheckSkipped, "There was no time left to look at this, because the device is slow."
			return c
		case err != nil:
			c.State, c.Message = CheckFailed, sentence(snapshotError(err).Message)
			if hint != "" {
				c.Message = hint
			}
			return c
		case has && i < len(l.rows):
			c.State, c.Message = CheckOK, l.found
			return c
		case has:
			c.State, c.Message = CheckEmpty, l.empty
			return c
		}
	}
	c.State, c.Message = CheckMissing, l.missing
	return c
}

// has is whether a table has any rows.
func (s *session) has(ctx context.Context, t table) (bool, error) {
	from := []string{t.entry.String()}
	vars, err := s.ask(ctx, nil, func(uint32) (*gosnmp.SnmpPacket, error) { return s.client.GetNext(from) })
	if err != nil {
		return false, err
	}
	return len(vars) > 0 && !vars[0].value.missing() && vars[0].oid.HasPrefix(t.entry), nil
}

func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:] + "."
}
