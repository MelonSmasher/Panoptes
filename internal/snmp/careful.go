package snmp

import (
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/snmp/rules"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Careful is what somebody has said about what some devices can't be asked for safely: neighbors over EDP on Extreme's
// switches (see exosBugs), neighbors over LLDP on Cisco's with IOS (see lldpRestarts), and the devices of each VLAN on Cisco's
// Nexus (see nxosVersion). It's about nothing else.
type Careful int

const (
	// CarefulAuto asks where nothing speaks against it.
	CarefulAuto Careful = iota
	// CarefulAnyway asks even where that can harm the device.
	CarefulAnyway
	// CarefulNever never asks.
	CarefulNever
)

const turnedOff = "somebody has turned it off for this device"

func notAsked(t table, why string) *envelopev1.SnapshotError {
	return &envelopev1.SnapshotError{
		Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED, Subject: proto.String(t.name), Message: rules.NotAsked + why,
	}
}

// maxDrift is how far the clock of a device can be off from ours between two looks at it.
const maxDrift = time.Minute

// isAnother is given a device's uptime, and is whether that can't be of the device that has said its version. It has started
// since then, maybe with another version, or somebody has put another one in its place, which can have been up for longer. If
// the uptime starts over, after 497 days, that looks the same, and only costs a reading.
func (l *limits) isAnother(uptime value) bool {
	up, ok := uptime.uint64()
	if !ok {
		return false // it doesn't say
	}
	last, at, now := l.told, l.toldAt, time.Now()
	l.told, l.toldAt = up, now
	if at.IsZero() || up == last { // one that always says the same has no clock
		return false
	}
	// If the host slept in between, only the clock on the wall knows.
	off := time.Duration(up)*tick - time.Duration(last)*tick - now.Round(0).Sub(at.Round(0)) //nolint:gosec // a TimeTicks
	return off < -maxDrift || off > maxDrift
}

// forgetVersion has everything that's risky on some versions left out, until the device has said again which one it has.
func (l *limits) forgetVersion() {
	l.exos, l.ios, l.nxos, l.toldAt = nil, nil, nil, time.Time{}
	l.contexts.anew()
}

// stillTheSame asks a device for its uptime before it's asked for something that's only safe on some versions. If it's
// another one, or has started, nothing is asked, and what it is gets read first.
func (r *reading) stillTheSame() bool {
	up := r.scalars(system, sysUpTime)
	if r.over() || len(r.broken) > 0 {
		return false
	}
	if r.session.limits.isAnother(up[0]) {
		r.stopped = errRestarted
		return false
	}
	return true
}

// notAsked returns why the device isn't asked for what a method reads, or nil if it is.
func (s *session) notAsked(p profile, m envelopev1.Method) *envelopev1.SnapshotError {
	switch m {
	case envelopev1.Method_METHOD_SNMP_LLDP:
		return s.noLLDP(p)
	case envelopev1.Method_METHOD_SNMP_EDP:
		return s.noEDP()
	}
	return nil
}

// maxQuiet is how many rounds in a row a switch can go quiet when it's asked for EDP, before it isn't asked any more.
const maxQuiet = 2

func (s *session) noEDP() *envelopev1.SnapshotError {
	b := s.limits.exos.bug(extremeEdpTable)
	switch {
	case s.device.Careful == CarefulAnyway:
		return nil
	case s.device.Careful == CarefulNever:
		return notAsked(extremeEdpTable, turnedOff)
	case b != nil:
		return b.note()
	case s.quiet >= maxQuiet:
		return notAsked(extremeEdpTable, "the switch went quiet the last two times that it was asked for this; somebody can have it read again in the settings of the switch")
	}
	return nil
}
