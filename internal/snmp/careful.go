package snmp

import (
	"google.golang.org/protobuf/proto"

	"github.com/melonsmasher/panoptes/internal/snmp/rules"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Careful is what somebody has said about the neighbors that some devices can't be asked for safely: over EDP on Extreme's
// switches (see exosBugs), and over LLDP on Cisco's (see lldpRestarts). It's about nothing else.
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
