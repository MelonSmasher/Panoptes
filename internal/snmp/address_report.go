package snmp

import (
	"bytes"
	"errors"
	"net"
	"slices"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// MACMismatch describes the existing address warning for the status page.
type MACMismatch int

const (
	MACMismatchNone MACMismatch = iota
	MACMismatchOther
	MACMismatchMultiple
)

// Retain details only for the matching failure. A successful reading or
// another error may replace it before the next health report.
type addressReport struct {
	failure *envelopev1.SnapshotError
	kind    MACMismatch
	macs    []net.HardwareAddr
}

func reportAddresses(status *envelopev1.SnapshotError, err error) addressReport {
	var f *failure
	if !errors.As(err, &f) || len(f.answeringMACs) == 0 || status.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE {
		return addressReport{}
	}
	out := addressReport{failure: status, kind: MACMismatchOther}
	if len(f.answeringMACs) > 1 {
		out.kind = MACMismatchMultiple
	}
	// Bound the heartbeat, without editing the original report or treating
	// ambiguous evidence as a single address after filtering.
	const limit = 8
	for _, mac := range f.answeringMACs {
		if len(mac) != 6 {
			continue
		}
		i, exists := slices.BinarySearchFunc(out.macs, mac, func(a, b net.HardwareAddr) int { return bytes.Compare(a, b) })
		if !exists && i < limit {
			out.macs = slices.Insert(out.macs, i, slices.Clone(mac))
			out.macs = out.macs[:min(len(out.macs), limit)]
		}
	}
	return out
}
