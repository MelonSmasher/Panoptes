package collect

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Job names one collection run: a method, and the part of the config it's about.
type Job struct {
	Method envelopev1.Method
	// Range is the ID of the range to look at: an attached one for METHOD_ARP_SWEEP and
	// METHOD_ARP_REFRESH, a routed one for METHOD_IP_SWEEP, and either for METHOD_REVERSE_DNS.
	Range string
	// Interface is the name of the interface to look at, for METHOD_IPV6_PROBE and
	// METHOD_NEIGHBOR_TABLE. With METHOD_REVERSE_DNS, it stands for the addresses found there
	// that are in no range.
	Interface string
}

func (j Job) String() string {
	if j.Interface != "" {
		return fmt.Sprintf("%v on interface %q", j.Method, j.Interface)
	}
	return fmt.Sprintf("%v of range %q", j.Method, j.Range)
}

// Result is what a run collected.
type Result struct {
	// ConfigVersion is the version of the config that the run was made under.
	ConfigVersion uint64
	// Snapshot is the whole snapshot as one chunk. Whoever sends it splits it up if it's too
	// large for one message.
	Snapshot *envelopev1.SnapshotChunk
	// More is whether there's more to do right away: one run only looks up so many names.
	More bool
}

// A run is one job in progress.
type run struct {
	job     Job
	cfg     *Config
	rng     Range     // zero if the job is about an interface
	iface   Interface // zero if the job is about a routed range
	host    hostState
	gate    *gate
	lookups []*limiter // for DNS queries, which don't go to what's being looked at
	started time.Time

	target *envelopev1.Target
	// snapshot is what the run returns. Its rows are set from the start, so that they're there
	// however the run ends.
	snapshot *envelopev1.SnapshotChunk
	notes    []*envelopev1.SnapshotError
	ipSweep  *envelopev1.IpSweepRun // for METHOD_IP_SWEEP
	egress   string                 // the interface to a routed range
	more     bool                   // for Result.More
}

// note adds an error that's for information, and doesn't make the run incomplete.
func (r *run) note(code envelopev1.SnapshotErrorCode, format string, args ...any) {
	r.notes = append(r.notes, &envelopev1.SnapshotError{Code: code, Message: fmt.Sprintf(format, args...)})
}

// noteContainers says so if a part of the range is taken by containers on this host. Nothing is sent there, and
// otherwise nobody would find out why no device shows up in it.
func (r *run) noteContainers(code envelopev1.SnapshotErrorCode) {
	if n, bridge, ok := r.host.amongContainers(r.rng.Prefix); ok {
		r.note(code, "%v is left out: it's a network of containers on the eye's own host (%s). If there are devices in it too, %s%s",
			n, bridge, strings.ToLower(freeIt[:1]), freeIt[1:])
	}
}

// A runError is a failure that the contract has a code for.
type runError struct {
	code    envelopev1.SnapshotErrorCode
	msg     string
	subject string
}

func (e *runError) Error() string { return e.msg }

func interfaceError(format string, args ...any) error {
	return &runError{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERFACE, msg: fmt.Sprintf(format, args...)}
}

// snapshotError says in the contract's terms why a run failed.
func snapshotError(err error) *envelopev1.SnapshotError {
	out := &envelopev1.SnapshotError{
		Code:    envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL,
		Message: err.Error(),
	}
	var known *runError
	switch {
	case errors.As(err, &known):
		out.Code = known.code
		if known.subject != "" {
			out.Subject = &known.subject
		}
	case errors.Is(err, context.DeadlineExceeded):
		out.Code = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT
		out.Message = "the run reached its time limit"
	case errors.Is(err, context.Canceled):
		out.Code = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED
		out.Message = "the eye stopped the run"
	}
	return out
}

// finish fills in the snapshot's header. err is why the run didn't cover all of its target.
func (r *run) finish(id string, completed time.Time, err error) {
	header := &envelopev1.SnapshotHeader{
		SnapshotId:  id,
		Method:      r.job.Method,
		Target:      r.target,
		StartedAt:   timestamppb.New(r.started),
		CompletedAt: timestamppb.New(completed),
		Complete:    err == nil,
		IpSweepRun:  r.ipSweep,
	}
	if err != nil {
		header.Errors = append(header.Errors, snapshotError(err))
	}
	header.Errors = append(header.Errors, r.notes...)
	r.snapshot.Header, r.snapshot.ChunkCount = header, 1
}

// newTarget says what a run is about, and which parts of it are left out.
func (r *run) newTarget(excluded addrSet) *envelopev1.Target {
	if r.job.Interface != "" {
		return &envelopev1.Target{Target: &envelopev1.Target_Interface{Interface: &envelopev1.EyeInterface{
			Name: r.iface.Name, AddressSpaceId: &r.iface.AddressSpaceID,
		}}}
	}
	return rangeTarget(r.rng, excluded.within(r.rng.Prefix))
}

func rangeTarget(rng Range, skipped addrSet) *envelopev1.Target {
	t := &envelopev1.RangeTarget{
		RangeId:        rng.ID,
		AddressSpaceId: rng.AddressSpaceID,
		Prefix:         ipPrefix(rng.Prefix),
	}
	if rng.Interface != "" {
		t.InterfaceName = &rng.Interface
	}
	for _, p := range skipped {
		t.Skipped = append(t.Skipped, ipPrefix(p))
	}
	return &envelopev1.Target{Target: &envelopev1.Target_Range{Range: t}}
}

func ipPrefix(p netip.Prefix) *envelopev1.IpPrefix {
	return &envelopev1.IpPrefix{NetworkIp: p.Addr().AsSlice(), Length: uint32(p.Bits())} //nolint:gosec // 0 to 128
}
