package ingest

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Reason says why a message was dropped. It goes into the logs and the counters.
type Reason string

const (
	// ReasonWrongSubject means the envelope doesn't agree with the subject it arrived on. The
	// subject is right: the eye's permissions restrict it.
	ReasonWrongSubject Reason = "wrong_subject"
	ReasonMalformed    Reason = "malformed"
	// The next four are from an eye newer than this program. They count as no coverage.
	ReasonUnknownVersion  Reason = "unknown_version"
	ReasonUnknownKind     Reason = "unknown_kind"
	ReasonUnknownMethod   Reason = "unknown_method"
	ReasonUnknownProtocol Reason = "unknown_protocol"
	// ReasonUnknownEye means there's no such eye in the database.
	ReasonUnknownEye Reason = "unknown_eye"
	// ReasonUnassigned means the message is about a target that the eye isn't assigned to, any
	// more or at all.
	ReasonUnassigned Reason = "unassigned"
	// ReasonTooLarge means that a snapshot has more in it than any eye finds.
	ReasonTooLarge Reason = "too_large"
	// ReasonWrongContext means the snapshot's SNMP context doesn't fit its method: a VLAN or VRF on a
	// method that reads neither, or a VLAN number out of range.
	ReasonWrongContext Reason = "wrong_context"
	// ReasonFailed means that working on it failed every time, though nothing else did.
	ReasonFailed Reason = "failed"
)

// rejection is why a message can't be used, now or ever.
type rejection struct {
	reason Reason
	detail string
}

func (r *rejection) Error() string { return string(r.reason) + ": " + r.detail }

func reject(reason Reason, format string, args ...any) error {
	return &rejection{reason, fmt.Sprintf(format, args...)}
}

func malformed(format string, args ...any) error { return reject(ReasonMalformed, format, args...) }

// reasonOf returns the reason of a rejection, or "" for any other error.
func reasonOf(err error) Reason {
	var r *rejection
	if errors.As(err, &r) {
		return r.reason
	}
	return ""
}

// origin is who sent a message, going by its subject.
type origin struct{ org, site, eye string }

// message is one observation that has passed every check that needs no database.
type message struct {
	origin
	id string
	// received is when the bus took the message. It's the same however often and whenever the
	// message is delivered, and it's the clock that the eye's is checked against.
	received time.Time
	// told is when the eye made it, or received if that's earlier: an eye can't have heard what's
	// yet to come, whatever its clock says. The eye has told everything from before that, because
	// it sends its messages in order.
	told time.Time
	// configVersion is the eye's config that this was collected under. Zero: it didn't say.
	configVersion uint64

	// One of these is set.
	snapshot *envelopev1.SnapshotChunk
	passive  *envelopev1.PassiveEvent
	gap      *envelopev1.GapMarker
}

// validID is what the database accepts as an identifier, and what fits in a subject.
var validID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// open decodes a message and checks it against its subject. The error is a rejection.
func open(subject string, received time.Time, data []byte) (*message, error) {
	t := strings.Split(subject, ".")
	if len(t) != 5 || t[0] != "obs" {
		return nil, reject(ReasonWrongSubject, "%q isn't a subject for observations", subject)
	}
	for _, id := range t[1:4] {
		if !validID.MatchString(id) {
			return nil, reject(ReasonWrongSubject, "%q isn't an ID", id)
		}
	}
	m := &message{origin: origin{org: t[1], site: t[2], eye: t[3]}, received: received.UTC()}

	var env envelopev1.Envelope
	if err := proto.Unmarshal(data, &env); err != nil {
		return nil, malformed("%v", err)
	}
	// The version comes first: in a newer one, nothing else has to mean what it does here.
	switch v := env.GetSchemaVersion(); {
	case v == envelopev1.SchemaVersion_SCHEMA_VERSION_UNSPECIFIED:
		return nil, malformed("no schema version")
	case v != envelopev1.SchemaVersion_SCHEMA_VERSION_1:
		return nil, reject(ReasonUnknownVersion, "schema version %d", v)
	}
	if err := m.checkProducer(env.GetProducer()); err != nil {
		return nil, err
	}
	if err := checkArm(&env, "kind", "payload", ReasonUnknownKind); err != nil {
		return nil, err
	}
	if want := kindToken(env.GetKind()); want != t[4] {
		return nil, reject(ReasonWrongSubject, "a %s is on %s", want, subject)
	}
	// Eyes make ULIDs. The ID is in the key of a table, which takes no long ones.
	if !validID.MatchString(env.GetMessageId()) || env.GetCreatedAt().CheckValid() != nil {
		return nil, malformed("no valid message ID or no creation time")
	}
	m.id, m.configVersion = env.GetMessageId(), env.GetConfigVersion()
	if m.told = env.GetCreatedAt().AsTime(); m.told.After(m.received) {
		m.told = m.received
	}

	var err error
	switch env.GetKind() {
	case envelopev1.Kind_KIND_SNAPSHOT:
		m.snapshot = env.GetSnapshot()
		err = checkChunk(m.snapshot)
	case envelopev1.Kind_KIND_PASSIVE:
		m.passive = env.GetPassive()
		err = checkPassive(m.passive)
	case envelopev1.Kind_KIND_GAP:
		m.gap = env.GetGap()
		err = checkGap(m.gap)
	default:
		err = malformed("a %s isn't an observation", kindToken(env.GetKind()))
	}
	if err == nil {
		err = checkAddresses(env.ProtoReflect())
	}
	if err != nil {
		return nil, err
	}
	return m, nil
}

func (m *message) checkProducer(p *envelopev1.Producer) error {
	if p.GetType() != envelopev1.ProducerType_PRODUCER_TYPE_EYE {
		return reject(ReasonWrongSubject, "the producer isn't an eye")
	}
	if p.GetOrgId() != m.org || p.GetSiteId() != m.site || p.GetProducerId() != m.eye {
		return reject(ReasonWrongSubject, "the envelope says it's from %q at %q in %q",
			p.GetProducerId(), p.GetSiteId(), p.GetOrgId())
	}
	return nil
}

// kindToken is a kind's last subject token.
func kindToken(k envelopev1.Kind) string { return enumName(k, "KIND_") }

// methodName is a method's name everywhere but on the wire, such as arp_sweep.
func methodName(m envelopev1.Method) string { return enumName(m, "METHOD_") }

// protocolName is a passive protocol's name, such as mdns.
func protocolName(p envelopev1.PassiveProtocol) string { return enumName(p, "PASSIVE_PROTOCOL_") }

func enumName(e fmt.Stringer, prefix string) string {
	return strings.ToLower(strings.TrimPrefix(e.String(), prefix))
}

// armBase is how far a oneof field's number is above its enum value's.
const armBase = 100

// checkArm makes sure that an enum and the oneof beside it agree. A value this program
// doesn't know is no mistake: it's from a newer eye.
func checkArm(m proto.Message, enum, oneof protoreflect.Name, unknown Reason) error {
	r := m.ProtoReflect()
	field := r.Descriptor().Fields().ByName(enum)
	n := r.Get(field).Enum()
	switch {
	case n == 0:
		return malformed("%s is unset", field.FullName())
	case field.Enum().Values().ByNumber(n) == nil:
		return reject(unknown, "%s is %d", field.FullName(), n)
	}
	set := r.WhichOneof(r.Descriptor().Oneofs().ByName(oneof))
	if set == nil {
		return malformed("%s is %d, but %s is unset", field.FullName(), n, oneof)
	}
	if int(set.Number()) != armBase+int(n) {
		return malformed("%s is %d, but %s is set", field.FullName(), n, set.Name())
	}
	return nil
}

// checkTimes makes sure that times which are always set are there.
func checkTimes(what string, times ...*timestamppb.Timestamp) error {
	for _, t := range times {
		if t.CheckValid() != nil || t.AsTime().Unix() <= 0 {
			return malformed("%s has no valid time", what)
		}
	}
	return nil
}

const (
	// maxChunks is more than any snapshot needs, however small its chunks are.
	maxChunks = 1024
	// maxSnapshot is how large the chunks of a snapshot can be together, in bytes. All of it is
	// in memory at once, and takes up to sixty times as much there. The answers of 65,536
	// addresses take two megabytes.
	maxSnapshot = 16 << 20
	// maxWaiting is how much of an eye's unfinished snapshots there can be. caps says how many.
	maxWaiting = 128 << 20
)

func checkChunk(c *envelopev1.SnapshotChunk) error {
	h := c.GetHeader()
	if h == nil || !validID.MatchString(h.GetSnapshotId()) {
		return malformed("a snapshot without a valid ID")
	}
	if c.GetChunkIndex() >= c.GetChunkCount() || c.GetChunkCount() > maxChunks {
		return malformed("chunk %d of %d", c.GetChunkIndex(), c.GetChunkCount())
	}
	// The method is in the header, one message further in than the oneof it belongs to.
	n := h.GetMethod()
	if n == envelopev1.Method_METHOD_UNSPECIFIED {
		return malformed("the method is unset")
	}
	if _, known := envelopev1.Method_name[int32(n)]; !known {
		return reject(ReasonUnknownMethod, "method %d", n)
	}
	r := c.ProtoReflect()
	set := r.WhichOneof(r.Descriptor().Oneofs().ByName("rows"))
	if set == nil || int(set.Number()) != armBase+int(n) {
		return malformed("the rows don't belong to %s", methodName(n))
	}
	if err := checkTimes("the run", h.GetStartedAt(), h.GetCompletedAt()); err != nil {
		return err
	}
	if (n == envelopev1.Method_METHOD_IP_SWEEP) != (h.GetIpSweepRun() != nil) {
		return malformed("ip_sweep_run and the method %s disagree", methodName(n))
	}
	if err := checkTarget(n, h.GetTarget()); err != nil {
		return err
	}
	return checkRows(c)
}

func checkTarget(method envelopev1.Method, target *envelopev1.Target) error {
	bad := malformed("the target doesn't suit %s", methodName(method))
	switch method {
	case envelopev1.Method_METHOD_SINGLE:
		a := target.GetSingle()
		if !validID.MatchString(a.GetDeviceId()) || a.GetAddressSpaceId() == "" || !validID.MatchString(a.GetApprovalGeneration()) || a.GetPort() == 0 || a.GetPort() > 65535 {
			return bad
		}
		if _, ok := addrOf(a.GetIp()); !ok {
			return bad
		}
	case envelopev1.Method_METHOD_ARP_SWEEP, envelopev1.Method_METHOD_ARP_REFRESH, envelopev1.Method_METHOD_IP_SWEEP:
		if target.GetRange() == nil {
			return bad
		}
	case envelopev1.Method_METHOD_ENGINE_DISCOVERY:
		if target.GetRange() == nil && target.GetAddresses() == nil {
			return bad
		}
	case envelopev1.Method_METHOD_IPV6_PROBE, envelopev1.Method_METHOD_NEIGHBOR_TABLE:
		if target.GetInterface() == nil {
			return bad
		}
	case envelopev1.Method_METHOD_REVERSE_DNS:
		if target.GetRange() == nil && target.GetInterface() == nil {
			return bad
		}
	default:
		if target.GetDevice() == nil {
			return bad
		}
	}
	switch t := target.GetTarget().(type) {
	case *envelopev1.Target_Range:
		if t.Range.GetRangeId() == "" || t.Range.GetAddressSpaceId() == "" || t.Range.GetPrefix() == nil {
			return malformed("the range isn't named")
		}
	case *envelopev1.Target_Interface:
		if t.Interface.GetName() == "" || t.Interface.GetAddressSpaceId() == "" {
			return malformed("the interface or its address space isn't named")
		}
	case *envelopev1.Target_Device:
		if t.Device.GetInfrastructureDeviceId() == "" {
			return malformed("the device isn't named")
		}
	case *envelopev1.Target_Addresses:
		if t.Addresses.GetDiscoveryId() == "" || t.Addresses.GetLookId() == "" || t.Addresses.GetAddressSpaceId() == "" {
			return malformed("the look at single addresses isn't named")
		}
	}
	return nil
}

func checkRows(c *envelopev1.SnapshotChunk) error {
	switch rows := c.GetRows().(type) {
	case *envelopev1.SnapshotChunk_Single:
		if rows.Single.GetSequence() == 0 {
			return malformed("missing poll sequence")
		}
		for _, g := range rows.Single.GetGroups() {
			if g.GetSequence() != rows.Single.GetSequence() {
				return malformed("inconsistent poll sequences")
			}
			if err := checkTimes("a reading", g.GetObservedAt()); err != nil {
				return err
			}
		}
	case *envelopev1.SnapshotChunk_EngineDiscovery:
		for _, r := range rows.EngineDiscovery.GetRows() {
			if n := len(r.GetEngine().GetId()); n < 5 || n > 32 { // RFC 3411, section 5
				return malformed("an engine ID of %d bytes", n)
			}
			if err := checkTimes("an answer", r.GetAnsweredAt()); err != nil {
				return err
			}
		}
	case *envelopev1.SnapshotChunk_ArpSweep:
		for _, r := range rows.ArpSweep.GetRows() {
			if err := checkTimes("a reply", r.GetRepliedAt()); err != nil {
				return err
			}
		}
	case *envelopev1.SnapshotChunk_ArpRefresh:
		for _, r := range rows.ArpRefresh.GetRows() {
			if r.GetRepliedAt() == nil {
				continue // it didn't
			}
			if err := checkTimes("a reply", r.GetRepliedAt()); err != nil {
				return err
			}
		}
	case *envelopev1.SnapshotChunk_IpSweep:
		for _, r := range rows.IpSweep.GetRows() {
			if err := checkTimes("an answer", r.GetAnsweredAt()); err != nil {
				return err
			}
			if r.GetAnswer() == envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_UNSPECIFIED {
				return malformed("an answer of no kind")
			}
		}
	case *envelopev1.SnapshotChunk_Ipv6Probe:
		for _, r := range rows.Ipv6Probe.GetRows() {
			if err := checkTimes("a reply", r.GetRepliedAt()); err != nil {
				return err
			}
		}
	case *envelopev1.SnapshotChunk_NeighborTable:
		for _, r := range rows.NeighborTable.GetRows() {
			if r.GetConfirmedAt() == nil {
				continue // it isn't evidence
			}
			if err := checkTimes("a neighbor", r.GetConfirmedAt()); err != nil {
				return err
			}
		}
	case *envelopev1.SnapshotChunk_ReverseDns:
		for _, r := range rows.ReverseDns.GetRows() {
			if err := checkTimes("a lookup", r.GetLookedUpAt()); err != nil {
				return err
			}
			if named := r.GetOutcome() == envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_NAMES; named != (len(r.GetNames()) > 0) {
				return malformed("a lookup whose outcome is %d has %d names", r.GetOutcome(), len(r.GetNames()))
			}
		}
	}
	return nil
}

func checkPassive(e *envelopev1.PassiveEvent) error {
	if err := checkArm(e, "protocol", "event", ReasonUnknownProtocol); err != nil {
		return err
	}
	if e.GetInterface().GetName() == "" {
		return malformed("the interface isn't named")
	}
	if (e.GetMdns().GetUnanswered() != nil) != (e.GetSource() == nil) {
		return malformed("the event has no sender, or shouldn't have one")
	}
	if u := e.GetMdns().GetUnanswered(); u != nil {
		if err := checkTimes("a record", u.GetLastHeardAt()); err != nil {
			return err
		}
	}
	return checkTimes("the event", e.GetObservedAt())
}

func checkGap(g *envelopev1.GapMarker) error {
	if err := checkTimes("the gap", g.GetLostFrom(), g.GetLostTo()); err != nil {
		return err
	}
	if g.GetLostTo().AsTime().Before(g.GetLostFrom().AsTime()) {
		return malformed("the gap ends before it starts")
	}
	return nil // a reason or a loss this program doesn't know doesn't make the gap any smaller
}

// checkAddresses checks every field that holds an address, in a message and all those
// inside it. Its name says so: the contracts test makes sure of that. An address that isn't
// set is only right where the field is optional.
func checkAddresses(m protoreflect.Message) error {
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		f := fields.Get(i)
		switch {
		case f.Kind() == protoreflect.BytesKind:
			if err := checkBytes(m, f); err != nil {
				return err
			}
		case f.Kind() != protoreflect.MessageKind || !m.Has(f) || f.Message().ParentFile().Package() != m.Descriptor().ParentFile().Package():
		case f.IsList():
			list := m.Get(f).List()
			for j := range list.Len() {
				if err := checkAddresses(list.Get(j).Message()); err != nil {
					return err
				}
			}
		default:
			if err := checkAddresses(m.Get(f).Message()); err != nil {
				return err
			}
		}
	}
	if p, ok := m.Interface().(*envelopev1.IpPrefix); ok {
		if _, ok := prefixOf(p); !ok {
			return malformed("%x/%d isn't a network", p.GetNetworkIp(), p.GetLength())
		}
	}
	return nil
}

func checkBytes(m protoreflect.Message, f protoreflect.FieldDescriptor) error {
	name := string(f.Name())
	if f.IsList() {
		name = strings.TrimSuffix(name, "s")
	}
	var valid func([]byte) bool
	switch name[strings.LastIndexByte(name, '_')+1:] {
	case "ip":
		valid = func(b []byte) bool { _, ok := addrOf(b); return ok }
	case "mac":
		valid = func(b []byte) bool { return len(b) == 6 }
	default:
		return nil
	}
	check := func(b []byte) error {
		if !valid(b) {
			return malformed("%s is %x", f.FullName(), b)
		}
		return nil
	}
	if f.IsList() {
		list := m.Get(f).List()
		for i := range list.Len() {
			if err := check(list.Get(i).Bytes()); err != nil {
				return err
			}
		}
		return nil
	}
	if f.HasPresence() && !m.Has(f) {
		return nil
	}
	return check(m.Get(f).Bytes())
}

// addrOf decodes an address. The IPv4-mapped form isn't allowed, so that each address has
// one encoding.
func addrOf(b []byte) (netip.Addr, bool) {
	a, ok := netip.AddrFromSlice(b)
	return a, ok && !a.Is4In6()
}

// prefixOf decodes a network. Its host bits have to be zero.
func prefixOf(p *envelopev1.IpPrefix) (netip.Prefix, bool) {
	a, ok := addrOf(p.GetNetworkIp())
	if !ok || p.GetLength() > 128 {
		return netip.Prefix{}, false
	}
	prefix, err := a.Prefix(int(p.GetLength())) //nolint:gosec // at most 128
	return prefix, err == nil && prefix.Addr() == a
}
