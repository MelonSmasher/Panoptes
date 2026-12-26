package ingest

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// clockTolerance is how far ahead of the message bus an eye's clock may be before its times
// are held back. It's the same for package identity.
const clockTolerance = time.Minute

// reasonClockBehind is the gap for a run whose start is older than any outbox keeps, or for an event that's as
// old: the eye's clock is set back, so it's refused rather than trusted.
const reasonClockBehind = "clock_behind"

// reasonWrongConfig is the gap for a run whose method and target the eye's config of that version
// didn't allow. The eye collected something it was never told to.
const reasonWrongConfig = "wrong_config"

// hold keeps a time from being in the future of when the bus got the message. ahead is by how
// much it was, or zero if that's within the tolerance.
func hold(t, received time.Time) (held time.Time, ahead time.Duration) {
	t = t.UTC().Truncate(time.Microsecond)
	limit := received.Add(clockTolerance)
	if t.After(limit) {
		return limit.UTC().Truncate(time.Microsecond), t.Sub(received)
	}
	return t, 0
}

// run is a whole snapshot: every chunk has arrived, and they fit together.
type run struct {
	origin
	header *envelopev1.SnapshotHeader
	// rows is the chunks' rows, merged into the first one.
	rows          *envelopev1.SnapshotChunk
	configVersion uint64
	// received is when the bus took the first of the chunks. The run was over by then.
	received time.Time

	// started and finished are the run's times, held back if the eye's clock is ahead.
	started, finished time.Time
	ahead             time.Duration

	// rng is the range it was about, unless it was about an interface.
	rng rangeRow
}

func (r *run) method() string { return methodName(r.header.GetMethod()) }

// interval returns how often the method runs there, which says how long its evidence is good
// for.
func (r *run) interval(n *network) time.Duration {
	var every time.Duration
	switch kind, name, _, _ := r.target(); kind {
	case "interface":
		every = n.interfaceEvery(r.eye, name, r.method())
	case "range":
		every = n.rangeEvery(name, r.method())
	}
	return cmp.Or(every, defaultIntervals[r.method()])
}

// target returns what the run looked at, as the database has it. space is empty for a polled
// device.
func (r *run) target() (kind, name, space string, prefix *netip.Prefix) {
	switch t := r.header.GetTarget().GetTarget().(type) {
	case *envelopev1.Target_Range:
		p, _ := prefixOf(t.Range.GetPrefix())
		return "range", t.Range.GetRangeId(), t.Range.GetAddressSpaceId(), &p
	case *envelopev1.Target_Interface:
		return "interface", t.Interface.GetName(), t.Interface.GetAddressSpaceId(), nil
	case *envelopev1.Target_Device:
		return "device", t.Device.GetInfrastructureDeviceId(), "", nil
	case *envelopev1.Target_Addresses:
		return "addresses", t.Addresses.GetDiscoveryId(), t.Addresses.GetAddressSpaceId(), nil
	}
	return "", "", "", nil
}

// contextKey tells apart a switch's snapshots for its different VLANs or VRFs, which have the same
// device target. Empty for the default context and for every other kind of target.
func (r *run) contextKey() string {
	c := r.header.GetTarget().GetDevice().GetContext()
	switch c.GetContext().(type) {
	case *envelopev1.SnmpContext_VlanId:
		return fmt.Sprintf("vlan%d", c.GetVlanId())
	case *envelopev1.SnmpContext_Vrf:
		h := fnv.New64a() // the name can have any length
		_, _ = h.Write([]byte(c.GetVrf()))
		return fmt.Sprintf("vrf%x", h.Sum64())
	}
	return ""
}

// An eye can put any number of things into the lists of a run, and they're kept for a while. So
// they only get what can mean something: each network and address of the range once or a few times.
const (
	maxRunErrors = 100
	// maxExpected is how many MACs an address can be expected to have at once.
	maxExpected = 4
)

// skipped is what the run left out on purpose of its range.
func (r *run) skipped() []netip.Prefix {
	list := []netip.Prefix{}
	seen := map[netip.Prefix]bool{}
	for _, p := range r.header.GetTarget().GetRange().GetSkipped() {
		if prefix, ok := prefixOf(p); ok && !seen[prefix] && prefix.Overlaps(r.rng.Prefix) {
			seen[prefix] = true
			list = append(list, prefix)
		}
	}
	return sortedPrefixes(list)
}

// checkAssignment makes sure that the eye was supposed to look at this.
func (r *run) checkAssignment(n *network) (err error) {
	switch t := r.header.GetTarget().GetTarget().(type) {
	case *envelopev1.Target_Range:
		if r.header.GetMethod() == envelopev1.Method_METHOD_ENGINE_DISCOVERY {
			r.rng, err = n.asks(r.origin, t.Range)
			return err
		}
		r.rng, err = n.assigned(r.origin, r.header.GetMethod(), t.Range)
		return err
	case *envelopev1.Target_Addresses:
		r.rng, err = n.asksThere(r.origin, t.Addresses)
		return err
	case *envelopev1.Target_Interface:
		return n.watches(r.origin, t.Interface)
	}
	if err := r.validContext(); err != nil {
		return err
	}
	target := r.header.GetTarget().GetDevice()
	if p := n.tries[target.GetInfrastructureDeviceId()]; p.LastVersion != 0 {
		// Broker time bounds a last reading. Replayed configs and later reads
		// of an old assignment cannot bring the switch back.
		if p.Report == nil || p.Retired == nil || !r.received.After(*p.Report) || r.received.After(*p.Retired) || r.configVersion != uint64(p.LastVersion) { //nolint:gosec // assigned versions start at one
			return reject(ReasonUnassigned, "the switch is no longer assigned to this eye")
		}
	}
	return n.polls(r.origin, target, r.configVersion)
}

// validContext checks a snapshot's SNMP context against its method. Forwarding tables have one for
// each VLAN; addresses and neighbors one for each VRF; the rest have none. An invented context on a
// method that has none, or a VLAN out of range, is refused, so an eye can't fill the store with rows
// under endless made-up contexts.
func (r *run) validContext() error {
	at := r.header.GetTarget().GetDevice().GetContext()
	if round := at.GetVlanRound(); round != nil || at.GetVlanCount() != 0 {
		if at.GetVlanId() == 0 || at.GetVlanCount() < 2 || at.GetVlanCount() > 4094 || round.CheckValid() != nil || round.AsTime().After(r.header.GetStartedAt().AsTime()) {
			return reject(ReasonWrongContext, "invalid VLAN reading")
		}
	}
	switch c := at.GetContext().(type) {
	case nil:
		return nil
	case *envelopev1.SnmpContext_VlanId:
		if r.header.GetMethod() != envelopev1.Method_METHOD_SNMP_FDB {
			return reject(ReasonWrongContext, "%s has no VLAN context", r.method())
		}
		if c.VlanId < 1 || c.VlanId > 4094 {
			return reject(ReasonWrongContext, "VLAN %d isn't between 1 and 4094", c.VlanId)
		}
	case *envelopev1.SnmpContext_Vrf:
		switch r.header.GetMethod() {
		case envelopev1.Method_METHOD_SNMP_ADDRESSES, envelopev1.Method_METHOD_SNMP_NEIGHBORS:
		default:
			return reject(ReasonWrongContext, "%s has no VRF context", r.method())
		}
	}
	return nil
}

// takeChunk records a chunk, and returns the run if that was the last one it takes. The run
// is nil while there are more to come, and when it was all dealt with before. The chunks of a
// finished run are gone when the transaction commits, so whatever is made of the run belongs
// in the same one.
func takeChunk(ctx context.Context, tx pgx.Tx, m *message, c caps) (*run, error) {
	h := m.snapshot.GetHeader()
	if m.snapshot.GetChunkCount() > 1 {
		// Two processes can each get one of the last two chunks, or both get the last one. They take turns,
		// so that the second one sees what the first one did.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
			strings.Join([]string{"snapshot", m.org, m.eye, h.GetSnapshotId()}, " ")); err != nil {
			return nil, fmt.Errorf("ingest: waiting for the snapshot: %w", err)
		}
	}
	var done bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM collection_runs
		WHERE org_id = $1 AND eye_id = $2 AND snapshot_id = $3 AND started_at = $4)`,
		m.org, m.eye, h.GetSnapshotId(), h.GetStartedAt().AsTime()).Scan(&done)
	if err != nil {
		return nil, fmt.Errorf("ingest: looking for the run: %w", err)
	}
	if done {
		return nil, nil
	}
	if m.snapshot.GetChunkCount() == 1 {
		return newRun(m.origin, m.configVersion, m.received, m.snapshot), nil
	}
	chunk, err := proto.Marshal(m.snapshot)
	if err != nil {
		return nil, fmt.Errorf("ingest: %w", err)
	}
	var size, waiting int64 // this snapshot's chunks, and all that the eye has here
	var unfinished int      // snapshots the eye has going, this one included
	var has, again bool     // whether this snapshot already has chunks, and whether it has this one
	if err := tx.QueryRow(ctx, `SELECT coalesce(sum(octet_length(chunk)) FILTER (WHERE snapshot_id = $3), 0), coalesce(sum(octet_length(chunk)), 0),
			count(DISTINCT snapshot_id), coalesce(bool_or(snapshot_id = $3), false), coalesce(bool_or(snapshot_id = $3 AND chunk_index = $4), false)
		FROM snapshot_chunks WHERE org_id = $1 AND eye_id = $2`, m.org, m.eye, h.GetSnapshotId(), int64(m.snapshot.GetChunkIndex())).Scan(&size, &waiting, &unfinished, &has, &again); err != nil {
		return nil, fmt.Errorf("ingest: measuring the snapshot: %w", err)
	}
	if again {
		return nil, nil // it was delivered twice, and takes no more room than before
	}
	if n := int64(len(chunk)); size+n > cmp.Or(c.chunks, maxSnapshot) || waiting+n > cmp.Or(c.waiting, maxWaiting) {
		// It will never be whole now, so the rest can go.
		if _, err := tx.Exec(ctx, `DELETE FROM snapshot_chunks WHERE org_id = $1 AND eye_id = $2 AND snapshot_id = $3`, m.org, m.eye, h.GetSnapshotId()); err != nil {
			return nil, fmt.Errorf("ingest: giving up on a snapshot: %w", err)
		}
		return nil, reject(ReasonTooLarge, "with chunk %d, snapshot %s has %d bytes; the eye has %d unfinished at %d bytes", m.snapshot.GetChunkIndex(), h.GetSnapshotId(), size+n, unfinished, waiting+n)
	}
	// Too many half-received snapshots: drop the eye's oldest unfinished one to make room, rather
	// than refuse this one, so a stuck snapshot can't block the eye for good.
	if !has && unfinished >= c.unfinished {
		if _, err := tx.Exec(ctx, `DELETE FROM snapshot_chunks WHERE org_id = $1 AND eye_id = $2 AND snapshot_id = (
			SELECT snapshot_id FROM snapshot_chunks WHERE org_id = $1 AND eye_id = $2 GROUP BY snapshot_id ORDER BY min(received_at), snapshot_id LIMIT 1)`,
			m.org, m.eye); err != nil {
			return nil, fmt.Errorf("ingest: dropping the oldest unfinished snapshot: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO snapshot_chunks
			(org_id, eye_id, snapshot_id, chunk_index, chunk_count, config_version, received_at, chunk,single_generation)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8,nullif($9,'')) ON CONFLICT DO NOTHING`,
		m.org, m.eye, h.GetSnapshotId(), int64(m.snapshot.GetChunkIndex()), int64(m.snapshot.GetChunkCount()),
		int64(m.configVersion), m.received, chunk, h.GetTarget().GetSingle().GetApprovalGeneration()); err != nil { //nolint:gosec // versions count up from 1
		return nil, fmt.Errorf("ingest: storing a chunk: %w", err)
	}
	var have int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM snapshot_chunks WHERE org_id = $1 AND eye_id = $2 AND snapshot_id = $3`,
		m.org, m.eye, h.GetSnapshotId()).Scan(&have); err != nil {
		return nil, fmt.Errorf("ingest: counting chunks: %w", err)
	}
	if have < int(m.snapshot.GetChunkCount()) {
		return nil, nil
	}
	return assemble(ctx, tx, m.origin, h.GetSnapshotId())
}

// assemble puts a snapshot's chunks together, and removes them.
func assemble(ctx context.Context, tx pgx.Tx, o origin, id string) (*run, error) {
	type stored struct {
		Index, Count  int
		ConfigVersion int64
		Received      time.Time
		Chunk         []byte
	}
	rows, _ := tx.Query(ctx, `
		WITH taken AS (DELETE FROM snapshot_chunks WHERE org_id = $1 AND eye_id = $2 AND snapshot_id = $3 RETURNING *)
		SELECT chunk_index, chunk_count, config_version, received_at, chunk FROM taken ORDER BY chunk_index`, o.org, o.eye, id)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[stored])
	if err != nil {
		return nil, fmt.Errorf("ingest: reading the chunks: %w", err)
	}
	var whole *envelopev1.SnapshotChunk
	received := list[0].Received
	for i, s := range list {
		var c envelopev1.SnapshotChunk
		if err := proto.Unmarshal(s.Chunk, &c); err != nil {
			return nil, fmt.Errorf("ingest: chunk %d of snapshot %s: %w", s.Index, id, err)
		}
		if s.Received.Before(received) {
			received = s.Received
		}
		if whole == nil {
			whole = &c
			continue
		}
		if s.Index != i || s.Count != list[0].Count || s.ConfigVersion != list[0].ConfigVersion || c.GetSingle().GetSequence() != whole.GetSingle().GetSequence() || !proto.Equal(c.GetHeader(), whole.GetHeader()) {
			return nil, malformed("the chunks of snapshot %s don't belong together", id)
		}
		c.Header = nil // merging would repeat its lists
		proto.Merge(whole, &c)
	}
	return newRun(o, uint64(list[0].ConfigVersion), received, whole), nil //nolint:gosec // stored from a uint64
}

func newRun(o origin, configVersion uint64, received time.Time, whole *envelopev1.SnapshotChunk) *run {
	r := &run{origin: o, header: whole.GetHeader(), rows: whole, configVersion: configVersion, received: received}
	r.started, _ = hold(r.header.GetStartedAt().AsTime(), received)
	r.finished, r.ahead = hold(r.header.GetCompletedAt().AsTime(), received)
	if r.finished.Before(r.started) {
		r.finished = r.started // the eye's clock was set back meanwhile
	}
	return r
}

// rowCount returns how many rows a snapshot has.
func rowCount(c *envelopev1.SnapshotChunk) int {
	n := 0
	r := c.ProtoReflect()
	if arm := r.WhichOneof(r.Descriptor().Oneofs().ByName("rows")); arm != nil {
		rows := r.Get(arm).Message()
		fields := rows.Descriptor().Fields()
		for i := range fields.Len() {
			if f := fields.Get(i); f.IsList() && f.Message() != nil {
				n += rows.Get(f).List().Len()
			}
		}
	}
	return n
}

// silent lists the pairs that a refresh got no answer from.
func (r *run) silent() []inventory.Pair {
	list := []inventory.Pair{}
	of := map[netip.Addr][]identity.MAC{}
	for _, row := range r.rows.GetArpRefresh().GetRows() {
		ip, mac := ipOf(row.GetIp()), macOf(row.GetMac())
		if row.GetRepliedAt() != nil || !r.rng.Prefix.Contains(ip) || len(of[ip]) == maxExpected || slices.Contains(of[ip], mac) {
			continue
		}
		of[ip] = append(of[ip], mac)
		list = append(list, inventory.Pair{IP: ip, MAC: mac})
	}
	return list
}

func ports(h *envelopev1.SnapshotHeader) []int32 {
	list := []int32{}
	seen := map[uint32]bool{}
	for _, p := range h.GetIpSweepRun().GetTcpPorts() {
		if p > 0 && p <= 65535 && !seen[p] {
			seen[p] = true
			list = append(list, int32(p))
		}
	}
	return list
}

// runError is how collection_runs and the pages about eyes have a snapshot's errors.
type runError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Subject string `json:"subject,omitempty"`
}

func runErrors(h *envelopev1.SnapshotHeader) []runError {
	list := []runError{}
	for _, e := range h.GetErrors()[:min(len(h.GetErrors()), maxRunErrors)] {
		list = append(list, runError{
			Code: enumName(e.GetCode(), "SNAPSHOT_ERROR_CODE_"), Message: limited(e.GetMessage(), maxField), Subject: limited(e.GetSubject(), maxField),
		})
	}
	return list
}

// coverageState is what was known of a method's coverage of a target before a run.
type coverageState struct {
	// firstOK is when the first run that covered all of it started and finished. Zero: there
	// hasn't been one.
	firstOK, firstOKDone time.Time
}

// baseline reports whether a run is from new coverage's first complete cycle.
func (c coverageState) baseline(started time.Time) bool {
	return c.firstOK.IsZero() || !started.After(c.firstOK)
}

func loadCoverage(ctx context.Context, tx pgx.Tx, o origin, method, kind, target string, prefix *netip.Prefix) (coverageState, error) {
	var c coverageState
	var started, done *time.Time
	err := tx.QueryRow(ctx, `SELECT first_ok_started_at, first_ok_completed_at FROM collection_coverage
		WHERE org_id = $1 AND eye_id = $2 AND method = $3 AND target_kind = $4 AND target = $5 AND cidr IS NOT DISTINCT FROM $6::cidr`,
		o.org, o.eye, method, kind, target, prefix).Scan(&started, &done)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return c, fmt.Errorf("ingest: reading the coverage: %w", err)
	}
	if started != nil {
		c.firstOK, c.firstOKDone = *started, *done
	}
	return c, nil
}

// caps are limits to the rows that an eye's messages can take. An honest eye reaches none of them:
// the poller reads a table at most 60 times an hour, and everything else runs less often. Runs count
// in the hour in which they started, so a backlog of days that arrives at once counts as if it had
// come in time.
type caps struct {
	// runs is how many runs of one method, target and SNMP context are kept for an hour, and also how
	// many gaps.
	runs int
	// contexts is the same for one method on one device, in all of its contexts together.
	contexts int
	// interfaces is how many interfaces of an eye have their coverage kept, besides the ones that its
	// ranges are on.
	interfaces int
	// unfinished is how many snapshots of an eye can wait for the rest of their chunks.
	unfinished int
	// chunks is how large the chunks of a snapshot can be together, and waiting those of all unfinished
	// ones of an eye, in bytes. Zero at a use site means the default.
	chunks, waiting int64
	// recordsPerSource is how many passive records one host may have on an interface, and
	// recordsPerInterface the backstop over all sources there. Zero at a use site means the default.
	recordsPerSource, recordsPerInterface int
	// storedContexts is how many distinct SNMP contexts (VLANs or VRFs) one device and method keep a
	// snapshot for. It covers every VLAN. snapshotBytes is the cap on their bytes together, so reading
	// them back can't use much more than that. An eye inventing endless contexts is refused at
	// whichever it reaches first. Zero at a use site means the default.
	storedContexts, snapshotBytes int
}

const (
	// maxStoredContexts has room for every VLAN of a switch.
	maxStoredContexts = 4096
	// maxSnapshotBytes holds a router's whole set of tables, a few hundred thousand entries over all
	// its VRFs, with room to spare. The eye already holds one method's run, over all its contexts, to
	// 7 MiB of values, so this is several times an honest device; decoded it stays well under the
	// process's memory, measured at 672 MiB in the densest form of forwarding tables.
	maxSnapshotBytes = 64 << 20
)

// defaultCaps has room in contexts for a hundred VLANs that are read every minute.
var defaultCaps = caps{runs: 600, contexts: 6000, interfaces: 100, unfinished: 64, recordsPerSource: maxRecordsPerSource, recordsPerInterface: maxRecordsPerInterface, storedContexts: maxStoredContexts, snapshotBytes: maxSnapshotBytes}

// record writes down that a run took place, and what it covered. One on an interface that none of
// the eye's ranges is on, or beyond the limit for the hour, only leaves its coverage. Its evidence
// has been taken either way.
func (r *run) record(ctx context.Context, tx pgx.Tx, n *network) error {
	kind, target, space, prefix := r.target()
	unknown := kind == "interface" && !n.knownInterface(r.eye, target)
	if unknown {
		if room, err := roomForUnknownInterface(ctx, tx, r.org, r.eye, target, n.caps.interfaces); err != nil || !room {
			return err
		}
	}
	var spaceID *string
	if space != "" {
		spaceID = &space
	}
	errs := runErrors(r.header)
	list, err := json.Marshal(errs)
	if err != nil {
		return fmt.Errorf("ingest: %w", err)
	}
	silent, err := json.Marshal(r.silent())
	if err != nil {
		return fmt.Errorf("ingest: %w", err)
	}
	var ahead *time.Duration
	if r.ahead > 0 {
		ahead = &r.ahead
	}
	var askedAll *bool
	if r.header.GetMethod() == envelopev1.Method_METHOD_ENGINE_DISCOVERY && r.header.GetTarget().GetRange() != nil {
		askedAll = r.header.GetTarget().GetRange().AskedAll
	}
	store := false
	if !unknown {
		if store, err = r.withinHourQuota(ctx, tx, kind, target, n.caps); err != nil {
			return err
		}
	}
	if !store && kind == "range" && !r.header.GetComplete() {
		// Two misses around a run that failed aren't two in a row. Without its row, a gap sees to
		// that. It doesn't do all that the row does: the time from the failed run to the next complete
		// one counts as listening.
		if err := recordOrExtendGap(ctx, tx, n.caps.runs, r.origin, "run "+r.header.GetSnapshotId(), "too_many_runs", r.started, r.finished, []byte("[]"), r.received); err != nil {
			return err
		}
	}
	if store {
		if _, err := tx.Exec(ctx, `INSERT INTO collection_runs
			(org_id, eye_id, snapshot_id, started_at, completed_at, clock_ahead, received_at, method, target_kind, target,
			address_space_id, cidr, config_version, complete, errors, rows, counted_from, counted_until, skipped, silent, tcp_ports, blanket_responder, asked_all)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23) ON CONFLICT DO NOTHING`,
			r.org, r.eye, r.header.GetSnapshotId(), r.header.GetStartedAt().AsTime(), r.header.GetCompletedAt().AsTime(), ahead,
			r.received, r.method(), kind, target, spaceID, prefix, int64(r.configVersion), r.header.GetComplete(), list, //nolint:gosec // versions count up from 1
			rowCount(r.rows), r.started, r.finished, r.skipped(), silent, ports(r.header), r.header.GetIpSweepRun().GetBlanketResponder(), askedAll); err != nil {
			return fmt.Errorf("ingest: recording the run: %w", err)
		}
	}

	problem := ""
	var okStarted, okFinished *time.Time
	if r.header.GetComplete() {
		okStarted, okFinished = &r.started, &r.finished
	} else if len(errs) > 0 {
		problem = errs[0].Code + ": " + errs[0].Message
	}
	// Runs can arrive in any order, so the newest one says how things are now. If the range is
	// another network than before, its coverage starts over.
	const newer, same = `EXCLUDED.last_started_at >= c.last_started_at`, `EXCLUDED.cidr IS NOT DISTINCT FROM c.cidr`
	if _, err := tx.Exec(ctx, `INSERT INTO collection_coverage AS c
			(org_id, eye_id, method, target_kind, target, address_space_id, cidr, since, last_started_at, last_completed_at,
			last_ok, last_error, first_ok_started_at, first_ok_completed_at, last_ok_started_at, last_ok_completed_at, skipped, blanket_responder)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8, $9, $10, $11, $12, $13, $12, $13, $14, $15)
		ON CONFLICT (org_id, eye_id, method, target_kind, target) DO UPDATE SET
			address_space_id      = EXCLUDED.address_space_id,
			cidr                  = EXCLUDED.cidr,
			since                 = CASE WHEN `+same+` THEN least(c.since, EXCLUDED.since) ELSE EXCLUDED.since END,
			last_started_at       = CASE WHEN `+newer+` THEN EXCLUDED.last_started_at ELSE c.last_started_at END,
			last_completed_at     = CASE WHEN `+newer+` THEN EXCLUDED.last_completed_at ELSE c.last_completed_at END,
			last_ok               = CASE WHEN `+newer+` THEN EXCLUDED.last_ok ELSE c.last_ok END,
			last_error            = CASE WHEN `+newer+` THEN EXCLUDED.last_error ELSE c.last_error END,
			skipped               = CASE WHEN `+newer+` THEN EXCLUDED.skipped ELSE c.skipped END,
			blanket_responder     = CASE WHEN `+newer+` THEN EXCLUDED.blanket_responder ELSE c.blanket_responder END,
			first_ok_started_at   = CASE WHEN `+same+` THEN least(c.first_ok_started_at, EXCLUDED.first_ok_started_at) ELSE EXCLUDED.first_ok_started_at END,
			first_ok_completed_at = CASE WHEN `+same+` THEN least(c.first_ok_completed_at, EXCLUDED.first_ok_completed_at) ELSE EXCLUDED.first_ok_completed_at END,
			last_ok_started_at    = CASE WHEN `+same+` THEN greatest(c.last_ok_started_at, EXCLUDED.last_ok_started_at) ELSE EXCLUDED.last_ok_started_at END,
			last_ok_completed_at  = CASE WHEN `+same+` THEN greatest(c.last_ok_completed_at, EXCLUDED.last_ok_completed_at) ELSE EXCLUDED.last_ok_completed_at END`,
		r.org, r.eye, r.method(), kind, target, spaceID, prefix, r.started, r.finished,
		r.header.GetComplete(), problem, okStarted, okFinished, r.skipped(), r.header.GetIpSweepRun().GetBlanketResponder()); err != nil {
		return fmt.Errorf("ingest: recording the coverage: %w", err)
	}
	if kind == "device" {
		return r.noteUnanswered(ctx, tx, target)
	}
	return nil
}

// withinHourQuota counts this run, and reports whether there's room for its row. Its evidence
// counts either way.
func (r *run) withinHourQuota(ctx context.Context, tx pgx.Tx, kind, target string, c caps) (bool, error) {
	// No outbox keeps anything longer, so an eye that makes up older times gets no more hours by it.
	hour := r.started
	if oldest := r.received.Add(-longestWait - clockTolerance); hour.Before(oldest) {
		hour = oldest
	}
	count := func(target string) (n int, err error) {
		return countInHour(ctx, tx, r.origin, r.method(), target, hour, r.received)
	}
	if kind == "device" {
		// This one first, because the names of contexts are the eye's word, and each has a counter.
		if n, err := count(kind + ":" + target); err != nil || n > c.contexts {
			return false, err
		}
	}
	n, err := count(kind + ":" + target + ":" + r.contextKey())
	return n <= c.runs, err
}

// countInHour adds one to a counter of an eye, and returns what it's at.
func countInHour(ctx context.Context, tx pgx.Tx, o origin, method, target string, hour, received time.Time) (n int, err error) {
	if err := tx.QueryRow(ctx, `INSERT INTO collection_run_counts AS c (org_id, eye_id, method, target, hour, n, received)
		VALUES ($1, $2, $3, $4, date_trunc('hour', $5::timestamptz), 1, $6)
		ON CONFLICT (org_id, eye_id, method, target, hour) DO UPDATE SET n = c.n + 1, received = greatest(c.received, EXCLUDED.received) RETURNING n`,
		o.org, o.eye, method, target, hour, received).Scan(&n); err != nil {
		return 0, fmt.Errorf("ingest: counting what an eye has stored: %w", err)
	}
	return n, nil
}

// roomForUnknownInterface reports whether an eye may have its coverage of this interface kept,
// which none of its ranges is on. The interface may well be new, or only listened on. But the name
// is the eye's word, so there's a limit to how many of them there can be.
func roomForUnknownInterface(ctx context.Context, tx pgx.Tx, org, eye, iface string, most int) (room bool, err error) {
	if err := tx.QueryRow(ctx, `SELECT coalesce(bool_or(c.target = $3), false) OR count(DISTINCT c.target) < $4 FROM collection_coverage c
		WHERE c.org_id = $1 AND c.eye_id = $2 AND c.target_kind = 'interface'
			AND NOT EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.eye_id = $2 AND r.interface = c.target)`,
		org, eye, iface, most).Scan(&room); err != nil {
		return false, fmt.Errorf("ingest: counting an eye's interfaces: %w", err)
	}
	return room, nil
}

// maxLosses is how many entries of a gap are kept as they are. An eye has one for each method and protocol, and that's
// a few dozen, so there's room for several of each.
const maxLosses = 256

// loss is what's kept of an entry.
type loss struct {
	Source   string `json:"source"`
	Messages uint64 `json:"messages"`
}

// lossesOf returns what an eye says that it has lost. What's over the limit is summed up, with one more entry for each
// source. All that this program doesn't know is one source, or an eye could make up any number of them.
func lossesOf(g *envelopev1.GapMarker) []loss {
	all := []loss{}
	sums := map[string]int{} // where the sum of a source is
	for i, l := range g.GetLosses() {
		source := "unknown"
		switch s := l.GetSource().(type) {
		case *envelopev1.GapLoss_Method:
			if _, known := envelopev1.Method_name[int32(s.Method)]; known {
				source = methodName(s.Method)
			}
		case *envelopev1.GapLoss_Protocol:
			if _, known := envelopev1.PassiveProtocol_name[int32(s.Protocol)]; known {
				source = protocolName(s.Protocol)
			}
		}
		if i < maxLosses {
			all = append(all, loss{source, l.GetMessages()})
			continue
		}
		at, there := sums[source]
		if !there {
			at = len(all)
			sums[source] = at
			all = append(all, loss{Source: source})
		}
		all[at].Messages += min(l.GetMessages(), math.MaxUint64-all[at].Messages)
	}
	return all
}

// recordGap writes down that an eye lost data, and gives up on the snapshots that will never
// be whole.
func recordGap(ctx context.Context, tx pgx.Tx, m *message, c caps) error {
	list, err := json.Marshal(lossesOf(m.gap))
	if err != nil {
		return fmt.Errorf("ingest: %w", err)
	}
	reason := enumName(m.gap.GetReason(), "GAP_REASON_")
	if _, known := envelopev1.GapReason_name[int32(m.gap.GetReason())]; !known {
		reason = strconv.Itoa(int(m.gap.GetReason()))
	}
	from, _ := hold(m.gap.GetLostFrom().AsTime(), m.received)
	to, _ := hold(m.gap.GetLostTo().AsTime(), m.received)
	if err := recordOrExtendGap(ctx, tx, c.runs, m.origin, clean(m.id), reason, from, to, list, m.received); err != nil {
		return err
	}
	if ids := m.gap.GetBrokenSnapshotIds(); len(ids) > 0 {
		broken := make([]string, len(ids))
		for i, id := range ids {
			broken[i] = clean(id)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM snapshot_chunks WHERE org_id = $1 AND eye_id = $2 AND snapshot_id = ANY($3)`,
			m.org, m.eye, broken); err != nil {
			return fmt.Errorf("ingest: giving up on snapshots: %w", err)
		}
	}
	return nil
}

// recordOrExtendGap writes a gap down, up to so many of them in an hour. After that it
// stretches the eye's latest one to cover this too, which takes no more room. Whatever an eye saw
// alone stays there for longer then. A pause's gap isn't stretched, because pauseEye goes by it.
func recordOrExtendGap(ctx context.Context, tx pgx.Tx, most int, o origin, id, reason string, from, to time.Time, losses []byte, received time.Time) error {
	n, err := countInHour(ctx, tx, o, "gap", "", received, received)
	if err != nil {
		return err
	}
	if n <= most {
		if _, err := tx.Exec(ctx, `INSERT INTO collection_gaps (org_id, eye_id, message_id, reason, lost_from, lost_to, losses, received_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING`, o.org, o.eye, id, reason, from, to, losses, received); err != nil {
			return fmt.Errorf("ingest: recording a gap: %w", err)
		}
		return nil
	}
	tag, err := tx.Exec(ctx, `UPDATE collection_gaps SET lost_from = least(lost_from, $3), lost_to = greatest(lost_to, $4)
		WHERE (org_id, eye_id, message_id) = (SELECT org_id, eye_id, message_id FROM collection_gaps
			WHERE org_id = $1 AND eye_id = $2 AND reason <> 'allowance' ORDER BY lost_to DESC, message_id LIMIT 1)`, o.org, o.eye, from, to)
	if err != nil {
		return fmt.Errorf("ingest: stretching a gap: %w", err)
	}
	if tag.RowsAffected() == 0 { // none to stretch yet
		if _, err := tx.Exec(ctx, `INSERT INTO collection_gaps (org_id, eye_id, message_id, reason, lost_from, lost_to, losses, received_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING`, o.org, o.eye, id, reason, from, to, losses, received); err != nil {
			return fmt.Errorf("ingest: recording a gap: %w", err)
		}
	}
	return nil
}

// longBreak is how long an eye that's working is never silent for: it reads its host's
// neighbor table every few minutes, whatever else it does.
const longBreak = 15 * time.Minute

// recordReception notes that an eye is being heard, how far its messages go, and how its clock
// compares.
func recordReception(ctx context.Context, tx pgx.Tx, o origin, received, told time.Time, ahead time.Duration) error {
	var by *time.Duration
	var at *time.Time
	if ahead > 0 {
		by, at = &ahead, &received
	}
	if _, err := tx.Exec(ctx, `INSERT INTO eye_reception AS r (org_id, eye_id, last_received, heard_since, heard_until, clock_ahead, clock_ahead_at)
		VALUES ($1, $2, $3, $7, $7, $4, $5)
		ON CONFLICT (org_id, eye_id) DO UPDATE SET last_received = greatest(r.last_received, EXCLUDED.last_received),
			heard_since    = CASE WHEN EXCLUDED.heard_until > r.heard_until + $6::interval THEN EXCLUDED.heard_until ELSE r.heard_since END,
			heard_until    = greatest(r.heard_until, EXCLUDED.heard_until),
			clock_ahead    = CASE WHEN EXCLUDED.clock_ahead_at >= coalesce(r.clock_ahead_at, '-infinity') THEN EXCLUDED.clock_ahead ELSE r.clock_ahead END,
			clock_ahead_at = CASE WHEN EXCLUDED.clock_ahead_at >= coalesce(r.clock_ahead_at, '-infinity') THEN EXCLUDED.clock_ahead_at ELSE r.clock_ahead_at END`,
		o.org, o.eye, received, by, at, longBreak, told); err != nil {
		return fmt.Errorf("ingest: noting the eye's message: %w", err)
	}
	return nil
}

// clean makes text from the network fit for Postgres, which takes no zero bytes.
func clean(s string) string { return strings.ReplaceAll(s, "\x00", "\uFFFD") }
