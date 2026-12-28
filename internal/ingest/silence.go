package ingest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/enroll/silence"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// contact is what a batch says about how an eye got through to a polled device. The times are the latest ones, and zero if
// there's none.
type contact struct {
	tried, unanswered, refused, other        time.Time
	looked, alone                            time.Time
	there, maybe                             time.Time
	sweep                                    *run
	answered, usable, interrupted, discarded bool
	replies                                  []sweepReply
	timeoutVersion                           uint64
}

func (t *taking) contact(id string) *contact {
	if t.contacts == nil {
		t.contacts = map[string]*contact{}
	}
	if t.contacts[id] == nil {
		t.contacts[id] = &contact{}
	}
	return t.contacts[id]
}

// noteContact notes what came of a try to read a device, if it came to nothing. An eye that may not send anything, or has no way there, hasn't
// tried. If something else is at the address than what the login is for, that alone is no answer, and no silence either.
func (t *taking) noteContact(r *run) {
	has := func(codes ...envelopev1.SnapshotErrorCode) bool {
		return slices.ContainsFunc(r.header.GetErrors(), func(e *envelopev1.SnapshotError) bool { return slices.Contains(codes, e.GetCode()) })
	}
	if r.header.GetComplete() {
		return // only the reading path can confirm that it was this device
	}
	// A signed follow-up, even after a timeout, or part of a table means somebody answered. Eyes report
	// a closed UDP port as a timeout, too. None of this identifies the device.
	replied := engineOf(r.header) != nil || rowCount(r.rows) > 0 || proto.Size(r.rows.GetSnmpSystem()) > 0 ||
		has(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH) ||
		slices.ContainsFunc(r.header.GetErrors(), func(e *envelopev1.SnapshotError) bool {
			// The follow-up can succeed even if the table or context timed out.
			switch e.GetMessage() {
			case "nothing listens for SNMP on the device", "the device answers, but not for this table", "the device doesn't answer for this context":
				return true
			}
			return false
		})
	if !replied && has(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERFACE,
		envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL) {
		return
	}
	c := t.contact(r.header.GetTarget().GetDevice().GetInfrastructureDeviceId())
	switch {
	case replied:
		c.refused = latestOf(c.refused, r.started)
	case has(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE):
		c.other = latestOf(c.other, r.started)
		return // no login went out
	case has(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT):
		if r.started.After(c.unanswered) {
			c.unanswered, c.timeoutVersion = r.started, r.configVersion
		}
	}
	c.tried = latestOf(c.tried, r.started)
}

// lookForGear notes who answered at the addresses of polled devices when somebody looked at their network, and whether
// anybody else was there. Who sees nobody but gateways may be kept from the others: a router in the main building answers for a
// network whose building is cut off.
//
// Only the polling eye can establish a day of silence. A second eye on
// the same link can make the independent final check by ARP.
func (t *taking) lookForGear(ctx context.Context, r *run) error {
	var there []netip.Addr
	ipAnswers := map[netip.Addr]sweepReply{}
	proxy := map[netip.Addr]bool{}
	alike := map[netip.Addr]bool{} // with a MAC address that several share
	switch r.header.GetMethod() {
	case envelopev1.Method_METHOD_ARP_SWEEP:
		for _, row := range r.rows.GetArpSweep().GetRows() {
			ip, mac := ipOf(row.GetIp()), macOf(row.GetMac())
			if t.evidence.proxies[place{r.rng.Space, mac}] {
				// This cannot prove local reachability or a silent target.
				proxy[ip] = true
			} else {
				there = append(there, ip)
				if _, virtual := identity.ParseVirtualGateway(mac); virtual {
					alike[ip] = true
				}
			}
		}
	case envelopev1.Method_METHOD_IP_SWEEP:
		if r.header.GetIpSweepRun().GetBlanketResponder() {
			break
		}
		for _, row := range r.rows.GetIpSweep().GetRows() {
			ip := ipOf(row.GetIp())
			at, _ := hold(row.GetAnsweredAt().AsTime(), r.received)
			if row.GetTcpPort() <= 65535 && at.After(ipAnswers[ip].at) {
				probe := int32(row.GetTcpPort()) //nolint:gosec // bounded above
				if row.GetAnswer() == envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_ICMP_ECHO_REPLY {
					probe = 0
				} else if probe == 0 {
					probe = -2
				}
				ipAnswers[ip] = sweepReply{r.eye, probe, at}
			}
			there = append(there, ip)
		}
	case envelopev1.Method_METHOD_ENGINE_DISCOVERY:
		for _, row := range r.rows.GetEngineDiscovery().GetRows() {
			there = append(there, ipOf(row.GetIp()))
		}
	default:
		return nil
	}
	seen := make(map[netip.Addr]bool, len(there))
	if len(there) > 0 {
		// Deduplicate before counting local respondents. Only accept answers inside this run.
		there = slices.DeleteFunc(there, func(ip netip.Addr) bool {
			if seen[ip] || !r.rng.Prefix.Contains(ip) {
				return true
			}
			seen[ip] = true
			return false
		})
		// An answer is one, also if the run was cut short.
		for _, d := range t.net.devices {
			if d.Space == r.rng.Space && seen[d.Address] {
				c := t.contact(d.ID)
				c.there = latestOf(c.there, r.started)
			}
		}
		ids, err := silence.AnswersFor(ctx, t.Tx, r.org, r.rng.Space, there)
		if err != nil {
			return err
		}
		for _, id := range ids {
			c := t.contact(id)
			c.maybe = latestOf(c.maybe, r.started)
		}
	}
	skipped := r.skipped()
	// A look at single addresses says nothing about the others there, and is no run of the network.
	if r.header.GetTarget().GetAddresses() != nil {
		return nil
	}
	// Several buildings can share a /24. Group respondents by each mask that was
	// reported, so a /28 never borrows evidence from the next /28.
	here, known, err := silence.Local(ctx, t.Tx, r.org, r.eye, r.rng.Space, r.rng.Prefix, r.rng.Attached)
	if err != nil {
		return err
	}

	// A newer partial run, a proxy or an empty network breaks the previous
	// series, even if a displaced switch no longer has a polling assignment.
	sweep := r.header.GetMethod() != envelopev1.Method_METHOD_ENGINE_DISCOVERY
	complete := r.header.GetComplete() && !r.header.GetIpSweepRun().GetBlanketResponder()
	if r.header.GetMethod() == envelopev1.Method_METHOD_IP_SWEEP {
		path := r.header.GetIpSweepRun().GetPathCheck()
		complete = complete && path.GetAnsweredAtStart() && path.GetAnsweredAtEnd()
	}
	// Keep a baseline for every eye, even before automatic retirement
	// is enabled and before filtering who can prove a miss.
	if sweep && complete {
		for _, d := range here {
			if d.Displaced || !seen[d.Address] || alike[d.Address] || proxy[d.Address] || slices.ContainsFunc(skipped, func(p netip.Prefix) bool { return p.Contains(d.Address) }) {
				continue
			}
			reply := ipAnswers[d.Address]
			if r.rng.Attached {
				reply = sweepReply{r.eye, -1, r.started}
			}
			if reply.at.IsZero() || reply.probe < -1 {
				continue
			}
			c := t.contact(d.ID)
			c.replies = append(c.replies, reply)
		}
	}
	// A proxy's discarded answers cast doubt on a miss, never on another
	// switch's own reply above.
	discarded := r.header.GetMethod() == envelopev1.Method_METHOD_ARP_SWEEP && slices.ContainsFunc(r.header.GetErrors(), func(e *envelopev1.SnapshotError) bool {
		return e.GetCode() == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL
	})
	complete = complete && !discarded
	here = slices.DeleteFunc(here, func(d silence.LocalDevice) bool {
		return !d.Assigned && (!sweep || !d.Displaced && !r.rng.Attached || !d.SaveSweep)
	})
	if sweep {
		for _, d := range here {
			if !d.SaveSweep {
				continue
			}
			c := t.contact(d.ID)
			// Keep an independent miss from an eye that heard this switch
			// before it went quiet, including one in the same batch.
			previous := d.PreviousMiss
			if c.sweep != nil {
				previous = c.sweep.eye
			}
			if complete && !seen[d.Address] && !proxy[d.Address] && !slices.Contains(d.RepliedTo, r.eye) && slices.Contains(d.RepliedTo, previous) {
				continue
			}
			if c.sweep != nil && !r.started.After(c.sweep.started) {
				c.interrupted = true
				if r.started.Equal(c.sweep.started) {
					c.usable = false
				}
			} else {
				c.interrupted = c.interrupted || c.sweep != nil && (!c.usable || c.answered)
				c.sweep, c.answered, c.usable = r, seen[d.Address] || proxy[d.Address], false
				c.discarded = discarded && !c.answered
			}
		}
	}
	if !complete {
		return nil
	}
	// A skipped target cancels an earlier check, but adds no evidence.
	here = slices.DeleteFunc(here, func(d silence.LocalDevice) bool {
		return slices.ContainsFunc(skipped, func(p netip.Prefix) bool { return p.Contains(d.Address) })
	})
	byNetwork := make(map[netip.Prefix][]netip.Addr)
	masks := map[int]bool{}
	for _, d := range here {
		if key := d.Prefix; key.Contains(d.Address) {
			byNetwork[key] = nil
			masks[key.Bits()] = true
		}
	}
	for _, ip := range there {
		if alike[ip] {
			continue
		}
		for bits := range masks {
			key := netip.PrefixFrom(ip, bits).Masked()
			if _, ok := byNetwork[key]; ok {
				byNetwork[key] = append(byNetwork[key], ip)
			}
		}
	}
	need := 2
	if r.rng.Attached {
		need = 1
	}
	for key, ips := range byNetwork {
		var others []netip.Addr
		for some := range slices.Chunk(ips, 100) {
			gateways, err := silence.Gateways(ctx, t.Tx, r.org, r.rng.Space, some)
			if err != nil {
				return err
			}
			for _, ip := range some {
				if !slices.Contains(gateways, ip) {
					others = append(others, ip)
					if len(others) == need+1 {
						break
					}
				}
			}
			if len(others) == need+1 {
				break
			}
		}
		byNetwork[key] = others
	}
	for _, d := range here {
		others, ok := byNetwork[d.Prefix]
		if !ok {
			continue
		}
		n, read := 0, false
		for _, ip := range others {
			if ip != d.Address {
				n++
				read = read || known[ip]
			}
		}
		// A single unknown router doesn't prove reachability. Neither is that an empty
		// sweep that would cancel independent evidence from the same eye.
		if n >= need || read {
			c := t.contact(d.ID)
			if d.Assigned {
				c.looked = latestOf(c.looked, r.started)
			}
			if c.sweep == r && !proxy[d.Address] && !alike[d.Address] {
				c.usable = true
			}
		} else if d.Assigned && n == 0 && r.header.GetMethod() != envelopev1.Method_METHOD_ENGINE_DISCOVERY {
			c := t.contact(d.ID)
			c.alone = latestOf(c.alone, r.started)
		}
	}
	return nil
}

var errBusyParent = errors.New("ingest: device busy during first enrollment")

// waitForContacts waits only for the parents the previous attempt
// needed. Rolling the savepoint back drops all their row locks before
// the retry reads addresses. The fresh contact list is authoritative.
func waitForContacts(ctx context.Context, tx pgx.Tx, org string, ids []string) error {
	wait, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	if _, err := wait.Exec(ctx, `SELECT 1 FROM infrastructure_devices
        WHERE org_id=$1 AND infrastructure_device_id=ANY($2) AND out_of_service_at IS NULL
        ORDER BY infrastructure_device_id COLLATE "C" FOR NO KEY UPDATE`, org, ids); err != nil {
		return fmt.Errorf("ingest: waiting for contact updates: %w", err)
	}
	return wait.Rollback(ctx)
}

// writeContacts writes that down, and counts the days on which a device was silent.
func (t *taking) writeContacts(ctx context.Context, org string, withoutGate bool) error {
	if len(t.contacts) == 0 {
		return nil
	}
	ids := slices.Sorted(maps.Keys(t.contacts)) // everyone locks them in this order
	// A sweep can race a move or a handover. Lock the parents in order and check the assignment again.
	// A reply to a secondary address can also belong to displaced gear, which isn't in net.devices.
	known := make(map[string]deviceRow, len(t.net.devices))
	for _, d := range t.net.devices {
		known[d.ID] = d
	}
	// A first enrollment updates the parent before assigning its
	// address. An overlapping range batch already has the address.
	// If it cannot take the parent straight away, give way.
	lock := ""
	if withoutGate && slices.ContainsFunc(ids, func(id string) bool {
		d, ok := known[id]
		return ok && d.Device == ""
	}) {
		lock = " NOWAIT"
	}
	rows, _ := t.Query(ctx, `SELECT infrastructure_device_id, coalesce(poller_eye_id,''), address_space_id, address
		FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = ANY ($2) AND out_of_service_at IS NULL
		ORDER BY infrastructure_device_id COLLATE "C" FOR NO KEY UPDATE`+lock, org, ids)
	var current deviceRow
	ids = ids[:0]
	if _, err := pgx.ForEachRow(rows, []any{&current.ID, &current.Eye, &current.Space, &current.Address}, func() error {
		old, ok := known[current.ID]
		if !ok || old.Eye == current.Eye && old.Address == current.Address && old.Space == current.Space {
			ids = append(ids, current.ID)
		}
		return nil
	}); err != nil {
		var pe *pgconn.PgError
		if lock != "" && errors.As(err, &pe) && pe.Code == "55P03" {
			return errBusyParent
		}
		return fmt.Errorf("ingest: checking which eye reads a device: %w", err)
	}
	if len(ids) == 0 {
		return nil
	}
	var at [8][]*time.Time
	for _, id := range ids {
		c := t.contacts[id]
		for i, v := range []time.Time{c.tried, c.unanswered, c.refused, c.looked, c.alone, c.other, c.there, c.maybe} {
			if v.IsZero() {
				at[i] = append(at[i], nil)
			} else {
				at[i] = append(at[i], &v)
			}
		}
	}
	if err := silence.Record(ctx, t.Tx, org, ids, at); err != nil {
		return err
	}
	if err := t.saveSweepReplies(ctx, org, ids); err != nil {
		return err
	}
	var devices, eyes, ranges []string
	var versions, timeoutVersions []int64
	var times, timeoutAt []*time.Time
	var answered, usable, interrupted, discarded []bool
	when := func(at time.Time) *time.Time {
		if at.IsZero() {
			return nil
		}
		return &at
	}
	for _, id := range ids {
		c := t.contacts[id]
		r := c.sweep
		if r == nil && c.unanswered.IsZero() {
			continue
		}
		if r == nil {
			r = &run{}
		}
		devices = append(devices, id)
		eyes = append(eyes, r.eye)
		ranges = append(ranges, r.rng.ID)
		versions = append(versions, int64(r.configVersion))                //nolint:gosec // configured version
		timeoutVersions = append(timeoutVersions, int64(c.timeoutVersion)) //nolint:gosec // configured version
		timeoutAt = append(timeoutAt, when(c.unanswered))
		times = append(times, when(r.started))

		answered = append(answered, c.answered)
		usable = append(usable, c.usable)
		interrupted = append(interrupted, c.interrupted)
		discarded = append(discarded, c.discarded)
	}
	if len(devices) == 0 {
		return nil
	}
	// Order by observation time even across batches. An inconclusive check
	// advances swept_at with a null sweep_since, so an old miss cannot win.
	if _, err := t.Exec(ctx, `WITH incoming AS (
		SELECT * FROM unnest($2::text[],$3::text[],$4::text[],$5::bigint[],$6::timestamptz[],$7::boolean[],$8::boolean[],$9::boolean[],
			$10::timestamptz[],$11::bigint[],$12::boolean[]) v(id,eye,rng,version,at,answered,usable,interrupted,timeout,attempt,discarded)),
		checks AS (SELECT v.*,v.at IS NOT NULL AND (c.swept_at IS NULL OR c.swept_at<v.at) AS newer
			FROM incoming v JOIN infrastructure_contact c ON c.org_id=$1 AND c.infrastructure_device_id=v.id)
		UPDATE infrastructure_contact c SET
			timeout_version=CASE WHEN v.timeout=c.unanswered_at THEN v.attempt ELSE c.timeout_version END,
			sweep_since=CASE WHEN NOT v.newer THEN CASE WHEN v.at=c.swept_at AND (NOT v.usable OR v.answered) THEN NULL WHEN v.at>=c.sweep_since AND (NOT v.usable OR v.answered) THEN c.swept_at ELSE c.sweep_since END
				WHEN NOT v.usable THEN NULL
				WHEN NOT v.interrupted AND NOT v.answered AND NOT c.sweep_answered AND c.sweep_eye_id=v.eye AND c.sweep_range_id=v.rng AND c.sweep_version=v.version
					AND c.swept_at>=v.at-interval '1 hour' THEN coalesce(c.sweep_since,v.at) ELSE v.at END,
			swept_at=greatest(c.swept_at,v.at),sweep_eye_id=CASE WHEN v.newer THEN v.eye ELSE c.sweep_eye_id END,
			sweep_range_id=CASE WHEN v.newer THEN v.rng ELSE c.sweep_range_id END,
			sweep_version=CASE WHEN v.newer THEN v.version ELSE c.sweep_version END,
			sweep_discarded=CASE WHEN v.newer THEN v.discarded ELSE c.sweep_discarded END,
			sweep_answered=CASE WHEN v.newer THEN v.answered ELSE c.sweep_answered END
		FROM checks v WHERE c.org_id=$1 AND c.infrastructure_device_id=v.id
			AND EXISTS(SELECT 1 FROM organizations WHERE org_id=$1 AND gear_silent_weeks>0)`, org, devices, eyes, ranges, versions, times, answered, usable, interrupted, timeoutAt, timeoutVersions, discarded); err != nil {
		return fmt.Errorf("ingest: saving checks of silent gear: %w", err)
	}
	return nil
}

// noticeSilentGear writes down which of the polled devices that nobody reads are still there, and counts the days of those that
// are looked for.
func (i *Ingest) noticeSilentGear(ctx context.Context, org string, now time.Time) error {
	return i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
		if err := lockSwitches(ctx, tx, org); err != nil {
			return err
		}
		if err := silence.NoteSigns(ctx, tx, org, now); err != nil {
			return err
		}
		return silence.CountSought(ctx, tx, org)
	})
}

// noteUnanswered notes the day on which a device that's read over SNMPv2c was asked and didn't answer. A community string stops
// after enough of those since its last answer, see AddressOver in mayuse. An eye that's off, may not send or has no way there
// hasn't asked. Readings can come in any order, and a clock that jumps makes one such day.
func (r *run) noteUnanswered(ctx context.Context, tx pgx.Tx, device string) error {
	if r.header.GetComplete() || rowCount(r.rows) > 0 || !slices.ContainsFunc(r.header.GetErrors(), func(e *envelopev1.SnapshotError) bool {
		// What can't be understood, or turns the question down, is no answer from whoever this is for.
		return slices.Contains([]envelopev1.SnapshotErrorCode{envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER}, e.GetCode())
	}) {
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO infrastructure_unanswered_days AS u (org_id, infrastructure_device_id, day, at)
		SELECT s.org_id, s.infrastructure_device_id, ($3::timestamptz AT TIME ZONE 'UTC')::date, $3 FROM infrastructure_snmp s WHERE s.org_id = $1 AND s.infrastructure_device_id = $2 AND (`+mayuse.VersionInUse("s")+`) <> 'v3'
		ON CONFLICT (org_id, infrastructure_device_id, day) DO UPDATE SET at = EXCLUDED.at WHERE u.at < EXCLUDED.at`, r.org, device, r.started); err != nil {
		return fmt.Errorf("ingest: noting a day without an answer: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM infrastructure_unanswered_days u USING infrastructure_state t WHERE u.org_id = $1 AND u.infrastructure_device_id = $2
		AND t.org_id = $1 AND t.infrastructure_device_id = $2 AND u.at <= t.answered_at`, r.org, device); err != nil {
		return fmt.Errorf("ingest: starting the days without an answer again: %w", err)
	}
	return nil
}

type sweepReply struct {
	eye   string
	probe int32
	at    time.Time
}

// saveSweepReplies runs after the assignment check and parent locks. A
// complete sweep by one eye proves nothing about another eye's route.
// Keep the answer around the last signed-in reading even if replies
// continue for weeks after that login fails.
func (t *taking) saveSweepReplies(ctx context.Context, org string, ids []string) error {
	var devices, eyes []string
	var probes []int32
	var times []time.Time
	for _, id := range ids {
		for _, r := range t.contacts[id].replies {
			devices = append(devices, id)
			eyes = append(eyes, r.eye)
			probes = append(probes, r.probe)
			times = append(times, r.at)
		}
	}
	if len(devices) == 0 {
		return nil
	}
	_, err := t.Exec(ctx, `WITH replies AS (
    SELECT id,eye,probe,at FROM unnest($2::text[],$3::text[],$4::integer[],$5::timestamptz[]) a(id,eye,probe,at)
 )
 INSERT INTO infrastructure_sweep_replies AS r(org_id,infrastructure_device_id,eye_id,probe,latest,while_read)
 SELECT $1,v.id,v.eye,v.probe,max(v.at),greatest(
    max(v.at) FILTER (WHERE v.at BETWEEN s.answered_at-interval '26 hours' AND s.answered_at+interval '2 hours'),
    max(old.latest) FILTER (WHERE old.latest BETWEEN s.answered_at-interval '26 hours' AND s.answered_at+interval '2 hours'))
 FROM replies v LEFT JOIN infrastructure_state s ON s.org_id=$1 AND s.infrastructure_device_id=v.id
 LEFT JOIN infrastructure_sweep_replies old ON old.org_id=$1 AND old.infrastructure_device_id=v.id AND old.eye_id=v.eye AND old.probe=v.probe
 GROUP BY v.id,v.eye,v.probe ORDER BY 2,3,4
 ON CONFLICT(org_id,infrastructure_device_id,eye_id,probe) DO UPDATE SET
    latest=greatest(r.latest,excluded.latest),while_read=greatest(r.while_read,excluded.while_read)
 WHERE excluded.latest>=r.latest+interval '30 minutes'
    OR (excluded.latest<r.latest AND excluded.while_read>coalesce(r.while_read,'-infinity'))`, org, devices, eyes, probes, times)
	if err != nil {
		return fmt.Errorf("ingest: keeping earlier sweep replies: %w", err)
	}
	return nil
}
