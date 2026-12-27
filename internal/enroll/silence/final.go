package silence

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

const DiscardedAnswers = "discarded_answers"
const NoSweep = "no_sweep"
const NeverAnswered = "never_answered"

// NoWayBack is for gear that shows no sign any more, and that Panoptes couldn't bring back by itself if it answered again.
const NoWayBack = "no_way_back"

// WithoutWayBack returns which of these devices couldn't come back by themselves. They're the only ones left that would go out
// of service, so this isn't asked for all the others.
type WithoutWayBack func(ctx context.Context, q db.Querier, ids []string) ([]string, error)

// Gone includes the information needed for the audit log, site digest and
// new configs. Only the caller holding the settings and switch locks may act.
type Gone struct {
	ID, Name, Address, Eye, Site, SiteName string
	Days                                   int
}

type check struct {
	Gone
	canSweep, discarded, verified, previously, hold bool
	probe                                           *int32
	ports                                           []int32
	sweepEye                                        string
	sweepVersion, timeoutVersion                    int64
	sweptAt                                         time.Time
}

// Match the addresses the collector actually probes. For displaced gear,
// an attached eye or one of the management network may make the final check.
const canCheck = `r.org_id=$1 AND r.address_space_id=d.address_space_id AND r.cidr >>= d.address
			AND family(d.address)=4 AND r.sweep_every IS NOT NULL
			AND (masklen(r.cidr)>=31 OR host(d.address) NOT IN (host(network(r.cidr)),host(broadcast(r.cidr))))
			AND (r.kind='attached' OR r.eye_id=d.poller_eye_id OR d.displaced_at IS NOT NULL AND EXISTS (
				SELECT 1 FROM management_networks m JOIN management_network_eyes y USING(org_id,management_network_id)
				WHERE m.org_id=$1 AND m.asks AND m.address_space_id=d.address_space_id AND m.cidr >>= d.address AND y.eye_id=r.eye_id))`

// FinalChecks takes one snapshot of the candidates after settings and switch
// writers have stopped. Keep human decisions separate from temporary gaps.
// The last sweep must have asked this address under the current config. For
// displacement a live, identified replacement can account for its reply.
func FinalChecks(ctx context.Context, tx pgx.Tx, org string, now time.Time, only []string, stuck WithoutWayBack) ([]Gone, map[string]string, error) {
	if err := noteSigns(ctx, tx, org, now, only); err != nil {
		return nil, nil, err
	}
	return checkCandidates(ctx, tx, org, now, only, stuck)
}

func checkCandidates(ctx context.Context, tx db.Querier, org string, now time.Time, only []string, stuck WithoutWayBack) ([]Gone, map[string]string, error) {
	looks, err := LastLooks(ctx, tx, org, now)
	if err != nil {
		return nil, nil, err
	}
	questions := map[string]string{}
	days := map[string]int{}
	var ids []string
	selected := map[string]bool{}
	for _, id := range only {
		selected[id] = true
	}
	rows, _ := tx.Query(ctx, `SELECT d.infrastructure_device_id FROM infrastructure_devices d WHERE d.org_id = $1 AND d.way_back IS FALSE AND `+mayuse.NoSign("d"), org)
	lost, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, nil, fmt.Errorf("silence: reading what's back without a sign: %w", err)
	}
	for _, id := range lost {
		if only == nil || selected[id] {
			questions[id] = NoWayBack
		}
	}
	for _, l := range looks {
		if only != nil && !selected[l.ID] {
			continue
		}
		if questions[l.ID] == NoWayBack {
			continue // it doesn't go out whatever else there is to say, and that's why it's in the list again
		}
		if l.Question != "" {
			questions[l.ID] = l.Question
			continue
		}
		ids = append(ids, l.ID)
		days[l.ID] = l.Days
	}
	if len(ids) == 0 {
		return nil, questions, nil
	}
	rows, _ = tx.Query(ctx, `WITH candidates AS MATERIALIZED (
		SELECT d.*,c.sweep_since,c.timeout_version,c.swept_at,c.sweep_range_id,c.sweep_eye_id,c.sweep_version,c.sweep_answered,c.sweep_discarded,c.unanswered_at,c.alone_at,
			c.there_at,c.maybe_at,c.refused_at,c.other_at AS wrong_mac, c.confirmed_at
		FROM infrastructure_devices d JOIN infrastructure_contact c USING (org_id,infrastructure_device_id)
		WHERE d.org_id=$1 AND d.infrastructure_device_id=ANY($2)),
	due_soon AS MATERIALIZED (
		SELECT DISTINCT d.site_id FROM infrastructure_devices d JOIN organizations g USING(org_id)
		JOIN infrastructure_state t USING(org_id,infrastructure_device_id)
		LEFT JOIN infrastructure_contact c USING(org_id,infrastructure_device_id)
		WHERE d.org_id=$1 AND d.out_of_service_at IS NULL AND d.split_into IS NULL
			AND (d.poller_eye_id IS NOT NULL OR d.displaced_at IS NOT NULL AND d.other_at IS NOT NULL)
			AND greatest(t.answered_at,c.confirmed_at)+g.gear_silent_weeks*interval '168 hours' > $3::timestamptz
			AND greatest(t.answered_at,c.confirmed_at)+g.gear_silent_weeks*interval '168 hours' <= $3+interval '1 hour'
			AND (SELECT count(*) FROM infrastructure_silent_days z WHERE z.org_id=$1 AND z.infrastructure_device_id=d.infrastructure_device_id
				AND z.at>greatest(t.answered_at,c.confirmed_at)+interval '2 hours') >= g.gear_silent_weeks*7-1)
	SELECT d.infrastructure_device_id,d.name,host(d.address),coalesce(d.poller_eye_id,''),s.site_id,s.name,
		EXISTS (SELECT 1 FROM ranges r WHERE `+canCheck+`),
		coalesce(d.sweep_discarded AND d.swept_at IS NOT NULL AND r.eye_id=d.sweep_eye_id,false),
		coalesce(r.eye_id=d.sweep_eye_id AND `+canCheck+`
			AND d.swept_at BETWEEN $3::timestamptz-interval '1 hour' AND $3
			AND d.sweep_since<=c.since
			AND c.since>greatest(d.alone_at,d.confirmed_at,d.refused_at,d.maybe_at,d.wrong_mac,'-infinity')
			AND (d.poller_eye_id IS DISTINCT FROM d.sweep_eye_id OR d.sweep_version>d.moved_after)
			AND NOT EXISTS (SELECT 1 FROM eye_pauses p WHERE p.org_id=$1 AND p.eye_id IN (d.sweep_eye_id,d.poller_eye_id)
				AND p.paused_until>c.since AND p.paused_from<=$3)
			AND NOT EXISTS (SELECT 1 FROM collection_gaps g WHERE g.org_id=$1 AND g.eye_id IN (d.sweep_eye_id,d.poller_eye_id)
				AND g.lost_to>=c.since AND g.lost_from<=$3)
			AND (r.kind='routed' OR EXISTS(SELECT 1 FROM eye_addresses a WHERE a.org_id=$1 AND a.eye_id=r.eye_id AND a.interface=r.interface
				AND a.up AND NOT a.containers AND a.since<=c.since AND set_masklen(a.ip,a.prefix_length) >>= d.address))
			AND NOT EXISTS (SELECT 1 FROM engine_answers e WHERE e.org_id=$1 AND e.address_space_id=d.address_space_id
                AND e.ip=d.address AND e.answered_at>=d.swept_at)
            AND CASE WHEN d.displaced_at IS NULL THEN d.timeout_version>d.moved_after
				AND NOT d.sweep_answered
				AND d.unanswered_at BETWEEN $3-interval '26 hours' AND $3 AND d.other_at IS NULL
			ELSE d.other_at IS NOT NULL AND d.swept_at>greatest(d.displaced_at,d.other_at)
				AND (NOT d.sweep_answered OR EXISTS (
					SELECT 1 FROM infrastructure_devices o JOIN infrastructure_state u USING(org_id,infrastructure_device_id)
					JOIN infrastructure_hardware oh USING(org_id,infrastructure_device_id)
						JOIN infrastructure_snmp os USING(org_id,infrastructure_device_id)
					WHERE o.org_id=$1 AND o.address_space_id=d.address_space_id AND o.address=d.address AND o.infrastructure_device_id<>d.infrastructure_device_id
						AND o.poller_eye_id IS NOT NULL AND o.displaced_at IS NULL AND oh.engine_id IS NOT NULL AND u.read_here_at BETWEEN d.swept_at AND $3
						AND oh.last_at BETWEEN d.swept_at AND u.read_here_at AND os.version='v3' AND oh.engine_id=os.engine_id
						AND oh.part_since IS NULL AND oh.unclear_since IS NULL
						AND oh.first_at=(SELECT max(f.first_at) FROM infrastructure_hardware f WHERE f.org_id=$1 AND f.infrastructure_device_id=o.infrastructure_device_id))) END,false),
		d.displaced_at IS NOT NULL AND coalesce(d.sweep_answered,false) OR p.probe IS NOT NULL,
        EXISTS(SELECT FROM due_soon z WHERE z.site_id=d.site_id),
		CASE WHEN r.kind='routed' AND NOT d.sweep_answered THEN p.probe END,r.tcp_ports,
		coalesce(d.sweep_eye_id,''),coalesce(d.sweep_version,0),coalesce(d.timeout_version,0),coalesce(d.swept_at,$3)
	FROM candidates d JOIN sites s USING(org_id,site_id)
	-- Require at least two minutes of uninterrupted evidence. An old
	-- pause must not block a new series of minute-by-minute checks forever.
	CROSS JOIN LATERAL (SELECT d.swept_at AS at,least(d.swept_at,$3-interval '2 minutes') AS since) c
	LEFT JOIN ranges r ON r.org_id=$1 AND r.range_id=d.sweep_range_id
	JOIN infrastructure_state t ON t.org_id=$1 AND t.infrastructure_device_id=d.infrastructure_device_id
	LEFT JOIN LATERAL (
        SELECT a.probe FROM infrastructure_sweep_replies a CROSS JOIN LATERAL (VALUES(a.latest),(a.while_read)) v(at)
        WHERE a.org_id=$1 AND a.infrastructure_device_id=d.infrastructure_device_id AND a.eye_id=d.sweep_eye_id
            AND (a.probe=-1)=(r.kind='attached')
            AND v.at BETWEEN t.answered_at-interval '26 hours' AND t.answered_at+interval '2 hours'
        ORDER BY v.at DESC, a.probe LIMIT 1
    ) p ON true
	WHERE NOT `+claimed+` AND d.same_as IS NULL
		AND NOT EXISTS (SELECT 1 FROM exclusions x WHERE x.org_id=$1 AND (x.address_space_id IS NULL OR x.address_space_id=d.address_space_id) AND x.cidr >>= d.address)
		-- A part of a stack. For what's set by hand, it says that it's unclear who's there, and somebody is asked about that. See stillSet in internal/ingest/by_hand.go.
		AND NOT (d.by_network AND EXISTS (SELECT 1 FROM infrastructure_hardware h WHERE h.org_id=$1 AND h.infrastructure_device_id=d.infrastructure_device_id AND h.part_since IS NOT NULL))
		AND NOT EXISTS (SELECT 1 FROM engine_answers e JOIN infrastructure_hardware h ON h.org_id=e.org_id AND h.engine_id=e.engine_id
			WHERE e.org_id=$1 AND h.infrastructure_device_id=d.infrastructure_device_id AND e.answered_at>$3-interval '26 hours'
				AND (`+elsewhere+` OR d.displaced_at IS NOT NULL AND e.ip=d.address AND e.address_space_id=d.address_space_id))
		AND NOT EXISTS (SELECT 1 FROM infrastructure_state p WHERE p.org_id=$1 AND p.infrastructure_device_id=d.partner_id AND p.read_here_at>$3-interval '26 hours')
	ORDER BY d.infrastructure_device_id COLLATE "C"`, org, ids, now)
	var checks []check
	eyes := map[string]bool{}
	var v check
	_, err = pgx.ForEachRow(rows, []any{&v.ID, &v.Name, &v.Address, &v.Eye, &v.Site, &v.SiteName, &v.canSweep, &v.discarded, &v.verified, &v.previously, &v.hold, &v.probe, &v.ports, &v.sweepEye, &v.sweepVersion, &v.timeoutVersion, &v.sweptAt}, func() error {
		switch {
		case !v.canSweep:
			questions[v.ID] = NoSweep
		case v.discarded:
			questions[v.ID] = DiscardedAnswers
		case !v.verified:
			// A gap is temporary. Wait for the next sweep.
		case !v.previously || v.probe != nil && !repeated(*v.probe, v.ports):
			questions[v.ID] = NeverAnswered
		case !v.hold:
			v.Days = days[v.ID]
			checks = append(checks, v)
			eyes[v.sweepEye] = true
			if v.Eye != "" {
				eyes[v.Eye] = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("silence: checking recent sweeps: %w", err)
	}
	if len(checks) == 0 {
		return nil, questions, nil
	}
	ready, err := deliveredEyes(ctx, tx, org, now, slices.Sorted(maps.Keys(eyes)))
	if err != nil {
		return nil, nil, err
	}
	var gone []Gone
	for _, c := range checks {
		if !ready[c.sweepEye].covers(c.sweptAt, c.sweepVersion) || c.Eye != "" && !ready[c.Eye].covers(c.sweptAt, c.timeoutVersion) {
			continue
		}
		gone = append(gone, c.Gone)
	}
	if len(gone) == 0 {
		return nil, questions, nil
	}
	ids = ids[:0]
	for _, d := range gone {
		ids = append(ids, d.ID)
	}
	stay, err := stuck(ctx, tx, ids)
	if err != nil {
		return nil, nil, fmt.Errorf("silence: checking what could come back: %w", err)
	}
	for _, id := range stay {
		questions[id] = NoWayBack
	}
	return slices.DeleteFunc(gone, func(d Gone) bool { return questions[d.ID] == NoWayBack }), questions, nil
}

func repeated(port int32, ports []int32) bool {
	return absence.RepeatsProbe(absence.Probe(port), ports) //nolint:gosec // infrastructure_sweep_replies constrains the port to 0..65535
}

type delivery struct {
	version int64
	at      time.Time
}

func (d delivery) covers(sweep time.Time, version int64) bool {
	return version > 0 && version == d.version && d.at.After(sweep)
}

// Decode each heartbeat once. Check both ends of the delivery path: the
// eye emptied its outbox after the sweep, then the consumer acknowledged
// everything up to that report. Never wait for ingest while holding its lock.
func deliveredEyes(ctx context.Context, tx db.Querier, org string, now time.Time, eyes []string) (map[string]delivery, error) {
	rows, _ := tx.Query(ctx, `SELECT h.eye_id,h.applied_config_version,h.received_at,h.heartbeat
		FROM eye_heartbeats h JOIN LATERAL (
			SELECT version,payload_sha256 FROM eye_configs f WHERE f.org_id=$1 AND f.eye_id=h.eye_id ORDER BY version DESC LIMIT 1
		) f ON f.version=h.applied_config_version AND f.payload_sha256=h.applied_config_sha256
		WHERE h.org_id=$1 AND h.eye_id=ANY($3) AND h.received_at BETWEEN $2::timestamptz-interval '2 minutes' AND $2
			AND h.eye_clock BETWEEN h.received_at-interval '1 minute' AND h.received_at+interval '1 minute'
			AND h.guard_state='ok' AND (h.twice_at IS NULL OR h.twice_at<$2-interval '1 hour')
			AND EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id=$1 AND k.eye_id=h.eye_id AND k.revoked_at IS NULL AND k.approved AND suspended_until(k.nkey) IS NULL)
			AND EXISTS (SELECT 1 FROM single_caught_up p WHERE p.seen BETWEEN $2-interval '1 minute' AND $2
				AND p.since<=$2-interval '1 minute' AND p.drained_at BETWEEN h.received_at AND p.seen)`, org, now, eyes)
	ready := map[string]delivery{}
	var d delivery
	var id string
	var data []byte
	if _, err := pgx.ForEachRow(rows, []any{&id, &d.version, &d.at, &data}, func() error {
		if delivered(data) {
			ready[id] = d
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("silence: checking delivery: %w", err)
	}
	return ready, nil
}

// The eye may be collecting faster than it can report. Wait for an
// explicit report that no results remain to be delivered.
func delivered(raw []byte) bool {
	var h eyev1.Heartbeat
	if proto.Unmarshal(raw, &h) != nil || h.GetActivity() != eyev1.Activity_ACTIVITY_COLLECTING {
		return false
	}
	o := h.GetOutbox()
	return o != nil && o.GetProblem() == "" && o.GetMessages() == 0 && o.GetOldestAt() == nil
}

// Changes is a read-only preview. It never authorizes a retirement. The
// caller repeats the checks after locking, including a fresh search for signs.
func Changes(ctx context.Context, q db.Querier, org string, now time.Time, stuck WithoutWayBack) ([]string, error) {
	gone, questions, err := checkCandidates(ctx, q, org, now, nil, stuck)
	if err != nil {
		return nil, err
	}
	ids := slices.Sorted(maps.Keys(questions))
	var reasons []string
	for _, id := range ids {
		reasons = append(reasons, questions[id])
	}
	rows, _ := q.Query(ctx, warningChanges+`SELECT id FROM changes`, org, ids, reasons, now, AddressAnswers, LoginWithheld)
	changed, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("silence: comparing questions: %w", err)
	}
	for _, d := range gone {
		changed = append(changed, d.ID)
	}
	return changed, nil
}

const warningChanges = `WITH q AS (SELECT * FROM unnest($2::text[],$3::text[]) v(id,reason)),
		pending AS (
			SELECT d.infrastructure_device_id AS id, q.reason,
				CASE WHEN q.reason=$5 OR q.reason=$6 AND s.withheld IN ('mac_not_seen','not_seen_now') THEN
					CASE WHEN d.retirement_question=q.reason THEN d.retirement_waiting_since ELSE $4::timestamptz END
				END AS since, d.address_space_id, d.address, greatest(c.there_at,c.other_at) AS reply
			FROM infrastructure_devices d LEFT JOIN q ON q.id=d.infrastructure_device_id
			LEFT JOIN infrastructure_snmp s USING(org_id,infrastructure_device_id)
			LEFT JOIN infrastructure_contact c USING(org_id,infrastructure_device_id)
			WHERE d.org_id=$1 AND (q.reason IS NOT NULL OR d.retirement_question IS NOT NULL)),
		next AS (
			SELECT p.id,CASE WHEN p.reason=$5 AND a.checked>p.reply THEN NULL ELSE p.reason END AS reason,
				CASE WHEN a.scheduled AND coalesce(a.checked,'-infinity')<=p.since
					AND (p.reason<>$5 OR coalesce(a.checked,'-infinity')<=p.reply) THEN p.since END AS waiting
			FROM pending p LEFT JOIN LATERAL (
				SELECT count(*)>0 AS scheduled,max(v.last_ok_started_at) AS checked
				FROM ranges r LEFT JOIN collection_coverage v ON v.org_id=r.org_id AND v.target=r.range_id AND v.eye_id=r.eye_id
					AND v.target_kind='range' AND v.method=CASE WHEN r.kind='attached' THEN 'arp_sweep' ELSE 'ip_sweep' END
					AND v.address_space_id=p.address_space_id AND v.cidr=r.cidr AND NOT p.address <<= ANY(v.skipped)
					AND v.last_ok AND NOT v.blanket_responder AND v.last_ok_completed_at<=$4
				WHERE r.org_id=$1 AND r.address_space_id=p.address_space_id AND r.cidr >>= p.address
					AND family(p.address)=4 AND r.sweep_every IS NOT NULL AND (p.reason=$5 OR r.kind='attached')
					AND (masklen(r.cidr)>=31 OR host(p.address) NOT IN (host(network(r.cidr)),host(broadcast(r.cidr))))
			) a ON p.since IS NOT NULL OR p.reason=$5)
		, changes AS (
        SELECT n.* FROM next n JOIN infrastructure_devices d ON d.org_id=$1 AND d.infrastructure_device_id=n.id
        WHERE (d.retirement_question,d.retirement_waiting_since) IS DISTINCT FROM (n.reason,n.waiting))
`

// SaveWarnings leaves an ordinary sweep a chance to settle a newly missing
// MAC or an unexplained answer. No extra request or alert goes out. Keep the
// original wait while the reason repeats. A change of assignment resets it.
func SaveWarnings(ctx context.Context, tx pgx.Tx, org string, now time.Time, ids, reasons, only []string) error {
	_, err := tx.Exec(ctx, warningChanges+`
        UPDATE infrastructure_devices d SET retirement_question=n.reason,retirement_waiting_since=n.waiting
        FROM changes n WHERE d.org_id=$1 AND d.infrastructure_device_id=n.id AND ($7::text[] IS NULL OR n.id=ANY($7))`, org, ids, reasons, now, AddressAnswers, LoginWithheld, only)
	if err != nil {
		return fmt.Errorf("silence: saving unresolved checks: %w", err)
	}
	return nil
}
