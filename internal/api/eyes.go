package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
)

const (
	// eyeSilent is how long an eye can go unheard before it counts as offline: 4 heartbeats.
	eyeSilent = 2 * time.Minute
	// clockTolerance is how far an eye's clock can be off without being a problem. Ingest takes
	// evidence from up to this far ahead as it is.
	clockTolerance = time.Minute
	// overrunFor is how long an eye's page says that new devices weren't let in, after the last.
	overrunFor = time.Hour

	defaultRoutedRate = 1000
	maxRoutedRate     = 10_000

	maxTokenMinutes = 7 * 24 * 60
)

type eyeService struct{ *Server }

var errNoSuchEye = refuse(connect.CodeNotFound, "there's no such eye")

// eyeRow is an eye, and what's known of how it's doing.
type eyeRow struct {
	eye *apiv1.Eye

	created                      time.Time
	enrolled, revoked            *time.Time
	again                        bool       // it has enrolled again after the backup that was restored since
	unapproved                   bool       // nobody let in the key that it has now
	suspended                    *time.Time // until when it's shut out for flooding the bus, or for otherName
	flood, floodBytes            int64      // how much it sent a second then
	heartbeatFlood               bool       // or it was heartbeats
	otherName                    bool       // or it didn't flood it, but logged in under another name
	heard, clock, behindSince    *time.Time
	twice                        *time.Time       // when two machines with its keys were last heard
	reported                     *eyev1.Heartbeat // nil: never
	configCreated                *time.Time
	appliedVersion, newestConfig int64
	// devices are the names of the switches and routers that it polls, by ID.
	devices map[string]string
	// overrun are the places where there was no room for new devices lately: how many, by
	// interface, and by the ID of what it polls.
	overrun map[string]int64
	// overrunAddresses are the same for new addresses of devices that are known.
	overrunAddresses map[string]int64
}

// listEyes returns one eye, or all of them if id is empty.
func (s *Server) listEyes(ctx context.Context, q db.Querier, orgID, id string) ([]*eyeRow, error) {
	now := s.now()
	rows, err := q.Query(ctx, `
		SELECT e.eye_id, e.name, e.site_id, s.name, a.address_space_id, a.name, e.routed_packets_per_second, e.created_at,
			(SELECT count(*) FROM ranges r WHERE r.org_id = e.org_id AND r.eye_id = e.eye_id),
			(SELECT count(*) FROM infrastructure_devices d JOIN infrastructure_snmp i USING (org_id, infrastructure_device_id)
				WHERE d.org_id = e.org_id AND d.poller_eye_id = e.eye_id AND i.credentials IS NOT NULL AND i.withheld = ''),
			k.enrolled_at, k.revoked_at, coalesce(k.enrolled_again, false), coalesce(NOT k.approved, false), u.until, coalesce(u.messages_per_second, 0), coalesce(u.bytes_per_second, 0), coalesce(u.heartbeats, false), coalesce(u.other_name, false), h.received_at, h.eye_clock, h.config_behind_since, h.twice_at, h.heartbeat,
			coalesce(h.applied_config_version, 0), coalesce(c.version, 0), c.created_at,
			(SELECT coalesce(jsonb_object_agg(d.infrastructure_device_id, d.name), '{}') FROM infrastructure_devices d WHERE d.org_id = e.org_id AND d.poller_eye_id = e.eye_id),
			(SELECT coalesce(jsonb_object_agg(x.target, x.n), '{}') FROM (SELECT n.target, sum(n.refused) AS n FROM newcomer_budgets n WHERE n.org_id = e.org_id AND n.last_refused_at > $3 AND
				-- One for visitors has the place of the others there. A switch has no eye.
				(n.kind IN ('interface', 'visitors') AND n.eye_id = e.eye_id OR n.kind IN ('switch', 'visitors') AND n.eye_id = '' AND EXISTS (SELECT FROM infrastructure_devices d
					WHERE d.org_id = e.org_id AND d.infrastructure_device_id = n.target AND d.poller_eye_id = e.eye_id)) GROUP BY 1) x),
			(SELECT coalesce(jsonb_object_agg(x.target, x.n), '{}') FROM (SELECT n.target, sum(n.refused_addresses) AS n FROM newcomer_budgets n WHERE n.org_id = e.org_id AND n.last_refused_address_at > $3 AND
				-- One for visitors has the place of the others there. A switch has no eye.
				(n.kind IN ('interface', 'visitors') AND n.eye_id = e.eye_id OR n.kind IN ('switch', 'visitors') AND n.eye_id = '' AND EXISTS (SELECT FROM infrastructure_devices d
					WHERE d.org_id = e.org_id AND d.infrastructure_device_id = n.target AND d.poller_eye_id = e.eye_id)) GROUP BY 1) x)
		FROM eyes e
		JOIN sites s ON s.org_id = e.org_id AND s.site_id = e.site_id
		JOIN address_spaces a ON a.org_id = e.org_id AND a.address_space_id = e.routed_address_space_id
		LEFT JOIN LATERAL (SELECT nkey, enrolled_at, revoked_at, enrolled_again, approved FROM eye_keys k WHERE k.org_id = e.org_id AND k.eye_id = e.eye_id
			ORDER BY revoked_at DESC NULLS FIRST LIMIT 1) k ON true
		LEFT JOIN LATERAL (SELECT until, messages_per_second, bytes_per_second, heartbeats, other_name FROM bus_suspensions u WHERE u.org_id = e.org_id AND u.nkey = k.nkey AND u.until > $4
			ORDER BY until DESC LIMIT 1) u ON true
		LEFT JOIN eye_heartbeats h ON h.org_id = e.org_id AND h.eye_id = e.eye_id
		LEFT JOIN LATERAL (SELECT version, created_at FROM eye_configs c WHERE c.org_id = e.org_id AND c.eye_id = e.eye_id
			ORDER BY version DESC LIMIT 1) c ON true
		WHERE e.org_id = $1 AND ($2 = '' OR e.eye_id = $2)
		ORDER BY (k.enrolled_at IS NULL OR k.revoked_at IS NOT NULL AND NOT k.enrolled_again), lower(e.name), e.eye_id`, orgID, id, now.Add(-overrunFor), now)
	if err != nil {
		return nil, fmt.Errorf("listing eyes: %w", err)
	}
	eyes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*eyeRow, error) {
		e := &apiv1.Eye{Site: &apiv1.Named{}, RoutedAddressSpace: &apiv1.Named{}}
		r := &eyeRow{eye: e}
		var raw []byte
		if err := row.Scan(&e.EyeId, &e.Name, &e.Site.Id, &e.Site.Name, &e.RoutedAddressSpace.Id, &e.RoutedAddressSpace.Name, &e.RoutedPacketsPerSecond, &r.created,
			&e.Ranges, &e.SwitchLogins, &r.enrolled, &r.revoked, &r.again, &r.unapproved, &r.suspended, &r.flood, &r.floodBytes, &r.heartbeatFlood, &r.otherName, &r.heard, &r.clock, &r.behindSince, &r.twice, &raw, &r.appliedVersion, &r.newestConfig, &r.configCreated, &r.devices, &r.overrun, &r.overrunAddresses); err != nil {
			return nil, err
		}
		e.Revision = revisionOf(e.GetName(), e.GetSite().GetId(), e.GetRoutedAddressSpace().GetId(), e.GetRoutedPacketsPerSecond())
		if raw != nil {
			r.reported = &eyev1.Heartbeat{}
			if err := proto.Unmarshal(raw, r.reported); err != nil {
				return nil, fmt.Errorf("the heartbeat of eye %s: %w", e.GetEyeId(), err)
			}
		}
		r.judge(now)
		return r, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing eyes: %w", err)
	}
	return eyes, nil
}

// unapproved is what an eye's page says if it has keys that no administrator let in.
const unapproved = "It enrolled again without permission: nobody made a token for the keys that it has now. It gets no logins of switches. " +
	"Revoke it, find out who can write to the database, and then enroll it with a new token."

// tooOld is what an eye's page says if it's offline, and was last heard from before eyes had an account
// of their own on the message bus.
const tooOld = "Its version is too old for this one of the central services, which can't hear it. Upgrade it. Until then, it keeps what it finds, as long as it has room."

// twice is what an eye's page says if two machines have its keys.
const twice = "Two machines use this eye's keys: somebody has copied its machine, or stolen the keys. What you change here reaches only one of them, " +
	"so the other may send something to a device that you've excluded. Make a token for this eye, and enroll the right machine again with it: that shuts out the other one."

// judge fills in how the eye is doing.
func (r *eyeRow) judge(now time.Time) {
	r.assess(now)
	if r.unapproved && r.eye.GetState() != apiv1.EyeState_EYE_STATE_REVOKED {
		// Whatever it says about itself, this comes first.
		r.eye.Problems = append([]string{unapproved}, r.eye.Problems...)
	}
	if r.suspended != nil && r.eye.GetState() != apiv1.EyeState_EYE_STATE_REVOKED {
		how, honest := fmt.Sprintf("more than once, with %d messages and %d MB a second", r.flood, r.floodBytes/1e6), "never sends that much"
		if r.heartbeatFlood {
			how, honest = fmt.Sprintf("with %d heartbeats a second", r.flood), "never sends that many, not even if it keeps crashing"
		}
		why := fmt.Sprintf("it flooded the message bus %s. An honest eye %s. If somebody else may be using its host, revoke it", how, honest)
		if r.otherName {
			why = "it logged in to the message bus under another name than its own. An honest eye never does that, so somebody else may have its keys: " +
				"revoke it, unless you know who did it"
		}
		r.eye.Problems = append([]string{fmt.Sprintf("It's shut out until %s, because %s. Otherwise it's let in again after that.",
			r.suspended.UTC().Format("2006-01-02 15:04 MST"), why)}, r.eye.Problems...)
	}
}

func (r *eyeRow) assess(now time.Time) {
	e := r.eye
	e.CreatedAt, e.EnrolledAt, e.RevokedAt, e.LastHeardAt = timestamp(&r.created), timestamp(r.enrolled), timestamp(r.revoked), timestamp(r.heard)
	e.NewestConfigVersion, e.AppliedConfigVersion = uint64(max(r.newestConfig, 0)), uint64(max(r.appliedVersion, 0)) //nolint:gosec // not negative
	e.SoftwareVersion, e.StartedAt = r.reported.GetVersion(), r.reported.GetStartedAt()
	if r.heard != nil && r.clock != nil {
		e.ClockAheadSeconds = math.Round(r.clock.Sub(*r.heard).Seconds()*10) / 10
	}
	switch {
	case r.again:
		// Nobody has shut it out. The keys that the database knows are from before the ones that it has.
		e.State, e.RevokedAt, e.Problems = apiv1.EyeState_EYE_STATE_OFFLINE, nil, []string{"The backup that was restored doesn't know its newest keys, so enroll it again."}
		return
	case r.enrolled == nil || r.revoked != nil:
		e.State = apiv1.EyeState_EYE_STATE_REVOKED
		return
	case r.heard == nil || r.heard.Before(*r.enrolled) && !future(*r.enrolled, now):
		// What there is, if anything, is from before it got the keys that it has now.
		e.State = apiv1.EyeState_EYE_STATE_WAITING
		return
	case future(*r.heard, now):
		e.State = apiv1.EyeState_EYE_STATE_OFFLINE
		e.Problems = []string{"It hasn't been heard from since the server's clock was wrong."}
		return
	case now.Sub(*r.heard) > eyeSilent:
		e.State = apiv1.EyeState_EYE_STATE_OFFLINE
		e.Problems = []string{"It hasn't been heard from for " + spoken(now.Sub(*r.heard)) + "."}
		if r.reported.GetBusNames() < bus.Names {
			e.Problems = append(e.Problems, tooOld)
		}
		return
	}
	e.State = apiv1.EyeState_EYE_STATE_ONLINE
	e.Unapproved = r.unapproved
	if e.Problems = r.problems(now); len(e.GetProblems()) > 0 || r.unapproved {
		e.State = apiv1.EyeState_EYE_STATE_DEGRADED
	}
	// It works all the same, so that's no reason to call it anything but online.
	if len(r.devices) > 0 && !r.reported.GetAsksForOwnMacs() {
		e.Problems = append(e.Problems, olderEye)
	}
}

// olderEye is what an eye's page says as long as it reads devices and goes by nothing but their address.
const olderEye = "This eye is older than the center: update it, so that logins are tied to their devices."

// problems says what's wrong with an eye that's running.
func (r *eyeRow) problems(now time.Time) []string {
	h := r.reported
	var out []string
	add := func(format string, args ...any) { out = append(out, cut(fmt.Sprintf(format, args...))) }
	if r.twice != nil && now.Sub(*r.twice) < twiceFor && !future(*r.twice, now) {
		add("%s", twice)
	}
	guarded := h.GetGuard().GetState() == eyev1.GuardState_GUARD_STATE_OK
	if !guarded {
		add("The host's firewall guard isn't in place, so it collects nothing: %s", or(h.GetGuard().GetProblem(), guardState(h.GetGuard().GetState())))
	}
	if why := h.GetGuard().GetUnused(); guarded && why != "" {
		add("The firewall guard on its host goes by its settings from before, because of the new ones: %s", why)
	}
	if h.GetActivity() == eyev1.Activity_ACTIVITY_CONFIG_REFUSED {
		add("It can't use its config, so it collects nothing.")
	}
	if r.behindSince != nil && now.Sub(*r.behindSince) > reconcileEvery {
		add("It doesn't have its newest config yet, for %s now.", spoken(now.Sub(*r.behindSince)))
	}
	told := map[string]bool{} // it's the same for everything on an interface, and once is enough
	for _, p := range h.GetConfigProblems() {
		if p.InfrastructureDeviceId != nil {
			continue // its collectors say the same
		}
		if why := or(p.GetMessage(), "Something in its config doesn't fit its host."); !told[why] {
			told[why] = true
			add("%s", why)
		}
	}
	if skew := time.Duration(r.eye.GetClockAheadSeconds() * float64(time.Second)); skew.Abs() > clockTolerance {
		add("Its clock is %s %s.", spoken(skew.Abs()), map[bool]string{true: "ahead", false: "behind"}[skew > 0])
	}
	if p := h.GetOutbox().GetProblem(); p != "" {
		add("It can't store or deliver what it collects: %s", p)
	}
	for _, place := range slices.Sorted(maps.Keys(r.overrun)) {
		add("Too many new devices showed up on %s, so some were left out: %d so far. Those that were known before aren't affected.",
			or(r.devices[place], place), r.overrun[place])
	}
	for _, place := range slices.Sorted(maps.Keys(r.overrunAddresses)) {
		add("There was no room for all new addresses of known devices on %s: %d were left out so far. Each turns up when it's seen again and there's room.",
			or(r.devices[place], place), r.overrunAddresses[place])
	}
	if guarded { // or else they all say that
		unread := map[string]string{} // what's wrong with devices that can't be read at all
		failing := map[string][]string{}
		var whys []string
		for _, c := range h.GetCollectors() {
			if collectorState(c.GetState()) != "error" {
				continue
			}
			if device := c.GetTarget(); c.GetOnDevice() {
				name, why := r.devices[device], or(c.GetMessage(), "it doesn't say why")
				switch {
				case name == "": // it's about to stop with that one
				case c.GetMethod() == envelopev1.Method_METHOD_SNMP_SYSTEM:
					unread[device] = why
					add("%s can't be read: %s", name, why)
				case unread[device] != why:
					add("%s of %s fails: %s", or(collectorName(c), "Something that this server doesn't know"), name, why)
				}
			} else {
				why := or(c.GetMessage(), "it doesn't say why")
				if failing[why] == nil {
					whys = append(whys, why)
				}
				failing[why] = append(failing[why], or(collectorName(c), "Something that this server doesn't know"))
			}
		}
		for _, why := range whys {
			slices.Sort(failing[why])
			switch names := slices.Compact(failing[why]); {
			case told[why]:
			case len(names) == 1:
				add("%s fails: %s", names[0], why)
			default:
				add("%s and %s fail: %s", strings.Join(names[:len(names)-1], ", "), names[len(names)-1], why)
			}
		}
	}
	return out
}

func or(s, otherwise string) string {
	if s == "" {
		return otherwise
	}
	return s
}

// status is what the eye's last heartbeat said. since is from what the server remembers.
func (r *eyeRow) status(ranges map[string]netip.Prefix, since map[[2]string]time.Time) *apiv1.EyeStatus {
	h := r.reported
	if h == nil {
		return nil
	}
	g, o := h.GetGuard(), h.GetOutbox()
	out := &apiv1.EyeStatus{
		Guard: &apiv1.EyeStatus_Guard{
			State: guardState(g.GetState()), Problem: g.GetProblem(), CheckedAt: g.GetCheckedAt(),
			VlanInterfaces: g.GetVlanInterfaces(), ManagementInterfaces: g.GetManagementInterfaces(),
		},
		Backlog: &apiv1.EyeStatus_Backlog{
			Messages: o.GetMessages(), Bytes: o.GetBytes(), MaxBytes: o.GetMaxBytes(), OldestAt: o.GetOldestAt(), Dropped: o.GetDropped(), Problem: o.GetProblem(),
		},
	}
	if c := h.GetConntrack(); c != nil {
		out.Conntrack = &apiv1.EyeStatus_Conntrack{Entries: c.GetEntries(), Max: c.GetMax()}
	}
	for _, c := range h.GetCollectors() {
		name := collectorName(c)
		if name == "" {
			continue // it's newer than this server
		}
		s := statusOf(name, c)
		if t, ok := since[[2]string{ingestName(name), cut(c.GetTarget())}]; ok {
			s.Since = timestamp(&t)
		}
		switch {
		case c.GetOnDevice():
			s.Device = &apiv1.Named{Id: c.GetTarget(), Name: or(r.devices[c.GetTarget()], c.GetTarget())}
		case c.GetOnRange():
			s.Range = &apiv1.Named{Id: c.GetTarget(), Name: c.GetTarget()}
			if cidr, ok := ranges[c.GetTarget()]; ok {
				s.Range.Name = cidr.String()
			}
		default:
			s.Interface = c.GetTarget()
		}
		out.Collectors = append(out.Collectors, s)
	}
	return out
}

// statusOf is what an eye says about a collector, without what the collector is on.
func statusOf(name string, c *eyev1.CollectorStatus) *apiv1.EyeStatus_Collector {
	return &apiv1.EyeStatus_Collector{
		Method: name, State: collectorState(c.GetState()), Message: c.GetMessage(), Since: c.GetSince(),
		LastStartedAt: c.GetLastStartedAt(), LastFinishedAt: c.GetLastFinishedAt(), Running: c.GetRunning(),
		IntervalMinutes: uint32(min(max(c.GetInterval().AsDuration().Minutes(), 0), maxMinutes)), EgressInterface: c.GetEgressInterface(),
	}
}

func (s *Server) getEye(ctx context.Context, q db.Querier, orgID, id string) (*eyeRow, error) {
	return only(id, errNoSuchEye, func() ([]*eyeRow, error) { return s.listEyes(ctx, q, orgID, id) })
}

// ListEyes implements the service.
func (s eyeService) ListEyes(ctx context.Context, _ *connect.Request[apiv1.ListEyesRequest]) (*connect.Response[apiv1.ListEyesResponse], error) {
	list, err := s.listEyes(ctx, s.pool, caller(ctx).orgID, "")
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListEyesResponse{}
	for _, r := range list {
		resp.Eyes = append(resp.Eyes, r.eye)
	}
	return connect.NewResponse(resp), nil
}

// GetEye implements the service.
func (s eyeService) GetEye(ctx context.Context, req *connect.Request[apiv1.GetEyeRequest]) (*connect.Response[apiv1.GetEyeResponse], error) {
	orgID, id := caller(ctx).orgID, req.Msg.GetEyeId()
	r, err := s.getEye(ctx, s.pool, orgID, id)
	if err != nil {
		return nil, err
	}
	ranges, since := map[string]netip.Prefix{}, map[[2]string]time.Time{}
	rows, err := s.pool.Query(ctx, `SELECT range_id, cidr FROM ranges WHERE org_id = $1`, orgID) // one may have moved to another eye
	if err != nil {
		return nil, fmt.Errorf("reading the ranges: %w", err)
	}
	var rangeID string
	var cidr netip.Prefix
	if _, err := pgx.ForEachRow(rows, []any{&rangeID, &cidr}, func() error { ranges[rangeID] = cidr; return nil }); err != nil {
		return nil, fmt.Errorf("reading the ranges: %w", err)
	}
	rows, err = s.pool.Query(ctx, `SELECT collector, target, since FROM eye_collector_status WHERE org_id = $1 AND eye_id = $2`, orgID, id)
	if err != nil {
		return nil, fmt.Errorf("reading an eye's collectors: %w", err)
	}
	var key [2]string
	var t time.Time
	if _, err := pgx.ForEachRow(rows, []any{&key[0], &key[1], &t}, func() error { since[key] = t; return nil }); err != nil {
		return nil, fmt.Errorf("reading an eye's collectors: %w", err)
	}
	r.eye.Status = r.status(ranges, since)
	if r.eye.SpeaksForOthers, err = s.speakForOthers(ctx, orgID, "", id); err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.GetEyeResponse{Eye: r.eye}), nil
}

// UpdateEye implements the service.
func (s eyeService) UpdateEye(ctx context.Context, req *connect.Request[apiv1.UpdateEyeRequest]) (*connect.Response[apiv1.UpdateEyeResponse], error) {
	who, r := caller(ctx), req.Msg
	name, err := checkSettingName(r.GetName())
	if err != nil {
		return nil, err
	}
	rate := r.GetRoutedPacketsPerSecond()
	if rate == 0 {
		rate = defaultRoutedRate
	}
	if rate > maxRoutedRate {
		return nil, refuse(connect.CodeInvalidArgument, "an eye sends at most %d packets a second", maxRoutedRate)
	}
	resp := &apiv1.UpdateEyeResponse{}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		row, err := s.getEye(ctx, tx, who.orgID, r.GetEyeId())
		if err != nil {
			return err
		}
		old := row.eye
		if err := unchanged(r.GetRevision(), old.GetRevision()); err != nil {
			return err
		}
		if _, err := getSite(ctx, tx, who.orgID, r.GetSiteId()); err != nil {
			return err
		}
		if _, err := getSpace(ctx, tx, who.orgID, r.GetRoutedAddressSpaceId()); err != nil {
			return err
		}
		// First the devices, then what it reads, and then the eye. See internal/db/lock_order.go.
		if old.GetName() != name {
			if err := reindex(ctx, tx, who.orgID, devicesKnownBy, old.GetEyeId()); err != nil {
				return err
			}
		}
		if err := single.LockEyes(ctx, tx, who.orgID, single.Whose{Eyes: []string{old.GetEyeId()}}); err != nil {
			return fmt.Errorf("locking what an eye reads: %w", err)
		}
		_, err = tx.Exec(ctx, `UPDATE eyes SET name = $3, site_id = $4, routed_address_space_id = $5, routed_packets_per_second = $6 WHERE org_id = $1 AND eye_id = $2`,
			who.orgID, old.GetEyeId(), name, r.GetSiteId(), r.GetRoutedAddressSpaceId(), rate)
		var pe *pgconn.PgError
		switch {
		case isDuplicate(err):
			return nameTaken("an eye", name)
		case errors.As(err, &pe) && pe.ConstraintName == "ranges_in_routed_address_space":
			return refuse(connect.CodeFailedPrecondition, "%s has routed ranges in %s; delete those first, or move them to another eye", old.GetName(), old.GetRoutedAddressSpace().GetName())
		case err != nil:
			return fmt.Errorf("changing an eye: %w", err)
		}
		p, err := loadPlan(ctx, tx, who.orgID)
		if err != nil {
			return err
		}
		if err := p.finishes(old.GetEyeId()); err != nil {
			return err
		}
		if err := stillRead(ctx, tx, who.orgID); err != nil {
			return err
		}
		// Neither its name nor its address space is in its config.
		if old.GetSite().GetId() != r.GetSiteId() || old.GetRoutedPacketsPerSecond() != rate {
			if err := s.tellEyes(ctx, tx, who.orgID, old.GetEyeId()); err != nil {
				return err
			}
		}
		if row, err = s.getEye(ctx, tx, who.orgID, old.GetEyeId()); err != nil {
			return err
		}
		resp.Eye = row.eye
		return s.recordChange(ctx, tx, "eye.changed", old.GetEyeId(), old.GetName(), eyeFacts(old), eyeFacts(row.eye))
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed an eye", "eye", r.GetEyeId(), "by", who.id)
	return connect.NewResponse(resp), nil
}

// RevokeEye implements the service.
func (s eyeService) RevokeEye(ctx context.Context, req *connect.Request[apiv1.RevokeEyeRequest]) (*connect.Response[apiv1.RevokeEyeResponse], error) {
	who, id := caller(ctx), req.Msg.GetEyeId()
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		eye, err := s.getEye(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		p, err := loadPlan(ctx, tx, who.orgID)
		if err != nil {
			return err
		}
		its := slices.DeleteFunc(p.ranges, func(r planRange) bool { return r.eye != id })
		if err := s.mayEndContests(ctx, tx, who.orgID, "", its...); err != nil {
			return err
		}
		if err := s.record(ctx, tx, logged{"eye.revoked", id, eye.eye.GetName(), nil}); err != nil {
			return err
		}
		if err := server.RevokeEye(ctx, tx, who.orgID, id); errors.Is(err, server.ErrNotEnrolled) {
			return refuse(connect.CodeFailedPrecondition, "this eye has been shut out already")
		} else if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE arp_coverage SET ended_silent = false
			WHERE org_id = $1 AND ended_silent AND range_id IN (SELECT range_id FROM ranges WHERE org_id = $1 AND eye_id = $2)`, who.orgID, id); err != nil {
			return fmt.Errorf("clearing silent coverage mark: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE eye_heartbeats SET elsewhere_told = false WHERE org_id = $1 AND eye_id = $2`, who.orgID, id); err != nil {
			return err
		}
		// Nobody believes what it said about its network and its computer any more.
		for _, table := range []string{"eye_gateways", "eye_cards", "eye_addresses", "eye_networks", "eye_network_reports"} {
			if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE org_id = $1 AND eye_id = $2`, who.orgID, id); err != nil {
				return fmt.Errorf("forgetting what a revoked eye said: %w", err)
			}
		}
		// A token that was meant to give it new keys would let it back in.
		if _, err := tx.Exec(ctx, `UPDATE enrollment_tokens SET revoked_at = now() WHERE org_id = $1 AND eye_id = $2 AND used_at IS NULL AND revoked_at IS NULL`,
			who.orgID, id); err != nil {
			return fmt.Errorf("revoking an eye's tokens: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "revoked an eye", "eye", id, "by", who.id)
	return connect.NewResponse(&apiv1.RevokeEyeResponse{}), nil
}

// CollectNow implements the service.
func (s eyeService) CollectNow(ctx context.Context, req *connect.Request[apiv1.CollectNowRequest]) (*connect.Response[apiv1.CollectNowResponse], error) {
	who, r := caller(ctx), req.Msg
	eye, err := s.getEye(ctx, s.pool, who.orgID, r.GetEyeId())
	if err != nil {
		return nil, err
	}
	name := eye.eye.GetName()
	command, about := &eyev1.CollectNow{}, facts{}
	if id := r.GetRangeId(); id != "" {
		found, err := s.getRange(ctx, s.pool, who.orgID, id, s.now())
		if err != nil {
			return nil, err
		}
		if found.GetEye().GetId() != r.GetEyeId() {
			return nil, refuse(connect.CodeInvalidArgument, "that range is %s's", found.GetEye().GetName())
		}
		command.RangeIds, about["range"] = []string{id}, found.GetSettings().GetCidr()
	}
	// The row comes before the command, because there's no transaction that both could be in.
	if err := s.write(ctx, func(tx pgx.Tx) error {
		return s.record(ctx, tx, logged{"eye.asked_to_collect", r.GetEyeId(), name, compare(nil, about)})
	}); err != nil {
		return nil, err
	}
	reply, err := s.command(ctx, who.orgID, r.GetEyeId(), name, "isn't collecting", commandWait, &eyev1.Command{Command: &eyev1.Command_CollectNow{CollectNow: command}})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.CollectNowResponse{Started: reply.GetStarted(), AlreadyRunning: reply.GetAlreadyRunning()}), nil
}

// commandWait is how long an eye has to answer.
const commandWait = 10 * time.Second

// askAgain is how long to wait before an eye that doesn't have something in its config yet is asked once more.
const askAgain = 500 * time.Millisecond

// send asks an eye until it has in its config what this is about, or ctx is over: what somebody has just added reaches it
// within seconds. Before that it does nothing, so it can be asked again.
func (s *Server) send(ctx context.Context, orgID, eyeID string, c *eyev1.Command) (*eyev1.CommandReply, error) {
	reply, err := bus.Send(ctx, s.cfg.NATS, orgID, eyeID, c)
	if err != nil {
		return nil, err
	}
	for reply.GetOutcome() == eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_IN_CONFIG {
		select {
		case <-ctx.Done():
			return reply, nil // it did answer
		case <-time.After(askAgain):
		}
		if next, err := bus.Send(ctx, s.cfg.NATS, orgID, eyeID, c); err == nil {
			reply = next
		} else if ctx.Err() == nil {
			return nil, err
		}
	}
	return reply, nil
}

// command has an eye do something, and returns what it answers if it does. name is the eye's, and
// wont is what to say if it can't at the moment, such as "isn't collecting".
func (s *Server) command(ctx context.Context, orgID, eyeID, name, wont string, wait time.Duration, c *eyev1.Command) (*eyev1.CommandReply, error) {
	if s.cfg.NATS == nil {
		return nil, refuse(connect.CodeUnavailable, "this server isn't connected to the eyes")
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	reply, err := s.send(ctx, orgID, eyeID, c)
	if errors.Is(err, bus.ErrNoAnswer) {
		return nil, refuse(connect.CodeUnavailable, "%s doesn't answer; it may be offline", name)
	}
	if err != nil {
		return nil, fmt.Errorf("sending a command: %w", err)
	}
	switch reply.GetOutcome() {
	case eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED:
		return reply, nil
	case eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_IN_CONFIG:
		return nil, refuse(connect.CodeFailedPrecondition, "%s doesn't have this in its config yet; try again in a moment", name)
	case eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING:
		return nil, refuse(connect.CodeFailedPrecondition, "%s %s: %s", name, wont, or(cut(reply.GetMessage()), "it doesn't say why"))
	}
	return nil, refuse(connect.CodeFailedPrecondition, "%s can't do that: %s", name, or(cut(reply.GetMessage()), "its program may be too old"))
}

// ---------------------------------------------------------------- tokens

// ListEnrollmentTokens implements the service.
func (s eyeService) ListEnrollmentTokens(ctx context.Context, _ *connect.Request[apiv1.ListEnrollmentTokensRequest]) (*connect.Response[apiv1.ListEnrollmentTokensResponse], error) {
	tokens, err := listTokens(ctx, s.pool, caller(ctx).orgID, "")
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.ListEnrollmentTokensResponse{Tokens: tokens}), nil
}

// listTokens returns the tokens that still work: one, or all of them if id is empty.
func listTokens(ctx context.Context, q db.Querier, orgID, id string) ([]*apiv1.EnrollmentToken, error) {
	rows, err := q.Query(ctx, `
		SELECT t.token_id, s.site_id, s.name, e.eye_id, e.name, t.created_at, t.expires_at
		FROM enrollment_tokens t
		LEFT JOIN eyes e ON e.org_id = t.org_id AND e.eye_id = t.eye_id
		JOIN sites s ON s.org_id = t.org_id AND s.site_id = coalesce(e.site_id, t.site_id)
		WHERE t.org_id = $1 AND ($2 = '' OR t.token_id = $2) AND t.used_at IS NULL AND t.revoked_at IS NULL AND t.expires_at > now()
		ORDER BY t.created_at DESC, t.token_id`, orgID, id)
	if err != nil {
		return nil, fmt.Errorf("listing enrollment tokens: %w", err)
	}
	tokens, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.EnrollmentToken, error) {
		t := &apiv1.EnrollmentToken{Site: &apiv1.Named{}}
		var eyeID, eye *string
		var created, expires time.Time
		err := row.Scan(&t.TokenId, &t.Site.Id, &t.Site.Name, &eyeID, &eye, &created, &expires)
		if eyeID != nil && eye != nil {
			t.Eye = &apiv1.Named{Id: *eyeID, Name: *eye}
		}
		t.CreatedAt, t.ExpiresAt = timestamp(&created), timestamp(&expires)
		return t, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing enrollment tokens: %w", err)
	}
	return tokens, nil
}

// CreateEnrollmentToken implements the service.
func (s eyeService) CreateEnrollmentToken(ctx context.Context, req *connect.Request[apiv1.CreateEnrollmentTokenRequest]) (*connect.Response[apiv1.CreateEnrollmentTokenResponse], error) {
	who, r := caller(ctx), req.Msg
	switch {
	case s.cfg.CA == nil:
		return nil, refuse(connect.CodeFailedPrecondition, "this server doesn't know the certificate that eyes should trust: its setting PANOPTES_ENROLL_CA is missing")
	case r.GetMinutes() > maxTokenMinutes:
		return nil, refuse(connect.CodeInvalidArgument, "a token is good for up to %d days", maxTokenMinutes/60/24)
	case r.GetSiteId() == "" && r.GetEyeId() == "":
		return nil, refuse(connect.CodeInvalidArgument, "a token is for a site or for an eye")
	}
	resp := &apiv1.CreateEnrollmentTokenResponse{ServerUrl: s.cfg.EnrollURL}
	err := s.write(ctx, func(tx pgx.Tx) error {
		about := facts{}
		if id := r.GetSiteId(); id != "" {
			site, err := getSite(ctx, tx, who.orgID, id)
			if err != nil {
				return err
			}
			about["site"] = site.GetName()
		} else {
			eye, err := s.getEye(ctx, tx, who.orgID, r.GetEyeId())
			if err != nil {
				return err
			}
			about["eye"] = eye.eye.GetName()
		}
		t, err := server.CreateToken(ctx, tx, s.cfg.CA, server.TokenRequest{
			OrgID: who.orgID, SiteID: r.GetSiteId(), EyeID: r.GetEyeId(), TTL: time.Duration(r.GetMinutes()) * time.Minute,
		})
		if err != nil {
			return err
		}
		if err := madeBy(ctx, tx, "enrollment_tokens", t.ID); err != nil {
			return err
		}
		about["until"] = t.Expires.UTC().Format(time.RFC3339)
		if err := s.record(ctx, tx, logged{"enrollment_token.created", t.ID, "", compare(nil, about)}); err != nil {
			return err
		}
		resp.Secret = t.Token.Text()
		resp.Token, err = only(t.ID, errNoToken, func() ([]*apiv1.EnrollmentToken, error) { return listTokens(ctx, tx, who.orgID, t.ID) })
		return err
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "created an enrollment token", "token", resp.GetToken().GetTokenId(), "by", who.id)
	return connect.NewResponse(resp), nil
}

var errNoToken = refuse(connect.CodeNotFound, "there's no such token, or it doesn't work any more")

// RevokeEnrollmentToken implements the service.
func (s eyeService) RevokeEnrollmentToken(ctx context.Context, req *connect.Request[apiv1.RevokeEnrollmentTokenRequest]) (*connect.Response[apiv1.RevokeEnrollmentTokenResponse], error) {
	who, id := caller(ctx), req.Msg.GetTokenId()
	err := s.write(ctx, func(tx pgx.Tx) error {
		if _, err := only(id, errNoToken, func() ([]*apiv1.EnrollmentToken, error) { return listTokens(ctx, tx, who.orgID, id) }); err != nil {
			return err
		}
		if err := s.record(ctx, tx, logged{"enrollment_token.revoked", id, "", nil}); err != nil {
			return err
		}
		return server.RevokeToken(ctx, tx, who.orgID, id)
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "revoked an enrollment token", "token", id, "by", who.id)
	return connect.NewResponse(&apiv1.RevokeEnrollmentTokenResponse{}), nil
}
