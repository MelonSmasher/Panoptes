package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	scanning "github.com/melonsmasher/panoptes/internal/results"
)

// workerSilent is how long a worker can go unheard before it counts as offline. It says something
// every 20 seconds, and after 75 it stops connecting to anything.
const workerSilent = 75 * time.Second

type workerService struct{ *Server }

var (
	errNoSuchWorker  = refuse(connect.CodeNotFound, "there's no such worker")
	errTooManySpaces = refuse(connect.CodeInvalidArgument, "%s", server.ErrTooManyAddressSpaces)
)

// listWorkers returns one worker, or all of them if id is empty.
func (s *Server) listWorkers(ctx context.Context, q db.Querier, orgID, id string) ([]*apiv1.Worker, error) {
	now := s.now()
	rows, err := q.Query(ctx, `
		SELECT w.worker_id, w.name, w.created_at, w.checked_at, w.program_version, w.jobs, w.guard_problem,
			-- After a restore, nobody knows the newest key of one that has enrolled again since the backup.
			CASE WHEN NOT k.enrolled_again THEN k.enrolled_at END, CASE WHEN NOT k.enrolled_again THEN k.revoked_at END,
			(SELECT max(t.expires_at) FROM worker_tokens t
				WHERE t.org_id = w.org_id AND t.worker_id = w.worker_id AND t.used_at IS NULL AND t.revoked_at IS NULL AND t.expires_at > now()),
			ARRAY(SELECT ARRAY[a.address_space_id, a.name] FROM worker_address_spaces x JOIN address_spaces a USING (org_id, address_space_id)
				WHERE x.org_id = w.org_id AND x.worker_id = w.worker_id ORDER BY lower(a.name), a.address_space_id),
			ARRAY(SELECT ARRAY[l.site_id, l.name] FROM worker_sites x JOIN sites l USING (org_id, site_id)
				WHERE x.org_id = w.org_id AND x.worker_id = w.worker_id ORDER BY lower(l.name), l.site_id), w.knows_sites, w.waits_for_guard, w.site_choice = 'itself', w.site_choice = 'people',
			u.until, coalesce(u.other_name, false), coalesce(w.bus_names < $4, false), coalesce((w.guard_reach ->> 'allows')::boolean, false)
		FROM workers w
		LEFT JOIN LATERAL (SELECT nkey, enrolled_at, revoked_at, enrolled_again FROM worker_keys k WHERE k.org_id = w.org_id AND k.worker_id = w.worker_id
			ORDER BY revoked_at DESC NULLS FIRST LIMIT 1) k ON true
		LEFT JOIN LATERAL (SELECT until, other_name FROM bus_suspensions u WHERE u.org_id = w.org_id AND u.nkey = k.nkey AND u.until > $3 AND k.revoked_at IS NULL
			ORDER BY until DESC LIMIT 1) u ON true
		WHERE w.org_id = $1 AND ($2 = '' OR w.worker_id = $2)
		ORDER BY k.revoked_at IS NOT NULL AND NOT k.enrolled_again, lower(w.name), w.worker_id`, orgID, id, now, natsauth.Names)
	if err != nil {
		return nil, fmt.Errorf("listing workers: %w", err)
	}
	workers, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Worker, error) {
		w := &apiv1.Worker{}
		var created time.Time
		var heard, enrolled, revoked, token, suspended *time.Time
		var spaces, sites [][]string
		var knows, chosen bool
		if err := row.Scan(&w.WorkerId, &w.Name, &created, &heard, &w.SoftwareVersion, &w.Scanning, &w.GuardProblem, &enrolled, &revoked, &token, &spaces, &sites, &knows, &w.WaitsForGuard, &w.SiteByItself, &chosen, &suspended, &w.SuspendedForOtherName, &w.TooOld, &w.GuardCanAllow); err != nil {
			return nil, err
		}
		for _, a := range spaces {
			w.AddressSpaces = append(w.AddressSpaces, &apiv1.Named{Id: a[0], Name: a[1]})
		}
		for _, l := range sites {
			w.Sites = append(w.Sites, &apiv1.Named{Id: l[0], Name: l[1]})
		}
		w.SiteByItself = w.SiteByItself && len(sites) > 0
		w.IgnoresSites = len(sites) > 0 && !knows && heard != nil
		// Panoptes moves a worker whose sites nobody has chosen. That isn't somebody's change.
		var chose []string
		if chosen {
			chose = slices.Sorted(slices.Values(namedIDs(w.GetSites())))
		}
		w.Revision = revisionOf(w.GetName(), slices.Sorted(slices.Values(namedIDs(w.GetAddressSpaces()))), chosen, chose)
		w.CreatedAt, w.LastHeardAt, w.EnrolledAt, w.RevokedAt, w.TokenExpiresAt = timestamp(&created), timestamp(heard), timestamp(enrolled), timestamp(revoked), timestamp(token)
		w.SuspendedUntil, w.GuardAddresses = timestamp(suspended), guardAddresses(s.cfg.EnrollURL, s.cfg.EyeNATSURLs)
		w.State = workerState(now, heard, enrolled, revoked)
		if w.GetState() != apiv1.WorkerState_WORKER_STATE_ONLINE {
			w.Scanning, w.GuardProblem, w.WaitsForGuard = 0, "", ""
		}
		return w, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing workers: %w", err)
	}
	return workers, s.noteGuards(ctx, q, orgID, workers)
}

func workerState(now time.Time, heard, enrolled, revoked *time.Time) apiv1.WorkerState {
	switch {
	case enrolled == nil:
		return apiv1.WorkerState_WORKER_STATE_NOT_ENROLLED
	case revoked != nil:
		return apiv1.WorkerState_WORKER_STATE_REVOKED
	case heard == nil || heard.Before(*enrolled) && !future(*enrolled, now):
		// If there's anything, it's from before it got the key that it has now.
		return apiv1.WorkerState_WORKER_STATE_WAITING
	case now.Sub(*heard) > workerSilent || future(*heard, now):
		return apiv1.WorkerState_WORKER_STATE_OFFLINE
	}
	return apiv1.WorkerState_WORKER_STATE_ONLINE
}

func (s *Server) getWorker(ctx context.Context, q db.Querier, orgID, id string) (*apiv1.Worker, error) {
	return only(id, errNoSuchWorker, func() ([]*apiv1.Worker, error) { return s.listWorkers(ctx, q, orgID, id) })
}

// ListWorkers implements the service.
func (s workerService) ListWorkers(ctx context.Context, _ *connect.Request[apiv1.ListWorkersRequest]) (*connect.Response[apiv1.ListWorkersResponse], error) {
	workers, err := s.listWorkers(ctx, s.pool, caller(ctx).orgID, "")
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.ListWorkersResponse{Workers: workers}), nil
}

// canEnroll returns an error if a token like this can't be made.
func (s workerService) canEnroll(minutes uint32) error {
	switch {
	case s.cfg.CA == nil:
		return refuse(connect.CodeFailedPrecondition, "this server doesn't know the certificate that workers should trust: its setting PANOPTES_ENROLL_CA is missing")
	case minutes > maxTokenMinutes:
		return refuse(connect.CodeInvalidArgument, "a token is good for up to %d days", maxTokenMinutes/60/24)
	}
	return nil
}

func (s workerService) token(ctx context.Context, tx pgx.Tx, orgID, workerID string, minutes uint32) (*apiv1.WorkerToken, error) {
	t, err := server.CreateWorkerToken(ctx, tx, s.cfg.CA, orgID, workerID, time.Duration(minutes)*time.Minute)
	if err != nil {
		return nil, err
	}
	if err := madeBy(ctx, tx, "worker_tokens", t.ID); err != nil {
		return nil, err
	}
	return &apiv1.WorkerToken{Secret: t.Token.Text(), ServerUrl: s.cfg.EnrollURL, ExpiresAt: timestamp(&t.Expires)}, nil
}

// CreateWorker implements the service.
func (s workerService) CreateWorker(ctx context.Context, req *connect.Request[apiv1.CreateWorkerRequest]) (*connect.Response[apiv1.CreateWorkerResponse], error) {
	who, r := caller(ctx), req.Msg
	if err := s.canEnroll(r.GetMinutes()); err != nil {
		return nil, err
	}
	name, err := checkSettingName(r.GetName())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.CreateWorkerResponse{}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		id, err := server.CreateWorker(ctx, tx, who.orgID, name, r.GetAddressSpaceIds())
		switch {
		case errors.Is(err, server.ErrWorkerExists):
			return nameTaken("a worker", name)
		case errors.Is(err, server.ErrNoAddressSpace):
			return errNoSpace
		case errors.Is(err, server.ErrTooManyAddressSpaces):
			return errTooManySpaces
		case err != nil:
			return err
		}
		if resp.Token, err = s.token(ctx, tx, who.orgID, id, r.GetMinutes()); err != nil {
			return err
		}
		if err := workerSites(ctx, tx, who.orgID, id, r.GetSiteIds()); err != nil {
			return err
		}
		if resp.Worker, err = s.getWorker(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"worker.created", id, name, compare(nil, workerFacts(resp.GetWorker()))})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "added a worker", "worker", resp.GetWorker().GetWorkerId(), "by", who.id)
	return connect.NewResponse(resp), nil
}

// CreateWorkerToken implements the service.
func (s workerService) CreateWorkerToken(ctx context.Context, req *connect.Request[apiv1.CreateWorkerTokenRequest]) (*connect.Response[apiv1.CreateWorkerTokenResponse], error) {
	who, r := caller(ctx), req.Msg
	if err := s.canEnroll(r.GetMinutes()); err != nil {
		return nil, err
	}
	resp := &apiv1.CreateWorkerTokenResponse{}
	err := s.write(ctx, func(tx pgx.Tx) (err error) {
		resp.Token, err = s.token(ctx, tx, who.orgID, r.GetWorkerId(), r.GetMinutes())
		if errors.Is(err, server.ErrNoWorker) {
			return errNoSuchWorker
		}
		if err != nil {
			return err
		}
		if resp.Worker, err = s.getWorker(ctx, tx, who.orgID, r.GetWorkerId()); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"worker.token_created", r.GetWorkerId(), resp.GetWorker().GetName(), compare(nil, facts{"until": resp.GetToken().GetExpiresAt().AsTime().Format(time.RFC3339)})})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "created a token for a worker", "worker", r.GetWorkerId(), "by", who.id)
	return connect.NewResponse(resp), nil
}

// UpdateWorker implements the service.
func (s workerService) UpdateWorker(ctx context.Context, req *connect.Request[apiv1.UpdateWorkerRequest]) (*connect.Response[apiv1.UpdateWorkerResponse], error) {
	who, r := caller(ctx), req.Msg
	name, err := checkSettingName(r.GetName())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.UpdateWorkerResponse{}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := s.getWorker(ctx, tx, who.orgID, r.GetWorkerId())
		if err != nil {
			return err
		}
		if err := unchanged(r.GetRevision(), old.GetRevision()); err != nil {
			return err
		}
		err = server.SetWorkerAddressSpaces(ctx, tx, who.orgID, r.GetWorkerId(), r.GetAddressSpaceIds())
		switch {
		case errors.Is(err, server.ErrNoWorker):
			return errNoSuchWorker
		case errors.Is(err, server.ErrNoAddressSpace):
			return errNoSpace
		case errors.Is(err, server.ErrTooManyAddressSpaces):
			return errTooManySpaces
		case err != nil:
			return err
		}
		if r.GetSites() != nil {
			err = workerSites(ctx, tx, who.orgID, r.GetWorkerId(), r.GetSites().GetSiteIds())
		} else {
			err = tooManyLanes(server.CheckWorkerLanes(ctx, tx, who.orgID, r.GetWorkerId()))
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE workers SET name = $3 WHERE org_id = $1 AND worker_id = $2`, who.orgID, r.GetWorkerId(), name)
		if isDuplicate(err) {
			return nameTaken("a worker", name)
		}
		if err != nil {
			return fmt.Errorf("renaming a worker: %w", err)
		}
		if resp.Worker, err = s.getWorker(ctx, tx, who.orgID, r.GetWorkerId()); err != nil {
			return err
		}
		return s.recordChange(ctx, tx, "worker.changed", r.GetWorkerId(), old.GetName(), workerFacts(old), workerFacts(resp.GetWorker()))
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed a worker", "worker", r.GetWorkerId(), "address_spaces", r.GetAddressSpaceIds(), "sites", len(resp.GetWorker().GetSites()), "by", who.id)
	return connect.NewResponse(resp), nil
}

// RevokeWorker implements the service.
func (s workerService) RevokeWorker(ctx context.Context, req *connect.Request[apiv1.RevokeWorkerRequest]) (*connect.Response[apiv1.RevokeWorkerResponse], error) {
	who, id := caller(ctx), req.Msg.GetWorkerId()
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		w, err := s.getWorker(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if err := s.record(ctx, tx, logged{"worker.revoked", id, w.GetName(), nil}); err != nil {
			return err
		}
		err = server.RevokeWorker(ctx, tx, who.orgID, id)
		switch {
		case !errors.Is(err, server.ErrWorkerNotEnrolled):
			return err
		case w.GetTokenExpiresAt() != nil:
			return nil // the token was all that there was to revoke
		case w.GetState() == apiv1.WorkerState_WORKER_STATE_REVOKED:
			return refuse(connect.CodeFailedPrecondition, "this worker has been shut out already")
		}
		return refuse(connect.CodeFailedPrecondition, "this worker has never enrolled, and has no token that it could do so with")
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "revoked a worker", "worker", id, "by", who.id)
	return connect.NewResponse(&apiv1.RevokeWorkerResponse{}), nil
}

// workerSites says at which sites a worker scans, instead of those from before.
func workerSites(ctx context.Context, tx pgx.Tx, orgID, workerID string, ids []string) error {
	err := server.SetWorkerSites(ctx, tx, orgID, workerID, ids)
	switch {
	case errors.Is(err, server.ErrNoSite):
		return errNoSite
	case errors.Is(err, server.ErrTooManySites):
		return refuse(connect.CodeInvalidArgument, "%s", server.ErrTooManySites)
	}
	return tooManyLanes(err)
}

func tooManyLanes(err error) error {
	if errors.Is(err, server.ErrTooManyLanes) {
		return refuse(connect.CodeInvalidArgument, "%s", server.ErrTooManyLanes)
	}
	return err
}

// ListScansBySite implements the service.
func (s workerService) ListScansBySite(ctx context.Context, _ *connect.Request[apiv1.ListScansBySiteRequest]) (*connect.Response[apiv1.ListScansBySiteResponse], error) {
	org := caller(ctx).orgID
	list, err := scanning.ScansBySite(ctx, s.pool, identity.OrgID(org), s.now())
	if err != nil {
		return nil, err
	}
	names, err := namesOf(ctx, s.pool, `SELECT worker_id, name FROM workers WHERE org_id = $1`, org)
	if err != nil {
		return nil, err
	}
	spaces, err := namesOf(ctx, s.pool, `SELECT address_space_id, name FROM address_spaces WHERE org_id = $1`, org)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListScansBySiteResponse{}
	for _, l := range list {
		one := &apiv1.SiteScans{
			Devices: uint32(l.Devices), Scanned: uint32(l.Scanned), Waiting: uint32(l.Waiting), Underway: uint32(l.Underway), //nolint:gosec // devices
			OwnWorkers: l.Own, StandIn: l.StandIn,
		}
		if l.SiteID != "" {
			one.Site = &apiv1.Named{Id: l.SiteID, Name: l.SiteName}
		}
		if !l.WaitingSince.IsZero() {
			one.WaitingSince = timestamp(&l.WaitingSince)
		}
		if !l.OwnSilentSince.IsZero() {
			one.OwnSilentSince = timestamp(&l.OwnSilentSince)
		}
		for _, id := range l.NobodyIn {
			one.NobodyIn = append(one.NobodyIn, &apiv1.Named{Id: id, Name: spaces[id]})
		}
		for _, b := range l.ByWorker {
			one.ByWorker = append(one.ByWorker, &apiv1.SiteScans_ByWorker{Worker: &apiv1.Named{Id: b.WorkerID, Name: names[b.WorkerID]}, Devices: uint32(b.Devices)}) //nolint:gosec // devices
		}
		for _, id := range l.InCharge {
			one.InCharge = append(one.InCharge, &apiv1.Named{Id: id, Name: names[id]})
		}
		slices.SortFunc(one.InCharge, func(a, b *apiv1.Named) int {
			return strings.Compare(strings.ToLower(a.GetName()), strings.ToLower(b.GetName()))
		})
		resp.Sites = append(resp.Sites, one)
	}
	return connect.NewResponse(resp), nil
}
