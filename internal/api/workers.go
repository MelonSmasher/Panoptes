package api

import (
	"context"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth"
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
		SELECT w.worker_id, w.name, w.created_at, w.checked_at, w.program_version, w.jobs, w.guard_problem, k.enrolled_at, k.revoked_at,
			(SELECT max(t.expires_at) FROM worker_tokens t
				WHERE t.org_id = w.org_id AND t.worker_id = w.worker_id AND t.used_at IS NULL AND t.revoked_at IS NULL AND t.expires_at > now()),
			ARRAY(SELECT ARRAY[a.address_space_id, a.name] FROM worker_address_spaces x JOIN address_spaces a USING (org_id, address_space_id)
				WHERE x.org_id = w.org_id AND x.worker_id = w.worker_id ORDER BY lower(a.name), a.address_space_id),
			u.until, coalesce(u.other_name, false), coalesce(w.bus_names < $4, false)
		FROM workers w
		LEFT JOIN LATERAL (SELECT nkey, enrolled_at, revoked_at FROM worker_keys k WHERE k.org_id = w.org_id AND k.worker_id = w.worker_id
			ORDER BY revoked_at DESC NULLS FIRST LIMIT 1) k ON true
		LEFT JOIN LATERAL (SELECT until, other_name FROM bus_suspensions u WHERE u.org_id = w.org_id AND u.nkey = k.nkey AND u.until > $3 AND k.revoked_at IS NULL
			ORDER BY until DESC LIMIT 1) u ON true
		WHERE w.org_id = $1 AND ($2 = '' OR w.worker_id = $2)
		ORDER BY k.revoked_at IS NOT NULL, lower(w.name), w.worker_id`, orgID, id, now, natsauth.Names)
	if err != nil {
		return nil, fmt.Errorf("listing workers: %w", err)
	}
	workers, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Worker, error) {
		w := &apiv1.Worker{}
		var created time.Time
		var heard, enrolled, revoked, token, suspended *time.Time
		var spaces [][]string
		if err := row.Scan(&w.WorkerId, &w.Name, &created, &heard, &w.SoftwareVersion, &w.Scanning, &w.GuardProblem, &enrolled, &revoked, &token, &spaces, &suspended, &w.SuspendedForOtherName, &w.TooOld); err != nil {
			return nil, err
		}
		for _, a := range spaces {
			w.AddressSpaces = append(w.AddressSpaces, &apiv1.Named{Id: a[0], Name: a[1]})
		}
		w.CreatedAt, w.LastHeardAt, w.EnrolledAt, w.RevokedAt, w.TokenExpiresAt = timestamp(&created), timestamp(heard), timestamp(enrolled), timestamp(revoked), timestamp(token)
		w.SuspendedUntil = timestamp(suspended)
		w.State = workerState(now, heard, enrolled, revoked)
		if w.GetState() != apiv1.WorkerState_WORKER_STATE_ONLINE {
			w.Scanning, w.GuardProblem = 0, ""
		}
		return w, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing workers: %w", err)
	}
	return workers, nil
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
	s.log.InfoContext(ctx, "changed a worker", "worker", r.GetWorkerId(), "address_spaces", r.GetAddressSpaceIds(), "by", who.id)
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
