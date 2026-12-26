package server

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

// WorkerTTL is how long a worker's JWT is good for. It's a lot shorter than an eye's, because
// this is how long a worker can still get the jobs of an address space that was taken away
// from it. An eye has data to deliver after an outage, and a worker doesn't.
const WorkerTTL = time.Hour

var (
	// ErrNoWorker means there's no such worker.
	ErrNoWorker = errors.New("no such worker")
	// ErrWorkerExists means that another worker has the name.
	ErrWorkerExists = errors.New("there's already a worker with that name")
	// ErrBadWorkerName means that a name is empty, too long, or has characters that don't print.
	ErrBadWorkerName = fmt.Errorf("a worker needs a name, with at most %d letters and no control characters", maxName)
	// ErrNoAddressSpace means there's no such address space.
	ErrNoAddressSpace = errors.New("no such address space")
	// ErrTooManyAddressSpaces means that a worker would have more than permissions.MaxSpaces.
	ErrTooManyAddressSpaces = fmt.Errorf("a worker can have %d address spaces at most; add another worker for the others", permissions.MaxSpaces)
	// ErrTooManySites means that a worker would have more than permissions.MaxSites.
	ErrTooManySites = fmt.Errorf("a worker can be for %d sites at most; without any, it's for all that have no worker of their own", permissions.MaxSites)
	// ErrTooManyLanes means that a worker's sites times its address spaces would be more than permissions.MaxLanes.
	ErrTooManyLanes = fmt.Errorf("too much for one worker: its sites times its address spaces can be %d at most; add a second worker for some of them", permissions.MaxLanes)
	// ErrWorkerNotEnrolled means that a worker has no key at the moment.
	ErrWorkerNotEnrolled = errors.New("the worker isn't enrolled")
)

// CreateWorker adds a worker for these address spaces. It can't do anything until it has
// enrolled.
func CreateWorker(ctx context.Context, tx pgx.Tx, orgID, name string, addressSpaceIDs []string) (workerID string, err error) {
	name = strings.TrimSpace(name)
	if name == "" || !validName(name) {
		return "", ErrBadWorkerName
	}
	workerID = db.NewID()
	_, err = tx.Exec(ctx, `INSERT INTO workers (org_id, worker_id, name, site_choice) VALUES ($1, $2, $3, 'open')`, orgID, workerID, name)
	if isDuplicate(err) {
		return "", ErrWorkerExists
	}
	if err != nil {
		return "", fmt.Errorf("enroll: creating a worker: %w", err)
	}
	return workerID, SetWorkerAddressSpaces(ctx, tx, orgID, workerID, addressSpaceIDs)
}

// SetWorkerAddressSpaces says which address spaces a worker is for, instead of the ones that it
// was for before. The worker finds out the next time that it asks what to leave alone, within
// seconds, and renews its JWT then. Results about an address space that it isn't for any more are
// refused from when this commits.
func SetWorkerAddressSpaces(ctx context.Context, tx pgx.Tx, orgID, workerID string, addressSpaceIDs []string) error {
	// The worker's row first, so that two changes take turns.
	var found bool
	err := tx.QueryRow(ctx, `SELECT true FROM workers WHERE org_id = $1 AND worker_id = $2 FOR NO KEY UPDATE`, orgID, workerID).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNoWorker
	}
	if err != nil {
		return fmt.Errorf("enroll: reading worker %s: %w", workerID, err)
	}
	ids := append([]string{}, slices.Compact(slices.Sorted(slices.Values(addressSpaceIDs)))...) // never NULL
	if len(ids) > permissions.MaxSpaces {
		return ErrTooManyAddressSpaces
	}
	if _, err := tx.Exec(ctx, `DELETE FROM worker_address_spaces WHERE org_id = $1 AND worker_id = $2 AND address_space_id <> ALL($3::text[])`,
		orgID, workerID, ids); err != nil {
		return fmt.Errorf("enroll: assigning worker %s: %w", workerID, err)
	}
	var known int
	if err := tx.QueryRow(ctx, `
		WITH wanted AS (SELECT address_space_id FROM address_spaces WHERE org_id = $1 AND address_space_id = ANY($3::text[]) FOR KEY SHARE),
		added AS (INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id)
			SELECT $1, $2, address_space_id FROM wanted ON CONFLICT DO NOTHING) -- it waits for its share there, see share
		SELECT count(*) FROM wanted`, orgID, workerID, ids).Scan(&known); err != nil {
		return fmt.Errorf("enroll: assigning worker %s: %w", workerID, err)
	}
	if known != len(ids) {
		return ErrNoAddressSpace
	}
	return nil
}

// SetWorkerSites says at which sites a worker scans, instead of those from before. Without any, it's for everything in its address spaces that
// isn't a site's own. The worker finds out like with its address spaces. Call it after SetWorkerAddressSpaces, which locks its row.
func SetWorkerSites(ctx context.Context, tx pgx.Tx, orgID, workerID string, siteIDs []string) error {
	ids := append([]string{}, slices.Compact(slices.Sorted(slices.Values(siteIDs)))...) // never NULL
	if len(ids) > permissions.MaxSites {
		return ErrTooManySites
	}
	gone, err := tx.Exec(ctx, `DELETE FROM worker_sites WHERE org_id = $1 AND worker_id = $2 AND site_id <> ALL ($3::text[])`, orgID, workerID, ids)
	if err != nil {
		return fmt.Errorf("enroll: taking sites from worker %s: %w", workerID, err)
	}
	var known, added int
	if err := tx.QueryRow(ctx, `
		WITH wanted AS (SELECT site_id FROM sites WHERE org_id = $1 AND site_id = ANY ($3::text[]) FOR KEY SHARE),
		added AS (INSERT INTO worker_sites (org_id, worker_id, site_id) SELECT $1, $2, site_id FROM wanted ON CONFLICT DO NOTHING RETURNING site_id)
		SELECT (SELECT count(*) FROM wanted), (SELECT count(*) FROM added)`, orgID, workerID, ids).Scan(&known, &added); err != nil {
		return fmt.Errorf("enroll: giving sites to worker %s: %w", workerID, err)
	}
	if known != len(ids) {
		return ErrNoSite
	}
	// Whoever saves something else about it, such as its name, hasn't decided this.
	if gone.RowsAffected() > 0 || added > 0 {
		if err := decided(ctx, tx, orgID, workerID, "people"); err != nil {
			return err
		}
	}
	return CheckWorkerLanes(ctx, tx, orgID, workerID)
}

// decided notes down who has said at which sites a worker scans. See workers.site_choice in the database.
func decided(ctx context.Context, tx pgx.Tx, orgID, workerID, by string) error {
	if _, err := tx.Exec(ctx, `UPDATE workers SET site_choice = $3 WHERE org_id = $1 AND worker_id = $2`, orgID, workerID, by); err != nil {
		return fmt.Errorf("enroll: noting who decides about the sites of worker %s: %w", workerID, err)
	}
	return nil
}

// GiveWorkerSite is SetWorkerSites for a new worker that only gets into networks at one site, when nobody has said anything about that.
func GiveWorkerSite(ctx context.Context, tx pgx.Tx, orgID, workerID, siteID string) error {
	if err := SetWorkerSites(ctx, tx, orgID, workerID, []string{siteID}); err != nil {
		return err
	}
	return decided(ctx, tx, orgID, workerID, "itself")
}

// LeaveWorkerSites has a worker's sites stay as they are until somebody changes them.
func LeaveWorkerSites(ctx context.Context, tx pgx.Tx, orgID, workerID string) error {
	return decided(ctx, tx, orgID, workerID, "people")
}

// CheckWorkerLanes returns ErrTooManyLanes if a worker has more sites and address spaces than it can listen for. Call it once both are what they're
// going to be.
func CheckWorkerLanes(ctx context.Context, tx pgx.Tx, orgID, workerID string) error {
	var n int
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM worker_sites WHERE org_id = $1 AND worker_id = $2) * (SELECT count(*) FROM worker_address_spaces WHERE org_id = $1 AND worker_id = $2)`,
		orgID, workerID).Scan(&n); err != nil {
		return fmt.Errorf("enroll: counting the sites of worker %s: %w", workerID, err)
	}
	if n > permissions.MaxLanes {
		return ErrTooManyLanes
	}
	return nil
}

// CreateWorkerToken makes a one-time token for a worker. If the worker has keys already, they
// stop working once it has enrolled with the token. A ttl of zero means DefaultTokenTTL.
func CreateWorkerToken(ctx context.Context, tx pgx.Tx, ca *x509.Certificate, orgID, workerID string, ttl time.Duration) (NewToken, error) {
	if ttl <= 0 {
		ttl = DefaultTokenTTL
	}
	t := NewToken{ID: db.NewID(), Token: enroll.NewToken(ca)}
	err := tx.QueryRow(ctx, `
		INSERT INTO worker_tokens (org_id, token_id, worker_id, secret_hash, expires_at)
		SELECT org_id, $3, worker_id, $4, now() + $5::bigint * interval '1 millisecond' FROM workers WHERE org_id = $1 AND worker_id = $2
		RETURNING expires_at`, orgID, workerID, t.ID, enroll.SecretHash(t.Token.Secret[:]), ttl.Milliseconds()).Scan(&t.Expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return NewToken{}, ErrNoWorker
	}
	if err != nil {
		return NewToken{}, fmt.Errorf("enroll: creating a token: %w", err)
	}
	return t, nil
}

// RevokeWorker shuts a worker out, together with every token that it could come back with.
// From when this commits, it gets no new JWT and its results are refused, and the role
// nats-auth has it disconnected within seconds. To let it back in, make a token for it.
func RevokeWorker(ctx context.Context, tx pgx.Tx, orgID, workerID string) error {
	if _, err := tx.Exec(ctx, `
		UPDATE worker_tokens SET revoked_at = now()
		WHERE org_id = $1 AND worker_id = $2 AND revoked_at IS NULL AND used_at IS NULL`, orgID, workerID); err != nil {
		return fmt.Errorf("enroll: revoking worker %s: %w", workerID, err)
	}
	done, err := tx.Exec(ctx, `
		UPDATE worker_keys SET revoked_at = now()
		WHERE org_id = $1 AND worker_id = $2 AND revoked_at IS NULL`, orgID, workerID)
	if err != nil {
		return fmt.Errorf("enroll: revoking worker %s: %w", workerID, err)
	}
	if done.RowsAffected() == 0 {
		return ErrWorkerNotEnrolled
	}
	return nil
}

// workerIdentity is a worker with an active key.
type workerIdentity struct {
	orgID, workerID, nkey string
	spaces, sites         []string
}

// workerAccess issues a JWT for a worker.
func (s *Server) workerAccess(id workerIdentity) (*enrollv1.Access, error) {
	if n := len(id.spaces); n > permissions.MaxSpaces {
		// It got them when there was no limit yet. This is for the log here, and for its own.
		return nil, refusal(connect.CodeFailedPrecondition, "worker %s is for %d address spaces, and can only have %d; take some away from it under Settings, Workers, and add another worker for those",
			id.workerID, n, permissions.MaxSpaces)
	}
	if n := len(id.spaces) * len(id.sites); len(id.sites) > permissions.MaxSites || n > permissions.MaxLanes {
		return nil, refusal(connect.CodeFailedPrecondition, "worker %s is for %d sites in %d address spaces, which is too much for one; add a second worker for some of them under Settings, Workers",
			id.workerID, len(id.sites), len(id.spaces))
	}
	grant, err := permissions.Worker(id.orgID, id.workerID, id.nkey, id.spaces, id.sites...)
	if err != nil {
		return nil, err
	}
	token, err := s.cfg.WorkerIssuer.Issue(id.workerID, id.nkey, grant)
	if err != nil {
		return nil, err
	}
	return &enrollv1.Access{Jwt: token, NatsUrls: s.cfg.NATSURLs}, nil
}

var errNoWorkers = refusal(connect.CodeFailedPrecondition, "this installation isn't set up for workers: the endpoint has no key to sign for them")

// EnrollWorker implements the service.
func (s *Server) EnrollWorker(ctx context.Context, req *connect.Request[enrollv1.EnrollWorkerRequest]) (*connect.Response[enrollv1.EnrollWorkerResponse], error) {
	r := req.Msg
	if s.cfg.WorkerIssuer == nil {
		return nil, errNoWorkers
	}
	if err := enroll.CheckProof(r.GetNkey(), enroll.WorkerProof(r.GetTokenSecret(), r.GetNkey()), r.GetSignature()); err != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, err)
	}
	var id workerIdentity
	var access *enrollv1.Access
	err := pgx.BeginFunc(ctx, s.cfg.Pool, func(tx pgx.Tx) (err error) {
		if id, err = enrollWorker(ctx, tx, r); err != nil {
			return err
		}
		// Before the commit, so that a token isn't used up for nothing.
		access, err = s.workerAccess(id)
		return err
	})
	if err != nil {
		return nil, s.fail(ctx, "enrolling a worker", err)
	}
	s.cfg.Log.InfoContext(ctx, "a worker enrolled", "worker", id.workerID, "nkey", id.nkey, "from", req.Peer().Addr)
	return connect.NewResponse(&enrollv1.EnrollWorkerResponse{OrgId: id.orgID, WorkerId: id.workerID, AddressSpaceIds: id.spaces, SiteIds: id.sites, Access: access}), nil
}

func enrollWorker(ctx context.Context, tx pgx.Tx, r *enrollv1.EnrollWorkerRequest) (workerIdentity, error) {
	var outcome string
	err := tx.QueryRow(ctx, `SELECT enroll_worker($1, $2)`, enroll.SecretHash(r.GetTokenSecret()), r.GetNkey()).Scan(&outcome)
	if isDuplicate(err) {
		return workerIdentity{}, refusal(connect.CodeAlreadyExists, "this key has been enrolled before; every enrollment needs a new one")
	}
	if err != nil {
		return workerIdentity{}, err
	}
	if err := refusedToken(outcome); err != nil {
		return workerIdentity{}, err
	}
	return activeWorker(ctx, tx, r.GetNkey())
}

// activeWorker finds the worker with this nkey, its address spaces and its sites. If the key was revoked,
// there's none.
func activeWorker(ctx context.Context, q db.Querier, nkey string) (workerIdentity, error) {
	id := workerIdentity{nkey: nkey}
	err := q.QueryRow(ctx, `SELECT org_id, worker_id, address_space_ids, sites_of_worker($1) FROM enrolled_worker($1)`, nkey).Scan(&id.orgID, &id.workerID, &id.spaces, &id.sites)
	return id, err
}

// RenewWorker implements the service.
func (s *Server) RenewWorker(ctx context.Context, req *connect.Request[enrollv1.RenewWorkerRequest]) (*connect.Response[enrollv1.RenewWorkerResponse], error) {
	r := req.Msg
	if s.cfg.WorkerIssuer == nil {
		return nil, errNoWorkers
	}
	if !s.checkNonce(r.GetNkey(), r.GetNonce(), time.Now()) {
		return nil, refusal(connect.CodeUnauthenticated, "the nonce isn't one of ours, or took too long to come back")
	}
	if err := enroll.CheckProof(r.GetNkey(), enroll.RenewalProof(r.GetNonce()), r.GetSignature()); err != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, err)
	}
	id, err := activeWorker(ctx, s.cfg.Pool, r.GetNkey())
	if errors.Is(err, pgx.ErrNoRows) {
		s.cfg.Log.WarnContext(ctx, "refused to renew a worker's JWT, because the key was revoked or never enrolled",
			"nkey", r.GetNkey(), "from", req.Peer().Addr)
		return nil, refusal(connect.CodePermissionDenied, "this key isn't enrolled, or has been revoked")
	}
	if err != nil {
		return nil, s.fail(ctx, "renewing a worker's JWT", err)
	}
	if err := s.suspended(ctx, r.GetNkey()); err != nil {
		return nil, err
	}
	access, err := s.workerAccess(id)
	if err != nil {
		return nil, s.fail(ctx, "renewing a worker's JWT", err)
	}
	return connect.NewResponse(&enrollv1.RenewWorkerResponse{AddressSpaceIds: id.spaces, SiteIds: id.sites, Access: access}), nil
}
