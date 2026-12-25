package server

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// AddWorkerCommand is the command that makes a worker, or a new token for one.
const AddWorkerCommand = "add-worker"

// AddWorkerRequest is what someone wants on the command line.
type AddWorkerRequest struct {
	// Name is what to call the worker. If there's one with that name, it gets a new token.
	Name string
	// Spaces are the names or IDs of the address spaces that it's for. None: all there are, for a
	// new worker, and the ones that it has, for another.
	Spaces []string
	// TTL is how long the token is good for. Zero means DefaultTokenTTL.
	TTL time.Duration
}

// AddWorker does what the command says, with the settings of the api, and prints what to run on
// the worker's host.
func AddWorker(ctx context.Context, s *roles.Settings, r AddWorkerRequest, out io.Writer) error {
	dbURL, caPEM, server := s.Required("DB_URL"), s.Required("ENROLL_CA"), s.Required("ENROLL_URL")
	if err := s.Err(); err != nil {
		return err
	}
	block, _ := pem.Decode([]byte(caPEM))
	if block == nil {
		return errors.New(roles.EnvPrefix + "ENROLL_CA has no PEM certificate in it")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("%sENROLL_CA: %w", roles.EnvPrefix, err)
	}
	pool, err := db.Open(ctx, db.Config{URL: dbURL, MaxConns: 2, AppName: "panoptes " + AddWorkerCommand})
	if err != nil {
		return err
	}
	defer pool.Close()
	var made NewToken
	var spaces []string
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) (err error) {
		made, spaces, err = addWorker(ctx, tx, ca, r)
		return err
	}); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, `The worker %q is for the address spaces %s. Enroll it with this, by %s:

  panoptes-worker enroll --server %s --token %s

The token works once, and isn't shown again. If the worker had enrolled before, add --replace.
`, strings.TrimSpace(r.Name), strings.Join(spaces, ", "), made.Expires.Format("15:04 MST"), server, made.Token.Text())
	return err
}

// addWorker returns the token, and the names of the address spaces that the worker is for.
func addWorker(ctx context.Context, tx pgx.Tx, ca *x509.Certificate, r AddWorkerRequest) (NewToken, []string, error) {
	var orgID string
	err := tx.QueryRow(ctx, `SELECT org_id FROM organizations ORDER BY created_at LIMIT 1`).Scan(&orgID)
	if errors.Is(err, pgx.ErrNoRows) {
		return NewToken{}, nil, errors.New("nobody has set this installation up yet; sign in to the web UI first")
	}
	if err != nil {
		return NewToken{}, nil, fmt.Errorf("enroll: %w", err)
	}
	type space struct{ ID, Name string }
	rows, _ := tx.Query(ctx, `SELECT address_space_id, name FROM address_spaces WHERE org_id = $1 ORDER BY name`, orgID)
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[space])
	if err != nil {
		return NewToken{}, nil, fmt.Errorf("enroll: listing the address spaces: %w", err)
	}
	var ids []string
	for _, wanted := range r.Spaces {
		i := slices.IndexFunc(all, func(s space) bool { return s.ID == wanted || strings.EqualFold(s.Name, wanted) })
		if i < 0 {
			return NewToken{}, nil, fmt.Errorf("%w: %q", ErrNoAddressSpace, wanted)
		}
		ids = append(ids, all[i].ID)
	}

	var workerID string
	err = tx.QueryRow(ctx, `SELECT worker_id FROM workers WHERE org_id = $1 AND name = $2`, orgID, strings.TrimSpace(r.Name)).Scan(&workerID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if len(ids) == 0 {
			for _, s := range all {
				ids = append(ids, s.ID)
			}
		}
		if len(ids) == 0 {
			return NewToken{}, nil, errors.New("there are no address spaces yet; add a site first")
		}
		if workerID, err = CreateWorker(ctx, tx, orgID, r.Name, ids); err != nil {
			return NewToken{}, nil, err
		}
	case err != nil:
		return NewToken{}, nil, fmt.Errorf("enroll: looking for the worker: %w", err)
	case len(ids) > 0:
		if err := SetWorkerAddressSpaces(ctx, tx, orgID, workerID, ids); err != nil {
			return NewToken{}, nil, err
		}
	}
	made, err := CreateWorkerToken(ctx, tx, ca, orgID, workerID, r.TTL)
	if err != nil {
		return NewToken{}, nil, err
	}
	rows, _ = tx.Query(ctx, `SELECT a.name FROM worker_address_spaces w JOIN address_spaces a USING (org_id, address_space_id)
		WHERE w.org_id = $1 AND w.worker_id = $2 ORDER BY a.name`, orgID, workerID)
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	return made, names, err
}
