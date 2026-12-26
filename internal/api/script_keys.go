package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
)

const (
	scriptKeyPrefix = "panoptes_script_"

	// scriptKeySleeps is after how long without use a key falls asleep. What nobody has used for that long is mostly
	// forgotten, and somebody else can find it.
	scriptKeySleeps = 180 * 24 * time.Hour
)

// scriptKey is a key that a script has shown.
type scriptKey struct {
	orgID, id string
	// vulns and notes are whether it gets to see those.
	vulns, notes bool
	// used is when it was last marked as used, and from where.
	used *time.Time
	from string
}

var (
	errNoScriptKey = &scriptError{status: 401, Code: "no_key", Message: "this takes a key for scripts that works, as in Authorization: Bearer " + scriptKeyPrefix + "..."}
	errAsleep      = &scriptError{status: 401, Code: "key_asleep", Message: "nobody has used this key for a long time, so it's asleep; an administrator can wake it"}
)

// sleepsAt is SQL for when a key falls asleep. It takes the key as k.
const sleepsAt = `greatest(k.created_at, k.last_used_at, k.woken_at) + $2::interval`

// scriptKey finds the key in an Authorization header. The error is errNoScriptKey if there's none that works, whatever
// the reason, and errAsleep for one that would.
func (s *Server) scriptKey(ctx context.Context, authorization, remote string) (scriptKey, error) {
	var k scriptKey
	scheme, secret, _ := strings.Cut(authorization, " ")
	secret = strings.TrimSpace(secret)
	if !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(secret, scriptKeyPrefix) {
		return k, errNoScriptKey
	}
	// Somebody who tries keys has to wait. A script behind the same address that has one goes on.
	ctx, cancel := context.WithTimeout(ctx, keyTime)
	defer cancel()
	hash, client := hashSecret(secret), clientKey(remote)
	good := s.goodKeys.has(string(hash), s.now())
	if !good {
		if wait, ok := s.scriptTries.take(client, 1); !ok {
			return k, &scriptError{status: http.StatusTooManyRequests, wait: wait, Code: "too_many_requests", Message: "too many keys from here don't work"}
		}
	}
	now := s.now()
	var asleep bool
	err := s.pool.QueryRow(ctx, `
		SELECT k.org_id, k.key_id, 'vulns' = ANY (k.groups), 'notes' = ANY (k.groups), k.last_used_at, k.last_used_from, `+sleepsAt+` <= $3
		FROM lookup_keys k WHERE k.secret_hash = $1 AND k.kind = 'script' AND `+worksAt,
		hash, scriptKeySleeps, now).Scan(&k.orgID, &k.id, &k.vulns, &k.notes, &k.used, &k.from, &asleep)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		s.goodKeys.drop(string(hash))
		return k, errNoScriptKey
	case err != nil:
		return k, fmt.Errorf("looking up a key for scripts: %w", err)
	case asleep:
		s.goodKeys.drop(string(hash))
		return k, errAsleep
	}
	if !good {
		s.scriptTries.giveBack(client, 1)
	}
	s.goodKeys.add(string(hash), now)
	return k, nil
}

// keyTime is how long a key may take to be found, also for an export, which has a lot of time otherwise.
const keyTime = 5 * time.Second

// worksAt is SQL for a key that's neither revoked nor over at the time $3.
const worksAt = `k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > $3)`

// usedNow marks a key as used. It isn't written each time.
func (s *Server) usedNow(ctx context.Context, k scriptKey, remote string) error {
	if trying(ctx) != nil {
		return nil // there's no key
	}
	now, client := s.now(), clientAddr(remote)
	if k.used != nil && now.Sub(*k.used) <= touchEvery && client == k.from {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `UPDATE lookup_keys SET last_used_at = $3, last_used_from = $4 WHERE org_id = $1 AND key_id = $2 AND revoked_at IS NULL`, k.orgID, k.id, now, client); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("marking a key as used: %w", err)
		}
		s.cantTouch(ctx, "a key for scripts", err)
	}
	return nil
}

// recently remembers what has been there in the last days: long enough for a script that runs once a week.
type recently struct {
	mu   sync.Mutex
	last map[string]time.Time
}

const (
	recentFor  = 8 * 24 * time.Hour
	mostRecent = 10_000
)

func (r *recently) has(what string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	at, ok := r.last[what]
	return ok && now.Sub(at) < recentFor
}

func (r *recently) drop(what string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.last, what)
}

func (r *recently) add(what string, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil || len(r.last) >= mostRecent {
		r.last = map[string]time.Time{} // the others are asked about once more
	}
	r.last[what] = now
}

type scriptKeyService struct{ *Server }

const scriptKeyColumns = `k.key_id, k.name, 'vulns' = ANY (k.groups), 'notes' = ANY (k.groups), k.created_at, k.last_used_at, k.last_used_from, k.revoked_at, k.expires_at, (k.paused_hash IS NOT NULL OR k.admin_hash IS NOT NULL), ` + sleepsAt

func scanScriptKey(row pgx.CollectableRow) (*apiv1.ScriptKey, error) {
	k := &apiv1.ScriptKey{}
	var created, sleeps time.Time
	var used, revoked, expires *time.Time
	err := row.Scan(&k.KeyId, &k.Name, &k.Vulnerabilities, &k.Notes, &created, &used, &k.LastUsedFrom, &revoked, &expires, &k.Paused, &sleeps)
	k.CreatedAt, k.LastUsedAt, k.RevokedAt, k.ExpiresAt, k.SleepsAt = timestamp(&created), timestamp(used), timestamp(revoked), timestamp(expires), timestamp(&sleeps)
	return k, err
}

// ListScriptKeys implements the service.
func (s scriptKeyService) ListScriptKeys(ctx context.Context, _ *connect.Request[apiv1.ListScriptKeysRequest]) (*connect.Response[apiv1.ListScriptKeysResponse], error) {
	rows, _ := s.pool.Query(ctx, `SELECT `+scriptKeyColumns+` FROM lookup_keys k WHERE k.org_id = $1 AND k.kind = 'script'
		ORDER BY k.revoked_at IS NOT NULL, k.created_at DESC, k.key_id`, caller(ctx).orgID, scriptKeySleeps)
	keys, err := pgx.CollectRows(rows, scanScriptKey)
	if err != nil {
		return nil, fmt.Errorf("listing keys for scripts: %w", err)
	}
	return connect.NewResponse(&apiv1.ListScriptKeysResponse{Keys: keys}), nil
}

// CreateScriptKey implements the service.
func (s scriptKeyService) CreateScriptKey(ctx context.Context, req *connect.Request[apiv1.CreateScriptKeyRequest]) (*connect.Response[apiv1.CreateScriptKeyResponse], error) {
	r, who, now := req.Msg, caller(ctx), s.now()
	name := strings.TrimSpace(r.GetName())
	if !printable(name, 100) {
		return nil, refuse(connect.CodeInvalidArgument, "a key needs a name, of up to 100 characters")
	}
	var expires *time.Time
	if r.GetExpiresAt() != nil {
		at := r.GetExpiresAt().AsTime()
		if !at.After(now) || at.Year() > 9998 {
			return nil, refuse(connect.CodeInvalidArgument, "the end has to be in the future")
		}
		expires = &at
	}
	groups, sees := []string{}, facts{}
	for group, on := range map[string]bool{"vulns": r.GetVulnerabilities(), "notes": r.GetNotes()} {
		if on {
			groups = append(groups, group)
		}
	}
	slices.Sort(groups)
	sees["groups"] = strings.Join(groups, ", ")
	if expires != nil {
		sees["expires_at"] = expires.UTC().Format(time.RFC3339)
	}
	secret, id := newSecret(scriptKeyPrefix), db.NewID()
	var key *apiv1.ScriptKey
	err := s.write(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO lookup_keys (org_id, key_id, name, secret_hash, per_minute, created_by, created_at, groups, kind, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'script', $9)`,
			who.orgID, id, name, hashSecret(secret), scriptsPerMinute, who.id, now, groups, expires); err != nil {
			return fmt.Errorf("creating a key for scripts: %w", err)
		}
		var err error
		if key, err = readScriptKey(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"script_key.created", id, name, compare(nil, sees)})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "created a key for scripts", "key", id, "by", who.id)
	return connect.NewResponse(&apiv1.CreateScriptKeyResponse{Key: key, Secret: secret}), nil
}

func readScriptKey(ctx context.Context, q db.Querier, orgID, id string) (*apiv1.ScriptKey, error) {
	rows, _ := q.Query(ctx, `SELECT `+scriptKeyColumns+` FROM lookup_keys k WHERE k.org_id = $1 AND k.kind = 'script' AND k.key_id = $3`, orgID, scriptKeySleeps, id)
	key, err := pgx.CollectExactlyOneRow(rows, scanScriptKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, refuse(connect.CodeNotFound, "there's no such key for scripts")
	}
	if err != nil {
		return nil, fmt.Errorf("reading a key for scripts: %w", err)
	}
	return key, nil
}

// changeScriptKey changes a key that's locked meanwhile. If change returns no action, there's nothing to do.
func (s *Server) changeScriptKey(ctx context.Context, id string, change func(tx pgx.Tx, key *apiv1.ScriptKey) (action string, err error)) (key *apiv1.ScriptKey, err error) {
	who := caller(ctx)
	err = s.write(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT FROM lookup_keys WHERE org_id = $1 AND key_id = $2 FOR UPDATE`, who.orgID, id); err != nil {
			return fmt.Errorf("changing a key for scripts: %w", err)
		}
		if key, err = readScriptKey(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		action, err := change(tx, key)
		if err != nil {
			return err
		}
		if action == "" {
			leaveOut(ctx)
			return nil
		}
		if key, err = readScriptKey(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{action, id, key.GetName(), nil})
	})
	return key, err
}

// RevokeScriptKey implements the service.
func (s scriptKeyService) RevokeScriptKey(ctx context.Context, req *connect.Request[apiv1.RevokeScriptKeyRequest]) (*connect.Response[apiv1.RevokeScriptKeyResponse], error) {
	_, err := s.changeScriptKey(ctx, req.Msg.GetKeyId(), func(tx pgx.Tx, key *apiv1.ScriptKey) (string, error) {
		if key.GetRevokedAt() != nil {
			return "", nil
		}
		if _, err := tx.Exec(ctx, `UPDATE lookup_keys SET revoked_at = $3 WHERE org_id = $1 AND key_id = $2`, caller(ctx).orgID, key.GetKeyId(), s.now()); err != nil {
			return "", fmt.Errorf("revoking a key for scripts: %w", err)
		}
		return "script_key.revoked", nil
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.RevokeScriptKeyResponse{}), nil
}

// WakeScriptKey implements the service.
func (s scriptKeyService) WakeScriptKey(ctx context.Context, req *connect.Request[apiv1.WakeScriptKeyRequest]) (*connect.Response[apiv1.WakeScriptKeyResponse], error) {
	key, err := s.changeScriptKey(ctx, req.Msg.GetKeyId(), func(tx pgx.Tx, key *apiv1.ScriptKey) (string, error) {
		now := s.now()
		switch {
		case key.GetRevokedAt() != nil:
			return "", refuse(connect.CodeFailedPrecondition, "this key is revoked, and that's for good")
		case key.GetExpiresAt() != nil && !key.GetExpiresAt().AsTime().After(now):
			return "", refuse(connect.CodeFailedPrecondition, "this key's time is over; make another one")
		}
		if _, err := tx.Exec(ctx, `UPDATE lookup_keys SET woken_at = $3 WHERE org_id = $1 AND key_id = $2`, caller(ctx).orgID, key.GetKeyId(), now); err != nil {
			return "", fmt.Errorf("waking a key for scripts: %w", err)
		}
		return "script_key.woken", nil
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.WakeScriptKeyResponse{Key: key}), nil
}
