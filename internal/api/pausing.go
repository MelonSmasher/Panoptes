package api

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Keys and tokens pause when the directory says that whoever made them is out, and go on when it says that they're
// back. Pausing puts a random hash in the place of the real one, so there's no way past it: whoever looks a key up
// finds none, also the version before, and the database's own functions for enrolling.

// pausing are the tables with keys and tokens, and which of theirs could still open something.
var pausing = []struct{ table, open string }{
	{"lookup_keys", `revoked_at IS NULL`},
	{"enrollment_tokens", `revoked_at IS NULL AND used_at IS NULL`},
	{"worker_tokens", `revoked_at IS NULL AND used_at IS NULL`},
}

// pauseKeys pauses whatever a user has made that still opens something, and returns how many these are.
func pauseKeys(ctx context.Context, tx pgx.Tx, orgID, userID string) (int, error) {
	var n int
	for _, one := range pausing {
		// Two random UUIDs are 244 bits that nobody knows, and no key looks like that.
		done, err := tx.Exec(ctx, `UPDATE `+one.table+` SET paused_hash = secret_hash, secret_hash = sha256((gen_random_uuid()::text || gen_random_uuid()::text)::bytea)
			WHERE org_id = $1 AND created_by = $2 AND paused_hash IS NULL AND `+one.open, orgID, userID)
		if err != nil {
			return n, fmt.Errorf("pausing what a user has made: %w", err)
		}
		n += int(done.RowsAffected())
	}
	return n, nil
}

// pausedOf is SQL for how many of a user's keys and tokens pause, and would open something once a directory or an
// administrator says so. Those that take the role of an administrator besides aren't among them.
const pausedOf = `(SELECT count(*) FROM lookup_keys k WHERE k.org_id = users.org_id AND k.created_by = users.user_id AND k.paused_hash IS NOT NULL AND (k.admin_hash IS NULL OR users.role = 'admin') AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now()))
	+ (SELECT count(*) FROM enrollment_tokens t WHERE t.org_id = users.org_id AND t.created_by = users.user_id AND t.paused_hash IS NOT NULL AND (t.admin_hash IS NULL OR users.role = 'admin') AND t.revoked_at IS NULL AND t.used_at IS NULL AND t.expires_at > now())
	+ (SELECT count(*) FROM worker_tokens t WHERE t.org_id = users.org_id AND t.created_by = users.user_id AND t.paused_hash IS NOT NULL AND (t.admin_hash IS NULL OR users.role = 'admin') AND t.revoked_at IS NULL AND t.used_at IS NULL AND t.expires_at > now())`

// waitingForAdmin is the same for those that only go on once whoever made them is an administrator again.
const waitingForAdmin = `(SELECT count(*) FROM lookup_keys k WHERE k.org_id = users.org_id AND k.created_by = users.user_id AND k.admin_hash IS NOT NULL AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now()))
	+ (SELECT count(*) FROM enrollment_tokens t WHERE t.org_id = users.org_id AND t.created_by = users.user_id AND t.admin_hash IS NOT NULL AND t.revoked_at IS NULL AND t.used_at IS NULL AND t.expires_at > now())
	+ (SELECT count(*) FROM worker_tokens t WHERE t.org_id = users.org_id AND t.created_by = users.user_id AND t.admin_hash IS NOT NULL AND t.revoked_at IS NULL AND t.used_at IS NULL AND t.expires_at > now())`

const anotherHash = `sha256((gen_random_uuid()::text || gen_random_uuid()::text)::bytea)`

// loseAdmin has whatever a user has made pause until they're an administrator again. That can be on top of another pause,
// which then has a random hash to give back.
func loseAdmin(ctx context.Context, tx pgx.Tx, orgID, userID string) (int, error) {
	return changeHashes(ctx, tx, orgID, userID, `admin_hash = coalesce(paused_hash, secret_hash),
		paused_hash = CASE WHEN paused_hash IS NOT NULL THEN `+anotherHash+` END,
		secret_hash = CASE WHEN paused_hash IS NULL THEN `+anotherHash+` ELSE secret_hash END`, `admin_hash IS NULL`)
}

// regainAdmin is for whoever is an administrator again. What also pauses for another reason still does. It returns how many
// go on.
func regainAdmin(ctx context.Context, tx pgx.Tx, orgID, userID string) (int, error) {
	if _, err := changeHashes(ctx, tx, orgID, userID, `paused_hash = admin_hash, admin_hash = NULL`, `admin_hash IS NOT NULL AND paused_hash IS NOT NULL`); err != nil {
		return 0, err
	}
	return changeHashes(ctx, tx, orgID, userID, `secret_hash = admin_hash, admin_hash = NULL`, `admin_hash IS NOT NULL`)
}

func changeHashes(ctx context.Context, tx pgx.Tx, orgID, userID, set, where string) (int, error) {
	var n int
	for _, one := range pausing {
		done, err := tx.Exec(ctx, `UPDATE `+one.table+` SET `+set+` WHERE org_id = $1 AND created_by = $2 AND `+where+` AND `+one.open, orgID, userID)
		if err != nil {
			return n, fmt.Errorf("changing what a user has made: %w", err)
		}
		n += int(done.RowsAffected())
	}
	return n, nil
}

// goOnWithoutDirectory is for when an administrator has decided about somebody whom no directory answers for any more.
// Nothing else would ever have their keys go on.
func (s *Server) goOnWithoutDirectory(ctx context.Context, tx pgx.Tx, orgID, userID, name string) error {
	var role string
	if err := tx.QueryRow(ctx, `SELECT role FROM users WHERE org_id = $1 AND user_id = $2`, orgID, userID).Scan(&role); err != nil {
		return fmt.Errorf("looking up a user: %w", err)
	}
	n, err := goOn(ctx, tx, orgID, userID, role)
	if err != nil || n == 0 {
		return err
	}
	return s.record(ctx, tx, logged{"user.keys_resumed", userID, name, compare(nil, facts{"keys": number(n)})})
}

// revokePaused revokes whatever of a user's pauses, for good, and returns how many these were.
func revokePaused(ctx context.Context, tx pgx.Tx, orgID, userID string, now time.Time) (int, error) {
	var n int
	for _, one := range pausing {
		done, err := tx.Exec(ctx, `UPDATE `+one.table+` SET revoked_at = $3 WHERE org_id = $1 AND created_by = $2 AND (paused_hash IS NOT NULL OR admin_hash IS NOT NULL) AND `+one.open, orgID, userID, now)
		if err != nil {
			return n, fmt.Errorf("revoking what pauses: %w", err)
		}
		n += int(done.RowsAffected())
	}
	return n, nil
}

// resumeKeys has them go on. What was revoked in the meantime stays so. What also takes the role of an administrator only
// gets its random hash back: see loseAdmin.
func resumeKeys(ctx context.Context, tx pgx.Tx, orgID, userID string) (int, error) {
	var n int
	for _, one := range pausing {
		done, err := tx.Exec(ctx, `UPDATE `+one.table+` SET secret_hash = paused_hash, paused_hash = NULL WHERE org_id = $1 AND created_by = $2 AND paused_hash IS NOT NULL AND `+one.open, orgID, userID)
		if err != nil {
			return n, fmt.Errorf("having what a user has made go on: %w", err)
		}
		n += int(done.RowsAffected())
	}
	return n, nil
}

// goOn is for a clear yes: somebody is there, and has their role. It returns how many go on.
func goOn(ctx context.Context, tx pgx.Tx, orgID, userID, role string) (int, error) {
	if role != roleAdmin {
		// Those that take more than that don't go on, whatever becomes of their other pause. So they don't count.
		waiting, err := changeHashes(ctx, tx, orgID, userID, `paused_hash = NULL`, `admin_hash IS NOT NULL AND paused_hash IS NOT NULL`)
		if err != nil {
			return waiting, err
		}
		return resumeKeys(ctx, tx, orgID, userID)
	}
	back, err := regainAdmin(ctx, tx, orgID, userID)
	if err != nil {
		return back, err
	}
	n, err := resumeKeys(ctx, tx, orgID, userID)
	return back + n, err
}
