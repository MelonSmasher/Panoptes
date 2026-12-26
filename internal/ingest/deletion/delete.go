package deletion

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/outbox"
)

// How says why a device is deleted.
type How string

const (
	// ByAge is for one that nobody has seen for as long as the organization has set.
	ByAge How = "age"
	// ByHand is for one that an administrator deletes.
	ByHand How = "hand"
	// Again is for one that was deleted by hand before, and that a restore has brought back.
	Again How = "again"
)

// Refusal is why the database didn't delete a device. delete_device has what each of them means.
type Refusal string

const (
	Unknown    Refusal = "unknown"
	InSettings Refusal = "settings"
	Off        Refusal = "off"
	NotHidden  Refusal = "not_hidden"
	NotOld     Refusal = "not_old"
	Kept       Refusal = "kept"
	Alerted    Refusal = "alerted"
	NotAdmin   Refusal = "not_admin"
	NotBefore  Refusal = "not_before"
	Changed    Refusal = "changed"
	InUse      Refusal = "in_use"
	Unwatched  Refusal = "unwatched"
)

// Order is to delete one device.
type Order struct {
	Org, Device string
	How         How
	// By is the user, if it's by hand.
	By string
	// At is when it was deleted the first time, if it's again.
	At time.Time
	// Parts are the devices that became a part of it, as far as whoever wants it gone knows. If there are others by then, it
	// isn't deleted. Nil: whichever there are.
	Parts []string
	// Links are outside owners accounted for by the journal at planning time.
	Links []string
	// Groups are the deletion group IDs of the device and its parts in the journal, if any.
	Groups []string
	// Revision is required for a confirmation from the device page.
	Revision *string
}

// Retry reports whether a deletion only failed because somebody else was at work on the same device. Nothing has changed then,
// and it can be tried again in a new transaction.
func Retry(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && (pe.Code == "40P01" || pe.Code == "40001") // a deadlock, or a serialization failure
}

// Attempts is how often to try.
const Attempts = 5

// lock holds what a deletion needs from its first moment on, in the order of internal/db/lock_order.go. The last one is that of whoever notes
// what gear has said to a login: a deletion takes some of that away.
func lock(ctx context.Context, tx pgx.Tx, org string) error {
	for _, sql := range []string{
		`SELECT pg_advisory_xact_lock_shared(hashtextextended('pictures ' || $1, 0))`,
		`SELECT pg_advisory_xact_lock(hashtextextended('deleting ' || $1, 0))`,
		`SELECT pg_advisory_xact_lock(hashtextextended('switches ' || $1, 0))`,
	} {
		if _, err := tx.Exec(ctx, sql, org); err != nil {
			return fmt.Errorf("deletion: waiting for others: %w", err)
		}
	}
	return nil
}

// Delete deletes a device, with everything that Stores says goes with it, and tells the search index. The database looks for
// itself whether the device may go. If it may not, the Refusal says why, and nothing has changed.
//
// The transaction holds the device and its addresses until it ends, so it should have nothing else to do. Only a restore deletes
// several in one, because nobody else is at work then: the second one's addresses come after the first one's device, which isn't
// the order of locks (see internal/db/lock_order.go).
func Delete(ctx context.Context, tx pgx.Tx, o Order) (Refusal, error) {
	if sql, err := differences(ctx, tx); err != nil {
		return "", err
	} else if sql != "" {
		return "", ErrLists
	}
	if err := lock(ctx, tx, o.Org); err != nil {
		return "", err
	}
	var why Refusal
	var by *string
	var at *time.Time
	if o.By != "" {
		by = &o.By
	}
	if !o.At.IsZero() {
		at = &o.At
	}
	if err := tx.QueryRow(ctx, `SELECT delete_device_checked($1, $2, $3, $4, $5, $6, $7, $8)`, o.Org, o.Device, string(o.How), by, at, o.Parts, o.Links, o.Revision).Scan(&why); err != nil {
		return "", fmt.Errorf("deletion: deleting %s: %w", o.Device, err)
	}
	if why != "" {
		return why, nil
	}
	rows, _ := tx.Query(ctx, `SELECT device_id FROM deleted_devices WHERE org_id = $1 AND (device_id = $2 OR part_of = $2) ORDER BY 1`, o.Org, o.Device)
	gone, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return "", fmt.Errorf("deletion: %w", err)
	}
	var out outbox.Batch
	for _, id := range gone {
		out.IndexDevice(o.Org, id)
	}
	return "", out.Write(ctx, tx)
}

// Held locks devices so that nobody deletes them until the transaction ends, and returns those that somebody has deleted
// already. Whoever writes something about a device that delete_leftovers couldn't find again asks this first.
func Held(ctx context.Context, tx pgx.Tx, org string, devices []string) (gone map[string]bool, err error) {
	if len(devices) == 0 {
		return nil, nil
	}
	if _, err := tx.Exec(ctx, `SELECT FROM devices WHERE org_id = $1 AND device_id = ANY ($2) ORDER BY device_id COLLATE "C" FOR KEY SHARE`, org, devices); err != nil {
		return nil, fmt.Errorf("deletion: holding devices: %w", err)
	}
	rows, _ := tx.Query(ctx, `SELECT x.device_id FROM deleted_devices x WHERE x.org_id = $1 AND x.device_id = ANY ($2) AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = x.org_id AND d.device_id = x.device_id)`, org, devices)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("deletion: looking for deleted devices: %w", err)
	}
	gone = map[string]bool{}
	for _, id := range ids {
		gone[id] = true
	}
	return gone, nil
}

// Leftovers does what's left to do about devices an hour after they were deleted: see delete_leftovers. It returns how many it
// has dealt with.
func Leftovers(ctx context.Context, pool *pgxpool.Pool, org string) (n int, err error) {
	if sql, err := differences(ctx, pool); err != nil {
		return 0, err
	} else if sql != "" {
		return 0, ErrLists
	}
	for {
		var some int
		if err := pool.QueryRow(ctx, `SELECT delete_leftovers($1)`, org).Scan(&some); err != nil {
			return n, fmt.Errorf("deletion: what's left of deleted devices: %w", err)
		}
		if n += some; some == 0 {
			return n, nil
		}
	}
}

// Deleted reports whether what an event has for a device's ID is what's left of one that was deleted.
func Deleted(id string) bool { return id != "" && strings.Trim(id, "-") == "" }

// Mentions counts the conflicts in the timelines of others that name one of these devices.
func Mentions(ctx context.Context, tx pgx.Tx, org string, devices []string) (n int64, err error) {
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM events e, (SELECT min(first_seen) - interval '1 day' AS lo, max(last_seen) + interval '8 days' AS hi FROM devices WHERE org_id = $1 AND device_id = ANY ($2)) d
		WHERE e.org_id = $1 AND e.type = 'device.ip_conflict' AND e.device_id <> ALL ($2) AND e.occurred_at BETWEEN d.lo AND d.hi
			AND EXISTS (SELECT 1 FROM unnest($2::text[]) x WHERE position(convert_to(x, 'UTF8') IN e.event) > 0)`, org, devices).Scan(&n); err != nil {
		return 0, fmt.Errorf("deletion: looking through others' conflicts: %w", err)
	}
	return n, nil
}
