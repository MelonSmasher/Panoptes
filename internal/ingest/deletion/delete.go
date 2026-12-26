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

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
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
	NotTold    Refusal = "untold"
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

// DeleteDeferred deletes one device without scanning the raw-reading stores yet, returning its deleted device IDs and MAC
// addresses so a batch caller can clear raw readings once at the end with DropRaw.
func DeleteDeferred(ctx context.Context, tx pgx.Tx, o Order) (why Refusal, parts, macs []string, err error) {
	if sql, err := differences(ctx, tx); err != nil {
		return "", nil, nil, err
	} else if sql != "" {
		return "", nil, nil, ErrLists
	}
	var by *string
	var at *time.Time
	if o.By != "" {
		by = &o.By
	}
	if !o.At.IsZero() {
		at = &o.At
	}
	if err := tx.QueryRow(ctx, `SELECT r_why, r_parts, coalesce(r_macs::text[], '{}') FROM delete_device_step($1, $2, $3, $4, $5, $6, $7, $8, true)`,
		o.Org, o.Device, string(o.How), by, at, o.Parts, o.Links, o.Revision).Scan(&why, &parts, &macs); err != nil {
		return "", nil, nil, fmt.Errorf("deletion: deleting %s: %w", o.Device, err)
	}
	if why != "" {
		return why, nil, nil, nil
	}
	var out outbox.Batch
	for _, id := range parts {
		out.IndexDevice(o.Org, id)
	}
	return "", parts, macs, out.Write(ctx, tx)
}

// rawHold is how long DropRaw wants to hold the locks at once. Readings of switches and other deletions wait for them.
const rawHold = 500 * time.Millisecond

// nextPortion says how many readings to delete next, after some have taken so long.
func nextPortion(n int, took time.Duration) int {
	return max(1, min(4*n, int(float64(n)*float64(rawHold)/float64(max(took, time.Millisecond)))))
}

// starter is a pool, or a transaction that something is a part of.
type starter interface {
	db.Querier
	Begin(ctx context.Context) (pgx.Tx, error)
}

// rawStore is a table with readings as they came. Only what's in them says whom they're about.
type rawStore struct {
	what string
	// find selects three things that say which one it is, whether it can have more of a device than the six bytes of its MAC address, and the reading.
	find string
	// clear deletes those that find has named.
	clear string
}

// rawStores begins with what stays the longest if nobody deletes it.
var rawStores = []rawStore{
	{"messages that were set aside", `SELECT stream, seq::text, set_aside_at::text, true, data FROM bus_set_aside WHERE org_id = $1`,
		`DELETE FROM bus_set_aside t USING unnest($2::text[], $3::text[], $4::text[]) k (a, b, c) WHERE t.org_id = $1 AND t.stream = k.a AND t.seq = k.b::bigint AND t.set_aside_at = k.c::timestamptz`},
	{"parts of lists", `SELECT eye_id, snapshot_id, chunk_index::text, true, chunk FROM snapshot_chunks WHERE org_id = $1`,
		`DELETE FROM snapshot_chunks t USING unnest($2::text[], $3::text[], $4::text[]) k (a, b, c) WHERE t.org_id = $1 AND t.eye_id = k.a AND t.snapshot_id = k.b AND t.chunk_index = k.c::integer`},
	// A newer reading can have taken the place of one that was found. That one stays.
	{"readings of switches", `SELECT infrastructure_device_id, method, snapshot_id, method NOT IN ('snmp_fdb', 'snmp_neighbors'), snapshot FROM infrastructure_snapshots
		WHERE org_id = $1 AND method IN ('snmp_fdb', 'snmp_lldp', 'snmp_cdp', 'snmp_edp', 'snmp_neighbors')`,
		`DELETE FROM infrastructure_snapshots t USING unnest($2::text[], $3::text[], $4::text[]) k (a, b, c) WHERE t.org_id = $1 AND t.infrastructure_device_id = k.a AND t.method = k.b AND t.snapshot_id = k.c`},
}

// DropRaw drops the raw readings that name one of these devices or MAC addresses, once all of them are deleted. The database says which of them really
// are. If something goes wrong with one kind of reading, the others go all the same.
//
// Devices that are deleted because of their age are in hardly any reading, and there can be a lot of readings. So they're searched without a lock, for all
// of the devices at once, and only what's found is deleted under the locks. Whoever has written a reading of a switch before the deletions held the lock of
// the switches, as each of them did, and is done. Whoever writes something later leaves deleted devices out, see deletedSince in the package ingest.
func DropRaw(ctx context.Context, q starter, org string, parts, macs []string) error {
	return dropRaw(ctx, q, org, parts, macs, nil)
}

func dropRaw(ctx context.Context, q starter, org string, parts, macs []string, onPortion func(time.Duration)) error {
	if len(parts) == 0 && len(macs) == 0 {
		return nil
	}
	if err := q.QueryRow(ctx, `SELECT parts, macs::text[] FROM deleted_lately($1, $2, $3::text[]::macaddr[])`, org, append([]string{}, parts...), append([]string{}, macs...)).Scan(&parts, &macs); err != nil {
		return fmt.Errorf("deletion: asking who was deleted: %w", err)
	}
	if len(parts) == 0 && len(macs) == 0 {
		return nil
	}
	wanted := searchFor(macsOf(macs), parts)
	var errs []error
	for _, s := range rawStores {
		if err := s.drop(ctx, q, org, wanted, onPortion); err != nil {
			errs = append(errs, fmt.Errorf("deletion: dropping %s: %w", s.what, err))
		}
	}
	return errors.Join(errs...)
}

func (s rawStore) drop(ctx context.Context, q starter, org string, wanted *rawSearch, onPortion func(time.Duration)) error {
	var found [3][]string
	rows, _ := q.Query(ctx, s.find, org)
	var a, b, c string
	var texts bool
	var raw []byte
	if _, err := pgx.ForEachRow(rows, []any{&a, &b, &c, &texts, &raw}, func() error {
		if wanted.in(raw, texts) {
			found[0], found[1], found[2] = append(found[0], a), append(found[1], b), append(found[2], c)
		}
		return nil
	}); err != nil {
		return err
	}
	for from, n := 0, 20; from < len(found[0]); {
		to := min(from+n, len(found[0]))
		var start time.Time
		var err error
		for range Attempts {
			if err = pgx.BeginFunc(ctx, q, func(tx pgx.Tx) error {
				if err := lock(ctx, tx, org); err != nil {
					return err
				}
				start = time.Now() // waiting for others says nothing about how much this is
				_, err := tx.Exec(ctx, s.clear, org, found[0][from:to], found[1][from:to], found[2][from:to])
				return err
			}); !Retry(err) {
				break
			}
		}
		if err != nil {
			return err
		}
		took := time.Since(start)
		if onPortion != nil {
			onPortion(took)
		}
		from, n = to, nextPortion(n, took)
	}
	return nil
}

// rawSearch finds any of many MAC addresses and devices' IDs at once.
type rawSearch struct {
	macs map[identity.MAC]bool
	ids  map[int]map[string]bool // by how long they are
	// What one of them begins with, which is quicker to look up.
	macFirst, idFirst [256]bool
}

func searchFor(macs []identity.MAC, ids []string) *rawSearch {
	s := &rawSearch{macs: map[identity.MAC]bool{}, ids: map[int]map[string]bool{}}
	for _, m := range macs {
		s.macs[m], s.macFirst[m[0]] = true, true
	}
	for _, id := range ids {
		if id == "" {
			continue
		}
		if s.ids[len(id)] == nil {
			s.ids[len(id)] = map[string]bool{}
		}
		s.ids[len(id)][id], s.idFirst[id[0]] = true, true
	}
	return s
}

// in says whether one of them is somewhere in a reading: a MAC address as six bytes, and with texts, also written out, whichever way, or an ID. It finds
// whatever contains_any would find in the database, where a device that's deleted alone is searched for.
func (s *rawSearch) in(raw []byte, texts bool) bool {
	for i := range raw {
		rest := raw[i:]
		if len(rest) >= 6 && s.macFirst[rest[0]] && s.macs[identity.MAC(rest[:6])] {
			return true
		}
		if !texts {
			continue
		}
		if m, ok := writtenMAC(rest); ok && s.macs[m] {
			return true
		}
		if s.idFirst[rest[0]] {
			for n, ids := range s.ids {
				if len(rest) >= n && ids[string(rest[:n])] {
					return true
				}
			}
		}
	}
	return false
}

// writtenMAC reads twelve hexadecimal digits at the beginning of a text, with or without a separator between any two of them.
func writtenMAC(text []byte) (m identity.MAC, ok bool) {
	digits, separated := 0, true // nothing begins with a separator
	for _, c := range text {
		var v byte
		switch {
		case '0' <= c && c <= '9':
			v = c - '0'
		case 'a' <= c && c <= 'f':
			v = c - 'a' + 10
		case 'A' <= c && c <= 'F':
			v = c - 'A' + 10
		case (c == ':' || c == '-' || c == '.') && !separated:
			separated = true
			continue
		default:
			return m, false
		}
		m[digits/2] = m[digits/2]<<4 | v
		if digits, separated = digits+1, false; digits == 12 {
			return m, true
		}
	}
	return m, false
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
