package deletion

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
)

// Journal has the IDs of the devices that somebody deleted, in a directory that no backup of the database has in it. After a
// restore, those devices are back, and this says that they shouldn't be. Keys and groups are separate lines, invisible to older
// readers. An ID with a dash is one to forget.
type Journal struct{ Dir string }

// Note is one of them. At is when it was noted down, right after the deletion.
type Note struct {
	Device string
	At     time.Time
	Key    string
	Group  string
}

var plain = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func (j Journal) file(org string) (string, error) {
	if !plain.MatchString(org) {
		return "", fmt.Errorf("deletion: the organization %q can't be the name of a file", org)
	}
	return filepath.Join(j.Dir, org), nil
}

// errNoJournal means that there's no place for the journal.
var errNoJournal = errors.New("deletion: there's no directory for the journal")

// Write notes down a device that somebody has just deleted, with what was a part of it, and returns whether it stays deleted whatever
// is restored on this host. Whoever deletes one calls this before saying that it's done. If a backup can have it as one with a device
// that stays, it doesn't. The deletion has to be committed.
func (j Journal) Write(ctx context.Context, pool *pgxpool.Pool, org, device string) (stays bool, err error) {
	if j.Dir == "" {
		return false, errNoJournal
	}
	var returns bool
	if err := pool.QueryRow(ctx, `SELECT returns FROM deleted_devices WHERE org_id = $1 AND device_id = $2`, org, device).Scan(&returns); errors.Is(err, pgx.ErrNoRows) {
		return false, fmt.Errorf("deletion: %s wasn't deleted, so it isn't noted down", device)
	} else if err != nil {
		return false, fmt.Errorf("deletion: %w", err)
	}
	if err := j.all(ctx, pool, org, `x.device_id = $2 OR x.part_of = $2`, device); err != nil {
		return false, err
	}
	return !returns, nil
}

// CatchUp notes down whatever isn't in the journal yet, because that failed at the time.
func (j Journal) CatchUp(ctx context.Context, pool *pgxpool.Pool, org string) error {
	if j.Dir == "" {
		return nil
	}
	return j.all(ctx, pool, org, `true`)
}

// atOnce is how many are written at once.
const atOnce = 1000

func (j Journal) all(ctx context.Context, pool *pgxpool.Pool, org, which string, args ...any) error {
	for {
		if n, err := j.write(ctx, pool, org, which, args...); err != nil || n < atOnce {
			return err
		}
	}
}

// write notes down those that aren't in the journal yet and that a condition is about, and returns how many there were. If it fails
// in the middle, the same ones are written again, which does no harm.
//
// The time is the one now, and not when the deletion began. That one had to wait for others, and a backup that was made
// meanwhile still has the device. By now it's committed, so every backup that has it began before this.
func (j Journal) write(ctx context.Context, pool *pgxpool.Pool, org, which string, args ...any) (n int, err error) {
	rows, _ := pool.Query(ctx, `SELECT x.device_id, clock_timestamp(), x.deletion_id::text,
			CASE WHEN x.part_of IS NOT NULL OR EXISTS (
				SELECT 1 FROM deleted_devices c WHERE c.org_id = x.org_id AND c.part_of = x.device_id AND c.deleted_at = x.deleted_at
			) THEN coalesce(r.deletion_id, x.deletion_id)::text ELSE '' END
		FROM deleted_devices x
		LEFT JOIN deleted_devices r ON r.org_id = x.org_id AND r.device_id = x.part_of AND r.deleted_at = x.deleted_at
		WHERE x.org_id = $1 AND x.recorded_at IS NULL AND x.how = 'hand' AND NOT x.parted AND (`+which+`)
		ORDER BY x.deleted_at, x.device_id LIMIT `+strconv.Itoa(atOnce), append([]any{org}, args...)...)
	notes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Note])
	if err != nil {
		return 0, fmt.Errorf("deletion: %w", err)
	}
	if len(notes) == 0 {
		return 0, nil
	}
	seen := map[string]bool{}
	if _, _, _, err := j.entries(org, seen); err != nil {
		return 0, err
	}
	var ids []string
	var text strings.Builder
	for _, n := range notes {
		ids = append(ids, n.Key)
		// An old reader cannot deduplicate a repeated key after cancellation.
		if !seen[n.Key] {
			// Put @group before @key so older readers that only know @key skip @group without dropping the pending key.
			if n.Group != "" {
				text.WriteString("@group " + n.Group + "\n")
			}
			text.WriteString("@key " + n.Key + "\n" + n.Device + " " + n.At.UTC().Format(time.RFC3339Nano) + "\n")
		}
	}
	// Also if all of it is there already: whoever wrote it may have ended before it was on the disk.
	if err := j.add(org, text.String()); err != nil {
		return 0, err
	}
	if _, err := pool.Exec(ctx, `UPDATE deleted_devices SET recorded_at = now() WHERE org_id = $1 AND deletion_id = ANY ($2::text[]::uuid[])`, org, ids); err != nil {
		return 0, fmt.Errorf("deletion: %w", err)
	}
	return len(notes), nil
}

// add writes lines to the journal, and waits until they're on the disk.
func (j Journal) add(org, lines string) (err error) {
	name, err := j.file(org)
	if err != nil {
		return err
	}
	if err := checkFile(name); err != nil {
		return err
	}
	f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // the name was checked
	if err != nil {
		return fmt.Errorf("deletion: the journal: %w", err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	// The disk can have been full in the middle of the last line, so this begins with a new one.
	if _, err := f.WriteString("\n" + lines); err != nil {
		return fmt.Errorf("deletion: the journal: %w", err)
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := os.WriteFile(name+".required", []byte("journal\n"), 0600); err != nil {
		return err
	}
	if err := syncDir(j.Dir); err != nil {
		return fmt.Errorf("deletion: the journal: %w", err)
	}
	return nil
}

// Forget has the journal forget a device that a restore has brought back and that stays, with those of its parts that somebody
// had deleted with it, and any other parts that were deleted together with any of them in the same deletion. People use it
// again from now on. Without this, it would go months later, as soon as what keeps it is over. If somebody deletes it again,
// it's in the journal again. It returns those among the others that aren't in this backup. An older one would bring them back.
func (j Journal) Forget(ctx context.Context, pool *pgxpool.Pool, org, device string) (elsewhere []string, err error) {
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		// With this lock, nobody can delete it before this is written, and have it noted down in between.
		rows, _ := tx.Query(ctx, `SELECT device_id FROM devices WHERE org_id = $1 AND device_id = ANY (device_parts($1, $2)) ORDER BY device_id COLLATE "C" FOR KEY SHARE`, org, device)
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("deletion: %w", err)
		}
		if len(ids) == 0 {
			return nil
		}
		_, keys, groups, err := j.entries(org)
		if err != nil {
			return err
		}
		forgetGroups := map[string]bool{}
		forget := map[string]bool{}
		for _, id := range ids {
			if _, ok := keys[id]; ok {
				forget[id] = true
				if g := groups[id]; g != "" {
					forgetGroups[g] = true
				}
			}
		}
		for id, g := range groups {
			if forgetGroups[g] {
				if _, ok := keys[id]; ok {
					forget[id] = true
				}
			}
		}
		if len(forget) == 0 {
			return nil
		}
		rows, _ = tx.Query(ctx, `SELECT x FROM unnest($2::text[]) x WHERE NOT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = $1 AND d.device_id = x) ORDER BY x COLLATE "C"`, org, slices.Collect(maps.Keys(forget)))
		if elsewhere, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fmt.Errorf("deletion: %w", err)
		}
		var lines strings.Builder
		for _, id := range slices.Sorted(maps.Keys(forget)) {
			if key := keys[id]; key != "" {
				lines.WriteString("@key " + key + "\n")
			}
			lines.WriteString(id + " -\n")
		}
		return j.add(org, lines.String())
	})
	return elsewhere, err
}

// syncDir makes sure that a new file is still there after a power failure.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // it's from the settings
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// Left is a device that the journal has, and that isn't deleted again by itself.
type Left struct{ Device, Why string }

// Again returns those in the journal that are in the database all the same. A device that has a part now which isn't in the
// journal is left alone: the backup can be from before somebody undid that, and nobody has ever deleted that part. So is one that's a
// part of a device that isn't there, and one that has got something from another one, or has given it something.
func (j Journal) Again(ctx context.Context, q db.Querier, org string) (orders []Order, left []Left, err error) {
	if j.Dir == "" {
		return nil, nil, nil
	}
	at, _, groups, err := j.entries(org)
	if err != nil || len(at) == 0 {
		return nil, nil, err
	}
	// The alias follows every subsequent merge. merged_into can still be
	// the intermediate parent. If only that parent was deleted, the current
	// whole stays and every journaled descendant must be forgotten now.
	rows, err := q.Query(ctx, `SELECT d.device_id, coalesce(a.new_device_id, d.merged_into, ''), device_parts(d.org_id, d.device_id),
			ARRAY(SELECT p.other_device_id FROM parted_devices p WHERE p.org_id = d.org_id AND p.other_device_id <> '-undone' AND p.device_id = ANY (device_parts(d.org_id, d.device_id)))
		FROM devices d LEFT JOIN device_aliases a ON a.org_id = d.org_id AND a.old_device_id = d.device_id WHERE d.org_id = $1 AND d.device_id = ANY ($2) ORDER BY 1`, org, slices.Collect(maps.Keys(at)))
	if err != nil {
		return nil, nil, fmt.Errorf("deletion: %w", err)
	}
	kept := newStaying()
	var id, whole string
	var parts, others []string
	if _, err := pgx.ForEachRow(rows, []any{&id, &whole, &parts, &others}, func() error {
		_, both := at[whole]
		alone := func(p string) bool { _, ok := at[p]; return !ok }
		stranger := slices.IndexFunc(parts, alone)
		o := Order{Org: org, Device: id, How: Again, At: at[id], Parts: slices.Clone(parts), Links: slices.Clone(others)}
		for _, d := range append([]string{id}, parts...) {
			if g := groups[d]; g != "" && !slices.Contains(o.Groups, g) {
				o.Groups = append(o.Groups, g)
			}
		}
		stays := func(why string) {
			left = append(left, Left{id, why})
			kept.add(o)
		}
		switch {
		case whole != "" && both: // it goes with that one
		case whole != "":
			stays("it's a part of " + whole + " again, which nobody has deleted")
		case stranger >= 0:
			stays(parts[stranger] + " is a part of it again, which nobody has deleted")
		case slices.ContainsFunc(others, alone): // that was after an older backup had been restored, and before somebody deleted it there
			stays(hasOthers)
		default:
			orders = append(orders, o)
		}
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("deletion: %w", err)
	}
	orders, more := kept.with(orders)
	return orders, append(left, more...), nil
}

const hasOthers = "it has had something in this backup that's another one's, or the other way round"

// staying is what stays after a restore, though somebody had deleted it: the deletions that it was in, with one device of each,
// and the devices.
type staying struct {
	groups  map[string]string
	devices map[string]bool
}

func newStaying() staying { return staying{map[string]string{}, map[string]bool{}} }

func (s staying) add(o Order) {
	for _, d := range append([]string{o.Device}, o.Parts...) {
		s.devices[d] = true
	}
	for _, g := range o.Groups {
		if s.groups[g] == "" {
			s.groups[g] = o.Device
		}
	}
}

// with takes out the orders for what stays too: whatever was deleted together with something that stays, and whatever has had
// something of it. Otherwise what stays would lose what it had in common with them. That goes on until there's no other.
func (s staying) with(orders []Order) (rest []Order, left []Left) {
	for again := true; again; orders, rest = rest, nil {
		again = false
		for _, o := range orders {
			g := slices.IndexFunc(o.Groups, func(g string) bool { return s.groups[g] != "" })
			switch {
			case g >= 0:
				left = append(left, Left{o.Device, "it was deleted together with " + s.groups[o.Groups[g]] + ", which stays"})
			case slices.ContainsFunc(o.Links, func(d string) bool { return s.devices[d] }):
				left = append(left, Left{o.Device, hasOthers})
			default:
				rest = append(rest, o)
				continue
			}
			s.add(o)
			again = true
		}
	}
	return orders, left
}

// With returns those of some orders that aren't carried out because another one was refused.
func With(refused Order, others []Order) []Left {
	s := newStaying()
	s.add(refused)
	_, left := s.with(others)
	return left
}

// Together sorts orders into those that are only carried out together, or not at all: for devices that somebody deleted in one go,
// and for those of which one has had something of the other.
func Together(orders []Order) (all [][]Order) {
	in := make([]int, len(orders)) // the first order of those that each one goes with
	root := func(n int) int {
		for in[n] != n {
			n = in[n]
		}
		return n
	}
	join := func(a, b int) {
		a, b = root(a), root(b)
		in[max(a, b)] = min(a, b)
	}
	groups, devices := map[string]int{}, map[string]int{}
	for n, o := range orders {
		in[n] = n
		for _, d := range append([]string{o.Device}, o.Parts...) {
			devices[d] = n
		}
		for _, g := range o.Groups {
			if first, ok := groups[g]; ok {
				join(first, n)
			} else {
				groups[g] = n
			}
		}
	}
	for n, o := range orders {
		for _, d := range o.Links {
			if other, ok := devices[d]; ok {
				join(other, n)
			}
		}
	}
	at := map[int]int{}
	for n, o := range orders {
		r := root(n)
		if _, ok := at[r]; !ok {
			at[r] = len(all)
			all = append(all, nil)
		}
		all[at[r]] = append(all[at[r]], o)
	}
	return all
}

// read returns the devices in the journal, and when each was deleted.
func (j Journal) read(org string) (map[string]time.Time, error) {
	at, _, _, err := j.entries(org)
	return at, err
}

// Missing reports whether this installation has no journal for the organization.
func (j Journal) Missing(org string) (bool, error) {
	name, err := j.file(org)
	if err != nil {
		return false, err
	}
	info, err := os.Stat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return info.Size() == 0, nil
}

// A fresh installation may have no file. Once a write succeeded an absent
// or empty journal is an error, including during catch-up.
func checkFile(name string) error {
	if _, err := os.Stat(name + ".required"); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	info, err := os.Stat(name)
	if err != nil {
		return err
	}
	if info.Size() == 0 {
		return errors.New("empty deletion journal")
	}
	return nil
}

// A restored copy of an unacknowledged deletion can append its entry
// again after a cancellation. Only the first occurrence of a key counts.
// Old two-field journals and journals without group IDs keep their original behavior.
//
// Once one of a deletion is forgotten, all of it is. Whoever forgets one writes that for each of them. But the version before only
// knows of the one, and the disk can be full after the first line.
func (j Journal) entries(org string, collected ...map[string]bool) (map[string]time.Time, map[string]string, map[string]string, error) {
	name, err := j.file(org)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := checkFile(name); err != nil {
		return nil, nil, nil, err
	}
	f, err := os.Open(name) //nolint:gosec // checked organization
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil, nil
	}
	if err != nil {
		return nil, nil, nil, err
	}
	defer func() { _ = f.Close() }()
	at := map[string]time.Time{}
	keys := map[string]string{}
	groups := map[string]string{}
	over := map[string]bool{} // the groups of which one was forgotten
	seen := map[string]bool{}
	if len(collected) > 0 {
		seen = collected[0]
	}
	var pendingKey, pendingGroup string
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) == 2 && fields[0] == "@group" && len(fields[1]) == 36 {
			pendingGroup = fields[1]
			pendingKey = ""
			continue
		}
		if len(fields) == 2 && fields[0] == "@key" && len(fields[1]) == 36 {
			pendingKey = fields[1]
			continue
		}
		key, group := pendingKey, pendingGroup
		pendingKey, pendingGroup = "", ""
		if len(fields) < 2 || len(fields) > 3 || !plain.MatchString(fields[0]) {
			continue
		}
		id, stamp := fields[0], fields[1]
		if len(fields) == 3 {
			key = fields[2]
			if len(key) != 36 {
				continue
			}
		}
		if stamp == "-" {
			if key == "" || keys[id] == key {
				if g := groups[id]; g != "" {
					over[g] = true
				}
				delete(at, id)
				delete(keys, id)
				delete(groups, id)
			}
			if key != "" {
				seen[key] = true
			}
			continue
		}
		if when, err := time.Parse(time.RFC3339Nano, stamp); err == nil && (key == "" || !seen[key]) {
			at[id], keys[id] = when, key
			if group != "" {
				groups[id] = group
			} else {
				delete(groups, id)
			}
			seen[key] = true
		}
	}
	for id, g := range groups {
		if over[g] {
			delete(at, id)
			delete(keys, id)
			delete(groups, id)
		}
	}
	return at, keys, groups, lines.Err()
}
