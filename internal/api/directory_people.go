package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/api/directory"
)

// What a directory says about people who have signed in to the network: their full name and their department. It comes with the computers:
// from the same source, with the same login, and once a day in the same session. So it needs no setting, and no password more. Only for people
// who sign in for the first time, there's a session of its own.
//
// Nobody else is ever asked about. Each question names the accounts by their permanent IDs, as the sign-ins have them, and only those of the
// domain that the source reads: another one's directory can't say anything about them.

const (
	// newcomersEvery is how often a session may begin only because of new people.
	newcomersEvery = 10 * time.Minute
	// peopleReadTime is how long asking may take, and peoplePause how long it waits between two questions.
	peopleReadTime = 5 * time.Minute
	peoplePause    = 50 * time.Millisecond
	// mostPeople is of how many a source is asked at once.
	mostPeople = 50_000
	// peopleStored is how many are stored at a time, and peopleIndexed how many of their devices are indexed again.
	peopleStored  = 500
	peopleIndexed = 100
)

// peopleAnswer is of whom a directory was asked, and whom of them it has. If it broke off, it's what was answered until then.
type peopleAnswer struct {
	asked []string
	found []directory.KnownPerson
	// nobody is true if it broke off before the first answer.
	nobody bool
}

// knownPeople are the accounts x of people of a domain $2 who have signed in to the network. A permanent ID has nothing after the account's number.
const knownPeople = `x.org_id = $1 AND x.kind = 'person' AND starts_with(x.identity_key, $2 || '-')`

// neverAsked is true for an account x that no directory was asked about.
const neverAsked = `NOT EXISTS (SELECT 1 FROM directory_people p WHERE p.org_id = x.org_id AND p.identity_key = x.identity_key)`

// askForPeople asks about everybody who is known from a sign-in, or only about new ones. That it fails says nothing about the computers.
func (s *Server) askForPeople(ctx context.Context, session *directory.Session, r *computerSourceRow, domain string, onlyNew bool) (out peopleAnswer) {
	ctx, cancel := context.WithTimeout(ctx, peopleReadTime)
	defer cancel()
	failed := func(err error) {
		s.log.WarnContext(ctx, "couldn't read the names of people from a directory", "source", r.id, "error", err)
	}
	which := ""
	if onlyNew {
		which = ` AND ` + neverAsked
	}
	rows, _ := s.pool.Query(ctx, `SELECT DISTINCT x.identity_key FROM signin_seen x WHERE `+knownPeople+which+` ORDER BY 1 LIMIT $3`, r.orgID, domain, mostPeople)
	sids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		failed(err)
		return out
	}
	if err := session.ReadPeople(ctx, sids, peoplePause, func(asked []string, found []directory.KnownPerson) error {
		out.asked, out.found = append(out.asked, asked...), append(out.found, found...)
		return nil
	}); err != nil {
		out.nobody = len(out.asked) == 0
		failed(err)
	}
	// No directory can have an ID that isn't one. It's written down like somebody who isn't there, or it would be new for ever.
	for _, id := range sids {
		if !directory.IsID(id) {
			out.asked = append(out.asked, id)
		}
	}
	return out
}

// askForNewcomers asks about people who have signed in for the first time, without waiting for the next day. It's also how the first names
// come, if the computers were read before there was any of this.
func (s *Server) askForNewcomers(ctx context.Context) error {
	now := s.now()
	rows, _ := s.pool.Query(ctx, computerSourceSelect+`
		WHERE s.enabled AND s.failing_since IS NULL AND s.last_good_at IS NOT NULL AND s.domain_sid <> '' AND (s.people_next_at IS NULL OR s.people_next_at <= $1)
			AND EXISTS (SELECT 1 FROM signin_seen x WHERE x.org_id = s.org_id AND x.kind = 'person' AND starts_with(x.identity_key, s.domain_sid || '-') AND `+neverAsked+`)
		ORDER BY s.org_id, s.source_id`, now)
	due, err := pgx.CollectRows(rows, scanComputerSource)
	if err != nil {
		return fmt.Errorf("listing directories to ask about new people: %w", err)
	}
	for _, r := range due {
		if err := s.askAboutNewcomers(ctx, r, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) askAboutNewcomers(ctx context.Context, r *computerSourceRow, now time.Time) error {
	next := func(wait time.Duration) error {
		if _, err := s.pool.Exec(ctx, `UPDATE directory_computer_sources SET people_next_at = $3 WHERE org_id = $1 AND source_id = $2`, r.orgID, r.id, now.Add(wait)); err != nil {
			return fmt.Errorf("writing down when a directory is asked about people again: %w", err)
		}
		return nil
	}
	// Before anything is sent, so that something that fails can't repeat itself every minute.
	if err := next(newcomersEvery); err != nil {
		return err
	}
	asking, cancel := context.WithTimeout(ctx, peopleReadTime)
	defer cancel()
	session, _, _, err := s.openComputerSource(asking, r, true)
	if err != nil {
		s.log.WarnContext(ctx, "couldn't ask a directory about new people", "source", r.id, "error", err)
		wait := computerRetryEvery
		if notYet := (*notYetError)(nil); errors.As(err, &notYet) {
			wait = max(wait, notYet.wait)
		} else if directory.WhyOf(err) == directory.Refused {
			wait = refusalKeeps
		}
		return next(wait)
	}
	defer session.Close()
	a := s.askForPeople(asking, session, r, r.domainSID, true)
	if a.nobody {
		if err := next(computerRetryEvery); err != nil {
			return err
		}
	}
	return s.storePeople(ctx, r, now, a)
}

// storePeople writes down what a directory has said about people, in portions. began is when it was asked.
func (s *Server) storePeople(ctx context.Context, r *computerSourceRow, began time.Time, a peopleAnswer) error {
	by := map[string]directory.KnownPerson{}
	for _, p := range a.found {
		by[p.SID] = p
	}
	for some := range slices.Chunk(a.asked, peopleStored) {
		if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return storeSomePeople(ctx, tx, r, began, some, by) }); err != nil {
			return fmt.Errorf("storing the names of people: %w", err)
		}
	}
	return nil
}

// forgetPeople forgets those without a sign-in, whichever directory has said their name, and whether or not it's still read. The database does
// that itself. But if somebody's last two sign-ins go at the same moment, each of the two that delete them still sees the other one.
func (s *Server) forgetPeople(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM directory_people p
		WHERE NOT EXISTS (SELECT 1 FROM signin_seen x WHERE x.org_id = p.org_id AND x.kind = 'person' AND x.identity_key = p.identity_key)`); err != nil {
		return fmt.Errorf("forgetting people without a sign-in: %w", err)
	}
	return nil
}

// storeSomePeople is storePeople for some of those who were asked about. found are all that the directory has.
//
// A login that may not read a name sees an empty one. So if nobody at all has a text, that's what it is, and what's there stays. And of two
// directories for one domain, the one that says less takes nothing away from the other.
func storeSomePeople(ctx context.Context, tx pgx.Tx, r *computerSourceRow, began time.Time, asked []string, found map[string]directory.KnownPerson) error {
	blind := true
	for _, p := range found {
		blind = blind && p.FullName == "" && p.Department == ""
	}
	// If somebody has turned it off, deleted it or changed it meanwhile, this is an answer to something else.
	if same, err := tx.Exec(ctx, `SELECT FROM directory_computer_sources WHERE org_id = $1 AND source_id = $2 AND revision = $3 AND enabled FOR KEY SHARE`, r.orgID, r.id, r.revision); err != nil || same.RowsAffected() == 0 {
		return err
	}
	// Only of those whose sign-ins are still here. They stay until this is written, or somebody who's deleted right now would come back. One
	// that's just being deleted doesn't count any more, and nobody waits for it.
	rows, _ := tx.Query(ctx, `SELECT x.identity_key FROM signin_seen x WHERE x.org_id = $1 AND x.kind = 'person' AND x.identity_key = ANY ($2) FOR KEY SHARE SKIP LOCKED`, r.orgID, asked)
	there := map[string]bool{}
	var key string
	if _, err := pgx.ForEachRow(rows, []any{&key}, func() error { there[key] = true; return nil }); err != nil {
		return err
	}
	var has, names, departments, hasNot []string
	for _, id := range asked { // in the order in which everybody takes them
		switch p, ok := found[id]; {
		case !there[id]:
		case ok:
			has, names, departments = append(has, id), append(names, p.FullName), append(departments, p.Department)
		default:
			hasNot = append(hasNot, id)
		}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO directory_people AS d (org_id, identity_key, source_id, full_name, department, asked_at, found_at)
			SELECT $1, x.id, $2, x.name, x.department, $3, $3 FROM unnest($4::text[], $5::text[], $6::text[]) AS x (id, name, department) ORDER BY x.id COLLATE "C"
		ON CONFLICT (org_id, identity_key) DO UPDATE SET
			source_id = CASE WHEN EXCLUDED.full_name = '' AND d.full_name <> '' OR EXCLUDED.department = '' AND d.department <> '' THEN d.source_id ELSE EXCLUDED.source_id END,
			full_name = CASE WHEN EXCLUDED.full_name = '' AND ($7 OR d.source_id <> EXCLUDED.source_id) THEN d.full_name ELSE EXCLUDED.full_name END,
			department = CASE WHEN EXCLUDED.department = '' AND ($7 OR d.source_id <> EXCLUDED.source_id) THEN d.department ELSE EXCLUDED.department END,
			asked_at = EXCLUDED.asked_at, found_at = EXCLUDED.found_at, missed_reads = 0, last_miss_at = NULL, gone_at = NULL`,
		r.orgID, r.id, began, has, names, departments, blind); err != nil {
		return err
	}
	// A directory says nothing about what a login may not see, and leaves it out. So if it has nobody at all, that says nothing.
	if _, err := tx.Exec(ctx, `
		INSERT INTO directory_people AS d (org_id, identity_key, source_id, asked_at)
			SELECT $1, x.id, $2, $3 FROM unnest($4::text[]) AS x (id) ORDER BY x.id COLLATE "C"
		ON CONFLICT (org_id, identity_key) DO UPDATE SET asked_at = EXCLUDED.asked_at, missed_reads = d.missed_reads + 1, last_miss_at = EXCLUDED.asked_at,
			gone_at = CASE WHEN d.missed_reads + 1 >= 2 THEN EXCLUDED.asked_at END
		WHERE $5 AND d.source_id = EXCLUDED.source_id AND d.found_at IS NOT NULL AND d.gone_at IS NULL AND (d.last_miss_at IS NULL OR d.last_miss_at <= $6)`,
		r.orgID, r.id, began, hasNot, len(found) > 0, began.Add(-computerMissInterval)); err != nil {
		return err
	}
	return nil
}

// indexChangedPeople has the devices of people indexed again whose name or department is another one. A department with hundreds of
// devices can get another name, so that's in portions. What's left is in the database, and goes on from there.
func (s *Server) indexChangedPeople(ctx context.Context) error {
	for more := true; more; {
		if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) (err error) {
			more, err = indexSomeOfThem(ctx, tx)
			return err
		}); err != nil {
			return fmt.Errorf("indexing the devices of people anew: %w", err)
		}
	}
	return nil
}

func indexSomeOfThem(ctx context.Context, tx pgx.Tx) (more bool, err error) {
	var org, change, person, after string
	err = tx.QueryRow(ctx, `SELECT org_id, change_id, identity_key, after_device FROM directory_people_changed ORDER BY org_id, change_id LIMIT 1 FOR UPDATE SKIP LOCKED`).
		Scan(&org, &change, &person, &after)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Those that could be theirs. The view would work it out for every device.
	rows, _ := tx.Query(ctx, `
		SELECT d.device_id FROM devices d WHERE d.org_id = $1 AND d.status NOT IN ('merged', 'retired') AND d.device_id COLLATE "C" > $3
			AND d.device_id IN (`+chosenFor(`c.person = $2`)+` UNION SELECT device_id FROM device_whose WHERE org_id = $1 AND person = $2)
		ORDER BY d.device_id COLLATE "C" LIMIT $4 FOR NO KEY UPDATE OF d`, org, person, after, peopleIndexed)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, err
	}
	if err := indexAgain(ctx, tx, org, ids); err != nil {
		return false, err
	}
	if len(ids) < peopleIndexed {
		_, err = tx.Exec(ctx, `DELETE FROM directory_people_changed WHERE org_id = $1 AND change_id = $2`, org, change)
	} else {
		_, err = tx.Exec(ctx, `UPDATE directory_people_changed SET after_device = $3 WHERE org_id = $1 AND change_id = $2`, org, change, ids[len(ids)-1])
	}
	return true, err
}
