package ingest

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Every packet that shows a MAC using an address says who has it, and all of them are kept for days
// while two hosts are after the same one. So one device could make the inventory remember millions,
// and look at them again with each message. What's overheard is thinned out for that: a MAC only counts
// as using an address once in a while. The other packets still show that it's there. The answers to an
// eye's own questions always count, because they're what ends such a dispute.
//
// The same goes for names. A device can call itself something else with every packet, and each time
// would be an event.
//
// What has counted is in the database, so delivering a message again changes nothing.
const (
	// userEvery is how long a MAC doesn't count again at an address, for each eye, and usersEach how
	// many MACs can count there in that time.
	userEvery = 5 * time.Minute
	usersEach = 8
	// namesIn is how long a device's names are counted for, and namesEach how many of one kind it can
	// have in that time.
	namesIn   = time.Hour
	namesEach = 6
	// overheardKept is how long that's remembered, after the stretch began.
	overheardKept = 2 * chassisIn
)

// saying is something that counts once in a stretch of time.
type saying struct {
	eye, subject string
	stretch      time.Time
	said         string
}

// count finds out which sayings of a kind there's room for: at most so many for each subject and
// stretch. It returns those that are new, and those that had counted before.
func (e *evidence) count(ctx context.Context, tx pgx.Tx, kind string, most int, list []saying) (fresh, known map[saying]bool, err error) {
	fresh, known = map[saying]bool{}, map[saying]bool{}
	if len(list) == 0 {
		return fresh, known, nil
	}
	list = slices.Clone(list)
	slices.SortStableFunc(list, func(a, b saying) int { // in one order, so that two processes can't wait for each other
		return cmp.Or(cmp.Compare(a.eye, b.eye), cmp.Compare(a.subject, b.subject), a.stretch.Compare(b.stretch))
	})
	var eyes, subjects, said []string
	var stretches []time.Time
	for _, s := range list {
		if known[s] {
			continue
		}
		known[s] = true
		eyes, subjects, stretches, said = append(eyes, s.eye), append(subjects, s.subject), append(stretches, s.stretch), append(said, s.said)
	}
	clear(known)
	rows, _ := tx.Query(ctx, `
		WITH x AS (SELECT * FROM unnest($3::text[], $4::text[], $5::timestamptz[], $6::text[]) WITH ORDINALITY AS u (eye, subject, stretch, said, n)),
		had AS (SELECT o.eye_id, o.subject, o.stretch, o.said FROM overheard o JOIN (SELECT DISTINCT eye, subject, stretch FROM x) s
			ON o.org_id = $1 AND o.eye_id = s.eye AND o.kind = $2 AND o.subject = s.subject AND o.stretch = s.stretch),
		added AS (INSERT INTO overheard (org_id, eye_id, kind, subject, stretch, said)
			SELECT $1, y.eye, $2, y.subject, y.stretch, y.said
			FROM (SELECT x.*, row_number() OVER (PARTITION BY eye, subject, stretch ORDER BY n) AS place FROM x
				WHERE NOT EXISTS (SELECT 1 FROM had h WHERE (h.eye_id, h.subject, h.stretch, h.said) = (x.eye, x.subject, x.stretch, x.said))) y
			WHERE y.place + (SELECT count(*) FROM had h WHERE (h.eye_id, h.subject, h.stretch) = (y.eye, y.subject, y.stretch)) <= $7
			ORDER BY y.n ON CONFLICT DO NOTHING RETURNING eye_id, subject, stretch, said)
		SELECT eye_id, subject, stretch, said, true FROM added
		UNION ALL SELECT x.eye, x.subject, x.stretch, x.said, false FROM x JOIN had h ON (h.eye_id, h.subject, h.stretch, h.said) = (x.eye, x.subject, x.stretch, x.said)`,
		string(e.batch.Org), kind, eyes, subjects, stretches, said, most)
	var s saying
	var isNew bool
	if _, err := pgx.ForEachRow(rows, []any{&s.eye, &s.subject, &s.stretch, &s.said, &isNew}, func() error {
		s.stretch = s.stretch.UTC()
		if isNew {
			fresh[s] = true
		} else {
			known[s] = true
		}
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("ingest: counting what was overheard: %w", err)
	}
	return fresh, known, nil
}

// thinUsers takes the addresses out of the overheard observations that say nothing new.
func (e *evidence) thinUsers(ctx context.Context, tx pgx.Tx) error {
	byTime := make([]int, 0, len(e.batch.Observations))
	of := map[int]saying{}
	for i, o := range e.batch.Observations {
		switch o.Method {
		case identity.MethodARP, identity.MethodDHCP:
		default:
			continue // and there are no disputes over IPv6 addresses
		}
		key, err := identity.ScopeAddr(o.Space, o.Link, o.IP)
		if err != nil || o.MAC.IsZero() {
			continue
		}
		at, _ := hold(o.ObservedAt, o.ReceivedAt)
		of[i] = saying{o.Reporter, string(key.Space) + " " + string(key.Link) + " " + key.IP.String(), at.Truncate(userEvery), o.MAC.String()}
		byTime = append(byTime, i)
	}
	slices.SortStableFunc(byTime, func(a, b int) int {
		return e.batch.Observations[a].ObservedAt.Compare(e.batch.Observations[b].ObservedAt)
	})
	var list []saying
	for _, i := range byTime {
		list = append(list, of[i])
	}
	fresh, _, err := e.count(ctx, tx, "user", usersEach, list)
	if err != nil {
		return err
	}
	for _, i := range byTime {
		if fresh[of[i]] {
			delete(fresh, of[i]) // the first one counts
			continue
		}
		e.ignore("seen_there_already")
		e.batch.Observations[i].IP = netip.Addr{}
	}
	return nil
}

// thinNames takes the names out of the batch that there's no room for.
func (e *evidence) thinNames(ctx context.Context, tx pgx.Tx) error {
	of := make([]saying, len(e.batch.Names))
	var list []saying
	// A sign-in server is no eye, and has limits of its own.
	bySignIn := func(n identity.NameObservation) bool { return n.Source == identity.NameSignIn }
	for i, n := range e.batch.Names {
		if bySignIn(n) {
			continue
		}
		whose := n.MAC.String()
		if n.MAC.IsZero() {
			whose = n.IP.Unmap().String()
		}
		at, _ := hold(n.ObservedAt, n.ReceivedAt)
		of[i] = saying{n.Reporter, string(n.Source) + " " + string(n.Space) + " " + whose, at.Truncate(namesIn), n.Name}
		if !n.Reflected {
			list = append(list, of[i])
		}
	}
	fresh, known, err := e.count(ctx, tx, "name", namesEach, list)
	if err != nil {
		return err
	}
	names := e.batch.Names[:0:0]
	for i, n := range e.batch.Names {
		if bySignIn(n) || n.Reflected || fresh[of[i]] || known[of[i]] {
			names = append(names, n)
		} else {
			e.ignore("renamed_too_often")
		}
	}
	e.batch.Names = names
	return nil
}
