package connected

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
)

const (
	// batch is how many addresses are worked out in one transaction.
	batch = 500
	// tablesKept is how long ingest keeps a run at least, after it has ended.
	tablesKept = 48 * time.Hour
)

// shared is an SQL condition: that two devices have an address m. Then nobody can say whose its times are.
const shared = `EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = m.org_id AND o.mac = m.mac AND o.device_id <> m.device_id)`

// visitors is an SQL condition: that an address m is a visitor's. None of their times are kept, as with sign-ins.
const visitors = `EXISTS (SELECT 1 FROM devices v WHERE v.org_id = m.org_id AND v.device_id = m.device_id AND v.visitor_since IS NOT NULL AND is_visitor(v.org_id, v.device_id))`

// Done is what a run has done. LeftOut is how many addresses it couldn't write anything about, and which others don't have to wait for.
type Done struct{ Changed, LeftOut int }

// Run writes down since when and until when the devices of an organization were connected. Only one may run at a time, and before anybody deletes
// old runs. If a part of it fails, it still does the others.
func Run(ctx context.Context, pool *pgxpool.Pool, org identity.OrgID, now time.Time) (done Done, err error) {
	if _, err := pool.Exec(ctx, `DELETE FROM connections c USING devices d JOIN device_macs m USING (org_id, device_id)
		WHERE d.org_id = $1 AND d.visitor_since IS NOT NULL AND is_visitor(d.org_id, d.device_id) AND c.org_id = $1 AND c.mac = m.mac AND NOT `+shared, org); err != nil {
		return done, fmt.Errorf("connected: forgetting visitors: %w", err)
	}
	// Of one that nobody has seen for days, everything is written down, unless it isn't over by that.
	rows, _ := pool.Query(ctx, `SELECT mac::text FROM (SELECT mac FROM locations WHERE org_id = $1 AND (current OR last_seen > $2)
		UNION SELECT mac FROM location_history WHERE org_id = $1 AND ended_at > $2
		UNION SELECT mac FROM connections WHERE org_id = $1 AND until_at IS NULL) x ORDER BY mac`, org, now.Add(-2*tablesKept))
	macs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return done, fmt.Errorf("connected: listing addresses: %w", err)
	}
	l := newLoader(org, now)
	var errs []error
	for some := range slices.Chunk(macs, batch) {
		if err := l.write(ctx, pool, some, &done); err != nil {
			errs = append(errs, fmt.Errorf("connected: working out when devices were there: %w", err))
		}
		if ctx.Err() != nil {
			break
		}
	}
	return done, errors.Join(errs...)
}

// write works out some addresses, and writes down what's new. If the database takes offence at one of them, the others are written without it: old
// readings are only deleted once this is through, so one address could stop that for good.
func (l *loader) write(ctx context.Context, pool *pgxpool.Pool, some []string, done *Done) error {
	var changed, leftOut int
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		// Nothing about a device may be left if it's deleted meanwhile. Holding the device isn't enough: an address can go over to another one, and
		// that one be deleted.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('deleting ' || $1, 0))`, l.org); err != nil {
			return err
		}
		rows, _ := tx.Query(ctx, `SELECT m.mac::text, `+shared+` FROM devices d JOIN device_macs m USING (org_id, device_id)
			WHERE m.org_id = $1 AND m.mac = ANY ($2::text[]::macaddr[]) AND NOT `+visitors+` ORDER BY d.device_id COLLATE "C" FOR KEY SHARE OF d`, l.org, some)
		var told, held []string
		var mac string
		var twice bool
		if _, err := pgx.ForEachRow(rows, []any{&mac, &twice}, func() error {
			if held = append(held, mac); !twice {
				told = append(told, mac)
			}
			return nil
		}); err != nil {
			return err
		}
		slices.Sort(held)
		// Of a shared one, no time goes on.
		written, now, err := l.times(ctx, tx, slices.Compact(held), told)
		if err != nil {
			return err
		}
		var old, fresh []Time
		for mac, list := range now {
			if !sound(list) {
				leftOut++
				continue
			}
			in := func(list []Time, t Time) bool { return slices.ContainsFunc(list, t.equal) }
			old = append(old, slices.DeleteFunc(slices.Clone(written[mac]), func(t Time) bool { return in(list, t) })...)
			fresh = append(fresh, slices.DeleteFunc(slices.Clone(list), func(t Time) bool { return in(written[mac], t) })...)
		}
		changed = len(fresh)
		return write(ctx, tx, l.org, old, fresh)
	})
	var refused *pgconn.PgError
	switch {
	case err == nil:
		done.Changed, done.LeftOut = done.Changed+changed, done.LeftOut+leftOut
	case !errors.As(err, &refused) || refused.Code[:2] != "23": // a constraint
		return err
	case len(some) == 1:
		done.LeftOut++
	default:
		half := len(some) / 2
		return errors.Join(l.write(ctx, pool, some[:half], done), l.write(ctx, pool, some[half:], done))
	}
	return nil
}

func write(ctx context.Context, tx pgx.Tx, org identity.OrgID, old, fresh []Time) error {
	byKey := func(a, b Time) int { return cmp.Or(cmp.Compare(a.MAC, b.MAC), a.From.Compare(b.From)) }
	slices.SortFunc(old, byKey)
	slices.SortFunc(fresh, byKey)
	// One with the same beginning is only changed, once an hour for everybody who's there.
	old = slices.DeleteFunc(old, func(t Time) bool { _, is := slices.BinarySearchFunc(fresh, t, byKey); return is })
	if len(old) > 0 {
		macs, from := make([]string, len(old)), make([]time.Time, len(old))
		for i, t := range old {
			macs[i], from[i] = t.MAC, t.From
		}
		if _, err := tx.Exec(ctx, `DELETE FROM connections c USING unnest($2::text[]::macaddr[], $3::timestamptz[]) x (mac, from_at)
			WHERE c.org_id = $1 AND c.mac = x.mac AND c.from_at = x.from_at`, org, macs, from); err != nil {
			return err
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	n := len(fresh)
	macs, from, heard, until, earlier, later := make([]string, n), make([]time.Time, n), make([]time.Time, n), make([]*time.Time, n), make([]bool, n), make([]bool, n)
	for i, t := range fresh {
		macs[i], from[i], heard[i], earlier[i], later[i] = t.MAC, t.From, t.Heard, t.Earlier, t.Later
		if !t.open() {
			until[i] = &t.Until
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO connections (org_id, mac, from_at, heard_until, until_at, or_earlier, or_later)
		SELECT $1::text, * FROM unnest($2::text[]::macaddr[], $3::timestamptz[], $4::timestamptz[], $5::timestamptz[], $6::boolean[], $7::boolean[])
		ON CONFLICT (org_id, mac, from_at) DO UPDATE SET heard_until = excluded.heard_until, until_at = excluded.until_at, or_earlier = excluded.or_earlier, or_later = excluded.or_later`,
		org, macs, from, heard, until, earlier, later)
	return err
}

// times works out the times of some addresses, by their runs and by what's written down. told are those whose runs count. Of what's written down,
// it returns what it has gone by. Whatever is older stays as it is.
func (l *loader) times(ctx context.Context, q db.Querier, macs, told []string) (written, now map[string][]Time, err error) {
	all, err := l.load(ctx, q, told)
	if err != nil {
		return nil, nil, err
	}
	if written, err = l.stored(ctx, q, macs, all); err != nil {
		return nil, nil, err
	}
	now = map[string][]Time{}
	for _, mac := range macs {
		k := all[mac]
		k.MAC, k.Written = mac, written[mac]
		now[mac] = k.times(l.now)
	}
	return written, now, nil
}

// List returns when some addresses were connected, the newest first, and at most so many. It's what's written down and what has happened since
// then, so it's never behind. It writes nothing.
func List(ctx context.Context, q db.Querier, org identity.OrgID, macs []string, now time.Time, most int) ([]Time, error) {
	l, out, known, err := latest(ctx, q, org, macs, now)
	if err != nil || l == nil {
		return nil, err
	}
	rows, _ := q.Query(ctx, `SELECT x.mac::text, c.from_at, c.heard_until, c.until_at, c.or_earlier, c.or_later FROM unnest($2::text[]::macaddr[]) x (mac)
		CROSS JOIN LATERAL (SELECT * FROM connections c WHERE c.org_id = $1 AND c.mac = x.mac ORDER BY c.from_at DESC LIMIT $3) c ORDER BY c.from_at DESC, x.mac LIMIT $3`, org, l, most+len(known))
	return newest(out, known, rows, most)
}

// Stretch is a time in which an address is of interest.
type Stretch struct {
	MAC          string
	Since, Until time.Time
}

const withinSQL = `SELECT DISTINCT x.mac::text, c.from_at, c.heard_until, c.until_at, c.or_earlier, c.or_later FROM unnest($2::text[]::macaddr[], $3::timestamptz[], $4::timestamptz[]) x (mac, since, until)
	CROSS JOIN LATERAL (
		SELECT * FROM connections a WHERE a.org_id = $1 AND a.mac = x.mac AND a.from_at > x.since AND a.from_at <= x.until
		UNION ALL (SELECT * FROM connections b WHERE b.org_id = $1 AND b.mac = x.mac AND b.from_at <= x.since ORDER BY b.from_at DESC LIMIT 1)) c
	WHERE c.heard_until >= x.since`

// Within returns the times of some addresses that have to do with any of these stretches, the newest first. It's like List, for many addresses of which
// only some moments matter.
func Within(ctx context.Context, q db.Querier, org identity.OrgID, stretches []Stretch, now time.Time) ([]Time, error) {
	if len(stretches) == 0 {
		return nil, nil
	}
	all := make([]string, len(stretches))
	for i, s := range stretches {
		all[i] = s.MAC
	}
	told, err := tellable(ctx, q, org, all)
	if err != nil {
		return nil, err
	}
	stretches = slices.DeleteFunc(slices.Clone(stretches), func(s Stretch) bool { _, is := slices.BinarySearch(told, s.MAC); return !is })
	var macs, recent []string
	since, until := make([]time.Time, len(stretches)), make([]time.Time, len(stretches))
	for i, s := range stretches {
		macs, since[i], until[i] = append(macs, s.MAC), s.Since, s.Until
		// Whatever is older is written down, unless ingest was off for days.
		if s.Until.After(now.Add(-2 * tablesKept)) {
			recent = append(recent, s.MAC)
		}
	}
	_, news, known, err := latest(ctx, q, org, recent, now)
	if err != nil {
		return nil, err
	}
	out := slices.DeleteFunc(news, func(t Time) bool {
		// Whoever signs in on a device that's there does so before its switch is read again.
		return !slices.ContainsFunc(stretches, func(s Stretch) bool {
			return s.MAC == t.MAC && !t.From.After(s.Until) && (t.Here || !t.Heard.Before(s.Since))
		})
	})
	// Times don't overlap, so before a stretch there's only one that can reach into it.
	rows, _ := q.Query(ctx, withinSQL, org, macs, since, until)
	return newest(out, known, rows, math.MaxInt)
}

// written is which time that's written down it is.
type written struct {
	mac  string
	from int64
}

func (t Time) written() written { return written{t.MAC, t.From.UnixMicro()} }

// tellable returns those of some addresses whose times can be told, in order.
func tellable(ctx context.Context, q db.Querier, org identity.OrgID, macs []string) ([]string, error) {
	rows, _ := q.Query(ctx, `SELECT mac::text FROM (SELECT DISTINCT m.mac FROM device_macs m WHERE m.org_id = $1 AND m.mac = ANY ($2::text[]::macaddr[]) AND NOT `+shared+` AND NOT `+visitors+`) x`, org, macs)
	told, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("connected: looking up addresses: %w", err)
	}
	slices.Sort(told)
	return told, nil
}

// latest works out the last times of some addresses. told are those of them whose times can be told, and known is what's written down of these
// times. It can also have been written down since it was read, and then it's there twice.
func latest(ctx context.Context, q db.Querier, org identity.OrgID, macs []string, now time.Time) (told []string, out []Time, known map[written]bool, err error) {
	if told, err = tellable(ctx, q, org, macs); err != nil {
		return nil, nil, nil, err
	}
	known = map[written]bool{}
	if len(told) == 0 {
		return nil, nil, known, nil
	}
	before, news, err := newLoader(org, now).times(ctx, q, told, told)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("connected: %w", err)
	}
	for _, mac := range told {
		if !sound(news[mac]) {
			continue
		}
		for _, t := range slices.Concat(before[mac], news[mac]) {
			known[t.written()] = true
		}
		out = append(out, news[mac]...)
	}
	return told, out, known, nil
}

// newest adds what's written down to some times, but for what's known of it already, and returns the newest ones.
func newest(out []Time, known map[written]bool, rows pgx.Rows, most int) ([]Time, error) {
	have, err := pgx.CollectRows(rows, scanTime)
	if err != nil {
		return nil, fmt.Errorf("connected: reading what's written down: %w", err)
	}
	for _, t := range have {
		if !known[t.written()] {
			out = append(out, t)
		}
	}
	slices.SortStableFunc(out, func(a, b Time) int { return cmp.Or(b.From.Compare(a.From), cmp.Compare(a.MAC, b.MAC)) })
	return out[:min(len(out), most)], nil
}

func scanTime(row pgx.CollectableRow) (t Time, err error) {
	var until *time.Time
	err = row.Scan(&t.MAC, &t.From, &t.Heard, &until, &t.Earlier, &t.Later)
	t.From, t.Heard, t.Until = t.From.UTC(), t.Heard.UTC(), timeOf(until)
	return t, err
}

// loader reads what the times go by.
type loader struct {
	org identity.OrgID
	now time.Time
	// switches are those that were asked about already. There are far more runs than readings, so those are read once.
	switches map[string]switchInfo
}

type switchInfo struct {
	site  string
	every time.Duration
	// polls are the readings of each table, in order, and unread is when it wasn't read although it should have been.
	polls  map[table][]time.Time
	unread map[table][]span
}

func newLoader(org identity.OrgID, now time.Time) *loader {
	return &loader{org: org, now: now, switches: map[string]switchInfo{}}
}

// runsSQL finds the runs of addresses at the places where ingest has located them. Any other switch has them on the way there. A place is a
// port or a LAG, and two switches can share a LAG. Once an address isn't located there any more, its run can go on: the port has turned out to
// lead to another switch.
const runsSQL = `
	WITH places AS MATERIALIZED (
		SELECT l.mac, l.infrastructure_device_id AS switch, l.port, l.since, 'infinity'::timestamptz AS until, coalesce(l.exact, false) AS exact FROM locations l WHERE l.org_id = $1 AND l.mac = ANY ($2::text[]::macaddr[])
		UNION ALL SELECT h.mac, h.infrastructure_device_id, h.port, h.since, greatest(h.ended_at, h.last_seen), coalesce(h.exact, false) FROM location_history h WHERE h.org_id = $1 AND h.mac = ANY ($2::text[]::macaddr[]) AND h.ended_at > $3),
	runs AS MATERIALIZED (
		SELECT r.*, coalesce(i.lag, r.port) AS place FROM forwarding_runs r
		LEFT JOIN infrastructure_interfaces i ON i.org_id = r.org_id AND i.infrastructure_device_id = r.infrastructure_device_id AND i.name = r.port
		WHERE r.org_id = $1 AND r.mac = ANY ($2::text[]::macaddr[])),
	at AS (
		SELECT r.mac, r.infrastructure_device_id, r.context, r.first_at, r.last_at, p.switch, p.port, bool_and(p.exact) AS exact, max(p.until) AS until
		FROM runs r LEFT JOIN infrastructure_interfaces t ON t.org_id = $1 AND t.infrastructure_device_id = r.infrastructure_device_id AND t.name = r.place
		JOIN places p ON p.mac = r.mac AND ((p.switch, p.port) = (r.infrastructure_device_id, r.place) OR (p.switch, p.port) = (t.twin_device, t.twin_port))
			AND r.first_at <= p.until AND coalesce(r.last_at, 'infinity') >= p.since
		GROUP BY 1, 2, 3, 4, 5, 6, 7)
	SELECT mac::text, infrastructure_device_id, context, switch, port, exact, first_at, last_at, nullif(until, 'infinity') FROM at ORDER BY mac, first_at`

// load reads what's known of some addresses beside what's written down.
func (l *loader) load(ctx context.Context, q db.Querier, macs []string) (map[string]known, error) {
	out := map[string]known{}
	if len(macs) == 0 {
		return out, nil
	}
	runs := map[string][]run{}
	rows, _ := q.Query(ctx, runsSQL, l.org, macs, l.now.Add(-2*tablesKept))
	var mac string
	var r run
	var last, until *time.Time
	if _, err := pgx.ForEachRow(rows, []any{&mac, &r.Table.Switch, &r.Table.Context, &r.Place.Switch, &r.Place.Port, &r.Exact, &r.First, &last, &until}, func() error {
		x := r
		x.First, x.Last, x.There, x.ended = x.First.UTC(), timeOf(last), last == nil, timeOf(until)
		runs[mac] = append(runs[mac], x)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading runs: %w", err)
	}
	if err := l.readings(ctx, q, runs); err != nil {
		return nil, err
	}
	k, err := l.about(ctx, q, runs)
	if err != nil {
		return nil, err
	}
	signIns, err := l.signIns(ctx, q, macs)
	if err != nil {
		return nil, err
	}
	for mac, list := range runs {
		k.MAC, k.Runs, k.SignIns = mac, list, signIns[mac]
		out[mac] = k
	}
	return out, nil
}

func timeOf(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.UTC()
}

// readings reads when the switches of these runs were read, and adds that to the runs.
func (l *loader) readings(ctx context.Context, q db.Querier, runs map[string][]run) error {
	var ask []string
	for _, list := range runs {
		for _, r := range list {
			if _, ok := l.switches[r.Table.Switch]; !ok {
				l.switches[r.Table.Switch] = switchInfo{polls: map[table][]time.Time{}, unread: map[table][]span{}}
				ask = append(ask, r.Table.Switch)
			}
		}
	}
	if len(ask) > 0 {
		rows, _ := q.Query(ctx, `SELECT d.infrastructure_device_id, d.site_id, coalesce(s.fdb_every, '5 minutes'), p.context, array_agg(p.polled_at ORDER BY p.polled_at)
			FROM infrastructure_devices d LEFT JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) JOIN forwarding_polls p USING (org_id, infrastructure_device_id)
			WHERE d.org_id = $1 AND d.infrastructure_device_id = ANY ($2) GROUP BY 1, 2, 3, 4`, l.org, ask)
		var t table
		var site string
		var every time.Duration
		var polls []time.Time
		if _, err := pgx.ForEachRow(rows, []any{&t.Switch, &site, &every, &t.Context, &polls}, func() error {
			info := l.switches[t.Switch]
			info.site, info.every = site, every
			list := make([]time.Time, len(polls))
			for i, at := range polls {
				list[i] = at.UTC()
			}
			info.polls[t], info.unread[t] = list, unreadIn(list, every)
			l.switches[t.Switch] = info
			return nil
		}); err != nil {
			return fmt.Errorf("reading when switches were read: %w", err)
		}
	}
	for mac, list := range runs {
		kept := list[:0]
		for _, r := range list {
			info := l.switches[r.Table.Switch]
			polls := info.polls[r.Table]
			// A run can have begun since the readings were listed. The next time will do for that one.
			if len(polls) == 0 || r.First.After(polls[len(polls)-1]) {
				continue
			}
			r.Site, r.Every, r.Oldest, r.Newest = info.site, info.every, polls[0], polls[len(polls)-1]
			if r.There {
				r.Last = r.Newest
			}
			if !r.ended.IsZero() && r.Last.After(r.ended) {
				i, there := slices.BinarySearchFunc(polls, r.ended, time.Time.Compare)
				if !there {
					i--
				}
				if i < 0 || polls[i].Before(r.First) {
					continue
				}
				// It's still in the table, so that isn't its own port.
				r.Last, r.There, r.Exact = polls[i], false, false
			}
			if i, _ := slices.BinarySearchFunc(polls, r.First, time.Time.Compare); i > 0 {
				r.Before = polls[i-1]
			}
			i, there := slices.BinarySearchFunc(polls, r.Last, time.Time.Compare)
			if there {
				i++
			}
			if i < len(polls) {
				r.After = polls[i]
			}
			kept = append(kept, r)
		}
		if runs[mac] = kept; len(kept) == 0 {
			delete(runs, mac)
		}
	}
	return nil
}

// about finds when the switches of these runs weren't read, and reads what the links of their ports say.
func (l *loader) about(ctx context.Context, q db.Querier, runs map[string][]run) (known, error) {
	k := known{Unread: map[table][]span{}, Links: map[place]link{}}
	var switches, ports []string
	asked := map[place]bool{}
	for _, list := range runs {
		for _, r := range list {
			k.Unread[r.Table] = l.switches[r.Table.Switch].unread[r.Table]
			if r.Exact && !asked[r.Place] {
				asked[r.Place] = true
				switches, ports = append(switches, r.Place.Switch), append(ports, r.Place.Port)
			}
		}
	}
	// A port that comes up was down before, so that counts as well.
	rows, _ := q.Query(ctx, `SELECT a.switch, a.port, s.link = 'up' AND s.missing_since IS NULL, coalesce(f.interfaces_at, s.link_by),
			ARRAY(SELECT c.month::timestamp AT TIME ZONE 'UTC' + x.at * interval '1 second' FROM port_changes c, unnest(c.at, c.unsure, c.what) x (at, unsure, what)
				WHERE c.org_id = $1 AND c.infrastructure_device_id = a.switch AND c.port = a.port AND c.month >= date_trunc('month', $4::timestamptz AT TIME ZONE 'UTC') AND x.what IN (1, 2) ORDER BY 1, x.unsure),
			ARRAY(SELECT x.unsure FROM port_changes c, unnest(c.at, c.unsure, c.what) x (at, unsure, what)
				WHERE c.org_id = $1 AND c.infrastructure_device_id = a.switch AND c.port = a.port AND c.month >= date_trunc('month', $4::timestamptz AT TIME ZONE 'UTC') AND x.what IN (1, 2)
				ORDER BY c.month::timestamp AT TIME ZONE 'UTC' + x.at * interval '1 second', x.unsure)
		FROM unnest($2::text[], $3::text[]) a (switch, port) JOIN port_states s ON s.org_id = $1 AND s.infrastructure_device_id = a.switch AND s.port = a.port
		LEFT JOIN infrastructure_state f ON f.org_id = $1 AND f.infrastructure_device_id = a.switch`, l.org, switches, ports, l.now.Add(-2*tablesKept))
	var p place
	var up bool
	var read time.Time
	var by []time.Time
	var unsure []int32
	if _, err := pgx.ForEachRow(rows, []any{&p.Switch, &p.Port, &up, &read, &by, &unsure}, func() error {
		x := link{Up: up, Read: read.UTC()}
		for i, at := range by {
			x.Lost = append(x.Lost, span{at.UTC().Add(-time.Duration(unsure[i]) * time.Second), at.UTC()})
		}
		k.Links[p] = x
		return nil
	}); err != nil {
		return k, fmt.Errorf("reading the links of ports: %w", err)
	}
	rows, _ = q.Query(ctx, `SELECT r.infrastructure_device_id, r.port, r.mac::text, r.first_at, r.last_at FROM unnest($2::text[], $3::text[]) a (switch, port)
		JOIN forwarding_runs r ON r.org_id = $1 AND r.infrastructure_device_id = a.switch AND r.port = a.port`, l.org, switches, ports)
	var o onPort
	var last *time.Time
	if _, err := pgx.ForEachRow(rows, []any{&p.Switch, &p.Port, &o.MAC, &o.First, &last}, func() error {
		if x, ok := k.Links[p]; ok {
			x.On = append(x.On, onPort{o.MAC, o.First.UTC(), timeOf(last)})
			k.Links[p] = x
		}
		return nil
	}); err != nil {
		return k, fmt.Errorf("reading who's on the ports: %w", err)
	}
	return k, nil
}

// signIns reads the sign-ins that are known to the second: the first and the last of each day.
func (l *loader) signIns(ctx context.Context, q db.Querier, macs []string) (map[string][]time.Time, error) {
	out := map[string][]time.Time{}
	rows, _ := q.Query(ctx, `SELECT DISTINCT d.mac::text, x.at FROM signin_days d, LATERAL (VALUES (d.first_at), (d.last_at)) x (at)
		WHERE d.org_id = $1 AND d.mac = ANY ($2::text[]::macaddr[]) AND d.kind <> 'hint' AND d.last_at > $3`, l.org, macs, l.now.Add(-2*tablesKept))
	var mac string
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&mac, &at}, func() error { out[mac] = append(out[mac], at.UTC()); return nil }); err != nil {
		return nil, fmt.Errorf("reading sign-ins: %w", err)
	}
	return out, nil
}

// storedSQL reads the times of some addresses since some moment, and the last one before that. They don't overlap, so none of the older ones can
// have anything to do with it. A year has thousands for each address, and this only touches those that it returns.
const storedSQL = `SELECT x.mac::text, c.from_at, c.heard_until, c.until_at, c.or_earlier, c.or_later FROM unnest($2::text[]::macaddr[], $3::timestamptz[]) x (mac, since)
	CROSS JOIN LATERAL (
		SELECT * FROM connections a WHERE a.org_id = $1 AND a.mac = x.mac AND a.from_at >= x.since
		UNION ALL (SELECT * FROM connections b WHERE b.org_id = $1 AND b.mac = x.mac AND b.from_at < x.since ORDER BY b.from_at DESC LIMIT 1)) c
	ORDER BY x.mac, c.from_at`

// stored reads what's written down of the time that the runs are about, and the last time before that.
func (l *loader) stored(ctx context.Context, q db.Querier, macs []string, all map[string]known) (map[string][]Time, error) {
	since := make([]time.Time, len(macs))
	for i, mac := range macs {
		since[i] = all[mac].since(l.now)
	}
	rows, _ := q.Query(ctx, storedSQL, l.org, macs, since)
	list, err := pgx.CollectRows(rows, scanTime)
	if err != nil {
		return nil, fmt.Errorf("reading what's written down: %w", err)
	}
	out := map[string][]Time{}
	for _, t := range list {
		out[t.MAC] = append(out[t.MAC], t)
	}
	return out, nil
}
