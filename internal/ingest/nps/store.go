package nps

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/melonsmasher/panoptes/internal/ingest/refusals"
)

const day = 24 * time.Hour

// newPeople is how many people can sign in through a server for the first time in a day. On the first day of a place with 20,000, that's a third
// of them or more, and all of them if it only has one server and everybody comes. Only somebody with the server's key can make people up, and
// mostRows bounds what those take.
const newPeople = 20000

// mostRows is how many rows a server can add in a day: for each person on each device, one for the day and one for having been let in.
const mostRows = 50000

// An unrecognized policy must never be mistaken for a trusted one.
const otherPolicy = "(other)"

// The server row serializes all writers, including revocation and retries.
type writer struct {
	ahead bool
	pgx.Tx
	org, server                        string
	now                                time.Time
	people, waiting, stored, discarded int
	rows, hints                        int
	limited                            bool
	// budgets and devices, by day and MAC address, are there once load has read them: only a post with somebody refused needs them.
	budgets map[refusals.Kind]*budget
	devices map[[2]string]*deviceDay
}

func ticks(t time.Time) int64 { return t.Unix()*10000000 + int64(t.Nanosecond()/100) }

// Import stores what a server has sent, or nothing of it.
func (n *Importer) Import(ctx context.Context, hash string, p Post, now time.Time) (Answer, error) {
	var answer Answer
	if p.Gap != nil && p.Gap.Since.IsZero() && p.Gap.Until.IsZero() {
		p.Gap = nil
	}
	cutoff := now.Add(-90 * day)
	if p.Oldest.Before(cutoff) || p.Oldest.After(now.Add(10*time.Minute)) ||
		p.Gap != nil && (p.Gap.Since.Before(cutoff) || p.Gap.Until.Before(p.Gap.Since) || p.Gap.Until.After(now.Add(10*time.Minute))) {
		return answer, errSpan
	}
	err := pgx.BeginFunc(ctx, n.pool, func(tx pgx.Tx) error {
		// Rotation locks the receipt parent before touching the foreign
		// key on the source table. Take those locks in the same order.
		if _, err := tx.Exec(ctx, "LOCK TABLE ONLY public.signin_receipts IN ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
		w := writer{Tx: tx, now: now.UTC()}
		if err := tx.QueryRow(ctx, `SELECT org_id,server_id,CASE WHEN budget_day=$2 THEN new_people ELSE 0 END,CASE WHEN budget_day=$2 THEN day_rows ELSE 0 END,CASE WHEN budget_day=$2 THEN hint_rows ELSE 0 END
 FROM signin_servers WHERE key_hash=$1 FOR UPDATE`, hash, w.now.Format(time.DateOnly)).Scan(&w.org, &w.server, &w.people, &w.rows, &w.hints); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM signin_posts WHERE org_id=$1 AND server_id=$2 AND posted<=$3`, w.org, w.server, now.Add(-time.Minute)); err != nil {
			return err
		}
		// A rejected computer can choose its own name. Exhausting its
		// allowance must not delay an accepted event on the same page.
		var used, usedHints int
		if err := tx.QueryRow(ctx, `SELECT coalesce(sum(records),0),coalesce(sum(hints),0) FROM signin_posts WHERE org_id=$1 AND server_id=$2`, w.org, w.server).Scan(&used, &usedHints); err != nil {
			return err
		}
		list, bad, err := n.read(ctx, &w, p.Records)
		if err != nil {
			return err
		}
		answer.Refused = bad
		macs := make([]string, len(list))
		var asked []refusal
		for i, a := range list {
			if macs[i] = a.MAC; a.refused != nil {
				asked = append(asked, *a.refused)
			}
		}
		if len(asked) > 0 {
			if err := w.load(ctx, asked); err != nil {
				return err
			}
		}
		gone, err := w.deleted(ctx, macs)
		if err != nil {
			return err
		}
		var records, letIn []Record
		var refused, stored []refusal
		keep := func(f refusal, as admitted) {
			if refused = append(refused, f); as == onlyCounted {
				w.tooMany(f.kind)
				return
			}
			w.add(f)
			stored = append(stored, f)
		}
		cost, hints := bad, 0
		hintsOnly := true
		for _, a := range list {
			r, f := a.Record, a.refused
			hintsOnly = hintsOnly && a.kind == "hint"
			if a.kind == "hint" && hints+usedHints >= 5000 {
				answer.Refused++
				if f != nil {
					w.tooMany(f.kind)
				} else {
					w.limited = true
				}
				continue
			}
			late := f != nil && !f.at.After(gone[r.MAC])
			if a.somebody {
				// A receipt for each would fill the disk as well.
				as := onlyCounted
				if !late {
					as = w.admit(*f)
				}
				if as != byItself {
					answer.Accepted++
					if hints++; !late {
						keep(*f, as)
					}
					continue
				}
			}
			// Retain the original timestamp for deduplication, including when
			// we substitute arrival time for a clock that is an hour fast.
			tag, err := tx.Exec(ctx, `INSERT INTO signin_receipts VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, w.org, w.server, r.Number, ticks(r.At))
			if err != nil {
				return err
			}
			answer.Accepted++
			if tag.RowsAffected() == 0 {
				continue
			}
			if a.kind == "hint" {
				hints++
			} else {
				cost++
			}
			if r.At.After(now.Add(10 * time.Minute)) {
				r.At = w.now
				w.ahead = true
			}
			if f != nil && !late {
				keep(*f, w.admit(*f))
			}
			if a.somebody {
				continue
			}
			records = append(records, r)
			if a.kind == "person" && r.At.After(gone[r.MAC]) {
				letIn = append(letIn, r)
			}
		}
		// Heartbeats and hint-only posts always cost at least one. A pure
		// replay can be acknowledged even at the edge of the rolling limit.
		if cost == 0 && (hintsOnly || hints > 0 || answer.Refused > 0) {
			cost = 1
		}
		if used+cost > 5000 {
			return errBusy
		}
		if cost > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO signin_posts AS p VALUES($1,$2,$3,$4,$5)
 ON CONFLICT (org_id,server_id,posted) DO UPDATE SET records=p.records+excluded.records,hints=p.hints+excluded.hints`, w.org, w.server, now, cost, hints); err != nil {
				return err
			}
		}
		if p.Gap != nil {
			if _, err := tx.Exec(ctx, `INSERT INTO signin_gaps VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, w.org, w.server, p.Gap.Since, p.Gap.Until); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM signin_gaps WHERE ctid IN (
                SELECT ctid FROM signin_gaps WHERE org_id=$1 AND server_id=$2
                ORDER BY since DESC,until_at DESC OFFSET 100)`, w.org, w.server); err != nil {
				return err
			}
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM signin_waiting WHERE org_id=$1 AND server_id=$2 AND expires>$3 AND record->>'Event' IS DISTINCT FROM '6273'`, w.org, w.server, now).Scan(&w.waiting); err != nil {
			return err
		}
		holders, err := w.hold(ctx, macs)
		if err != nil {
			return err
		}
		if err := w.batch(ctx, records, holders, true); err != nil {
			return err
		}
		if err := w.letIn(ctx, letIn); err != nil {
			return err
		}
		if err := w.refuse(ctx, refused, stored, holders); err != nil {
			return err
		}
		if err := w.spent(ctx); err != nil {
			return err
		}
		return w.finish(ctx, len(p.Records), answer.Refused, &p.Oldest, p.From)
	})
	return answer, err
}

// arrived is a record that says something.
type arrived struct {
	Record
	// kind is as in signin_days. All refusals are hints there.
	kind string
	// refused is set for event 6273.
	refused *refusal
	// somebody says that it was a person who was refused, or a name that nobody knows, and no computer.
	somebody bool
}

// read takes the records apart. bad is how many of them say nothing.
func (n *Importer) read(ctx context.Context, w *writer, raws []json.RawMessage) (list []arrived, bad int, err error) {
	var known *accounts
	now := w.now
	for _, raw := range raws {
		var r Record
		if json.Unmarshal(raw, &r) != nil || r.Number <= 0 || r.At.Before(now.Add(-7*day)) || (r.At.After(now.Add(10*time.Minute)) && r.At.Before(now.Add(50*time.Minute))) || r.At.After(now.Add(70*time.Minute)) {
			bad++
			continue
		}
		// What somebody typed can be a password. It ends here.
		typed := r.Name
		r.Name = ""
		a := arrived{Record: r, kind: "hint", somebody: r.Event == 6273 && r.Host == ""}
		if a.somebody && known == nil {
			if known, err = n.accounts(ctx, w, w.org, now); err != nil {
				return nil, 0, err
			}
		}
		if r.Event == 6273 {
			f, ok := n.refused(w.org, typed, r, known)
			if !ok {
				bad++
				continue
			}
			if f.at.After(now.Add(10 * time.Minute)) {
				f.at = now
			}
			a.refused, a.MAC = &f, f.mac
			if a.somebody {
				a.Account, a.SID = "", "" // it's in f, if it's an account
			}
		}
		if !a.somebody {
			if a.kind, _ = a.classify(); a.kind == "" {
				bad++
				continue
			}
		}
		list = append(list, a)
	}
	return list, bad, nil
}

// mostUnknown is how many devices that nobody knows can wait with the name of a computer.
const mostUnknown = 1000

// wait keeps the last name that each device has given that nobody knows, for a day, in case it's known by then. Nothing is missing without that:
// signin_refusals has who was refused, and why, and a laptop at its login screen soon tries again. So the oldest go without a word.
func (w *writer) wait(ctx context.Context, records []Record) error {
	if len(records) == 0 {
		return nil
	}
	newest := map[string]Record{}
	for _, r := range records {
		if have, ok := newest[r.MAC]; !ok || ticks(r.At) > ticks(have.At) || ticks(r.At) == ticks(have.At) && r.Number > have.Number {
			newest[r.MAC] = r
		}
	}
	macs := slices.Sorted(maps.Keys(newest))
	numbers, at, raws := make([]int64, len(macs)), make([]int64, len(macs)), make([]string, len(macs))
	for i, mac := range macs {
		raw, err := json.Marshal(newest[mac])
		if err != nil {
			return fmt.Errorf("nps: %w", err)
		}
		numbers[i], at[i], raws[i] = newest[mac].Number, ticks(newest[mac].At), string(raw)
	}
	const theirs = `w.org_id=$1 AND w.server_id=$2 AND w.record->>'Event'='6273'`
	if _, err := w.Exec(ctx, `DELETE FROM signin_waiting w USING unnest($3::text[]::macaddr[],$4::bigint[],$5::bigint[]) x(mac,number,ticks)
 WHERE `+theirs+` AND w.mac=x.mac AND (w.ticks,w.number)<=(x.ticks,x.number)`, w.org, w.server, macs, numbers, at); err != nil {
		return fmt.Errorf("nps: replacing what waits: %w", err)
	}
	if _, err := w.Exec(ctx, `INSERT INTO signin_waiting SELECT $1::text,$2::text,x.mac,$3::timestamptz,x.number,x.ticks,x.record::jsonb FROM unnest($4::text[]::macaddr[],$5::bigint[],$6::bigint[],$7::text[]) x(mac,number,ticks,record)
 WHERE NOT EXISTS(SELECT FROM signin_waiting w WHERE `+theirs+` AND w.mac=x.mac)`, w.org, w.server, w.now.Add(day), macs, numbers, at, raws); err != nil {
		return fmt.Errorf("nps: having refused computers wait: %w", err)
	}
	if _, err := w.Exec(ctx, `DELETE FROM signin_waiting WHERE ctid IN (SELECT w.ctid FROM signin_waiting w WHERE `+theirs+` ORDER BY w.ticks DESC,w.number DESC OFFSET $3)`, w.org, w.server, mostUnknown); err != nil {
		return fmt.Errorf("nps: letting the oldest go: %w", err)
	}
	return nil
}

// letIn remembers on which devices people were let in, also on those where nothing else of that is stored: visitors', those that nobody knows, and
// two with one address. Somebody's name on such a device is nothing new, and it's still the name of somebody who's known.
func (w *writer) letIn(ctx context.Context, records []Record) error {
	if len(records) == 0 {
		return nil
	}
	if w.rows >= mostRows {
		w.limited = true
		return nil
	}
	n := len(records)
	macs, keys, accounts, last := make([]string, n), make([]string, n), make([]string, n), make([]time.Time, n)
	for i, r := range records {
		macs[i], keys[i], last[i] = r.MAC, r.SID, r.At
		accounts[i], _ = directoryName(r.Account)
	}
	// In one order, or two servers could wait for each other. Once a day is enough.
	rows, _ := w.Query(ctx, `INSERT INTO signin_let_in AS l (org_id, server_id, mac, identity_key, account, last_at)
		SELECT $1, $2, mac, key, account, last_at FROM (SELECT DISTINCT ON (mac, key) * FROM unnest($3::text[]::macaddr[], $4::text[], $5::text[], $6::timestamptz[]) x (mac, key, account, last_at) ORDER BY mac, key, last_at DESC) x
			WHERE account <> '' ORDER BY mac, key
		ON CONFLICT (org_id, server_id, mac, identity_key) DO UPDATE SET account = excluded.account, last_at = excluded.last_at
			WHERE excluded.last_at >= l.last_at + interval '1 day' OR excluded.last_at >= l.last_at AND excluded.account <> l.account
		RETURNING xmax = 0`, w.org, w.server, macs, keys, accounts, last)
	added, err := pgx.CollectRows(rows, pgx.RowTo[bool])
	if err != nil {
		return fmt.Errorf("nps: writing where people were let in: %w", err)
	}
	for _, is := range added {
		if is {
			w.rows++
		}
	}
	return nil
}

func (w *writer) finish(ctx context.Context, n, bad int, oldest *time.Time, from netip.Addr) error {
	_, err := w.Exec(ctx, `UPDATE signin_servers SET heard=CASE WHEN $4::timestamptz IS NULL THEN heard ELSE $3 END,
 oldest=coalesce($4,oldest),received=received+$5,refused=refused+$6,stored=stored+$7,budget_day=$8,new_people=$9,day_rows=$10,hint_rows=$11,
 clock_ahead_at=CASE WHEN $13 THEN $3 ELSE clock_ahead_at END,
 limited_at=CASE WHEN $12 THEN $3 ELSE limited_at END,
 sent_from_since=CASE WHEN sent_from IS DISTINCT FROM coalesce($14::inet,sent_from) THEN $3 ELSE sent_from_since END,sent_from=coalesce($14::inet,sent_from)
 WHERE org_id=$1 AND server_id=$2`, w.org, w.server, w.now, oldest, n, bad+w.discarded, w.stored, w.now.Format(time.DateOnly), w.people, w.rows, w.hints, w.limited, w.ahead, Inet(from))
	return err
}

// holder is who has a MAC address.
type holder struct {
	devices []string
	visitor bool
}

// one is the device that has it, or "" if there's none, or if nobody can tell which of several it was.
func (h holder) one() string {
	if len(h.devices) != 1 {
		return ""
	}
	return h.devices[0]
}

// hold acquires every device before any facts are written or a pending row is deleted.
// Use the inventory's C order even when two servers deliver opposite orders.
func (w *writer) hold(ctx context.Context, macs []string) (map[string]holder, error) {
	holders := map[string]holder{}
	if len(macs) == 0 {
		return holders, nil
	}
	rows, err := w.Query(ctx, `SELECT m.mac::text,d.device_id,is_visitor(d.org_id,d.device_id)
 FROM devices d JOIN device_macs m USING(org_id,device_id)
 WHERE m.org_id=$1 AND m.mac=ANY($2::text[]::macaddr[])
 ORDER BY d.device_id COLLATE "C" FOR KEY SHARE OF d`, w.org, macs)
	if err != nil {
		return nil, err
	}
	var address, id string
	var visitor bool
	_, err = pgx.ForEachRow(rows, []any{&address, &id, &visitor}, func() error {
		h := holders[address]
		h.visitor = h.visitor || visitor
		// One device can have a MAC address in several address spaces.
		if !slices.Contains(h.devices, id) {
			h.devices = append(h.devices, id)
		}
		holders[address] = h
		return nil
	})
	return holders, err
}

// batch stores who has signed in on the devices that hold has found.
func (w *writer) batch(ctx context.Context, records []Record, holders map[string]holder, queue bool) error {
	if len(records) == 0 {
		return nil
	}
	type identityDay struct{ mac, kind, key, date string }
	type dayKey struct {
		identityDay
		policy string
	}
	policies := make(map[identityDay]map[string]bool)
	type group struct {
		exists bool
		latest Record
		first  time.Time
		proven time.Time
		total  int
	}
	byDay := make(map[dayKey]*group)
	// missing are the MAC addresses of known devices with a sign-in that isn't stored, and when the last one was.
	missing := map[string]time.Time{}
	leave := func(r Record) {
		if kind, _ := r.classify(); kind != "hint" && r.At.After(missing[r.MAC]) {
			missing[r.MAC] = r.At
		}
	}
	// Preserve arrival order for the new-account budget.
	var groups []*group
	var known, unknown, later []Record
	var err error
	for _, r := range records {
		if !queue {
			tag, err := w.Exec(ctx, `DELETE FROM signin_waiting WHERE org_id=$1 AND server_id=$2 AND mac=$3 AND number=$4 AND ticks=$5`, w.org, w.server, r.MAC, r.Number, ticks(r.At))
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				continue
			}
		}
		h, found := holders[r.MAC]
		if found && (h.visitor || h.one() == "") {
			w.discarded += r.total()
			leave(r)
			continue
		}
		if !found && r.Event == 6273 {
			if queue {
				unknown = append(unknown, r)
			}
			continue
		}
		if !found {
			if queue {
				later = append(later, r)
			} else {
				w.discarded += r.total() // somebody has deleted the device since it was found, and that's no limit
			}
			continue
		}
		known = append(known, r)
		kind, key := r.classify()
		d := identityDay{r.MAC, kind, key, r.At.UTC().Format(time.DateOnly)}
		seen := policies[d]
		if seen == nil {
			var prior []string
			if err = w.QueryRow(ctx, `SELECT array_agg(policy) FROM signin_days
 WHERE org_id=$1 AND server_id=$2 AND mac=$3 AND kind=$4 AND identity_key=$5 AND day=$6`, w.org, w.server, d.mac, d.kind, d.key, d.date).Scan(&prior); err != nil {
				return err
			}
			seen = make(map[string]bool)
			for _, policy := range prior {
				seen[policy] = true
			}
			policies[d] = seen
		}
		n := len(seen)
		if _, ok := seen[otherPolicy]; ok {
			n--
		}
		if _, ok := seen[r.Policy]; !ok && n >= 4 {
			r.Policy = otherPolicy
		}
		k := dayKey{d, r.Policy}
		g := byDay[k]
		if g == nil {
			g = &group{first: r.since(), latest: r, exists: seen[r.Policy]}
			seen[r.Policy] = true
			byDay[k] = g
			groups = append(groups, g)
		}
		g.total += r.total()
		if r.since().Before(g.first) {
			g.first = r.since()
		}
		if kind == "computer" && r.proven() && r.At.After(g.proven) {
			g.proven = r.At
		}
		if ticks(r.At) > ticks(g.latest.At) || ticks(r.At) == ticks(g.latest.At) && r.Number > g.latest.Number {
			g.latest = r
		}
	}
	for _, g := range groups {
		stored, err := w.apply(ctx, g.latest, g.first, g.proven, g.total, g.exists)
		if err != nil {
			return err
		}
		if !stored {
			leave(g.latest)
		}
	}
	if err := w.join(ctx, known); err != nil {
		return err
	}
	if err := w.wait(ctx, unknown); err != nil {
		return err
	}
	if err := w.waitForDevice(ctx, later); err != nil {
		return err
	}
	if len(missing) == 0 {
		return nil
	}
	// Package whose has to know: it could have been the one that says whose the device is.
	addresses := slices.Sorted(maps.Keys(missing))
	times := make([]time.Time, len(addresses))
	for i, mac := range addresses {
		times[i] = missing[mac]
	}
	_, err = w.Exec(ctx, `INSERT INTO signin_taken AS t (org_id, mac, skipped_at) SELECT $1, x.mac, x.at FROM unnest($2::text[]::macaddr[], $3::timestamptz[]) x (mac, at) ORDER BY x.mac
 ON CONFLICT (org_id, mac) DO UPDATE SET skipped_at=greatest(t.skipped_at, excluded.skipped_at)`, w.org, addresses, times)
	return err
}

// apply stores what somebody did through one policy on one day, unless the server has reached a limit. proven is when a computer last proved who
// it is on that day, whatever came later.
func (w *writer) apply(ctx context.Context, r Record, first, proven time.Time, total int, exists bool) (stored bool, err error) {
	kind, key := r.classify()
	// Charge new rows to the UTC day of ingestion, even for late events.
	if !exists && (w.rows >= mostRows || kind == "hint" && w.hints >= 5000) {
		w.discarded += total
		w.limited = true
		return false, nil
	}
	if !exists && kind == "person" {
		var known bool
		if err = w.QueryRow(ctx, `SELECT EXISTS(SELECT FROM signin_days WHERE org_id=$1 AND server_id=$2 AND identity_key=$3 AND kind='person')`, w.org, w.server, key).Scan(&known); err != nil {
			return false, err
		}
		if !known {
			if w.people >= newPeople {
				w.limited = true
				w.discarded += total
				return false, nil
			}
			w.people++
		}
	}
	if !exists {
		w.rows++
		if kind == "hint" {
			w.hints++
		}
	}
	w.stored += total
	if r.Event == 6272 && strings.Contains(r.Account, "/") {
		r.Account = r.Account[strings.LastIndexByte(r.Account, '/')+1:]
	}
	_, err = w.Exec(ctx, `INSERT INTO signin_days AS d VALUES($1,$2,$3,$4,$5,$6,$7,$17,$8,$18,$9,$10,$11,$12,$13,$14,$15,$16,$19,$20)
 ON CONFLICT(org_id,server_id,mac,kind,identity_key,policy,day) DO UPDATE SET
 uncertain=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.uncertain ELSE d.uncertain END,
 proven_at=greatest(d.proven_at,excluded.proven_at),first_at=least(d.first_at,excluded.first_at),total=d.total+excluded.total,
last_at=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.last_at ELSE d.last_at END,
 number=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.number ELSE d.number END,
 ticks=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.ticks ELSE d.ticks END,
 account=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.account ELSE d.account END,
 nas=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.nas ELSE d.nas END,
 nas_address=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.nas_address ELSE d.nas_address END,
 port=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.port ELSE d.port END,
 authentication=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.authentication ELSE d.authentication END,
 provider=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.provider ELSE d.provider END`,
		w.org, w.server, r.MAC, kind, key, r.Policy, r.At.UTC().Format(time.DateOnly), r.At, r.Number, ticks(r.At), r.Account, r.NAS, r.NASAddress, r.Port, r.Authentication, r.Provider, first, total, kind == "hint" && r.Event == 6272, pgtype.Timestamptz{Time: proven, Valid: !proven.IsZero()})
	return err == nil, err
}
