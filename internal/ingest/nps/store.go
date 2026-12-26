package nps

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const day = 24 * time.Hour

// An unrecognized policy must never be mistaken for a trusted one.
const otherPolicy = "(other)"

// The server row serializes all writers, including revocation and retries.
type writer struct {
	ahead bool
	pgx.Tx
	org, server                        string
	now                                time.Time
	people, waiting, stored, discarded int
	rows, hints, waitingHints          int
	limited                            bool
}

func ticks(t time.Time) int64 { return t.Unix()*10000000 + int64(t.Nanosecond()/100) }

func Import(ctx context.Context, pool *pgxpool.Pool, hash string, p Post, now time.Time) (Answer, error) {
	var answer Answer
	if p.Gap != nil && p.Gap.Since.IsZero() && p.Gap.Until.IsZero() {
		p.Gap = nil
	}
	cutoff := now.Add(-90 * day)
	if p.Oldest.Before(cutoff) || p.Oldest.After(now.Add(10*time.Minute)) ||
		p.Gap != nil && (p.Gap.Since.Before(cutoff) || p.Gap.Until.Before(p.Gap.Since) || p.Gap.Until.After(now.Add(10*time.Minute))) {
		return answer, errSpan
	}
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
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
		var records []Record
		cost, hints := 0, 0
		hintsOnly := true
		for _, raw := range p.Records {
			var r Record
			if json.Unmarshal(raw, &r) != nil || r.Number <= 0 || r.At.Before(now.Add(-7*day)) || (r.At.After(now.Add(10*time.Minute)) && r.At.Before(now.Add(50*time.Minute))) || r.At.After(now.Add(70*time.Minute)) {
				answer.Refused++
				cost++
				continue
			}
			kind, _ := r.classify()
			if kind == "" {
				answer.Refused++
				cost++
				continue
			}
			hintsOnly = hintsOnly && kind == "hint"
			if kind == "hint" && hints+usedHints >= 5000 {
				answer.Refused++
				w.limited = true
				continue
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
			if kind == "hint" {
				hints++
			} else {
				cost++
			}
			if r.At.After(now.Add(10 * time.Minute)) {
				r.At = w.now
				w.ahead = true
			}
			records = append(records, r)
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
		if err := tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE record->>'Event'='6273') FROM signin_waiting WHERE org_id=$1 AND server_id=$2 AND expires>$3`, w.org, w.server, now).Scan(&w.waiting, &w.waitingHints); err != nil {
			return err
		}
		if err := w.batch(ctx, records, true); err != nil {
			return err
		}
		return w.finish(ctx, len(p.Records), answer.Refused, &p.Oldest)
	})
	return answer, err
}

func (w *writer) finish(ctx context.Context, n, bad int, oldest *time.Time) error {
	_, err := w.Exec(ctx, `UPDATE signin_servers SET heard=CASE WHEN $4::timestamptz IS NULL THEN heard ELSE $3 END,
 oldest=coalesce($4,oldest),received=received+$5,refused=refused+$6,stored=stored+$7,budget_day=$8,new_people=$9,day_rows=$10,hint_rows=$11,
 clock_ahead_at=CASE WHEN $13 THEN $3 ELSE clock_ahead_at END,
 limited_at=CASE WHEN $12 THEN $3 ELSE limited_at END
 WHERE org_id=$1 AND server_id=$2`, w.org, w.server, w.now, oldest, n, bad+w.discarded, w.stored, w.now.Format(time.DateOnly), w.people, w.rows, w.hints, w.limited, w.ahead)
	return err
}

// Acquire every device before writing any facts or deleting a pending row.
// Use the inventory's C order even when two servers deliver opposite orders.
func (w *writer) batch(ctx context.Context, records []Record, queue bool) error {
	if len(records) == 0 {
		return nil
	}
	macs := make([]string, len(records))
	for i, r := range records {
		macs[i] = r.MAC
	}
	rows, err := w.Query(ctx, `SELECT m.mac::text,d.device_id,is_visitor(d.org_id,d.device_id)
 FROM devices d JOIN device_macs m USING(org_id,device_id)
 WHERE m.org_id=$1 AND m.mac=ANY($2::text[]::macaddr[])
 ORDER BY d.device_id COLLATE "C" FOR KEY SHARE OF d`, w.org, macs)
	if err != nil {
		return err
	}
	owners := map[string]string{}
	var address, id string
	var visitor bool
	if _, err = pgx.ForEachRow(rows, []any{&address, &id, &visitor}, func() error {
		if previous, seen := owners[address]; visitor || seen && previous != id {
			owners[address] = ""
		} else {
			owners[address] = id
		}
		return nil
	}); err != nil {
		return err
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
	var known []Record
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
		owner, found := owners[r.MAC]
		if found && owner == "" {
			w.discarded++
			leave(r)
			continue
		}
		if !found {
			if !queue || w.waiting >= 20000 || r.Event == 6273 && w.waitingHints >= 1000 {
				w.discarded++
				w.limited = true
				continue
			}
			if r.Event == 6273 {
				w.waitingHints++
			}
			w.waiting++
			if _, err = w.Exec(ctx, `INSERT INTO signin_waiting VALUES($1,$2,$3,$4,$5,$6,$7)`, w.org, w.server, r.MAC, w.now.Add(day), r.Number, ticks(r.At), r); err != nil {
				return err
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
			g = &group{first: r.At, latest: r, exists: seen[r.Policy]}
			seen[r.Policy] = true
			byDay[k] = g
			groups = append(groups, g)
		}
		g.total++
		if r.At.Before(g.first) {
			g.first = r.At
		}
		if ticks(r.At) > ticks(g.latest.At) || ticks(r.At) == ticks(g.latest.At) && r.Number > g.latest.Number {
			g.latest = r
		}
	}
	for _, g := range groups {
		stored, err := w.apply(ctx, g.latest, g.first, g.total, g.exists)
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

// apply stores what somebody did through one policy on one day, unless the server has reached a limit.
func (w *writer) apply(ctx context.Context, r Record, first time.Time, total int, exists bool) (stored bool, err error) {
	kind, key := r.classify()
	// Charge new rows to the UTC day of ingestion, even for late events.
	if !exists && (w.rows >= 50000 || kind == "hint" && w.hints >= 5000) {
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
			if w.people >= 2000 {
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
	_, err = w.Exec(ctx, `INSERT INTO signin_days AS d VALUES($1,$2,$3,$4,$5,$6,$7,$17,$8,$18,$9,$10,$11,$12,$13,$14,$15,$16,$19)
 ON CONFLICT(org_id,server_id,mac,kind,identity_key,policy,day) DO UPDATE SET
 uncertain=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.uncertain ELSE d.uncertain END,
 first_at=least(d.first_at,excluded.first_at),total=d.total+excluded.total,
last_at=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.last_at ELSE d.last_at END,
 number=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.number ELSE d.number END,
 ticks=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.ticks ELSE d.ticks END,
 account=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.account ELSE d.account END,
 nas=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.nas ELSE d.nas END,
 nas_address=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.nas_address ELSE d.nas_address END,
 port=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.port ELSE d.port END,
 authentication=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.authentication ELSE d.authentication END,
 provider=CASE WHEN (excluded.ticks,excluded.number)>(d.ticks,d.number) THEN excluded.provider ELSE d.provider END`,
		w.org, w.server, r.MAC, kind, key, r.Policy, r.At.UTC().Format(time.DateOnly), r.At, r.Number, ticks(r.At), r.Account, r.NAS, r.NASAddress, r.Port, r.Authentication, r.Provider, first, total, kind == "hint" && r.Event == 6272)
	return err == nil, err
}
