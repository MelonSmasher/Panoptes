package nps

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// mostWaiting is how many rows of a server wait for devices that nobody knows.
const mostWaiting = 20000

// waiting is how sign-ins wait for a device that nobody knows yet. Those of one account through one policy to one Wi-Fi are added up for each day,
// as they are once they're stored: phones sign in again and again, and many have addresses that nobody will ever know. So a few busy ones don't
// take the room of the others.
//
// The record is the newest one, and the row has its number and time. A version from before this reads it as one sign-in, and what it has written
// itself, without First and Times, is one here.
type waiting struct {
	Record
	First *time.Time `json:",omitempty"`
	Times int        `json:",omitempty"`
}

func scanWaiting(row pgx.CollectableRow) (Record, error) {
	var w waiting
	if err := row.Scan(&w); err != nil {
		return Record{}, fmt.Errorf("nps: reading what waits: %w", err)
	}
	if w.times = w.Times; w.First != nil {
		w.first = *w.First
	}
	return w.Record, nil
}

// sameWait is what those have in common that are added up.
type sameWait struct{ mac, kind, sid, policy, wifi, day string }

func (r *Record) sameWait() sameWait {
	kind, _ := r.classify()
	return sameWait{r.MAC, kind, r.SID, r.Policy, r.wifi(), r.At.UTC().Format(time.DateOnly)}
}

// with adds another one up.
func (r Record) with(o Record) Record {
	first, times := r.since(), r.total()+o.total()
	if o.since().Before(first) {
		first = o.since()
	}
	if ticks(o.At) > ticks(r.At) || ticks(o.At) == ticks(r.At) && o.Number > r.Number {
		r = o
	}
	r.first, r.times = first, times
	return r
}

// waitForDevice has sign-ins wait for a day, in case their device is known by then. The server's row is held, so nobody else adds anything to them.
func (w *writer) waitForDevice(ctx context.Context, records []Record) error {
	if len(records) == 0 {
		return nil
	}
	sums := map[sameWait]Record{}
	var order []sameWait // as they came, for the limit
	var macs, sids, policies []string
	for _, r := range records {
		k := r.sameWait()
		if have, ok := sums[k]; ok {
			sums[k] = have.with(r)
			continue
		}
		sums[k], order = r, append(order, k)
		macs, sids, policies = append(macs, r.MAC), append(sids, r.SID), append(policies, r.Policy)
	}
	rows, _ := w.Query(ctx, `SELECT record FROM signin_waiting WHERE org_id=$1 AND server_id=$2 AND mac=ANY($3::text[]::macaddr[]) AND expires>$4
 AND record->>'Event'='6272' AND record->>'SID'=ANY($5) AND record->>'Policy'=ANY($6)`, w.org, w.server, macs, w.now, sids, policies)
	there, err := pgx.CollectRows(rows, scanWaiting)
	if err != nil {
		return err
	}
	joined := map[sameWait]int{}
	for _, r := range there {
		k := r.sameWait()
		if _, ok := sums[k]; !ok {
			continue
		}
		// If it's just being deleted with its device, it isn't there any more, and doesn't come back.
		tag, err := w.Exec(ctx, `DELETE FROM signin_waiting WHERE org_id=$1 AND server_id=$2 AND mac=$3 AND number=$4 AND ticks=$5`, w.org, w.server, r.MAC, r.Number, ticks(r.At))
		if err != nil {
			return fmt.Errorf("nps: adding up what waits: %w", err)
		}
		if tag.RowsAffected() > 0 {
			sums[k] = sums[k].with(r)
			if joined[k]++; joined[k] > 1 {
				w.waiting-- // they become one row
			}
		}
	}
	macs = nil
	var numbers, at []int64
	var raws []string
	for _, k := range order {
		r := sums[k]
		if joined[k] == 0 {
			if w.waiting >= mostWaiting {
				w.discarded += r.total()
				w.limited = true
				continue
			}
			w.waiting++
		}
		one := waiting{Record: r}
		if r.total() > 1 {
			first := r.since()
			one.First, one.Times = &first, r.total()
		}
		raw, err := json.Marshal(one)
		if err != nil {
			return fmt.Errorf("nps: %w", err)
		}
		macs, numbers, at, raws = append(macs, r.MAC), append(numbers, r.Number), append(at, ticks(r.At)), append(raws, string(raw))
	}
	if _, err := w.Exec(ctx, `INSERT INTO signin_waiting SELECT $1::text,$2::text,x.mac,$3::timestamptz,x.number,x.ticks,x.record::jsonb
 FROM unnest($4::text[]::macaddr[],$5::bigint[],$6::bigint[],$7::text[]) x(mac,number,ticks,record)`, w.org, w.server, w.now.Add(day), macs, numbers, at, raws); err != nil {
		return fmt.Errorf("nps: having sign-ins wait: %w", err)
	}
	return nil
}
