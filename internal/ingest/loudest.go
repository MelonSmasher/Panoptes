package ingest

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

// When an eye overhears too much, some device is behind it, and that's the one to look at. So this
// counts who the events are from. It's in memory, and only good for a hint: every process has its
// own counts, and a restart starts over.

const (
	// loudHalf is how often the counts are halved, so that the newest events weigh most.
	loudHalf = 10 * time.Minute
	// maxLoud is how many senders are counted for each pool. Whoever sends more than one in maxLoud
	// of the events is among them, however many senders there are.
	maxLoud = 64
)

// sender is who an event is from, and where.
type sender struct {
	iface string
	mac   identity.MAC
}

type senders struct {
	mu    sync.Mutex
	pools map[pool]*counts
}

type counts struct {
	of     map[sender]float64
	all    float64
	halved time.Time
}

// count adds an event.
func (s *senders) count(p pool, from sender, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pools == nil {
		s.pools = map[pool]*counts{}
	}
	c := s.pools[p]
	if c == nil {
		c = &counts{of: map[sender]float64{}, halved: at}
		s.pools[p] = c
	}
	for ; at.Sub(c.halved) >= loudHalf && c.all > 0; c.halved = c.halved.Add(loudHalf) {
		c.all /= 2
		for k, n := range c.of {
			if c.of[k] = n / 2; n < 1 {
				delete(c.of, k)
			}
		}
		if c.all < 1 {
			clear(c.of)
			c.all = 0
		}
	}
	if c.all == 0 {
		c.halved = at
	}
	c.all++
	if _, ok := c.of[from]; ok || len(c.of) < maxLoud {
		c.of[from]++
		return
	}
	// The method of Misra and Gries: it takes one from each, so only the frequent ones stay.
	for k, n := range c.of {
		if c.of[k] = n - 1; n <= 1 {
			delete(c.of, k)
		}
	}
}

// loudest returns who sent the most lately, and how much of it, in percent. It's never too much,
// but can be too little.
func (s *senders) loudest(p pool) (who sender, percent int, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.pools[p]
	if c == nil {
		return who, 0, false
	}
	most := 0.0
	for k, n := range c.of {
		if n > most || n == most && ok && k.mac.Compare(who.mac) < 0 {
			who, most, ok = k, n, true
		}
	}
	return who, int(100 * most / max(c.all, 1)), ok
}

const (
	// earlyShare is how much of what fills up in a day an eye can use before people are told, and
	// early how often.
	earlyShare = 0.25
	early      = 24 * time.Hour
)

// use notes what a pool was charged, and tells people if that has been a lot for a while, unless they
// know already that it ran out. No hour counts for more than fills up in one, or a backlog that
// arrives at once would look like that.
func (i *Ingest) use(ctx context.Context, tx pgx.Tx, p pool, site string, at time.Time, cost float64, perHour int64) error {
	var used float64
	if err := tx.QueryRow(ctx, `WITH now AS (INSERT INTO eye_usage AS u (org_id, eye_id, pool, hour, bytes) VALUES ($1, $2, $3, date_trunc('hour', $4::timestamptz), $5)
			ON CONFLICT (org_id, eye_id, pool, hour) DO UPDATE SET bytes = u.bytes + EXCLUDED.bytes RETURNING hour, bytes)
		SELECT (SELECT least(bytes, $6) FROM now) + coalesce(sum(least(u.bytes, $6)), 0) FROM eye_usage u
		WHERE u.org_id = $1 AND u.eye_id = $2 AND u.pool = $3 AND u.hour > $4::timestamptz - interval '24 hours' AND u.hour < date_trunc('hour', $4::timestamptz)`,
		p.org, p.eye, p.name, at, cost, float64(perHour)).Scan(&used); err != nil {
		return err
	}
	if used < earlyShare*24*float64(perHour) {
		return nil
	}
	if p.name == togetherPool {
		// If one interface has most of it, people are told about that one, once it's enough by itself.
		var one bool
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(bytes), 0) > $5::float8 / 2 FROM (SELECT sum(least(bytes, $6::float8)) AS bytes FROM eye_usage
			WHERE org_id = $1 AND eye_id = $2 AND pool NOT IN ('', $3) AND hour > $4::timestamptz - interval '24 hours' GROUP BY pool) u`,
			p.org, p.eye, togetherPool, at, used, float64(perHour)).Scan(&one); err != nil || one {
			return err
		}
	}
	tag, err := tx.Exec(ctx, `UPDATE eye_allowances SET noticed_at = $4 WHERE org_id = $1 AND eye_id = $2 AND pool = $3 AND (noticed_at IS NULL OR noticed_at < $5)
			AND NOT EXISTS (SELECT 1 FROM eye_pauses WHERE org_id = $1 AND eye_id = $2 AND (pool = $3 OR $3 = $6 AND pool <> '') AND paused_until > $5)`,
		p.org, p.eye, p.name, at, at.Add(-early), togetherPool)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	return i.tellPool(ctx, tx, p, site, at, true)
}

// tellPool tells people that a pool is empty, or ahead of time that it's being used up.
func (i *Ingest) tellPool(ctx context.Context, tx pgx.Tx, p pool, site string, at time.Time, ahead bool) error {
	d := &eventsv1.EyeOverrun{SiteId: site, EyeId: p.eye, Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_SENT, Early: ahead}
	if err := tx.QueryRow(ctx, `SELECT name FROM eyes WHERE org_id = $1 AND eye_id = $2`, p.org, p.eye).Scan(&d.EyeName); err != nil {
		return err
	}
	if p.overheard() {
		d.Kind, d.AllInterfaces = eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_OVERHEARD, p.name == togetherPool
		if who, percent, ok := i.senders.loudest(p); ok {
			d.Place = &eventsv1.EyeOverrun_Interface{Interface: limited(who.iface, maxInstance)}
			d.LoudestMac, d.LoudestPercent = who.mac[:], uint32(percent) //nolint:gosec // it's at most 100
		} else if name := p.iface(); name != "" {
			d.Place = &eventsv1.EyeOverrun_Interface{Interface: name}
		}
	}
	ev := &eventsv1.Event{EventId: db.NewID(), OrgId: p.org, OccurredAt: timestamppb.New(at), Detail: &eventsv1.Event_EyeOverrun{EyeOverrun: d}}
	raw, err := proto.Marshal(ev)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO events (org_id, event_id, occurred_at, type, event) VALUES ($1, $2, $3, 'eye.overrun', $4)`, p.org, ev.GetEventId(), at, raw); err != nil {
		return fmt.Errorf("logging that an eye sends too much: %w", err)
	}
	b := &outbox.Batch{}
	b.Event(ev)
	return b.Write(ctx, tx)
}
