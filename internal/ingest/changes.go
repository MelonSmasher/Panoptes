package ingest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// A message can change far more than it is long. In 9 KB, a sweep can say that each address of a /24 has
// another host now, which is stored for years, and takes ingest a while. Whoever has a stolen eye could send
// 20,000 of those in an hour. So the eye pays for the changes as well. How many there are is only known
// once they've been made, so what's left of its allowance can go below zero. Then it's paused until that has
// filled up again.

// changeCost is what each change costs, in bytes. It takes 1 to 4 KB in the database. An eye can bring about
// two for free with each one that it pays for, by contradicting another one, so this is for three.
// docs/decisions has the numbers.
const changeCost = 10_000

// Everything that has changed at an address in the last while is read again for each message about it, because
// late evidence can still concern that. If somebody has an address change hands all the time, each message takes
// longer than the one before, and what they've paid for the changes doesn't cover that. So what they read again
// costs them, too, once it's far more than any honest network has. An honest eye doesn't pay for what
// another one has changed.
const (
	// freeToRead is how many bindings of one reporter at one address can be read for free. Two devices that fight
	// over an address make 24 an hour, and those count for one and a half hours, or for longer if sweeps are
	// more than half an hour apart.
	freeToRead = 100
	// readCost is what each one beyond that costs, in bytes.
	readCost = 200
)

// openedBy is an address, and who reported some of its bindings.
type openedBy struct {
	addr identity.AddrKey
	by   string
}

const (
	// changesPerHost is how many changes in 24 hours a network can have for each of its hosts before people are
	// told, if that goes on (see noticeChanges). Phones that connect 5 times a day, each time with new IPv6 addresses, make 15 to 25. A power cut
	// after which everybody has another address makes 4, and with leases of 10 minutes, it's up to 40. An eye
	// that makes them up as fast as its allowance is good for has 2,000 for each address of a /24, and 120 for
	// each of a /20.
	changesPerHost = 50
	// fewestHosts is how many hosts a network counts as having at least. A few that come and go all the time
	// are no news, and neither is a network without IPv4, whose hosts can't be counted.
	fewestHosts = 100
)

// changed puts the changes that the engine has made down to the allowances of those who brought them about.
func (e *evidence) changed(ch *identity.Changes) {
	for _, c := range ch.Charges {
		if p, ok := e.payer(c); ok {
			e.changes[p] += c.Count
		}
	}
}

// readAgain puts the bindings that had to be read beyond what's free down to the allowances of those who
// reported them.
func (e *evidence) readAgain() {
	var many map[openedBy]int // where each one's evidence is, if there's any
	for k, n := range e.read {
		if n > freeToRead && k.by != "" {
			if many == nil {
				many = map[openedBy]int{}
			}
			many[k] = -1
		}
	}
	if many == nil {
		return
	}
	for i, o := range e.batch.Observations {
		k := openedBy{identity.AddrKey{Space: o.Space, IP: o.IP}, o.Reporter}
		if at, ok := many[k]; ok && at < 0 {
			many[k] = i
		}
	}
	for k, i := range many {
		c := identity.Charge{Index: i, Reporter: k.by}
		if i >= 0 {
			c.Method = e.batch.Observations[i].Method
		}
		if p, ok := e.payer(c); ok {
			e.reread[p] += e.read[k] - freeToRead
		}
	}
}

// payer returns the allowance that pays for some changes: the one that what brought them about came under. What
// a switch or router says is its poller's. If it's false, nobody pays.
func (e *evidence) payer(c identity.Charge) (pool, bool) {
	eye := c.Reporter
	if _, ok := e.net.eyes[eye]; !ok {
		i := slices.IndexFunc(e.net.devices, func(d deviceRow) bool { return d.ID == c.Reporter })
		if i < 0 || e.net.devices[i].Eye == "" {
			return pool{}, false
		}
		eye = e.net.devices[i].Eye
	}
	p := pool{string(e.batch.Org), eye, ""}
	switch c.Method {
	case identity.MethodARP, identity.MethodND, identity.MethodDHCP, identity.MethodDHCPv6, identity.MethodMDNS, identity.MethodSSDP, identity.MethodNetBIOS,
		identity.MethodLLDP, identity.MethodCDP:
		p.name = overheardPool
		if c.Index >= 0 && c.Index < len(e.batch.Observations) {
			_, iface, _ := strings.Cut(string(e.batch.Observations[c.Index].Link), "/")
			if slices.ContainsFunc(e.net.ranges, func(r rangeRow) bool { return r.Attached && r.Eye == eye && r.Interface == iface }) {
				p.name += " " + iface
			}
		}
	}
	return p, true
}

// pay takes what the changes cost out of the allowances, and what had to be read again because of earlier ones. It
// comes last in the transaction that makes them, so nobody has to wait for the locks for long. Evidence that's
// delivered again changes nothing, so it pays for no changes. at is when the bus received the last of it, because
// allowances go by that.
func (i *Ingest) pay(ctx context.Context, tx pgx.Tx, e *evidence, at time.Time) error {
	type debt struct{ changes, read int }
	owed := map[pool]debt{}
	owes := func(p pool, d debt) {
		o := owed[p]
		owed[p] = debt{o.changes + d.changes, o.read + d.read}
		if p.overheard() {
			p.name = togetherPool
			o = owed[p]
			owed[p] = debt{o.changes + d.changes, o.read + d.read}
		}
	}
	for p, n := range e.changes {
		owes(p, debt{changes: n})
	}
	for p, n := range e.reread {
		owes(p, debt{read: n})
	}
	for _, p := range slices.SortedFunc(maps.Keys(owed), func(a, b pool) int { // in the same order as in charge
		return cmp.Or(cmp.Compare(a.eye, b.eye), cmp.Compare(a.name, b.name))
	}) {
		b, err := i.loadBucket(ctx, tx, p, at)
		if errors.Is(err, pgx.ErrNoRows) {
			continue // the eye has been deleted
		}
		if err != nil {
			return fmt.Errorf("ingest: reading what an eye may send: %w", err)
		}
		b.fill(at)
		read := float64(owed[p].read) * readCost
		b.left -= float64(owed[p].changes)*changeCost + read
		if err := saveBucket(ctx, tx, p, b); err != nil {
			return fmt.Errorf("ingest: charging an eye for changes: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO eye_usage AS u (org_id, eye_id, pool, hour, bytes, changes) VALUES ($1, $2, $3, date_trunc('hour', $4::timestamptz), $6, $5)
			ON CONFLICT (org_id, eye_id, pool, hour) DO UPDATE SET changes = u.changes + EXCLUDED.changes, bytes = u.bytes + EXCLUDED.bytes`, p.org, p.eye, p.name, at, owed[p].changes, read); err != nil {
			return fmt.Errorf("ingest: noting how much an eye has changed: %w", err)
		}
	}
	return nil
}

// noticeChanges tells people about eyes that report far more changes than their hosts can account for, once a
// day. An allowance is good for 20,000 an hour, and somebody has to hear of an eye that stays just below that.
//
// It has to be that way in the last 24 hours, and in the 24 hours that ended one and a half days ago. An
// eye that was cut off for a week delivers a week's changes within some hours, and those can't be in both.
// To stay out of one of them, whoever makes changes up has to stop for two and a half days after each day.
//
// The hosts are counted by the IPv4 addresses that somebody has had lately in the eye's own ranges, or that a
// switch or router which it reads has listed. So whoever makes them up can't have more than the ranges have
// addresses, unless the eye reads a router.
func (i *Ingest) noticeChanges(ctx context.Context, org string, now time.Time) error {
	return i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
		rows, _ := tx.Query(ctx, `
			WITH busy AS (
				SELECT eye_id, coalesce(sum(changes) FILTER (WHERE hour > $3::timestamptz - interval '24 hours'), 0)::bigint AS changes,
					coalesce(sum(changes) FILTER (WHERE hour <= $3::timestamptz - interval '36 hours'), 0)::bigint AS before
				FROM eye_usage WHERE org_id = $1 AND pool <> $2 AND hour > $3::timestamptz - interval '60 hours' GROUP BY 1
			), many AS (
				SELECT eye_id, changes, least(changes, before) AS always FROM busy WHERE least(changes, before) > $4::bigint * $5
			), counted AS (
				SELECT y.eye_id, y.changes, y.always, (
					SELECT least(count(DISTINCT b.device_id), count(DISTINCT (b.address_space_id, b.ip))) FROM bindings b
					WHERE b.org_id = $1 AND family(b.ip) = 4 AND b.last_held > $6 AND (
						EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.eye_id = y.eye_id AND r.address_space_id = b.address_space_id AND b.ip <<= r.cidr)
						OR EXISTS (SELECT 1 FROM jsonb_array_elements(b.sources) s JOIN infrastructure_devices d ON d.org_id = $1 AND d.infrastructure_device_id = s ->> 'reporter'
							WHERE d.poller_eye_id = y.eye_id))) AS hosts
				FROM many y
			), told AS (
				INSERT INTO eye_allowances AS a (org_id, eye_id, pool, changes_told_at) SELECT $1, eye_id, '', $3 FROM counted WHERE always > $4 * greatest(hosts, $5)
				ON CONFLICT (org_id, eye_id, pool) DO UPDATE SET changes_told_at = EXCLUDED.changes_told_at
					WHERE a.changes_told_at IS NULL OR a.changes_told_at <= $3::timestamptz - interval '24 hours'
				RETURNING a.eye_id
			)
			SELECT c.eye_id, e.name, e.site_id, c.changes, c.hosts FROM told JOIN counted c USING (eye_id) JOIN eyes e ON e.org_id = $1 AND e.eye_id = c.eye_id ORDER BY 1`,
			org, togetherPool, now, changesPerHost, fewestHosts, now.Add(-seenWithin))
		list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*eventsv1.EyeOverrun, error) {
			d := &eventsv1.EyeOverrun{Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_CHANGES}
			return d, row.Scan(&d.EyeId, &d.EyeName, &d.SiteId, &d.Changes, &d.Hosts)
		})
		if err != nil {
			return fmt.Errorf("ingest: looking for eyes that report too many changes: %w", err)
		}
		for _, d := range list {
			i.log.WarnContext(ctx, "an eye reports far more changes than its hosts can account for", "org", org, "eye", d.GetEyeId(), "changes", d.GetChanges(), "hosts", d.GetHosts())
			tx.Event(&eventsv1.Event{OccurredAt: timestamppb.New(now), Detail: &eventsv1.Event_EyeOverrun{EyeOverrun: d}})
		}
		return nil
	})
}
