package ingest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// All eyes share one stream, and the database keeps much of what they send. So each has an
// allowance, in bytes, that fills up again over time. An eye that has used it up is paused: all
// that the bus receives from it in the next pauseFor is dropped, unread. That's recorded as a gap,
// so nobody counts as gone because of what was dropped, and people are told.
//
// Everything here goes by when the bus received a message. So a message that's delivered again
// has the same fate as the first time, whenever that is and whoever works on it.

const (
	// defaultAtOnce is enough for an eye that was cut off until its outbox was full, and then
	// delivers all of it. With messageCost, a full outbox of small messages costs almost eight times
	// what it holds: the smallest take about 160 bytes there, and cost 1,250.
	defaultAtOnce = DefaultEyeBytes
	// defaultPerHour is many times what an eye with a thousand hosts sends, apart from the tables of
	// switches. Those grow with the hosts times the switches, so an eye gets bytesPerSwitch more for each
	// one that it's told to poll. See docs/decisions.
	defaultPerHour = 200 << 20
	bytesPerSwitch = 48 << 20
	// messageCost is what a message costs on top of its size, for the work that it makes.
	messageCost = 1 << 10
	// pauseFor is how long an eye is paused. Meanwhile its allowance fills up.
	pauseFor = 15 * time.Minute
	// longestWait is how long a message can have been on its way. An outbox keeps nothing longer.
	longestWait = outbox.DefaultMaxAge
)

// DefaultEyeBytes is how much an eye may send at once, unless it has a limit of its own.
const DefaultEyeBytes = 9 * outbox.DefaultMaxBytes

// ReasonPaused means that the eye had used up its allowance.
const ReasonPaused Reason = "over_allowance"

// waiting is a message that nobody has read yet.
type waiting struct {
	origin
	received time.Time
	seq      uint64
	data     []byte
	// iface is where it was overheard. Empty for what the eye looked up by itself, and for gaps.
	iface       string
	headerBytes int  // the size of the headers, which also take room on the bus
	again       bool // it was delivered before
	marker      bool // it's about a gap
}

func (a waiting) cost() float64 { return float64(len(a.data) + a.headerBytes + messageCost) }

// lull is a time in which an eye is paused. The end isn't part of it.
type lull struct{ from, until time.Time }

func (s lull) has(t time.Time) bool { return !t.Before(s.from) && t.Before(s.until) }

// paused is an eye's pause, and from when on what it collected is lost.
type paused struct {
	lull
	lost time.Time
}

// pauses remembers each eye's last pause, so that what it goes on to send doesn't take a look into
// the database, however much that is.
type pauses struct {
	mu   sync.Mutex
	last map[pool]paused
	// known are the interfaces that eyes' ranges are on, as of the last look into the database.
	known map[string]map[[2]string]bool
}

// pool is what an allowance is for. Its name is empty for all that an eye looks up by itself. What it
// overhears has a pool for each interface that its ranges are on, and one for all others together,
// because their names are only the eye's word. Anyone on a network can make its eye overhear a lot,
// and that mustn't cost the eye anything else.
//
// All that an eye overhears comes out of one outbox, though, on however many interfaces. So together,
// they get what one of them gets: see together.
type pool struct{ org, eye, name string }

const (
	overheardPool = "heard"
	// togetherPool has what's left for all interfaces of an eye together. No message is for it alone.
	togetherPool = "all heard"
)

func (p pool) overheard() bool { return p.name != "" }

// bucket is an allowance, with what's left of it.
type bucket struct {
	atOnce, perHour, left float64
	at                    time.Time
}

// fill adds what has come in since.
func (b *bucket) fill(now time.Time) {
	if more := now.Sub(b.at); more > 0 {
		b.left, b.at = b.left+more.Hours()*b.perHour, now
	}
	b.left = min(b.left, b.atOnce)
}

// together is what all interfaces of an eye share.
type together struct {
	bucket
	// each is how much an interface can always send in an hour, however much the others do. That doesn't
	// count against what they share. Or a flood on two networks would silence the eye on all others.
	each float64
	// spent is what they were charged now, all in all, the last of it at this time.
	spent float64
	last  time.Time
	site  string
}

// take takes room for a message from an interface that has sent this much in the same hour.
func (t *together) take(used, cost float64, now time.Time) bool {
	if used+cost <= t.each {
		return true
	}
	if t.fill(now); t.left < cost {
		return false
	}
	t.left -= cost
	return true
}

// iface returns the interface that it's for, or "" if that's not a single one.
func (p pool) iface() string {
	if p.name == togetherPool {
		return ""
	}
	return strings.TrimPrefix(strings.TrimPrefix(p.name, overheardPool), " ")
}

func (p *pauses) get(a waiting) paused {
	o := p.poolOf(a)
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last[o]
}

// poolOf returns the pool that pays for a message, going by the last look into the database.
func (p *pauses) poolOf(a waiting) pool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return a.pool(p.known[a.org][[2]string{a.eye, a.iface}])
}

func (p *pauses) learn(org string, known map[[2]string]bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.known == nil {
		p.known = map[string]map[[2]string]bool{}
	}
	p.known[org] = known
}

func (p *pauses) set(o pool, to paused) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.last == nil {
		p.last = map[pool]paused{}
	}
	p.last[o] = to
}

// admit drops the messages of eyes that are paused, and returns the others. They have been
// charged for by then. If there's an error, it isn't known, and all of them should come again.
func (i *Ingest) admit(ctx context.Context, msgs []jetstream.Msg) ([]jetstream.Msg, error) {
	byOrg := map[string][]waiting{}
	of := map[string][]jetstream.Msg{}
	var out []jetstream.Msg
	for _, msg := range msgs {
		a, ok := waitingOf(msg)
		if !ok {
			out = append(out, msg) // whoever reads it says what's wrong
			continue
		}
		if from, ok := a.sender(); ok && !a.again {
			i.senders.count(i.pauses.poolOf(a), from, a.received)
		}
		if last := i.pauses.get(a); !a.again && last.has(a.received) && !a.lostFrom().Before(last.lost) {
			i.drop(msg)
			continue
		}
		byOrg[a.org], of[a.org] = append(byOrg[a.org], a), append(of[a.org], msg)
	}
	for _, org := range slices.Sorted(maps.Keys(byOrg)) {
		admitted, err := i.charge(ctx, org, byOrg[org])
		if err != nil {
			return nil, err
		}
		for n, ok := range admitted {
			if ok {
				out = append(out, of[org][n])
			} else {
				i.drop(of[org][n])
			}
		}
	}
	return out, nil
}

// drop takes a message off the stream. It isn't logged, because there can be any number of them.
func (i *Ingest) drop(msg jetstream.Msg) {
	i.counters.add(map[string]int{"message_" + string(ReasonPaused): 1})
	_ = msg.TermWithReason(string(ReasonPaused)) // if that fails, it comes again, and is dropped again
}

// waitingOf returns what the bus says about a message.
func waitingOf(msg jetstream.Msg) (waiting, bool) {
	meta, err := msg.Metadata()
	t := strings.Split(msg.Subject(), ".")
	if err != nil || len(t) != 5 || !validID.MatchString(t[1]) || !validID.MatchString(t[3]) {
		return waiting{}, false
	}
	return waiting{
		origin: origin{org: t[1], site: t[2], eye: t[3]}, received: meta.Timestamp.UTC(), seq: meta.Sequence.Stream, data: msg.Data(), headerBytes: headerSize(msg.Headers()),
		iface: overheardOn(t[4], msg.Data()), again: meta.NumDelivered > 1, marker: t[4] == kindToken(envelopev1.Kind_KIND_GAP),
	}, true
}

// lostFrom returns from when on something is missing if this message is dropped: from when the eye
// made it, which can be long before it was sent. A gap marker is about any time before that.
func (a waiting) lostFrom() time.Time {
	at, oldest := a.received, a.received.Add(-longestWait)
	if made, ok := madeAt(a.data); ok && made.Before(at) {
		at = made
	}
	if a.marker || at.Before(oldest) {
		at = oldest
	}
	return at.Truncate(time.Microsecond)
}

// headerSize is how many bytes a message's headers take, names and values.
func headerSize(h nats.Header) int {
	n := 0
	for name, values := range h {
		for _, v := range values {
			n += len(name) + len(v) + 2 // ": " and a line break, roughly
		}
	}
	return n
}

// sender returns who an event is from: envelope.passive.source.mac.
func (a waiting) sender() (sender, bool) {
	if a.iface == "" {
		return sender{}, false
	}
	mac, ok := fieldIn(a.data, 102, 4, 1)
	return sender{a.iface, macOf(mac)}, ok && len(mac) == len(identity.MAC{})
}

// madeAt finds an envelope's created_at, without reading the rest of it.
func madeAt(data []byte) (time.Time, bool) {
	var t timestamppb.Timestamp
	b, ok := fieldIn(data, 4)
	if !ok || proto.Unmarshal(b, &t) != nil || t.CheckValid() != nil {
		return time.Time{}, false
	}
	return t.AsTime(), true
}

// overheardOn returns the interface of an event, from envelope.passive.interface.name. It's never
// empty for an event: one that doesn't say is on an interface that nobody knows.
func overheardOn(kind string, data []byte) string {
	if kind != kindToken(envelopev1.Kind_KIND_PASSIVE) {
		return ""
	}
	if name, ok := fieldIn(data, 102, 2, 1); ok && len(name) > 0 {
		return string(name)
	}
	return "?"
}

// fieldIn finds a field of messages inside of each other that's text, bytes or a message itself,
// without reading the rest.
func fieldIn(data []byte, path ...protowire.Number) ([]byte, bool) {
next:
	for _, want := range path {
		for len(data) > 0 {
			field, kind, n := protowire.ConsumeTag(data)
			if n < 0 {
				return nil, false
			}
			data = data[n:]
			if field == want && kind == protowire.BytesType {
				if data, n = protowire.ConsumeBytes(data); n < 0 {
					return nil, false
				}
				continue next
			}
			if n = protowire.ConsumeFieldValue(field, kind, data); n < 0 {
				return nil, false
			}
			data = data[n:]
		}
		return nil, false
	}
	return data, true
}

// charge charges the eyes of an organization for messages, and says which of them count.
func (i *Ingest) charge(ctx context.Context, org string, list []waiting) ([]bool, error) {
	admitted := make([]bool, len(list))
	found := map[pool]paused{}
	err := pgx.BeginFunc(ctx, i.pool, func(tx pgx.Tx) error {
		known, err := knownInterfaces(ctx, tx, org)
		if err != nil {
			return err
		}
		i.pauses.learn(org, known)
		pools := map[pool][]int{}
		for n, a := range list {
			p := a.pool(known[[2]string{a.eye, a.iface}])
			pools[p] = append(pools[p], n)
		}
		// By eye.
		shared := map[string]*together{}
		for _, p := range slices.SortedFunc(maps.Keys(pools), func(a, b pool) int { // in one order, because of the locks
			return cmp.Or(cmp.Compare(a.eye, b.eye), cmp.Compare(a.name, b.name))
		}) {
			mine := pools[p]
			slices.SortStableFunc(mine, func(a, b int) int {
				return cmp.Or(list[a].received.Compare(list[b].received), cmp.Compare(list[a].seq, list[b].seq))
			})
			// This comes before the interfaces, or two processes could wait for each other's locks.
			if p.overheard() && shared[p.eye] == nil {
				if shared[p.eye], err = i.loadTogether(ctx, tx, p, known, list[mine[0]].received); err != nil {
					return err
				}
			}
			if err := i.chargePool(ctx, tx, p, shared[p.eye], list, mine, admitted, found); err != nil {
				return err
			}
		}
		for eye, t := range shared {
			p := pool{org, eye, togetherPool}
			if err := saveBucket(ctx, tx, p, t.bucket); err != nil {
				return err
			}
			if t.spent > 0 {
				if err := i.use(ctx, tx, p, t.site, t.last, t.spent, int64(t.perHour)); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("ingest: charging the eyes: %w", err)
	}
	for o, p := range found {
		i.pauses.set(o, p)
	}
	return admitted, nil
}

// pool returns the one that pays for a message. known is whether one of the eye's ranges is on the
// interface.
func (a waiting) pool(known bool) pool {
	switch {
	case a.iface == "":
		return pool{a.org, a.eye, ""}
	case known:
		return pool{a.org, a.eye, overheardPool + " " + a.iface}
	}
	return pool{a.org, a.eye, overheardPool}
}

// knownInterfaces returns the interfaces that ranges are on, each with its eye.
func knownInterfaces(ctx context.Context, tx pgx.Tx, org string) (map[[2]string]bool, error) {
	known := map[[2]string]bool{}
	rows, _ := tx.Query(ctx, `SELECT DISTINCT eye_id, interface FROM ranges WHERE org_id = $1 AND kind = 'attached' AND interface IS NOT NULL`, org)
	var k [2]string
	_, err := pgx.ForEachRow(rows, []any{&k[0], &k[1]}, func() error { known[k] = true; return nil })
	return known, err
}

// loadBucket returns what's left for a pool, and keeps it locked, so that processes take turns. since is
// when it was full, if nothing has come out of it yet. The error is pgx.ErrNoRows if there's no such eye.
func (i *Ingest) loadBucket(ctx context.Context, tx pgx.Tx, p pool, since time.Time) (bucket, error) {
	var b bucket
	var left *float64
	var filled *time.Time
	// If an interface has a larger limit of its own, all of them together have it too.
	err := tx.QueryRow(ctx, `INSERT INTO eye_allowances AS a (org_id, eye_id, pool) SELECT org_id, eye_id, $6 FROM eyes WHERE org_id = $1 AND eye_id = $2
		ON CONFLICT (org_id, eye_id, pool) DO UPDATE SET eye_id = a.eye_id
		RETURNING coalesce(at_once, greatest($3::bigint, (SELECT max(o.at_once) FROM eye_allowances o WHERE o.org_id = $1 AND o.eye_id = $2 AND o.pool <> '' AND $6 = $7)))::float8,
			coalesce(per_hour, greatest($4::bigint, (SELECT max(o.per_hour) FROM eye_allowances o WHERE o.org_id = $1 AND o.eye_id = $2 AND o.pool <> '' AND $6 = $7))
				+ $5 * (SELECT count(*) FROM infrastructure_devices d WHERE d.org_id = $1 AND d.poller_eye_id = $2 AND $6 = ''))::float8,
			bytes, filled_at`, p.org, p.eye, i.cfg.EyeBytes, i.cfg.EyeBytesPerHour, i.cfg.EyeBytesPerSwitch, p.name, togetherPool).
		Scan(&b.atOnce, &b.perHour, &left, &filled)
	if b.left, b.at = b.atOnce, since; left != nil {
		b.left, b.at = *left, *filled
	}
	return b, err
}

func saveBucket(ctx context.Context, tx pgx.Tx, p pool, b bucket) error {
	_, err := tx.Exec(ctx, `UPDATE eye_allowances SET bytes = $4, filled_at = $5 WHERE org_id = $1 AND eye_id = $2 AND pool = $3`, p.org, p.eye, p.name, b.left, b.at)
	return err
}

// loadTogether returns what the interfaces of a pool's eye share.
func (i *Ingest) loadTogether(ctx context.Context, tx pgx.Tx, p pool, known map[[2]string]bool, since time.Time) (*together, error) {
	b, err := i.loadBucket(ctx, tx, pool{p.org, p.eye, togetherPool}, since)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) { // chargePool sees to an eye that isn't there
		return nil, err
	}
	pools := 1 // for the interfaces that nobody knows
	for k := range known {
		if k[0] == p.eye {
			pools++
		}
	}
	return &together{bucket: b, each: b.perHour / float64(pools)}, nil
}

// loadUsage returns what a pool was charged in each hour, for messages and for changes.
func loadUsage(ctx context.Context, tx pgx.Tx, p pool, first, last time.Time) (map[int64]float64, error) {
	used := map[int64]float64{}
	rows, _ := tx.Query(ctx, `SELECT hour, bytes + changes * $6::float8 FROM eye_usage WHERE org_id = $1 AND eye_id = $2 AND pool = $3 AND hour > $4::timestamptz - interval '1 hour' AND hour <= $5`,
		p.org, p.eye, p.name, first, last, changeCost)
	var hour time.Time
	var bytes float64
	_, err := pgx.ForEachRow(rows, []any{&hour, &bytes}, func() error { used[hourOf(hour)] = bytes; return nil })
	return used, err
}

func hourOf(t time.Time) int64 { return t.Unix() / 3600 }

// chargePool does that for one pool. mine are the indexes of its messages, in the order that they
// were received in. all is what it shares with others, or nil.
func (i *Ingest) chargePool(ctx context.Context, tx pgx.Tx, p pool, all *together, list []waiting, mine []int, admitted []bool, found map[pool]paused) error {
	org, eye := p.org, p.eye
	first, last := list[mine[0]].received, list[mine[len(mine)-1]].received
	own, err := i.loadBucket(ctx, tx, p, first)
	if errors.Is(err, pgx.ErrNoRows) {
		for _, n := range mine {
			admitted[n] = true // there's no such eye, which is for others to say
		}
		return nil
	}
	if err != nil {
		return err
	}
	var used map[int64]float64 // by hour
	if all != nil {
		if used, err = loadUsage(ctx, tx, p, first, last); err != nil {
			return err
		}
	}
	pauses, err := loadPauses(ctx, tx, p, first, last)
	if err != nil {
		return err
	}
	charged, err := loadCharges(ctx, tx, org, eye, list, mine)
	if err != nil {
		return err
	}
	var seqs, times []int64
	spent, site := 0.0, list[mine[0]].site
	lost := map[time.Time]time.Time{} // by when the pause began
	for _, n := range mine {
		a := list[n]
		key := int64(a.seq) //nolint:gosec // it counts up from 1
		if charged[key] {
			admitted[n] = true
			continue
		}
		k := slices.IndexFunc(pauses, func(p lull) bool { return p.has(a.received) })
		if k < 0 {
			own.fill(a.received)
			if own.left >= a.cost() && (all == nil || all.take(used[hourOf(a.received)], a.cost(), a.received)) {
				own.left -= a.cost()
				spent += a.cost()
				if all != nil {
					used[hourOf(a.received)] += a.cost()
				}
				admitted[n], charged[key] = true, true
				seqs, times = append(seqs, key), append(times, a.received.UnixNano())
				continue
			}
			from := a.received.Truncate(time.Microsecond) // as the database has it
			k, pauses = len(pauses), append(pauses, lull{from, from.Add(pauseFor)})
		}
		from := pauses[k].from
		if since, ok := lost[from]; !ok || a.lostFrom().Before(since) {
			lost[from] = a.lostFrom()
		}
	}
	for _, l := range pauses {
		since, ok := lost[l.from]
		if !ok {
			continue
		}
		if since, err = i.pause(ctx, tx, p, site, l, since, int64(own.perHour)); err != nil {
			return err
		}
		if have, ok := found[p]; !ok || have.from.Before(l.from) {
			found[p] = paused{l, since}
		}
	}
	if spent > 0 {
		if err := i.use(ctx, tx, p, site, last, spent, int64(own.perHour)); err != nil {
			return err
		}
		if all != nil {
			if all.spent, all.site = all.spent+spent, site; last.After(all.last) {
				all.last = last
			}
		}
	}
	if len(seqs) > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO eye_charges (org_id, eye_id, seq, received_ns)
			SELECT $1::text, $2::text, * FROM unnest($3::bigint[], $4::bigint[]) ON CONFLICT (org_id, eye_id, seq) DO NOTHING`,
			org, eye, seqs, times); err != nil {
			return err
		}
	}
	return saveBucket(ctx, tx, p, own)
}

func loadPauses(ctx context.Context, tx pgx.Tx, p pool, first, last time.Time) ([]lull, error) {
	rows, _ := tx.Query(ctx, `SELECT paused_from, paused_until FROM eye_pauses WHERE org_id = $1 AND eye_id = $2 AND pool = $3 AND paused_until > $4 AND paused_from <= $5
		ORDER BY paused_from`, p.org, p.eye, p.name, first, last)
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (s lull, err error) {
		err = row.Scan(&s.from, &s.until)
		return lull{s.from.UTC(), s.until.UTC()}, err
	})
}

// loadCharges returns which of the messages, by their stream sequence, have been charged for. The
// sequence is only to keep a redelivery by the bus, after ingest stopped between admitting and
// acknowledging, from being charged twice. A message the eye sends again has a new sequence and is
// charged again: content can't be the key, or an eye resends one big message endlessly for free.
func loadCharges(ctx context.Context, tx pgx.Tx, org, eye string, list []waiting, mine []int) (map[int64]bool, error) {
	var seqs []int64
	for _, n := range mine {
		seqs = append(seqs, int64(list[n].seq)) //nolint:gosec // it counts up from 1
	}
	out := map[int64]bool{}
	rows, _ := tx.Query(ctx, `SELECT seq FROM eye_charges WHERE org_id = $1 AND eye_id = $2 AND seq = ANY($3)`, org, eye, seqs)
	var key int64
	_, err := pgx.ForEachRow(rows, []any{&key}, func() error { out[key] = true; return nil })
	return out, err
}

// pause writes down that a pool is empty, and what's lost by that. It returns from when on.
func (i *Ingest) pause(ctx context.Context, tx pgx.Tx, p pool, site string, l lull, lost time.Time, perHour int64) (time.Time, error) {
	tag, err := tx.Exec(ctx, `INSERT INTO eye_pauses (org_id, eye_id, pool, paused_from, paused_until) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`,
		p.org, p.eye, p.name, l.from, l.until)
	if err != nil {
		return lost, err
	}
	if tag.RowsAffected() > 0 {
		var goesOn bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM eye_pauses WHERE org_id = $1 AND eye_id = $2 AND pool = $3 AND paused_from <> $4 AND paused_until > $5 AND paused_from < $6)`,
			p.org, p.eye, p.name, l.from, l.from.Add(-refusingFor), l.until.Add(refusingFor)).Scan(&goesOn); err != nil {
			return lost, err
		}
		if !goesOn {
			if err := i.tellPool(ctx, tx, p, site, l.from, false); err != nil {
				return lost, err
			}
		}
		who, percent, _ := i.senders.loudest(p)
		msg := "an eye has sent more than it may, so what it sends is dropped for a while"
		if p.overheard() {
			msg = "an eye overhears more than it may send, so what it overhears there is dropped for a while; a device on that network is probably flooding it"
		}
		i.log.WarnContext(ctx, msg, "org", p.org, "eye", p.eye, "pool", p.name, "until", l.until, "bytes_per_hour", perHour,
			"loudest", who.mac, "on", who.iface, "percent", percent)
	}
	id := strings.TrimSpace("paused "+p.name) + " " + l.from.Format(time.RFC3339Nano)
	err = tx.QueryRow(ctx, `INSERT INTO collection_gaps AS g (org_id, eye_id, message_id, reason, lost_from, lost_to, losses, received_at, overheard)
		VALUES ($1, $2, $3, 'allowance', $4, $5, '[]', $6, $7)
		ON CONFLICT (org_id, eye_id, message_id) DO UPDATE SET lost_from = least(g.lost_from, EXCLUDED.lost_from)
		RETURNING lost_from`, p.org, p.eye, id, lost, l.until, l.from, p.overheard()).Scan(&lost)
	return lost.UTC(), err
}

// forgetCharges deletes what's no longer needed to tell a message from one that's delivered
// again: the bus has settled every message up to some point, and never delivers those again. If its
// stream was made anew, the numbers start over, and the old ones go by their age.
func (i *Ingest) forgetCharges(ctx context.Context, org string, now time.Time) error {
	c, err := i.js.Consumer(ctx, relay.StreamObservations, relay.ConsumerIngest)
	if err != nil {
		return fmt.Errorf("ingest: finding out what the bus has settled: %w", err)
	}
	settled := c.CachedInfo().AckFloor.Stream
	if _, err := i.pool.Exec(ctx, `DELETE FROM eye_charges WHERE org_id = $1 AND (seq <= $2 OR received_ns < $3)`, org, int64(settled), now.Add(-inventory.EvidenceKept).UnixNano()); err != nil { //nolint:gosec // it counts up from 1
		return fmt.Errorf("ingest: forgetting what eyes were charged for: %w", err)
	}
	if err := i.forgetUsage(ctx, org, now); err != nil {
		return err
	}
	if _, err := i.pool.Exec(ctx, `DELETE FROM eye_pauses WHERE org_id = $1 AND paused_until < $2`, org, now.Add(-inventory.EvidenceKept)); err != nil {
		return fmt.Errorf("ingest: forgetting pauses: %w", err)
	}
	return nil
}

// forgetUsage deletes what eyes were charged so long ago that nothing goes by it any more: noticeChanges looks
// back the furthest, for two and a half days.
func (i *Ingest) forgetUsage(ctx context.Context, org string, now time.Time) error {
	if _, err := i.pool.Exec(ctx, `DELETE FROM eye_usage WHERE org_id = $1 AND hour < $2`, org, now.Add(-3*daily)); err != nil {
		return fmt.Errorf("ingest: forgetting what eyes sent: %w", err)
	}
	return nil
}
