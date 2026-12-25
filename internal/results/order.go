package results

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/results/arrivals"
)

// Devices are looked at in this order: those that a person asked for, new ones, those with another address, and
// then whatever is due, the longest first. New ones have to be quick, or else people hear of a device long before
// they can see what it is.
//
// No more jobs are out than the workers have places. So nothing waits on the bus, where it couldn't be put in
// order any more, and however many devices are due, each is one line in the schedule. One place is left to new
// devices: everything else gets one less than there are.

const (
	// live is how lately a worker has to have reported for its places to count. It does so every 20 seconds.
	live = 2 * time.Minute
	// usualPlaces is how many jobs a worker does at a time that doesn't say so yet: those that everybody had by default.
	usualPlaces = 4
	// everyNth is how many jobs there are for each one that goes to whatever has been due for the longest time.
	// So nothing has to wait for ever, whoever else comes.
	everyNth = 5
	// sortBatch is how many devices one transaction looks at to find out whether they're new.
	sortBatch = 500
	// together is how long a new device waits, or one with another address, so that all of its addresses go into
	// one job. If a second one comes at all, it's nearly always there by then.
	together = 2 * time.Second
)

// How many new devices go first. Whatever is over that is due like any other device. Anybody can make up devices,
// and that must neither hold up the others for long nor keep the new ones of other networks waiting.
const (
	firstAtOnce, firstPerHour = 30, 60 // for each network
	// These are for the whole organization. The first few of each network don't count, so that one network can't
	// use up everybody's.
	allAtOnce, allPerHour   = 100, 100
	freeAtOnce, freePerHour = 5, 5
	// Whoever makes up one device a minute stays below all of these. If that goes on for some hours, people hear
	// of it.
	steadyAtOnce, steadyPerHour = 120, 20
	// tellAgain is how long it has to be since people were told, on top of there having been plenty since.
	tellAgain = 24 * time.Hour
)

// circle is some address spaces and the live workers that they share, if only by way of others.
type circle struct {
	spaces []string
	places int            // of all of its workers
	at     map[string]int // the places of the workers that each address space has
}

// circles returns those of one organization. Where workers share only some of their address spaces, one of those
// can keep the others waiting.
func (r *Results) circles(ctx context.Context, tx pgx.Tx, org string) ([]*circle, error) {
	rows, _ := tx.Query(ctx, `
		SELECT CASE WHEN w.places > 0 THEN w.places ELSE $3 END, array_agg(a.address_space_id ORDER BY a.address_space_id) FROM workers w JOIN worker_address_spaces a USING (org_id, worker_id)
		WHERE w.org_id = $1 AND w.checked_at > $2 AND EXISTS (SELECT 1 FROM worker_keys k WHERE k.org_id = w.org_id AND k.worker_id = w.worker_id AND k.revoked_at IS NULL)
		GROUP BY w.worker_id, w.places ORDER BY w.worker_id`, org, r.cfg.Now().Add(-live), usualPlaces)
	var list []*circle
	var places int
	var spaces []string
	if _, err := pgx.ForEachRow(rows, []any{&places, &spaces}, func() error {
		joined := &circle{places: places, at: map[string]int{}}
		for _, s := range spaces {
			joined.at[s] = places
		}
		list = slices.DeleteFunc(list, func(c *circle) bool {
			if !slices.ContainsFunc(spaces, func(s string) bool { return c.at[s] > 0 }) {
				return false
			}
			joined.places += c.places
			for s, n := range c.at {
				joined.at[s] += n
			}
			return true
		})
		list = append(list, joined)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("counting the places of the workers: %w", err)
	}
	for _, c := range list {
		c.spaces = slices.Sorted(maps.Keys(c.at))
	}
	return list, nil
}

// out is what a circle's workers have to do already.
type out struct {
	all, ordinary, blocks int
	at                    map[string]int
	// since is how many jobs have been issued since the last one that went by age.
	since int
}

// blockPlaces returns how many concurrent block jobs this circle may have out at once:
// at most half of its places, and with a single place only while nothing else is running or due.
func (c *circle) blockPlaces(otherDue bool) int {
	if c.places <= 1 {
		if otherDue {
			return 0
		}
		return 1
	}
	return c.places / 2
}

func (r *Results) out(ctx context.Context, tx pgx.Tx, org string, c *circle) (out, error) {
	o := out{at: map[string]int{}}
	// A job counts until it has ended, or is lost. Until then, a worker can be at it. That goes for one that a stopped
	// worker gave back, too: see settle.
	rows, _ := tx.Query(ctx, `SELECT address_space_id, count(*), count(*) FILTER (WHERE NOT goes_first), count(*) FILTER (WHERE has_block) FROM enrichment_jobs
		WHERE org_id = $1 AND address_space_id = ANY($2) AND finished_at IS NULL AND coalesce(lost_at, start_before) > $3 GROUP BY 1`, org, c.spaces, r.cfg.Now())
	var space string
	var all, ordinary, blocks int
	if _, err := pgx.ForEachRow(rows, []any{&space, &all, &ordinary, &blocks}, func() error {
		o.at[space], o.all, o.ordinary, o.blocks = all, o.all+all, o.ordinary+ordinary, o.blocks+blocks
		return nil
	}); err != nil {
		return o, fmt.Errorf("counting the jobs that are out: %w", err)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE aged = 0) FROM (
			SELECT count(*) FILTER (WHERE by_age) OVER (ORDER BY issued_at DESC, job_id DESC) AS aged FROM (
				SELECT by_age, issued_at, job_id FROM enrichment_jobs WHERE org_id = $1 AND address_space_id = ANY($2) ORDER BY issued_at DESC, job_id DESC LIMIT $3) j) j`,
		org, c.spaces, everyNth-1).Scan(&o.since); err != nil {
		return o, fmt.Errorf("looking at the last jobs: %w", err)
	}
	return o, nil
}

// choose picks the devices that are next, in this order. first are the new ones that go first, ordinary all others in
// their order, and oldest those again, whoever has been due for longest first. A device that's picked has
// byAge set if it's its age that got it there. It changes o.
func (c *circle) choose(o *out, first, ordinary, oldest []due) (picked []due) {
	taken := map[schedKey]bool{}
	next := func(list []due) *due {
		for i := range list {
			if d := &list[i]; !taken[d.key()] && o.at[d.space] < c.at[d.space] {
				return d
			}
		}
		return nil
	}
	for o.all < c.places {
		var d *due
		byAge := false
		if o.ordinary < max(1, c.places-1) {
			if o.since >= everyNth-1 {
				d = next(oldest)
				byAge = d != nil
			}
			if d == nil {
				if d = next(ordinary); d != nil && d.reason != "requested" {
					if f := next(first); f != nil {
						d = f
					}
				}
			}
		}
		if d == nil {
			d = next(first)
		}
		if d == nil {
			return picked
		}
		p := *d
		p.byAge = byAge
		picked = append(picked, p)
		taken[d.key()] = true
		o.all++
		o.at[d.space]++
		if !d.first {
			o.ordinary++
		}
		if o.since++; byAge {
			o.since = 0
		}
	}
	return picked
}

// allowance is how many more new devices may go first.
type allowance struct {
	now, free, steady float64
	at                time.Time
	told              *time.Time
}

// fill adds what has come in since.
func (a *allowance) fill(now time.Time, atOnce, perHour float64) {
	hours := max(0, now.Sub(a.at).Hours())
	a.now = min(atOnce, a.now+hours*perHour)
	a.free = min(freeAtOnce, a.free+hours*freePerHour)
	a.steady = min(steadyAtOnce, a.steady+hours*steadyPerHour)
	if now.After(a.at) {
		a.at = now
	}
}

// take reports whether one more new device of a network may go first, and takes it out of the network's allowance
// and the organization's.
func (a *allowance) take(all *allowance) bool {
	a.steady = max(0, a.steady-1)
	switch {
	case a.now < 1:
		return false
	case a.free >= 1:
		a.free--
	case all.now < 1:
		return false
	default:
		all.now--
	}
	a.now--
	return true
}

// news reports whether people have to hear that new devices keep coming in a network, and remembers it.
func (a *allowance) news(now time.Time) bool {
	if a.now >= 1 && a.steady >= 1 {
		if a.told != nil && a.now >= firstAtOnce && a.steady >= steadyAtOnce/2 && now.Sub(*a.told) >= tellAgain {
			a.told = nil
		}
		return false
	}
	if a.told != nil {
		return false
	}
	a.told = &now
	return true
}

// sort finds out which of the devices that are due go first, and reports whether there may be more. Whoever was
// there when a network, an eye or a router was new isn't new.
func (r *Results) sort(ctx context.Context, tx pgx.Tx, org string) (more bool, err error) {
	now := r.cfg.Now()
	rows, _ := tx.Query(ctx, `
		SELECT s.device_id, s.address_space_id, NOT EXISTS (SELECT 1 FROM enrichment_schedule o WHERE o.org_id = $1 AND o.device_id = s.device_id
				AND (o.goes_first = false OR o.first_complete_at IS NOT NULL OR o.outcome <> 'refused')) AND `+arrivals.WasNews("$1", "s.device_id")+`
		FROM enrichment_schedule s WHERE s.org_id = $1 AND s.goes_first IS NULL AND s.due_at <= $2
		ORDER BY s.due_at, s.device_id, s.address_space_id LIMIT $3 FOR UPDATE OF s SKIP LOCKED`, org, now, sortBatch)
	type unsorted struct {
		Device, Space string
		New           bool
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[unsorted])
	if err != nil {
		return false, fmt.Errorf("looking for new devices: %w", err)
	}
	if len(list) == 0 {
		return false, nil
	}
	var devices, spaces []string
	var firsts []bool
	var all *allowance
	for _, u := range list {
		if u.New {
			if all == nil {
				if all, err = loadAllowance(ctx, tx, org, "", everywhere, allAtOnce, now); err != nil {
					return false, err
				}
				all.fill(now, allAtOnce, allPerHour)
			}
			if u.New, err = r.takeFirst(ctx, tx, org, u.Space, u.Device, all, now); err != nil {
				return false, err
			}
		}
		devices, spaces, firsts = append(devices, u.Device), append(spaces, u.Space), append(firsts, u.New)
	}
	if all != nil {
		if err := saveAllowance(ctx, tx, org, "", everywhere, all); err != nil {
			return false, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE enrichment_schedule s SET goes_first = u.first FROM unnest($2::text[], $3::text[], $4::boolean[]) AS u (device, space, first)
		WHERE s.org_id = $1 AND s.device_id = u.device AND s.address_space_id = u.space`, org, devices, spaces, firsts); err != nil {
		return false, fmt.Errorf("noting which devices are new: %w", err)
	}
	return len(list) == sortBatch, nil
}

// everywhere stands for the whole organization among the networks.
var everywhere = netip.PrefixFrom(netip.IPv6Unspecified(), 0)

// takeFirst reports whether a new device may go first, going by the network that it's in.
func (r *Results) takeFirst(ctx context.Context, tx pgx.Tx, org, space, device string, all *allowance, now time.Time) (bool, error) {
	rows, _ := tx.Query(ctx, `
		SELECT coalesce((SELECT r.cidr FROM ranges r WHERE r.org_id = b.org_id AND r.address_space_id = b.address_space_id AND r.cidr >>= b.ip ORDER BY masklen(r.cidr) DESC LIMIT 1),
			network(set_masklen(b.ip, CASE family(b.ip) WHEN 4 THEN 24 ELSE 64 END)))
		FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.device_id = $3 AND b.closed_at IS NULL
		ORDER BY family(b.ip), b.opened_at, b.ip LIMIT 1`, org, space, device)
	networks, err := pgx.CollectRows(rows, pgx.RowTo[netip.Prefix])
	if err != nil {
		return false, fmt.Errorf("finding the network of a new device: %w", err)
	}
	if len(networks) == 0 {
		return false, nil // it has no address any more, and nothing to look at
	}
	a, err := loadAllowance(ctx, tx, org, space, networks[0], firstAtOnce, now)
	if err != nil {
		return false, err
	}
	a.fill(now, firstAtOnce, firstPerHour)
	first := a.take(all)
	if a.news(now) {
		if err := r.tellOfMany(ctx, tx, org, space, device, now); err != nil {
			return false, err
		}
	}
	return first, saveAllowance(ctx, tx, org, space, networks[0], a)
}

func loadAllowance(ctx context.Context, tx pgx.Tx, org, space string, network netip.Prefix, atOnce float64, now time.Time) (*allowance, error) {
	a := &allowance{}
	err := tx.QueryRow(ctx, `
		INSERT INTO first_scan_allowances AS a (org_id, address_space_id, network, left_now, left_free, left_steady, at) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (org_id, address_space_id, network) DO UPDATE SET at = a.at
		RETURNING left_now, left_free, left_steady, at, told_at`, org, space, network, atOnce, freeAtOnce, steadyAtOnce, now).Scan(&a.now, &a.free, &a.steady, &a.at, &a.told)
	if err != nil {
		return nil, fmt.Errorf("reading how many new devices may go first: %w", err)
	}
	return a, nil
}

func saveAllowance(ctx context.Context, tx pgx.Tx, org, space string, network netip.Prefix, a *allowance) error {
	if _, err := tx.Exec(ctx, `UPDATE first_scan_allowances SET left_now = $4, left_free = $5, left_steady = $6, at = $7, told_at = $8
		WHERE org_id = $1 AND address_space_id = $2 AND network = $3`, org, space, network, a.now, a.free, a.steady, a.at, a.told); err != nil {
		return fmt.Errorf("noting how many new devices may go first: %w", err)
	}
	return nil
}

// tellOfMany has people hear that new devices keep coming in the network of this one. Nothing is left out because of
// that, but something may be making them up.
func (r *Results) tellOfMany(ctx context.Context, tx pgx.Tx, org, space, device string, now time.Time) error {
	d := &eventsv1.EyeOverrun{Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_NEW_DEVICES, Early: true}
	var iface, reads *string
	err := tx.QueryRow(ctx, `
		SELECT y.site_id, y.eye_id, y.name, i.infrastructure_device_id, (SELECT r.interface FROM ranges r
			WHERE r.org_id = $1 AND r.eye_id = y.eye_id AND r.address_space_id = $2 AND r.kind = 'attached' AND r.cidr >>= b.ip ORDER BY masklen(r.cidr) DESC LIMIT 1)
		FROM bindings b CROSS JOIN LATERAL jsonb_array_elements(b.sources) s
			LEFT JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = s ->> 'reporter'
			JOIN eyes y ON y.org_id = $1 AND y.eye_id = coalesce(i.poller_eye_id, s ->> 'reporter')
		WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.device_id = $3 AND b.closed_at IS NULL
		ORDER BY i.infrastructure_device_id IS NOT NULL, family(b.ip), y.eye_id LIMIT 1`, org, space, device).Scan(&d.SiteId, &d.EyeId, &d.EyeName, &reads, &iface)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		r.log.WarnContext(ctx, "new devices keep coming, and it isn't known which eye sees them", "org", org, "address_space", space, "device", device)
		return nil
	case err != nil:
		return fmt.Errorf("finding out who sees so many new devices: %w", err)
	case reads != nil:
		d.Place = &eventsv1.EyeOverrun_InfrastructureDeviceId{InfrastructureDeviceId: *reads}
	case iface != nil:
		d.Place = &eventsv1.EyeOverrun_Interface{Interface: *iface}
	}
	ev := &eventsv1.Event{EventId: db.NewID(), OrgId: org, OccurredAt: timestamppb.New(now), Detail: &eventsv1.Event_EyeOverrun{EyeOverrun: d}}
	raw, err := proto.Marshal(ev)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO events (org_id, event_id, occurred_at, type, event) VALUES ($1, $2, $3, 'eye.overrun', $4)`, org, ev.GetEventId(), now, raw); err != nil {
		return fmt.Errorf("recording that new devices keep coming: %w", err)
	}
	var b outbox.Batch
	b.Event(ev)
	return b.Write(ctx, tx)
}
