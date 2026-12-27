package results

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enrich/profile"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

// What's kept about a device's blocks stays under the ID that it had then, as it does with its services. Whoever reads it
// takes that of all parts together: a merge must not make a device that's off a new one, and once somebody takes the merge
// back, each has its own again.
//
// The lines of device_block_state are locked before those of enrichment_schedule, everywhere. Whoever has one of the schedule's
// already takes these only if they're free.

// blockState is what holds for the blocks of a device. Harm, pauses and which day had one are the device's, in whatever address space that
// was. When it was scanned and when a round ended is about one of them.
type blockState struct {
	harm            int
	quarter, off    bool
	reason          string
	harmUnanswered  bool // nothing has answered an ordinary scan since the last harm
	pausedUntil     *time.Time
	lastStop        *time.Time
	lastHarm        *time.Time
	lastBlock       *time.Time
	roundEnded      *time.Time
	takesEverything *time.Time
	// scanned is when the last ordinary scan ended, if it was a complete one of all that the device is by now.
	scanned *time.Time
}

func loadBlockState(ctx context.Context, q db.Querier, org, space, device string) (s blockState, err error) {
	err = q.QueryRow(ctx, `
		SELECT coalesce(sum(harm_count), 0)::int, coalesce(bool_or(quarter_pace), false), coalesce(bool_or(blocked_off), false),
			coalesce((array_agg(blocked_reason ORDER BY blocked_reason IN ('machine', 'printer') DESC, blocked_reason) FILTER (WHERE blocked_off))[1], ''),
			coalesce(bool_or(harm_unanswered), false), max(paused_until), max(last_stopped_at), max(last_harm_at), max(last_block_at), max(round_ended_at) FILTER (WHERE address_space_id = $3), max(takes_everything_at),
			max(scanned_at) FILTER (WHERE address_space_id = $3 AND device_id = $2 AND NOT EXISTS (SELECT 1 FROM device_aliases a WHERE a.org_id = $1 AND a.new_device_id = $2 AND a.merged_at > scanned_at))
		FROM device_block_state WHERE org_id = $1 AND `+partOf("device_id", "$2"), org, device, space).
		Scan(&s.harm, &s.quarter, &s.off, &s.reason, &s.harmUnanswered, &s.pausedUntil, &s.lastStop, &s.lastHarm, &s.lastBlock, &s.roundEnded, &s.takesEverything, &s.scanned)
	if err != nil {
		return s, fmt.Errorf("results: reading what holds for the blocks of device %s: %w", device, err)
	}
	return s, nil
}

// nowPartOf returns the device that a device has been merged into, or itself.
func nowPartOf(ctx context.Context, q db.Querier, org, device string) (id string, err error) {
	err = q.QueryRow(ctx, `SELECT coalesce((SELECT new_device_id FROM device_aliases WHERE org_id = $1 AND old_device_id = $2), $2)`, org, device).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("results: finding out what device %s is part of: %w", device, err)
	}
	return id, nil
}

// lockBlockState makes sure that a device has a line for its blocks, and locks those of all of its parts. held says that the device is
// still there, and that nobody deletes it until the transaction ends. If somebody has, there's no line, and there mustn't be one.
func lockBlockState(ctx context.Context, tx pgx.Tx, org, space, device string) (held bool, err error) {
	gone, err := deletion.Held(ctx, tx, org, []string{device})
	if err != nil || gone[device] {
		return false, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_block_state (org_id, device_id, address_space_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, org, device, space); err != nil {
		return false, fmt.Errorf("results: noting something about the blocks of device %s: %w", device, err)
	}
	// Harm is added up over all parts and address spaces of a device. So whoever adds to it takes turns with everybody who does so for any of
	// them, also with one whose line nobody else can see yet. If somebody merges the device meanwhile, it's another one's turn.
	of, err := nowPartOf(ctx, tx, org, device)
	for locked := ""; err == nil && locked != of; of, err = nowPartOf(ctx, tx, org, device) {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(`+turnOf+`)`, org, of); err != nil {
			return false, fmt.Errorf("results: waiting for a turn with device %s: %w", device, err)
		}
		locked = of
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `SELECT FROM device_block_state WHERE org_id = $1 AND `+partOf("device_id", "$2")+` ORDER BY device_id, address_space_id FOR UPDATE`, org, of); err != nil {
		return false, fmt.Errorf("results: locking what holds for the blocks of device %s: %w", device, err)
	}
	return true, takeHarmAlong(ctx, tx, org, space, of)
}

// turnOf is an SQL expression: what stands for the state of a device $2 of the organization $1 among the advisory locks.
const turnOf = `hashtextextended('device_block_state ' || $1::text || ' ' || $2::text, 0)`

// takeHarmAlong gives a device the harm that came to it while it counted as part of another one: that at an address which was
// its own, going by what's known now. The other one keeps its count, since nobody can tell it apart. What came before somebody had
// allowed either of them again doesn't. The device's line is
// locked, and it has one.
func takeHarmAlong(ctx context.Context, tx db.Querier, org, space, device string) error {
	const its = `EXISTS (SELECT 1 FROM %s b WHERE b.org_id = $1 AND b.address_space_id = $3 AND b.device_id = $2 AND b.ip = e.ip AND b.opened_at <= e.occurred_at AND (b.closed_at IS NULL OR b.closed_at >= e.occurred_at))`
	rows, _ := tx.Query(ctx, `
		UPDATE block_harm_events e SET device_id = $2 WHERE e.org_id = $1 AND e.address_space_id = $3 AND NOT `+partOf("e.device_id", "$2")+`
			AND NOT EXISTS (SELECT 1 FROM device_block_state f WHERE f.org_id = $1 AND f.device_id IN (e.device_id, $2) AND f.forgiven_until >= e.occurred_at)
			AND (`+fmt.Sprintf(its, "bindings")+` OR `+fmt.Sprintf(its, "binding_history")+`)
		RETURNING e.occurred_at`, org, device, space)
	harms, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
	if err != nil {
		return fmt.Errorf("results: looking what came to device %s as part of another one: %w", device, err)
	}
	if len(harms) == 0 {
		return nil
	}
	state, err := loadBlockState(ctx, tx, org, space, device)
	if err != nil {
		return err
	}
	last := slices.MaxFunc(harms, time.Time.Compare)
	count, wait := state.harm+len(harms), blockHarmFirst
	if count >= 2 {
		wait = blockHarmSecond
	}
	// Whether anything has answered since, only the other one's line knows. So the next ordinary scan has to tell.
	if _, err := tx.Exec(ctx, `UPDATE device_block_state SET harm_count = harm_count + $4, quarter_pace = true, last_harm_at = greatest(last_harm_at, $5::timestamptz), last_stopped_at = greatest(last_stopped_at, $5::timestamptz),
			paused_until = greatest(paused_until, $6::timestamptz), unanswered = true, harm_unanswered = true, blocked_off = blocked_off OR $7, blocked_reason = CASE WHEN $7 AND NOT blocked_off THEN 'harm_suspected' ELSE blocked_reason END
		WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, org, device, space, len(harms), last, last.Add(wait), count >= 3); err != nil {
		return fmt.Errorf("results: noting what came to device %s as part of another one: %w", device, err)
	}
	return nil
}

// lockBlockStateIf does that if a result can have to do with blocks, before anything of the schedule is touched. If the job has one, any of its results
// can end it.
func lockBlockStateIf(ctx context.Context, a *applier) error {
	if a.job.GetBlock() == nil {
		if tracks, err := a.tracksBlocks(ctx); err != nil || !tracks {
			return err
		}
	}
	held, err := lockBlockState(ctx, a.Tx, string(a.org), a.space, a.job.GetDeviceId())
	a.deleted = !held
	return err
}

// covered is how far one block of a device has got.
type covered struct {
	// to is the last port that's covered in this go at it, which began and got there at those times, and at those addresses.
	to        int
	began, at *time.Time
	unchecked bool
	ips       []netip.Addr
	// full is when it was last covered to its end, in this go or an earlier one, and the others are what that rests on.
	full, fullBegan *time.Time
	fullUnchecked   bool
	fullIPs         []netip.Addr
	// fruitless is how often in a row it was tried since without getting any further, and fruitlessAt when that was the last time.
	fruitless   int
	fruitlessAt *time.Time
}

func (c covered) complete(n int) bool {
	_, last := profile.BlockBounds(n)
	return c.to >= int(last)
}

// fruitlessTries is how often in a row a block is tried without getting any further before the others have their turn.
const fruitlessTries = 3

// turn is what decides which block is next: the one whose turn was the longest ago, and nil is before all others. waits says that nothing came of it
// for too often. Then its last try was its turn.
func (c covered) turn() (at *time.Time, waits bool) {
	if c.fruitless >= fruitlessTries && c.fruitlessAt != nil && (c.at == nil || c.fruitlessAt.After(*c.at)) {
		return c.fruitlessAt, true
	}
	return c.at, false
}

// loadCoverage returns the blocks of a device that anything is covered of. What was tried at an address that wasn't the
// device's then doesn't count: that was another machine, which was taken for a part of it for a while. That goes for each go at
// a block by itself.
func loadCoverage(ctx context.Context, q db.Querier, org, space, device string) (map[int]covered, error) {
	had := func(ips, from, until string) string {
		its := func(table string) string {
			return `SELECT 1 FROM ` + table + ` b WHERE b.org_id = $1 AND b.address_space_id = $3 AND b.ip = i.ip AND ` + partOf("b.device_id", "$2") + `
				AND b.opened_at <= ` + until + ` AND (b.closed_at IS NULL OR b.closed_at >= coalesce(` + from + `, ` + until + `))`
		}
		return `NOT EXISTS (SELECT 1 FROM unnest(` + ips + `) AS i (ip) WHERE NOT EXISTS (` + its("bindings") + `) AND NOT EXISTS (` + its("binding_history") + `))`
	}
	rows, _ := q.Query(ctx, `
		SELECT c.block_number, c.covered_to, c.began_at, c.covered_at, c.unchecked, c.ips, c.covered_to > 0 AND `+had("c.ips", "c.began_at", "c.covered_at")+`,
			c.full_at, c.full_began_at, c.full_unchecked, c.full_ips, c.full_at IS NOT NULL AND `+had("c.full_ips", "c.full_began_at", "c.full_at")+`, c.fruitless, c.fruitless_at
		FROM block_coverage c WHERE c.org_id = $1 AND c.address_space_id = $3 AND `+partOf("c.device_id", "$2")+`
		ORDER BY c.covered_at NULLS FIRST, c.device_id`, org, device, space)
	list := map[int]covered{}
	var n int
	var c covered
	var counts, fullCounts bool
	if _, err := pgx.ForEachRow(rows, []any{&n, &c.to, &c.began, &c.at, &c.unchecked, &c.ips, &counts, &c.full, &c.fullBegan, &c.fullUnchecked, &c.fullIPs, &fullCounts, &c.fruitless, &c.fruitlessAt}, func() error {
		// Of the lines from before and after a merge, the newest counts, for each of the two.
		best := list[n]
		if counts {
			best.to, best.began, best.at, best.unchecked, best.ips = c.to, c.began, c.at, c.unchecked, slices.Clone(c.ips)
		}
		if fullCounts && (best.full == nil || c.full.After(*best.full)) {
			best.full, best.fullBegan, best.fullUnchecked, best.fullIPs = c.full, c.fullBegan, c.fullUnchecked, slices.Clone(c.fullIPs)
		}
		if best.full == nil && best.complete(n) {
			best.full, best.fullBegan, best.fullUnchecked, best.fullIPs = best.at, best.began, best.unchecked, best.ips
		}
		if c.fruitlessAt != nil && (best.fruitlessAt == nil || c.fruitlessAt.After(*best.fruitlessAt)) {
			best.fruitless, best.fruitlessAt = c.fruitless, c.fruitlessAt
		}
		if best.to > 0 || best.full != nil || best.fruitless > 0 {
			list[n] = best
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("results: reading how far the blocks of device %s have got: %w", device, err)
	}
	return list, nil
}

// goneOver is a stretch of a block that has been tried at one address, and that something has answered after.
type goneOver struct {
	block, from, to int
	issued, at      time.Time
	ip              netip.Addr
	unchecked       bool
}

// cover notes that a stretch is covered, and reports whether that's any news.
func cover(ctx context.Context, tx db.Querier, org, space, device string, g goneOver) (bool, error) {
	of, err := nowPartOf(ctx, tx, org, device)
	if err != nil {
		return false, err
	}
	have, err := loadCoverage(ctx, tx, org, space, of)
	if err != nil {
		return false, err
	}
	first, last := profile.BlockBounds(g.block)
	c := covered{to: min(g.to, int(last)), began: &g.issued, at: &g.at, unchecked: g.unchecked, ips: []netip.Addr{g.ip}}
	old := have[g.block]
	known := old.to > 0
	if known && old.to >= c.to && old.at != nil && !old.at.Before(g.issued) {
		return false, nil // the same job has been done twice
	}
	if known && old.began != nil && old.began.After(g.issued) {
		return false, nil // a later job has begun with the block anew, and this says nothing about how far that is
	}
	if g.from > int(first) {
		if !known || old.to < g.from-1 {
			return false, nil // what comes before it doesn't count any more
		}
		if old.to >= c.to {
			return false, nil
		}
		c.began, c.unchecked = old.began, c.unchecked || old.unchecked
		if c.ips = old.ips; !slices.Contains(c.ips, g.ip) {
			c.ips = append(c.ips, g.ip)
		}
		if c.began == nil {
			c.began = old.at
		}
	}
	// What the last whole go rests on stays with it until there's another one.
	c.full, c.fullBegan, c.fullUnchecked, c.fullIPs = old.full, old.fullBegan, old.fullUnchecked, old.fullIPs
	if c.to >= int(last) {
		c.full, c.fullBegan, c.fullUnchecked, c.fullIPs = c.at, c.began, c.unchecked, c.ips
	}
	if c.fullIPs == nil {
		c.fullIPs = []netip.Addr{}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO block_coverage (org_id, device_id, address_space_id, block_number, covered_to, began_at, covered_at, unchecked, ip, ips, full_at, full_began_at, full_unchecked, full_ips) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT (org_id, device_id, address_space_id, block_number) DO UPDATE SET covered_to = EXCLUDED.covered_to, began_at = EXCLUDED.began_at, covered_at = EXCLUDED.covered_at,
			full_at = EXCLUDED.full_at, full_began_at = EXCLUDED.full_began_at, full_unchecked = EXCLUDED.full_unchecked, full_ips = EXCLUDED.full_ips, unchecked = EXCLUDED.unchecked, ip = EXCLUDED.ip, ips = EXCLUDED.ips, waiting_from = 0, waiting_to = 0, waiting_at = NULL, waiting_ip = NULL,
			fruitless = 0, fruitless_at = NULL`,
		org, device, space, g.block, c.to, c.began, c.at, c.unchecked, g.ip, c.ips, c.full, c.fullBegan, c.fullUnchecked, c.fullIPs); err != nil {
		return false, fmt.Errorf("results: noting how far a block has got: %w", err)
	}
	return true, nil
}

// awaitEye keeps a stretch in which nothing answered. It counts once an eye has had an answer from the device afterwards.
func awaitEye(ctx context.Context, tx db.Querier, org, space, device string, g goneOver) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO block_coverage (org_id, device_id, address_space_id, block_number, waiting_from, waiting_to, waiting_at, waiting_ip) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (org_id, device_id, address_space_id, block_number) DO UPDATE SET waiting_from = EXCLUDED.waiting_from, waiting_to = EXCLUDED.waiting_to,
			waiting_at = EXCLUDED.waiting_at, waiting_ip = EXCLUDED.waiting_ip`, org, device, space, g.block, g.from, g.to, g.at, g.ip); err != nil {
		return fmt.Errorf("results: noting that a block waits for an eye: %w", err)
	}
	return nil
}

// noteFruitless notes that a block was tried, and that it hasn't got any further. If it had since the last such time, that's the first one: an older
// version leaves the number as it is.
func noteFruitless(ctx context.Context, tx db.Querier, org, space, device string, block int, at time.Time) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO block_coverage AS c (org_id, device_id, address_space_id, block_number, fruitless, fruitless_at) VALUES ($1, $2, $3, $4, 1, $5)
		ON CONFLICT (org_id, device_id, address_space_id, block_number) DO UPDATE SET fruitless = CASE WHEN c.covered_at >= c.fruitless_at THEN 1 ELSE least(c.fruitless + 1, 100) END, fruitless_at = greatest(c.fruitless_at, EXCLUDED.fruitless_at)`,
		org, device, space, block, at); err != nil {
		return fmt.Errorf("results: noting that a block got nowhere: %w", err)
	}
	return nil
}

// eyeAnswered has those stretches count that an eye has had an answer after, and right after: one that was asleep and wakes up hours later was
// never asked. The others are forgotten, so that they're tried again.
func eyeAnswered(ctx context.Context, tx db.Querier, org, space, device string) error {
	rows, _ := tx.Query(ctx, `
		SELECT c.device_id, c.block_number, c.waiting_from, c.waiting_to, c.waiting_at, c.waiting_ip FROM block_coverage c
		WHERE c.org_id = $1 AND c.address_space_id = $3 AND `+partOf("c.device_id", "$2")+` AND c.waiting_to > 0
			AND EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $3 AND `+partOf("b.device_id", "$2")+` AND b.ip = c.waiting_ip AND b.closed_at IS NULL
				AND NOT b.contested AND b.opened_at <= c.waiting_at AND b.last_confirmed_alive > c.waiting_at AND b.last_confirmed_alive <= c.waiting_at + $4::interval)
		ORDER BY 1, 2`, org, device, space, blockEyeSawWindow)
	type stretch struct {
		Device          string
		Block, From, To int
		At              time.Time
		IP              netip.Addr
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[stretch])
	if err != nil {
		return fmt.Errorf("results: looking what eyes have seen since: %w", err)
	}
	for _, s := range list {
		if _, err := cover(ctx, tx, org, space, s.Device, goneOver{s.Block, s.From, s.To, s.At, s.At, s.IP, true}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE block_coverage SET waiting_from = 0, waiting_to = 0, waiting_at = NULL, waiting_ip = NULL
			WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND block_number = $4`, org, s.Device, space, s.Block); err != nil {
			return fmt.Errorf("results: noting that an eye has seen a device: %w", err)
		}
	}
	return nil
}

// eyesAnswered does that for all devices, since what an eye has seen is only known for the last time, and forgets what no eye has
// vouched for.
func (r *Results) eyesAnswered(ctx context.Context, now time.Time) error {
	if !blocksInThisVersion(ctx) {
		return nil
	}
	rows, _ := r.pool.Query(ctx, `SELECT c.org_id, c.address_space_id, c.device_id FROM block_coverage c JOIN organizations o USING (org_id) WHERE c.waiting_to > 0 AND o.whole_blocks ORDER BY 1, 2, 3 LIMIT 1000`)
	type waiting struct{ Org, Space, Device string }
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[waiting])
	if err != nil {
		return fmt.Errorf("results: looking for blocks that wait for an eye: %w", err)
	}
	for _, w := range slices.Compact(list) {
		if err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
			if held, err := lockBlockState(ctx, tx, w.Org, w.Space, w.Device); err != nil || !held {
				return err // somebody can have deleted it since
			}
			of, err := nowPartOf(ctx, tx, w.Org, w.Device)
			if err != nil {
				return err
			}
			if err := eyeAnswered(ctx, tx, w.Org, w.Space, of); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE block_coverage SET waiting_from = 0, waiting_to = 0, waiting_at = NULL, waiting_ip = NULL
				WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND waiting_to > 0 AND waiting_at < $4`, w.Org, w.Device, w.Space, now.Add(-blockEyeSawWindow))
			return err
		}); err != nil {
			return fmt.Errorf("results: looking whether an eye has seen device %s since: %w", w.Device, err)
		}
	}
	return nil
}

// ofMachines and ofPrinters are the protocols that say that a port with one of their numbers is what the number says.
// announced stands for an announcement that does.
var (
	ofMachines = []string{announced, "modbus", "s7", "dnp3", "bacnet", "opcua", "dicom", "hl7", "enip", "fox", "fins", "codesys", "crimson", "pcworx"}
	ofPrinters = []string{announced, "lpd", "jetdirect"}
)

const announced = "announced"

// dangerous is why a device gets no blocks because of what it is.
type dangerous struct{ machine, printer bool }

// areDangerous says which of these devices are machines, medical devices or printers. For that, what a device had open once
// counts as well as what's open now: many controllers take one connection at a time, and refuse everybody else meanwhile. A
// port that has said that it's something else doesn't count, such as an SSH server on 2222, nor does any if the device is
// known to be a computer or a NAS. What a middlebox answered was never the device's.
func areDangerous(ctx context.Context, q db.Querier, org string, ids []string) (map[string]dangerous, error) {
	const parts = `WITH parts AS (SELECT id AS device, id FROM unnest($2::text[]) AS i (id)
		UNION SELECT a.new_device_id, a.old_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.new_device_id = ANY ($2)) `
	is := map[string]dangerous{}
	rows, _ := q.Query(ctx, parts+`
		SELECT p.device, false FROM parts p JOIN device_types t ON t.org_id = $1 AND t.device_id = p.id CROSS JOIN LATERAL jsonb_array_elements(t.reasons) r WHERE r ->> 'rule' = ANY ($3)
		UNION SELECT p.device, lower(s.fields ->> 'service') = ANY ($5::text[]) FROM parts p JOIN passive_services s ON s.org_id = $1 AND s.device_id = p.id WHERE lower(s.fields ->> 'service') = ANY ($4::text[] || $5::text[])
		UNION SELECT p.device, lower(s.fields ->> 'service') = ANY ($5::text[]) FROM parts p JOIN passive_service_history s ON s.org_id = $1 AND s.device_id = p.id WHERE lower(s.fields ->> 'service') = ANY ($4::text[] || $5::text[])
		UNION SELECT p.device, true FROM parts p JOIN device_types_now t ON t.org_id = $1 AND t.device_id = p.id WHERE t.type IN ('printer', 'print server')`,
		org, ids, machineRules, announcedByMachines, []string{"_pdl-datastream._tcp", "_printer._tcp", "_ipp._tcp"})
	var id string
	var printer bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &printer}, func() error {
		d := is[id]
		d.printer, d.machine = d.printer || printer, d.machine || !printer
		is[id] = d
		return nil
	}); err != nil {
		return nil, fmt.Errorf("results: looking for machines and printers: %w", err)
	}

	var ports []int32
	for _, p := range dial.AllReadOnly() {
		ports = append(ports, int32(p))
	}
	rows, _ = q.Query(ctx, parts+`
		SELECT p.device, s.port, s.protocol FROM parts p JOIN active_services s ON s.org_id = $1 AND s.device_id = p.id WHERE s.transport = 'tcp' AND s.port = ANY ($3)
		UNION SELECT p.device, s.port, s.protocol FROM parts p JOIN active_service_history s ON s.org_id = $1 AND s.device_id = p.id WHERE s.transport = 'tcp' AND s.port = ANY ($3) AND s.end_reason <> 'stand_in'
		UNION SELECT p.device, s.port, `+saysPort+` FROM parts p JOIN passive_services s ON s.org_id = $1 AND s.device_id = p.id WHERE s.transport = 'tcp' AND s.port = ANY ($3)
		UNION SELECT p.device, s.port, `+saysPort+` FROM parts p JOIN passive_service_history s ON s.org_id = $1 AND s.device_id = p.id WHERE s.transport = 'tcp' AND s.port = ANY ($3)`,
		org, ids, ports, takesAnything)
	type at struct {
		device string
		port   uint16
	}
	said := map[at][]string{}
	var port int32
	var protocol string
	if _, err := pgx.ForEachRow(rows, []any{&id, &port, &protocol}, func() error {
		p := at{id, uint16(port)} //nolint:gosec // the database has only ports
		said[p] = append(said[p], protocol)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("results: looking for the ports of machines and printers: %w", err)
	}
	computers := map[string]bool{}
	for p, protocols := range said {
		printer := dial.Printer(p.port)
		if d := is[p.device]; d.machine || d.printer && printer || !isWhatItsNumberSays(printer, protocols) {
			continue
		}
		computer, asked := computers[p.device]
		if !asked {
			var err error
			if computer, err = isKnownComputerOrNAS(ctx, q, org, p.device); err != nil {
				return nil, err
			}
			computers[p.device] = computer
		}
		if !computer {
			d := is[p.device]
			d.printer, d.machine = d.printer || printer, d.machine || !printer
			is[p.device] = d
		}
	}
	return is, nil
}

// saysPort is an SQL expression: what the announcement s says of its port, as a protocol.
const saysPort = `CASE WHEN lower(s.fields ->> 'service') = ANY ($4) THEN '` + announced + `' ELSE coalesce(lower(s.fields ->> 'service'), '') END`

// isWhatItsNumberSays reports whether a port is a machine's or a printer's, going by all that it has said by now.
func isWhatItsNumberSays(printer bool, protocols []string) bool {
	its := ofMachines
	if printer {
		its = ofPrinters
	}
	says := func(p string) bool { return slices.Contains(its, p) }
	other := func(p string) bool { return p != "" && !says(p) }
	return slices.ContainsFunc(protocols, says) || !slices.ContainsFunc(protocols, other)
}

// networkOf returns the range that an address is in, or else its /24 or /64.
func networkOf(ctx context.Context, q db.Querier, org, space string, ip netip.Addr) (net netip.Prefix, err error) {
	err = q.QueryRow(ctx, `SELECT coalesce((SELECT cidr FROM ranges WHERE org_id = $1 AND address_space_id = $2 AND cidr >>= $3::inet ORDER BY masklen(cidr) DESC LIMIT 1),
		network(set_masklen($3::inet, CASE family($3::inet) WHEN 4 THEN 24 ELSE 64 END)))`, org, space, ip).Scan(&net)
	if err != nil {
		return net, fmt.Errorf("results: finding the network of an address: %w", err)
	}
	return net, nil
}

// ErrNothingToAllow means that a device isn't switched off for scans of every port.
var ErrNothingToAllow = errors.New("nothing keeps this device from being scanned on every port")

// AllowAllPorts lets a device have scans of every port again that stopped answering during some, because a person says so. An
// ordinary scan has to find it well first, and until a whole round has gone well, it stays at a quarter of the pace. A
// machine or a printer can't be let in.
func AllowAllPorts(ctx context.Context, tx pgx.Tx, org identity.OrgID, device identity.DeviceID) error {
	is, err := areDangerous(ctx, tx, string(org), []string{string(device)})
	if err != nil {
		return err
	}
	switch d := is[string(device)]; {
	case d.machine:
		return &ErrBlocksNotEligible{Why: BlockWhyMachine}
	case d.printer:
		return &ErrBlocksNotEligible{Why: BlockWhyPrinter}
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(`+turnOf+`)`, org, device); err != nil {
		return fmt.Errorf("results: allowing scans of every port again: %w", err)
	}
	if _, err := tx.Exec(ctx, `SELECT FROM device_block_state WHERE org_id = $1 AND `+partOf("device_id", "$2")+` ORDER BY device_id, address_space_id FOR UPDATE`, org, device); err != nil {
		return fmt.Errorf("results: allowing scans of every port again: %w", err)
	}
	states, err := tx.Exec(ctx, `
		UPDATE device_block_state SET harm_count = 0, paused_until = NULL, blocked_off = false, blocked_reason = '', unanswered = false, harm_unanswered = false, scanned_at = NULL, told_off = false, off_seen_at = NULL, told_network = NULL,
			off_at = NULL, own_tries = 0, awake_harm = false, takes_everything_at = NULL,
			-- What it was harmed by stays: the network's stop counts it, and the same job can come once more. It just isn't held against the device.
			forgiven_until = (SELECT max(occurred_at) FROM block_harm_events WHERE org_id = $1 AND `+partOf("device_id", "$2")+`)
		WHERE org_id = $1 AND `+partOf("device_id", "$2")+` AND EXISTS (SELECT 1 FROM device_block_state o WHERE o.org_id = $1 AND `+partOf("o.device_id", "$2")+` AND (o.blocked_off OR o.takes_everything_at IS NOT NULL))`, org, device)
	if err != nil {
		return fmt.Errorf("results: allowing scans of every port again: %w", err)
	}
	looks, err := tx.Exec(ctx, `UPDATE enrichment_schedule SET stopped_looks = 0 WHERE org_id = $1 AND `+partOf("device_id", "$2")+` AND stopped_looks >= $3`, org, device, stoppedLooksLimit)
	if err != nil {
		return fmt.Errorf("results: allowing scans of every port again: %w", err)
	}
	if states.RowsAffected()+looks.RowsAffected() == 0 {
		return ErrNothingToAllow
	}
	return nil
}

// tracksBlocks reports whether an ordinary job says something about blocks. While they're switched off, or not in this version,
// nothing of that is written, also if the job was issued before.
func (a *applier) tracksBlocks(ctx context.Context) (bool, error) {
	if a.tracks == nil {
		tracks := !a.block && a.job.GetProfile().GetName() != "full" && triesReadOnly(a.job)
		if tracks {
			var err error
			if tracks, err = WholeBlocksEnabled(ctx, a.Tx, a.org); err != nil {
				return false, err
			}
		}
		a.tracks = &tracks
	}
	return *a.tracks, nil
}

// scannedForBlocks takes in what an ordinary scan says about the next block: whether there may be one, whether the silence is
// one that a block has left behind, and whether the device has come back after it was harmed.
func (a *applier) scannedForBlocks(ctx context.Context, have *run, complete bool) error {
	device, at := a.job.GetDeviceId(), have.end.at
	of, err := nowPartOf(ctx, a.Tx, string(a.org), device)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		return fmt.Errorf("results: noting what a scan says about the blocks of device %s: %w", device, err)
	}
	whole := complete && have.used && !have.stopped
	// If everything is refused that was open, that's most likely somebody else who answers.
	var refusing bool
	if whole && have.answered {
		if err := a.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM doubted_closings WHERE org_id = $1 AND address_space_id = $2 AND job_id = $3 AND refused_since IS NOT NULL)`,
			a.org, a.space, have.job).Scan(&refusing); err != nil {
			return fail(err)
		}
	}
	fit := whole && have.answered && !refusing
	if whole && !fit && !refusing {
		// Nothing answered. Either the device drops everything, or it wasn't there. Only an eye can tell.
		if err := a.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $3 AND `+partOf("b.device_id", "$2")+`
			AND b.closed_at IS NULL AND b.last_confirmed_alive >= $4)`, a.org, of, a.space, a.issued).Scan(&fit); err != nil {
			return fail(err)
		}
	}
	// A manual round that has waited for this scan ends if it says nothing.
	if _, err := a.Exec(ctx, `UPDATE device_block_state SET scanned_at = CASE WHEN $4 THEN $5::timestamptz END, first_scan_at = coalesce(first_scan_at, $5::timestamptz), looked_at = CASE WHEN $6 THEN coalesce(looked_at, $5::timestamptz) ELSE looked_at END, manual_next_block = CASE WHEN $4 THEN manual_next_block END
		WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3`, a.org, device, a.space, fit, at, whole && have.answered && !refusing); err != nil {
		return fail(err)
	}
	if whole {
		// If neither the worker nor an eye hears it, and there was no block before that, it's asleep, or somebody has switched it off. If the
		// first scan after harm is refused everywhere, or an eye hears the device and the worker doesn't, the harm was no sleep.
		if _, err := a.Exec(ctx, `
			WITH parts AS (SELECT coalesce(bool_or(unanswered), false) AS unanswered, coalesce(bool_or(harm_unanswered AND last_harm_at < $4), false) AS harmed FROM device_block_state
				WHERE org_id = $1 AND address_space_id = $3 AND `+partOf("device_id", "$2")+`)
			UPDATE device_block_state s SET sleeps = s.sleeps + CASE WHEN $5 AND NOT p.unanswered AND NOT s.asleep THEN 1 ELSE 0 END, asleep = $5 AND (s.asleep OR NOT p.unanswered),
				awake_harm = s.awake_harm OR p.harmed AND $6
			FROM parts p WHERE s.org_id = $1 AND s.device_id = $7 AND s.address_space_id = $3`,
			a.org, of, a.space, at, !fit && !refusing, refusing || fit && !have.answered, device); err != nil {
			return fail(err)
		}
	}
	switch {
	case refusing: // nobody knows more than before
	case whole && have.answered:
		if _, err := a.Exec(ctx, `UPDATE device_block_state SET unanswered = false, harm_unanswered = false
			WHERE org_id = $1 AND address_space_id = $3 AND `+partOf("device_id", "$2")+` AND unanswered AND last_stopped_at < $4`, a.org, of, a.space, at); err != nil {
			return fail(err)
		}
	case whole:
		if _, err := a.Exec(ctx, `UPDATE enrichment_runs SET after_stop = true WHERE org_id = $1 AND job_id = $4 AND run_id = $5 AND EXISTS (SELECT 1 FROM device_block_state
			WHERE org_id = $1 AND address_space_id = $3 AND `+partOf("device_id", "$2")+` AND unanswered AND last_stopped_at < $6)`, a.org, of, a.space, have.job, have.id, at); err != nil {
			return fail(err)
		}
		// The scan after the harm, and it's still silent.
		if _, err := a.Exec(ctx, `UPDATE device_block_state SET blocked_off = true, blocked_reason = 'harm_suspected', manual_next_block = NULL
			WHERE org_id = $1 AND address_space_id = $3 AND `+partOf("device_id", "$2")+` AND harm_unanswered AND NOT blocked_off AND last_harm_at < $4`, a.org, of, a.space, at); err != nil {
			return fail(err)
		}
	}
	return nil
}

const (
	// restFor is how long a device that's only off because it slept is left alone before it's tried again, ownTries how often that's done, and
	// enoughSleeps how often it has to have slept by itself for that, also since it was switched off.
	restFor      = 30 * 24 * time.Hour
	ownTries     = 2
	enoughSleeps = 3
	// oldTrouble is how long findings, harm and stops are kept that are over.
	oldTrouble = 90 * 24 * time.Hour
)

// onlySlept is an SQL condition: that the line s belongs to a device that was only switched off because it sleeps, so that it's tried again by
// itself. A plug that hung doesn't sleep, and whoever has refused everything, or was heard by an eye while it was silent, didn't.
var onlySlept = fmt.Sprintf(`(s.blocked_off AND s.blocked_reason = 'harm_suspected' AND NOT s.awake_harm AND s.sleeps >= %d AND s.own_tries < %d)`, enoughSleeps, ownTries)

// restOver has the devices tried again that were only asleep, after a month and twice at most. One harm more, and they're off again.
func (r *Results) restOver(ctx context.Context, now time.Time) error {
	if !blocksInThisVersion(ctx) {
		return nil
	}
	for _, sql := range []string{
		`UPDATE device_block_state s SET off_at = $1::timestamptz, off_sleeps = s.sleeps FROM organizations o
			WHERE o.org_id = s.org_id AND o.whole_blocks AND s.blocked_off AND s.blocked_reason = 'harm_suspected' AND s.off_at IS NULL AND $2::interval IS NOT NULL`,
		`UPDATE device_block_state s SET blocked_off = false, blocked_reason = '', harm_count = 2, quarter_pace = true, unanswered = false, harm_unanswered = false, paused_until = NULL,
				scanned_at = NULL, off_at = NULL, told_off = false, off_seen_at = NULL, told_network = NULL, own_tries = s.own_tries + 1
			FROM organizations o WHERE o.org_id = s.org_id AND o.whole_blocks AND ` + onlySlept + ` AND s.off_at <= $1::timestamptz - $2::interval AND s.sleeps >= s.off_sleeps + ` + fmt.Sprint(enoughSleeps),
	} {
		if _, err := r.pool.Exec(ctx, sql, now, restFor); err != nil {
			return fmt.Errorf("results: having devices tried again that slept: %w", err)
		}
	}
	return nil
}

// forgetTrouble forgets what's over for long.
func (r *Results) forgetTrouble(ctx context.Context, now time.Time) error {
	for _, sql := range []string{
		`DELETE FROM block_harm_events WHERE occurred_at < $1`, `DELETE FROM block_stops WHERE until_at < $1`, `DELETE FROM round_finds WHERE ended_at < $1`,
	} {
		if _, err := r.pool.Exec(ctx, sql, now.Add(-oldTrouble)); err != nil {
			return fmt.Errorf("results: forgetting old trouble: %w", err)
		}
	}
	return nil
}
