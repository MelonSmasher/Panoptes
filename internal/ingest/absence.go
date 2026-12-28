package ingest

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// forAbsence returns a run in the terms of the absence rules, if its silence can mean anything.
func (r *run) forAbsence(rules *absence.Rules) (absence.Run, bool) {
	switch r.header.GetMethod() {
	case envelopev1.Method_METHOD_ARP_SWEEP, envelopev1.Method_METHOD_ARP_REFRESH, envelopev1.Method_METHOD_IP_SWEEP:
	default:
		return absence.Run{}, false
	}
	out := absence.Run{
		ID: r.header.GetSnapshotId(), Reporter: r.eye, Method: identity.Method(r.method()), Range: r.rng.ID, Space: identity.SpaceID(r.rng.Space),
		Prefix: r.rng.Prefix, Skipped: r.skipped(), StartedAt: r.started, FinishedAt: r.finished, ReceivedFrom: r.received, ReceivedUntil: r.received,
		Complete: r.header.GetComplete(), BlanketResponder: r.header.GetIpSweepRun().GetBlanketResponder(),
	}
	if errs := runErrors(r.header); len(errs) > 0 && !out.Complete {
		out.Reason = errs[0].Code
	}
	for _, p := range r.silent() {
		out.Silent = append(out.Silent, absence.Pair(p))
	}
	for _, p := range ports(r.header) {
		out.TCPPorts = append(out.TCPPorts, uint16(p)) //nolint:gosec // only ports are in there
	}
	return rules.Record(out, r.received), true
}

// noteProbes keeps the newest answer of each address to an IP sweep. A silent address is a
// miss only for a sweep that asks in the way it last answered.
func noteProbes(ctx context.Context, tx pgx.Tx, r *run) error {
	blanket := r.header.GetIpSweepRun().GetBlanketResponder()
	newest := map[netip.Addr]int{}
	var ips []netip.Addr
	var ports []int32
	var times []time.Time
	for _, row := range r.rows.GetIpSweep().GetRows() {
		ip := ipOf(row.GetIp())
		icmp := row.GetAnswer() == envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_ICMP_ECHO_REPLY
		if !r.rng.Prefix.Contains(ip) || (blanket && !icmp) || row.GetTcpPort() > 65535 {
			continue
		}
		port := int32(row.GetTcpPort()) //nolint:gosec // checked above
		if icmp {
			port = int32(absence.ProbeICMP)
		}
		at, _ := hold(row.GetAnsweredAt().AsTime(), r.received)
		if n, ok := newest[ip]; ok {
			if at.After(times[n]) {
				ports[n], times[n] = port, at
			}
			continue
		}
		newest[ip] = len(ips)
		ips, ports, times = append(ips, ip), append(ports, port), append(times, at)
	}
	if len(ips) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO address_probes AS p (org_id, address_space_id, ip, tcp_port, answered_at)
		SELECT $1::text, $2::text, a.ip, a.port, a.at FROM unnest($3::inet[], $4::integer[], $5::timestamptz[]) AS a (ip, port, at) ORDER BY a.ip
		ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET tcp_port = EXCLUDED.tcp_port, answered_at = EXCLUDED.answered_at
		WHERE p.answered_at < EXCLUDED.answered_at`, r.org, r.rng.Space, ips, ports, times); err != nil {
		return fmt.Errorf("ingest: noting what was answered: %w", err)
	}
	return nil
}

// A sweep already holds the addresses that answered. Another writer
// can hold a missing one while waiting for one that answered. Lock the
// available rows and give up the whole batch if even one is busy.
func reserveClosures(ctx context.Context, tx pgx.Tx, org string, closed []identity.Closure) error {
	var spaces []string
	var ips []netip.Addr
	for _, c := range closed {
		spaces = append(spaces, string(c.Addr.Space))
		ips = append(ips, c.Addr.IP)
	}
	// Compare against the visible rows, not the input. LoadAbsence
	// still handles a binding whose address row doesn't exist yet.
	const targets = ` FROM wanted k JOIN addresses a
        ON a.org_id=$1 AND a.address_space_id=k.space AND a.ip=k.ip`
	var busy busyClosure
	err := tx.QueryRow(ctx, `WITH wanted(space,ip) AS (SELECT * FROM unnest($2::text[],$3::inet[])),
        locked AS (SELECT a.address_space_id,a.ip`+targets+`
            ORDER BY a.address_space_id COLLATE "C",a.ip FOR UPDATE OF a SKIP LOCKED)
        SELECT a.address_space_id,a.ip`+targets+`
        EXCEPT SELECT * FROM locked LIMIT 1`, org, spaces, ips).Scan(&busy.space, &busy.ip)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("ingest: reserving addresses for absence: %w", err)
	}
	return &busy
}

type busyClosure struct {
	space string
	ip    netip.Addr
}

func (*busyClosure) Error() string { return "ingest: busy address while checking absence" }

// Wait for one busy row without holding any other address. Rolling
// back the savepoint releases it before the new attempt reads evidence.
func (c *busyClosure) wait(ctx context.Context, tx pgx.Tx, org string) error {
	wait, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	if _, err := wait.Exec(ctx, `SELECT 1 FROM addresses
        WHERE org_id=$1 AND address_space_id=$2 AND ip=$3 FOR UPDATE`, org, c.space, c.ip); err != nil {
		return fmt.Errorf("ingest: waiting to check absence: %w", err)
	}
	return wait.Rollback(ctx)
}

// decideAbsence closes the bindings that are over and marks the devices that are gone, going
// by runs that just finished, or without any, by what has been quiet for a while.
func (i *Ingest) decideAbsence(ctx context.Context, tx *inventory.Tx, loader absence.Loader, org string, now time.Time, runs []absence.Run) error {
	var since, states *time.Time
	if err := tx.QueryRow(ctx, `SELECT max(since) FILTER (WHERE rule = 'remembered'), max(since) FILTER (WHERE rule = 'reached') FROM rules_since`).Scan(&since, &states); err != nil {
		return fmt.Errorf("ingest: reading since when a router's cache is no sign of a host: %w", err)
	}
	batch := absence.Batch{Org: identity.OrgID(org), Now: now, Runs: runs, RuleSince: timeOf(since), StatesSince: timeOf(states)}
	gone, err := i.rules.Decide(ctx, loader, batch)
	if err != nil || len(gone.Closed)+len(gone.Stale) == 0 {
		return err
	}
	// Only the decision tells us which addresses to lock, including IPv6
	// addresses left behind at a router. Take those locks before the devices.
	if len(runs) > 0 && len(gone.Closed) > 0 {
		if err := reserveClosures(ctx, tx, org, gone.Closed); err != nil {
			return err
		}
	}
	st, err := i.engine.LoadAbsence(ctx, tx, gone)
	if err != nil {
		return err
	}
	// The first read could have missed evidence while waiting for the locks.
	// Never apply it, or extend the locked set, if the decision has changed.
	checked, err := i.rules.Decide(ctx, loader, batch)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(gone, checked) {
		return inventory.ErrConflict
	}
	if err := byEye(ctx, tx, &gone); err != nil {
		return err
	}
	ch, err := i.engine.ApplyAbsence(st, gone, now)
	if err != nil {
		return err
	}
	if err := tx.Write(ctx, ch); err != nil {
		return err
	}
	return tellLastWatches(ctx, tx, org, now, ch)
}

// watched are the collectors whose silence counts, by the names that eyes report on them with.
var watched = []string{
	"arp_sweep", "arp_refresh", "ip_sweep", "ipv6_probe", "neighbor_table",
	"arp", "nd", "dhcp", "dhcpv6", "mdns", "ssdp", "netbios", "lldp", "cdp",
}

// watchStep is how far a watch is behind at most. It saves a write for every message.
func (c *Config) watchStep() time.Duration { return min(time.Minute, c.Freshness/10) }

// extendWatches records that an eye was listening until a time, by how far its messages go, with
// every collector that isn't failing by what its last heartbeat said. One that was
// failing, or that hasn't been heard from for long, starts over. One that's switched off in
// some places still listens in the others. One that fails in some places is recorded for each
// range where it works. A watch is up to `step` behind.
func extendWatches(ctx context.Context, tx pgx.Tx, o origin, at time.Time, step time.Duration) error {
	fail := func(doing string, err error) error { return fmt.Errorf("ingest: %s: %w", doing, err) }
	var guarded bool
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM eye_heartbeats WHERE org_id = $1 AND eye_id = $2 AND guard_state <> 'ok')`, o.org, o.eye).Scan(&guarded); err != nil {
		return fail("reading the eye's guard", err)
	}
	failing := watched
	var works places
	if guarded {
		rows, _ := tx.Query(ctx, `SELECT m.method FROM unnest($3::text[]) AS m (method)
			WHERE EXISTS (SELECT 1 FROM eye_collector_status s WHERE s.org_id = $1 AND s.eye_id = $2 AND s.collector = m.method
				HAVING bool_or(s.state = 'error') OR bool_and(s.state = 'disabled'))`, o.org, o.eye, watched)
		var err error
		if failing, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fail("reading the collectors' status", err)
		}
		if works, err = placesWhere(ctx, tx, o, failing); err != nil {
			return fail("reading where the collectors work", err)
		}
	}
	if failing == nil {
		failing = []string{}
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE eye_watches w SET ended = true WHERE org_id = $1 AND eye_id = $2 AND NOT ended AND (watched_until < $4
				OR range_id = '' AND method = ANY($3)
				OR range_id <> '' AND NOT EXISTS (SELECT 1 FROM unnest($5::text[], $6::text[], $7::text[], $8::cidr[]) AS p (method, range_id, space, cidr)
					WHERE p.method = w.method AND p.range_id = w.range_id AND p.space = w.address_space_id AND p.cidr = w.cidr))`,
			[]any{o.org, o.eye, failing, at.Add(-longBreak), works.methods, works.ranges, works.spaces, works.networks}},
		{`UPDATE eye_watches SET watched_until = $3 WHERE org_id = $1 AND eye_id = $2 AND NOT ended AND watched_until < $4`,
			[]any{o.org, o.eye, at, at.Add(-step)}},
		{`INSERT INTO eye_watches (org_id, eye_id, method, watched_from, watched_until)
			SELECT $1::text, $2::text, m, $4::timestamptz, $4 FROM unnest($5::text[]) AS m WHERE m <> ALL($3::text[]) ON CONFLICT DO NOTHING`,
			[]any{o.org, o.eye, failing, at, watched}},
		{`INSERT INTO eye_watches (org_id, eye_id, method, range_id, address_space_id, cidr, watched_from, watched_until)
			SELECT $1::text, $2::text, p.*, $3::timestamptz, $3 FROM unnest($4::text[], $5::text[], $6::text[], $7::cidr[]) AS p ON CONFLICT DO NOTHING`,
			[]any{o.org, o.eye, at, works.methods, works.ranges, works.spaces, works.networks}},
	} {
		if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
			return fail("recording that the eye is listening", err)
		}
	}
	return nil
}

// places are ranges where a collector works although it's failing elsewhere, as columns.
type places struct {
	methods, ranges, spaces []string
	networks                []netip.Prefix
}

// placesWhere returns the ranges where collectors work that are failing somewhere. A status is
// about a range, or about an interface and all ranges on it. If it's about the collector as a
// whole, there's no such place.
func placesWhere(ctx context.Context, tx pgx.Tx, o origin, failing []string) (places, error) {
	var p places
	if len(failing) == 0 {
		return p, nil
	}
	rows, _ := tx.Query(ctx, `
		SELECT m.method, r.range_id, r.address_space_id, r.cidr FROM unnest($3::text[]) AS m (method) JOIN ranges r ON r.org_id = $1 AND r.eye_id = $2
		WHERE EXISTS (SELECT 1 FROM eye_collector_status s WHERE s.org_id = $1 AND s.eye_id = $2 AND s.collector = m.method
				AND s.state IN ('ok', 'warning') AND s.target IN (r.range_id, r.interface))
			AND NOT EXISTS (SELECT 1 FROM eye_collector_status s WHERE s.org_id = $1 AND s.eye_id = $2 AND s.collector = m.method
				AND s.state IN ('error', 'disabled') AND s.target IN ('', r.range_id, r.interface))
		ORDER BY 1, 2`, o.org, o.eye, failing)
	var method, rng, space string
	var network netip.Prefix
	_, err := pgx.ForEachRow(rows, []any{&method, &rng, &space, &network}, func() error {
		p.methods, p.ranges, p.spaces, p.networks = append(p.methods, method), append(p.ranges, rng), append(p.spaces, space), append(p.networks, network)
		return nil
	})
	return p, err
}
