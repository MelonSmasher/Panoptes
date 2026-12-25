package inventory

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Absence returns the loader of the absence rules. It locks the bindings and devices that it
// returns, so that nobody can hear from them between a decision and its execution.
func (t *Tx) Absence(now time.Time) absence.Loader { return absenceLoader{t, now} }

type absenceLoader struct {
	*Tx
	now time.Time
}

// Pair is a pair that an ARP refresh asked about, as collection_runs has it.
type Pair struct {
	IP  netip.Addr   `json:"ip"`
	MAC identity.MAC `json:"mac"`
}

// Bindings implements absence.Loader.
func (l absenceLoader) Bindings(ctx context.Context, q absence.Query) ([]identity.Binding, error) {
	var spaces []string
	var nets []netip.Prefix
	var started []time.Time
	for _, r := range q.Runs {
		spaces, nets, started = append(spaces, string(r.Space)), append(nets, r.Prefix), append(started, r.StartedAt)
	}
	rows, err := l.Query(ctx, `SELECT `+bindingColumns+` FROM bindings b
		WHERE b.org_id = $1 AND b.closed_at IS NULL AND NOT b.contested AND (b.last_observed <= $2
			OR EXISTS (SELECT 1 FROM unnest($3::text[], $4::cidr[], $5::timestamptz[]) AS r (space, net, started)
				WHERE r.space = b.address_space_id AND b.ip <<= r.net AND r.started > coalesce(b.last_confirmed_alive, b.generation_at))
			OR $2::timestamptz IS NOT NULL AND family(b.ip) = 6 AND b.sources @> '[{"method": "snmp_neighbors"}]'
				AND NOT EXISTS (SELECT 1 FROM bindings o WHERE o.org_id = $1 AND o.device_id = b.device_id AND o.mac = b.mac AND o.address_space_id = b.address_space_id
					AND o.closed_at IS NULL AND family(o.ip) = 4)
				AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(b.sources) s WHERE s ->> 'method' <> 'snmp_neighbors' AND (s ->> 'last')::timestamptz > $2))
		ORDER BY b.binding_id COLLATE "C" FOR UPDATE OF b`, l.org, timeOrNull(q.QuietSince), spaces, nets, started)
	list, err := collect(rows, err, "bindings", scanBinding)
	return slices.DeleteFunc(list, func(b identity.Binding) bool { return !q.Selects(b) }), err
}

// Devices implements absence.Loader.
func (l absenceLoader) Devices(ctx context.Context, org identity.OrgID, ids []identity.DeviceID, quietSince time.Time) ([]identity.Device, error) {
	if !quietSince.IsZero() {
		rows, err := l.Query(ctx, `SELECT d.device_id FROM devices d WHERE d.org_id = $1 AND d.status = 'active' AND d.last_seen <= $2
			AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id AND b.closed_at IS NULL)`, org, quietSince)
		quiet, err := collect(rows, err, "quiet devices", pgx.RowTo[identity.DeviceID])
		if err != nil {
			return nil, err
		}
		ids = slices.Concat(ids, quiet)
	}
	return l.Tx.Devices(ctx, org, nil, ids)
}

// Glimpses implements absence.GlimpseLoader.
func (l absenceLoader) Glimpses(ctx context.Context, org identity.OrgID, ids []identity.DeviceID, methods []identity.Method, since time.Time) (map[identity.DeviceID][]absence.Glimpse, error) {
	rows, err := l.Query(ctx, `SELECT b.device_id, b.address_space_id, b.ip, b.mac, s ->> 'reporter', max((s ->> 'last')::timestamptz)
		FROM (SELECT device_id, address_space_id, ip, mac, sources FROM bindings WHERE org_id = $1 AND device_id = ANY($2)
			UNION ALL SELECT device_id, address_space_id, ip, mac, sources FROM binding_history WHERE org_id = $1 AND device_id = ANY($2) AND closed_at > $4) b
		CROSS JOIN jsonb_array_elements(b.sources) s
		WHERE family(b.ip) = 4 AND b.mac IS NOT NULL AND s ->> 'method' = ANY($3::text[]) AND (s ->> 'last')::timestamptz > $4
		GROUP BY 1, 2, 3, 4, 5 ORDER BY 1, 2, 3, 4, 5`,
		org, texts(ids), each(methods, func(m identity.Method) string { return string(m) }), since)
	if err != nil {
		return nil, fmt.Errorf("inventory: loading where eyes have seen devices: %w", err)
	}
	out := map[identity.DeviceID][]absence.Glimpse{}
	var id identity.DeviceID
	var g absence.Glimpse
	var mac net.HardwareAddr
	_, err = pgx.ForEachRow(rows, []any{(*string)(&id), (*string)(&g.Space), &g.IP, &mac, &g.Reporter, &g.Last}, func() error {
		if len(mac) != len(g.MAC) {
			return fmt.Errorf("inventory: %v isn't a MAC address", mac)
		}
		g.MAC = identity.MAC(mac)
		out[id] = append(out[id], g)
		return nil
	})
	return out, err
}

// StillSwept is whether the range that a proxy ARP responder, s, was found in is still there, and still swept. Nothing
// else would show that it has stopped.
const StillSwept = `EXISTS (SELECT 1 FROM ranges r JOIN range_schedules w USING (org_id, range_id) WHERE r.org_id = s.org_id AND r.range_id = s.target
	AND r.address_space_id = s.address_space_id AND w.method = 'arp_sweep')`

// SpeakForOthers implements absence.SpeakerLoader.
func (l absenceLoader) SpeakForOthers(ctx context.Context, org identity.OrgID, macs []identity.MAC) (map[absence.Speaker]bool, error) {
	rows, err := l.Query(ctx, `SELECT s.address_space_id, s.mac FROM responders s
		WHERE s.org_id = $1 AND s.kind = 'proxy_arp' AND s.mac = ANY($2::macaddr[]) AND `+StillSwept, org, each(macs, identity.MAC.String))
	list, err := collect(rows, err, "who answers for others", func(row pgx.CollectableRow) (absence.Speaker, error) {
		var s absence.Speaker
		var mac net.HardwareAddr
		err := row.Scan((*string)(&s.Space), &mac)
		if err == nil {
			s.MAC = toMAC(mac)
		}
		return s, err
	})
	out := make(map[absence.Speaker]bool, len(list))
	for _, s := range list {
		out[s] = true
	}
	return out, err
}

// longestRun is more than any run takes. The runs are found by when they started.
const longestRun = 24 * time.Hour

// Runs implements absence.Loader. It leaves out the runs whose lists are gone: without them, what a
// run skipped would look like a miss. With fewer runs, things only take longer to be over.
//
// There are far more runs than ranges. So it looks for the ranges first, and then for the runs of those.
func (l absenceLoader) Runs(ctx context.Context, org identity.OrgID, near []absence.Near) ([]absence.Run, error) {
	var spaces []string
	var nets []netip.Prefix
	var times []time.Time
	var since time.Time
	for i, n := range near {
		spaces, nets, times = append(spaces, string(n.Space)), append(nets, n.Prefix), append(times, n.Since)
		if i == 0 || n.Since.Before(since) {
			since = n.Since
		}
	}
	rows, err := l.Query(ctx, `
		WITH known AS MATERIALIZED (SELECT DISTINCT address_space_id, cidr FROM collection_runs
			WHERE org_id = $1 AND method IN ('arp_sweep', 'arp_refresh', 'ip_sweep') AND target_kind = 'range' AND started_at >= $5),
		wanted AS MATERIALIZED (SELECT k.address_space_id, k.cidr, min(n.since) AS since FROM known k
			JOIN unnest($2::text[], $3::cidr[], $4::timestamptz[]) AS n (space, net, since) ON n.space = k.address_space_id AND n.net && k.cidr GROUP BY 1, 2)
		SELECT r.snapshot_id, r.eye_id, r.method, r.target, r.address_space_id, r.cidr, r.skipped, r.counted_from, r.counted_until, r.complete,
			coalesce(r.errors -> 0 ->> 'code', ''), r.silent, r.tcp_ports, r.blanket_responder
		FROM collection_runs r JOIN wanted w ON w.address_space_id = r.address_space_id AND w.cidr = r.cidr
		WHERE r.org_id = $1 AND r.method IN ('arp_sweep', 'arp_refresh', 'ip_sweep') AND r.target_kind = 'range'
			AND r.started_at >= $5 AND r.counted_until >= w.since AND NOT r.lists_dropped`, org, spaces, nets, times, since.Add(-longestRun))
	return collect(rows, err, "runs", func(row pgx.CollectableRow) (absence.Run, error) {
		var r absence.Run
		var silent []Pair
		var ports []int32
		err := row.Scan(&r.ID, &r.Reporter, (*string)(&r.Method), &r.Range, (*string)(&r.Space), &r.Prefix, &r.Skipped, &r.StartedAt, &r.FinishedAt,
			&r.Complete, &r.Reason, &silent, &ports, &r.BlanketResponder)
		r.StartedAt, r.FinishedAt = r.StartedAt.UTC(), r.FinishedAt.UTC()
		r.Silent = back(silent, func(p Pair) absence.Pair { return absence.Pair(p) })
		r.TCPPorts = back(ports, func(p int32) uint16 { return uint16(p) }) //nolint:gosec // only ports are stored
		return r, err
	})
}

// Answers implements absence.Loader.
func (l absenceLoader) Answers(ctx context.Context, org identity.OrgID, addrs []identity.AddrKey) ([]absence.Answer, error) {
	c := columnsOf(addrs)
	rows, err := l.Query(ctx, `SELECT p.address_space_id, p.ip, p.tcp_port, p.answered_at FROM unnest($2::text[], $3::inet[]) AS k (space, ip)
		JOIN address_probes p ON p.org_id = $1 AND p.address_space_id = k.space AND p.ip = k.ip`, org, c.spaces, c.ips)
	return collect(rows, err, "answers", func(row pgx.CollectableRow) (absence.Answer, error) {
		var a absence.Answer
		var port int32
		err := row.Scan((*string)(&a.Addr.Space), &a.Addr.IP, &port, &a.At)
		a.Probe, a.At = absence.Probe(port), a.At.UTC() //nolint:gosec // only ports are stored
		return a, err
	})
}

// Watches implements absence.Loader. One that still lasts ends, for now, when the eye was last
// heard from: whether it's listening since then isn't known yet.
//
// A stretch for one range is also about the IPv6 networks on the same link. Nobody makes ranges of
// those, but the addresses that answered there show which ones they are.
//
// A switch reports by being read, now and then. It counts as listening from one reading to the
// next, unless that took much longer than it usually does.
func (l absenceLoader) Watches(ctx context.Context, org identity.OrgID, since time.Time) ([]absence.Watch, error) {
	scan := func(row pgx.CollectableRow) (absence.Watch, error) {
		var w absence.Watch
		var network *netip.Prefix // NULL means everywhere
		err := row.Scan(&w.Reporter, (*string)(&w.Method), (*string)(&w.Space), &network, &w.From, &w.Until)
		if network != nil {
			w.Prefix = *network
		}
		w.From, w.Until = w.From.UTC(), w.Until.UTC()
		return w, err
	}
	rows, err := l.Query(ctx, `SELECT eye_id, method, coalesce(address_space_id, ''), cidr, watched_from, watched_until
		FROM eye_watches WHERE org_id = $1 AND watched_until >= $2
		UNION ALL SELECT w.eye_id, w.method, w.address_space_id, n.net, w.watched_from, w.watched_until
		FROM eye_watches w JOIN ranges r ON r.org_id = w.org_id AND r.range_id = w.range_id AND r.interface IS NOT NULL
		JOIN ranges o ON o.org_id = r.org_id AND o.eye_id = r.eye_id AND o.interface = r.interface AND o.address_space_id = r.address_space_id
		JOIN (SELECT address_space_id, network(set_masklen(ip, 64))::cidr AS net, min(link) AS link FROM address_links
			WHERE org_id = $1 AND family(ip) = 6 GROUP BY 1, 2 HAVING count(DISTINCT link) = 1) n ON n.address_space_id = w.address_space_id AND n.link = 'net ' || o.cidr
		WHERE w.org_id = $1 AND w.watched_until >= $2`, org, since)
	eyes, err := collect(rows, err, "watches", scan)
	if err != nil {
		return nil, err
	}
	rows, err = l.Query(ctx, `SELECT infrastructure_device_id, method, address_space_id, NULL::cidr, watched_from, watched_until
		FROM infrastructure_watches WHERE org_id = $1 AND watched_until >= $2`, org, since)
	switches, err := collect(rows, err, "the readings of switches", scan)
	return append(eyes, switches...), err
}

// Gaps implements absence.Loader.
func (l absenceLoader) Gaps(ctx context.Context, org identity.OrgID, since time.Time) ([]absence.Gap, error) {
	rows, err := l.Query(ctx, `SELECT eye_id, lost_from, lost_to, overheard FROM collection_gaps WHERE org_id = $1 AND lost_to >= $2`, org, since)
	return collect(rows, err, "gaps", func(row pgx.CollectableRow) (absence.Gap, error) {
		var g absence.Gap
		err := row.Scan(&g.Reporter, &g.From, &g.Until, &g.Overheard)
		g.From, g.Until = g.From.UTC(), g.Until.UTC()
		return g, err
	})
}
