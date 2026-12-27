package vulns

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// foundCVE is one that a device likely has.
type foundCVE struct {
	id, severity string
	exploited    bool
}

func (c *foundCVE) isExploited() bool { return c.exploited }

// foundDevice is a device with software that likely has some.
type foundDevice struct {
	id string
	// typ, maker and system are as in device_types and device_facts. probably is about the maker.
	typ, maker, system string
	probably           bool
	itself             *match.Itself
	// software are the worst pieces, but no more than mostOnDevice.
	software []*deviceSoftware
	// since is when each CVE was seen there first.
	since map[string]time.Time
}

// deviceSoftware is some software on a device, on all of its ports.
type deviceSoftware struct {
	cpe, os, says, product, version string
	// ip is the first address where it answers. It's empty for what the device runs itself, and own says that it's that.
	ip  string
	own bool
	// cves are those that nobody has suppressed on all of these ports, and endless are the IDs of those that nobody has repaired.
	cves    []*foundCVE
	endless []string
}

func (s *deviceSoftware) affected(d *foundDevice) Affected {
	a := Affected{CPE: s.cpe, OS: s.os, Says: s.says, OwnSystem: s.own, Endless: s.endless, Firmware: classify.FirmwareOf(d.typ, d.maker, d.probably, d.system)}
	a.CVEs = make([]string, len(s.cves))
	for i, c := range s.cves {
		a.CVEs[i] = c.id
	}
	if !d.probably {
		a.Maker = d.maker // otherwise, that's enough for whose firmware it is, and not for what else is on the device
	}
	if s.own && d.itself != nil && d.itself.CPE == s.cpe {
		a.Itself = d.itself
	}
	return a
}

// mostOnDevice is how many pieces of software a device counts for, the worst first.
const mostOnDevice = 10

// recentDevice limits the inventory to devices seen since $2. The visitor check runs
// once per device in the facts query so PostgreSQL can aggregate services in parallel.
const recentDevice = `d.status NOT IN ('retired', 'merged') AND d.last_seen > $2`

// onPorts is a service with what it likely has. The CVEs of a service are gathered before anything else is read about it: there are ten times as
// many as services.
type onPorts struct {
	device, cpe, os, says, product, version, space string
	ip                                             *netip.Addr
	port                                           int
	cves, endless                                  []string
}

// Collect pointers so growing or filtering the result slice never copies a whole service.
func scanOnPorts(row pgx.CollectableRow) (*onPorts, error) {
	x := &onPorts{}
	return x, row.Scan(&x.device, &x.cpe, &x.os, &x.says, &x.product, &x.version, &x.space, &x.ip, &x.port, &x.cves, &x.endless)
}

const (
	itsCVEs = `array_agg(cve_id) AS cves, coalesce(array_agg(cve_id) FILTER (WHERE caveats <> '{}'), '{}') AS endless`

	liveOnPorts = `
		WITH m AS MATERIALIZED (
			SELECT address_space_id, ip, transport, port, cpe, ` + itsCVEs + ` FROM vuln_matches WHERE org_id = $1 AND confidence = 'likely' GROUP BY ip, port, address_space_id, transport, cpe)
		SELECT h.device_id, m.cpe, s.os, ` + SaysItsPackage + `, s.product, s.version, m.address_space_id, m.ip, m.port, m.cves, m.endless
		FROM m JOIN active_services s ON s.org_id = $1 AND (s.address_space_id, s.ip, s.transport, s.port) = (m.address_space_id, m.ip, m.transport, m.port)
		JOIN service_holders h ON h.org_id = $1 AND (h.address_space_id, h.ip, h.generation) = (s.address_space_id, s.ip, s.generation)
		JOIN devices d ON d.org_id = $1 AND d.device_id = h.device_id WHERE ` + recentDevice

	// lastOnPorts is what devices run themselves, and what those in $3 to $5 were last known to run.
	lastOnPorts = `
		WITH u AS MATERIALIZED (SELECT * FROM unnest($3::text[], $4::text[], $5::int[]) AS u (device_id, address_space_id, family)),
		m AS MATERIALIZED (
			SELECT x.device_id, x.address_space_id, x.ip, x.transport, x.port, x.cpe, x.product, x.version, ` + itsCVEs + ` FROM vuln_device_matches x
			WHERE x.org_id = $1 AND x.confidence = 'likely'
				AND (x.kind <> 'last_service' OR EXISTS (SELECT 1 FROM u WHERE (u.device_id, u.address_space_id, u.family) = (x.device_id, x.address_space_id, family(x.ip))))
			GROUP BY x.device_id, x.address_space_id, x.ip, x.transport, x.port, x.cpe, x.product, x.version)
		SELECT m.device_id, m.cpe, coalesce(s.os, ''), ` + SaysItsPackage + `, m.product, m.version, m.address_space_id, m.ip, m.port, m.cves, m.endless
		FROM m LEFT JOIN device_last_services_now s ON s.org_id = $1 AND (s.device_id, s.address_space_id, s.ip, s.transport, s.port) = (m.device_id, m.address_space_id, m.ip, m.transport, m.port)
		JOIN devices d ON d.org_id = $1 AND d.device_id = m.device_id WHERE ` + recentDevice
)

// lastKnown is where it's what a device was last known to run that counts, and not what answers there now: see device_last_scans_now.
type lastKnown struct {
	device, space string
	family        int
}

func (x *onPorts) family() int {
	switch {
	case x.ip == nil:
		return 0
	case x.ip.Is4():
		return 4
	}
	return 6
}

// suppressedCVE is one that somebody has suppressed on a device.
type suppressedCVE struct{ device, cve string }

// likelyOn returns all devices that a search finds and that likely have something, with what that is.
// A merge or undo can move both a service and its suppression. Every part of the inventory must see the same snapshot.
func likelyOn(ctx context.Context, pool *pgxpool.Pool, org string, now, recently time.Time) ([]*foundDevice, error) {
	var found []*foundDevice
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) (err error) {
		found, err = readInventory(ctx, tx, org, now, recently)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("vulns: reading what devices likely have: %w", err)
	}
	return found, nil
}

func readInventory(ctx context.Context, q pgx.Tx, org string, now, recently time.Time) ([]*foundDevice, error) {
	suppressed := map[suppressedCVE][]int{} // on these ports, or on all if it's 0
	rows, _ := q.Query(ctx, liveOnPorts, org, recently)
	live, err := pgx.CollectRows(rows, scanOnPorts)
	if err != nil {
		return nil, err
	}

	rows, _ = q.Query(ctx, `SELECT device_id, address_space_id, family FROM device_last_scans_now WHERE org_id = $1 AND in_use`, org)
	known, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (k lastKnown, err error) {
		return k, row.Scan(&k.device, &k.space, &k.family)
	})
	if err != nil {
		return nil, err
	}
	devices, spaces, families := []string{}, []string{}, []int32{}
	for _, k := range known {
		devices, spaces, families = append(devices, k.device), append(spaces, k.space), append(families, int32(k.family)) //nolint:gosec // 4 or 6
	}

	rows, _ = q.Query(ctx, lastOnPorts, org, recently, devices, spaces, families)
	last, err := pgx.CollectRows(rows, scanOnPorts)
	if err != nil {
		return nil, err
	}

	inUse := set[lastKnown]{}
	inUse.add(known...)
	live = slices.DeleteFunc(live, func(x *onPorts) bool {
		_, ok := inUse[lastKnown{x.device, x.space, x.family()}]
		return ok
	})
	all := append(live, last...)
	if len(all) == 0 {
		return nil, nil
	}
	// Visitor status can require several checks. Only look at devices with rows to report.
	candidates := set[string]{}
	for _, x := range all {
		candidates.add(x.device)
	}

	// With no type, maker or OS choices anywhere in the organization, the views only
	// return the stored values, except those left over from withdrawn choices. Avoid
	// consulting the choice tables per device in that case. Even one choice (including
	// one on a merged device) sends the whole request through the usual views.
	rows, _ = q.Query(ctx, `
		WITH picked AS MATERIALIZED (
			SELECT d.org_id, d.device_id FROM devices d
			WHERE d.org_id = $1 AND d.device_id = ANY ($3) AND `+recentDevice+`
				AND NOT (d.visitor_since IS NOT NULL AND is_visitor(d.org_id, d.device_id))),
		choices AS MATERIALIZED (
			SELECT EXISTS (SELECT FROM device_type_choices WHERE org_id = $1)
				OR EXISTS (SELECT FROM device_fact_choices WHERE org_id = $1 AND fact IN ('maker', 'os')) AS present)
		SELECT d.device_id, coalesce(t.type, ''), coalesce(m.value, ''), coalesce(m.probably, false), coalesce(o.value, '')
		FROM picked d LEFT JOIN device_types_now t USING (org_id, device_id)
		LEFT JOIN device_facts_now m ON m.org_id = d.org_id AND m.device_id = d.device_id AND m.fact = 'maker'
		LEFT JOIN device_facts_now o ON o.org_id = d.org_id AND o.device_id = d.device_id AND o.fact = 'os' AND NOT o.probably
		WHERE d.org_id = $1 AND (SELECT present FROM choices)
		UNION ALL
		SELECT d.device_id, coalesce(t.type, ''), coalesce(m.value, ''), coalesce(m.probably, false), coalesce(o.value, '')
		FROM picked d LEFT JOIN device_types t USING (org_id, device_id)
		LEFT JOIN device_facts m ON m.org_id = d.org_id AND m.device_id = d.device_id AND m.fact = 'maker' AND m.clue <> 'user'
		LEFT JOIN device_facts o ON o.org_id = d.org_id AND o.device_id = d.device_id AND o.fact = 'os' AND o.clue <> 'user' AND NOT o.probably
		WHERE d.org_id = $1 AND NOT (SELECT present FROM choices)`, org, recently, slices.Collect(maps.Keys(candidates)))
	about := make(map[string]*foundDevice, len(candidates))
	var d foundDevice
	_, err = pgx.ForEachRow(rows, []any{&d.id, &d.typ, &d.maker, &d.probably, &d.system}, func() error {
		one := d
		about[d.id] = &one
		return nil
	})
	if err != nil {
		return nil, err
	}

	rows, _ = q.Query(ctx, `SELECT device_id, first_seen, array_agg(cve_id) FROM vuln_device_cves WHERE org_id = $1 GROUP BY device_id, first_seen`, org)
	var device string
	var at time.Time
	var ids []string
	if _, err = pgx.ForEachRow(rows, []any{&device, &at, &ids}, func() error {
		d := about[device]
		if d == nil {
			return nil
		}
		if d.since == nil {
			d.since = make(map[string]time.Time, len(ids))
		}
		for _, cve := range ids {
			d.since[cve] = at
		}
		return nil
	}); err != nil {
		return nil, err
	}

	// The conditions are those of Suppressed. A device has the suppressions of those that are a part of it now, too.
	rows, _ = q.Query(ctx, `
		SELECT x.device_id, x.cve_id, coalesce(x.port, 0) FROM vuln_suppressions x WHERE x.org_id = $1 AND x.ended_at IS NULL AND (x.expires_at IS NULL OR x.expires_at > $2)
		UNION ALL
		SELECT a.new_device_id, x.cve_id, coalesce(x.port, 0) FROM vuln_suppressions x JOIN device_aliases a ON a.org_id = x.org_id AND a.old_device_id = x.device_id
		WHERE x.org_id = $1 AND x.ended_at IS NULL AND (x.expires_at IS NULL OR x.expires_at > $2)`, org, now)
	var one suppressedCVE
	var port int
	_, err = pgx.ForEachRow(rows, []any{&one.device, &one.cve, &port}, func() error {
		suppressed[one] = append(suppressed[one], port)
		return nil
	})
	if err != nil {
		return nil, err
	}
	// Both kinds of service must belong to a device in this snapshot before any reporting.
	all = slices.DeleteFunc(all, func(x *onPorts) bool { return about[x.device] == nil })
	cves, err := aboutCVEs(ctx, q, all)
	if err != nil {
		return nil, err
	}
	gatherSoftware(all, about, cves, suppressed)
	var out []*foundDevice
	var own []string
	for _, d := range about {
		if len(d.software) == 0 {
			continue
		}
		d.keepWorst()
		if slices.ContainsFunc(d.software, func(s *deviceSoftware) bool { return s.own }) {
			own = append(own, d.id)
		}
		out = append(out, d)
	}
	itself, err := itselfOf(ctx, q, org, own)
	if err != nil {
		return nil, err
	}
	for id, it := range itself {
		about[id].itself = &it.Itself
	}
	slices.SortFunc(out, func(a, b *foundDevice) int { return cmp.Compare(a.id, b.id) })
	return out, nil
}

// aboutCVEs reads how bad these are. Many devices have the same ones.
func aboutCVEs(ctx context.Context, q db.Querier, all []*onPorts) (map[string]*foundCVE, error) {
	cves := map[string]*foundCVE{}
	for _, x := range all {
		for _, id := range x.cves {
			if cves[id] == nil {
				cves[id] = &foundCVE{id: id}
			}
		}
	}
	rows, _ := q.Query(ctx, `SELECT c.cve_id, c.severity, k.cve_id IS NOT NULL FROM vuln_cves c LEFT JOIN vuln_kev k USING (cve_id) WHERE c.cve_id = ANY ($1)`, slices.Collect(maps.Keys(cves)))
	var c foundCVE
	if _, err := pgx.ForEachRow(rows, []any{&c.id, &c.severity, &c.exploited}, func() error {
		*cves[c.id] = c
		return nil
	}); err != nil {
		return nil, fmt.Errorf("vulns: reading how bad they are: %w", err)
	}
	return cves, nil
}

// gatherSoftware puts what's on several ports of a device together, if it's the same.
func gatherSoftware(all []*onPorts, about map[string]*foundDevice, cves map[string]*foundCVE, suppressed map[suppressedCVE][]int) {
	type key struct{ device, cpe, os, says string }
	type parts struct {
		*deviceSoftware
		has set[*foundCVE]
	}
	found := make(map[key]*parts, len(about))
	for _, x := range all {
		d := about[x.device]
		k := key{x.device, x.cpe, x.os, x.says}
		s := found[k]
		open := func(id string) bool {
			ports := suppressed[suppressedCVE{x.device, id}]
			return !slices.Contains(ports, 0) && !slices.Contains(ports, x.port)
		}
		for _, id := range x.cves {
			if !open(id) {
				continue
			}
			if s == nil {
				s = &parts{&deviceSoftware{cpe: x.cpe, os: x.os, says: x.says, product: x.product, version: x.version, own: true}, set[*foundCVE]{}}
				s.cves = make([]*foundCVE, 0, len(x.cves))
				found[k] = s
				d.software = append(d.software, s.deviceSoftware)
			}
			if _, ok := s.has[cves[id]]; !ok {
				s.has.add(cves[id])
				s.cves = append(s.cves, cves[id])
			}
		}
		if s == nil || !slices.ContainsFunc(x.cves, open) {
			continue
		}
		for _, id := range x.endless {
			if open(id) && !slices.Contains(s.endless, id) {
				s.endless = append(s.endless, id)
			}
		}
		s.own = s.own && x.port == 0
		s.product, s.version = min(s.product, x.product), min(s.version, x.version)
		if x.ip != nil && (s.ip == "" || netip.MustParseAddr(s.ip).Compare(*x.ip) > 0) {
			s.ip = x.ip.String()
		}
	}
}

// keepWorst sorts the software of a device, and leaves out what's too much.
func (d *foundDevice) keepWorst() {
	many := func(s *deviceSoftware, is func(*foundCVE) bool) (n int) {
		for _, c := range s.cves {
			if is(c) {
				n++
			}
		}
		return n
	}
	critical := func(c *foundCVE) bool { return c.severity == "critical" }
	slices.SortFunc(d.software, func(a, b *deviceSoftware) int {
		return cmp.Or(cmp.Compare(many(b, (*foundCVE).isExploited), many(a, (*foundCVE).isExploited)), cmp.Compare(many(b, critical), many(a, critical)), cmp.Compare(len(b.cves), len(a.cves)),
			cmp.Compare(a.cpe, b.cpe), cmp.Compare(a.os, b.os), cmp.Compare(a.says, b.says))
	})
	d.software = d.software[:min(len(d.software), mostOnDevice)]
}
