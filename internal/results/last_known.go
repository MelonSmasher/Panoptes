package results

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/classify/proxies"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	maxLastBanner = 1024
	// lastScansAtOnce is how many devices are cleaned up in one go. There's another one in a minute.
	lastScansAtOnce = 200
	// wholeAtOnce is how many services are cut down in one go that an upgrade has copied whole. Each can have a page of 64 KB.
	wholeAtOnce = 500
)

// trimLastBanner keeps what comparing versions and showing evidence need, and never a whole web page.
func trimLastBanner(data string) string {
	data, _, _ = strings.Cut(data, "\r\n\r\n")
	data, _, _ = strings.Cut(data, "\n\n")
	if r := []rune(data); len(r) > maxLastBanner {
		return string(r[:maxLastBanner])
	}
	return data
}

// bannerSQL is trimLastBanner for a column.
func bannerSQL(column string) string {
	return `left(split_part(split_part(` + column + `, E'\r\n\r\n', 1), E'\n\n', 1), ` + strconv.Itoa(maxLastBanner) + `)`
}

// hasSigns is an SQL condition: that comparing a service with vulnerabilities takes more of it than its columns have. Package vulns
// has the same one.
const hasSigns = `(s.protocol = 'http' AND (s.cpes <> '{}' OR s.os <> '') OR s.protocol = 'ssh' AND s.cpes <> '{}')`

// signsOf returns what's kept of a service for that, and nil if that needs nothing.
func signsOf(s *enrichv1.Service) ([]byte, error) {
	web := s.GetProtocol() == "http" && (len(s.GetCpes()) > 0 || s.GetOs() != "")
	if offers := s.GetProtocol() == "ssh" && len(s.GetCpes()) > 0 && len(s.GetSsh().GetCiphers()) > 0; !web && !offers {
		return nil, nil
	}
	b, err := proto.Marshal(proxies.Signs(s))
	if err != nil {
		return nil, fmt.Errorf("results: %w", err)
	}
	return b, nil
}

// signsIn is signsOf for a service as it's stored. One that nobody can read shows nothing, for package vulns neither.
func signsIn(stored []byte) ([]byte, error) {
	if s := (&enrichv1.Service{}); len(stored) > 0 && proto.Unmarshal(stored, s) == nil {
		return signsOf(s)
	}
	return nil, nil
}

func ipFamily(ip netip.Addr) int16 {
	if ip.Unmap().Is4() {
		return 4
	}
	return 6
}

// answer is an address that has answered the job, and the device that has it.
type answer struct {
	Device string
	Family int16
	IP     netip.Addr
	// Looked says that the first look at it is over. Until then, the device may still be booting.
	Looked bool
}

// answers returns the addresses that have answered the job, by their devices.
func (a *applier) answers(ctx context.Context) ([]answer, error) {
	var ips []netip.Addr
	var generations []int64
	for _, target := range contract.Targets(a.job) {
		if ip, ok := contract.Addr(target.GetIp()); ok {
			ips, generations = append(ips, ip), append(generations, target.GetGeneration())
		}
	}
	rows, _ := a.Query(ctx, `
		SELECT d.device_id, family(t.ip)::smallint, t.ip, e.first_looked_at IS NOT NULL
		FROM unnest($3::inet[], $4::bigint[]) AS t (ip, generation)
		JOIN enriched_addresses e ON e.org_id = $1 AND e.address_space_id = $2 AND e.ip = t.ip AND e.job_issued_at = $5 AND e.responded_at >= e.job_issued_at
		JOIN bindings b ON b.org_id = $1 AND b.address_space_id = $2 AND b.ip = t.ip AND b.generation = t.generation AND b.closed_at IS NULL AND NOT b.contested
		LEFT JOIN device_aliases al ON al.org_id = $1 AND al.old_device_id = b.device_id
		JOIN devices d ON d.org_id = $1 AND d.device_id = coalesce(al.new_device_id, b.device_id) AND d.status IN ('active', 'stale')`,
		a.org, a.space, ips, generations, a.issued)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[answer])
	if err != nil {
		return nil, fmt.Errorf("results: finding who has answered: %w", err)
	}
	slices.SortFunc(list, func(x, y answer) int {
		return cmp.Or(cmp.Compare(x.Device, y.Device), cmp.Compare(x.Family, y.Family), x.IP.Compare(y.IP))
	})
	return list, nil
}

// holdAnswering makes sure that nobody deletes the devices that have answered, and returns those that somebody has deleted.
// It comes before anything that locks the schedule or web pages.
func (a *applier) holdAnswering(ctx context.Context) (map[string]bool, error) {
	list, err := a.answers(ctx)
	if err != nil {
		return nil, err
	}
	devices := []string{}
	for _, x := range list {
		devices = append(devices, x.Device)
	}
	return deletion.Held(ctx, a.Tx, string(a.org), slices.Compact(devices))
}

// keepLast notes what the devices run that have answered a complete scan. Whatever is found out about that later counts for them
// until the next one, wherever they are by then, or if they're off. An address that's still booting changes nothing.
func (a *applier) keepLast(ctx context.Context, at time.Time, gone map[string]bool) error {
	list, err := a.answers(ctx)
	if err != nil {
		return err
	}
	type set struct {
		device string
		family int16
	}
	var sets []set
	ips := map[set][]netip.Addr{}
	for _, x := range list {
		if gone[x.Device] || !x.Looked {
			continue
		}
		k := set{x.Device, x.Family}
		if ips[k] == nil {
			sets = append(sets, k)
		}
		ips[k] = append(ips[k], x.IP)
	}
	for i, k := range sets {
		if err := writeLastSnapshot(ctx, a.Tx, a.org, identity.DeviceID(k.device), a.space, k.family, at, ips[k]); err != nil {
			return err
		}
		if i+1 < len(sets) && sets[i+1].device == k.device {
			continue
		}
		if err := forgetElsewhere(ctx, a.Tx, a.org, identity.DeviceID(k.device), a.space, at); err != nil {
			return err
		}
	}
	return nil
}

// refreshLast is keepLast for a scan that didn't get through everything. Then it's still the last complete one that counts once the
// device is gone. But what has changed since at the same addresses mustn't be forgotten by that, such as a repaired version.
func (a *applier) refreshLast(ctx context.Context, gone map[string]bool) error {
	list, err := a.answers(ctx)
	if err != nil {
		return err
	}
	for i, x := range list {
		if gone[x.Device] || i > 0 && list[i-1].Device == x.Device && list[i-1].Family == x.Family {
			continue
		}
		if err := refreshLastServicesRows(ctx, a.Tx, a.org, identity.DeviceID(x.Device), a.space, x.Family); err != nil {
			return err
		}
	}
	return nil
}

// writeLastSnapshot replaces the (org, device, space, family) snapshot with the device's current
// open active_services plus any closings still inside sameTime in doubted_closings.
// Any other open, non-contested binding in (space, family) that has copied active_services or was
// already in settled_ips stays in settled_ips so a silent IP in a multi-IP scan is never dropped.
func writeLastSnapshot(ctx context.Context, tx *inventory.Tx, org identity.OrgID, device identity.DeviceID, space string, family int16, at time.Time, answeringIPs []netip.Addr) error {
	var settledIPs []netip.Addr
	if err := tx.QueryRow(ctx, `
		SELECT coalesce(array_agg(DISTINCT ip ORDER BY ip), '{}'::inet[])
		FROM (
			SELECT unnest($5::inet[]) AS ip
			UNION
			SELECT b.ip
			FROM bindings b
			WHERE b.org_id = $1 AND b.address_space_id = $3 AND family(b.ip)::smallint = $4::smallint
				AND b.closed_at IS NULL AND NOT b.contested AND `+partOf("b.device_id", "$2")+`
				AND (
					EXISTS (
						SELECT 1 FROM active_services s
						WHERE s.org_id = b.org_id AND s.address_space_id = b.address_space_id
							AND s.ip = b.ip AND s.generation = b.generation
					)
					OR EXISTS (
						SELECT 1 FROM device_last_scans_now l
						WHERE l.org_id = $1 AND l.device_id = $2 AND l.address_space_id = $3 AND l.family = $4::smallint
							AND b.ip = ANY(l.settled_ips)
					)
				)
		) all_ips`, org, device, space, family, answeringIPs).Scan(&settledIPs); err != nil {
		return fmt.Errorf("results: computing settled addresses for last-known snapshot: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
		VALUES ($1, $2, $3, $4, $5, true, $6, true)
		ON CONFLICT (org_id, device_id, address_space_id, family) DO UPDATE SET
			scanned_at = EXCLUDED.scanned_at,
			empty = EXCLUDED.empty,
			settled_ips = EXCLUDED.settled_ips,
			complete = true`, org, device, space, family, at, settledIPs); err != nil {
		return fmt.Errorf("results: writing last-known scan header: %w", err)
	}
	return copyLiveServicesToLast(ctx, tx, org, device, space, family)
}

// refreshLastServicesRows brings what's last known up to date with active_services, as long as those count, and leaves alone when
// the last complete scan was and which addresses it was about.
func refreshLastServicesRows(ctx context.Context, tx *inventory.Tx, org identity.OrgID, device identity.DeviceID, space string, family int16) error {
	var scannedAt time.Time
	var settledIPs []netip.Addr
	err := tx.QueryRow(ctx, `
		SELECT scanned_at, settled_ips FROM device_last_scans_now
		WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND family = $4::smallint
			AND complete AND cardinality(settled_ips) > 0 AND NOT in_use`, org, device, space, family).Scan(&scannedAt, &settledIPs)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("results: checking live snapshot before refresh: %w", err)
	}
	// Ensure the surviving device owns the header without mutating any merged part's undo row,
	// preserving scanned_at and settled_ips.
	if _, err := tx.Exec(ctx, `
		INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
		VALUES ($1, $2, $3, $4, $5, true, $6, true)
		ON CONFLICT (org_id, device_id, address_space_id, family) DO UPDATE SET
			scanned_at = EXCLUDED.scanned_at,
			settled_ips = EXCLUDED.settled_ips,
			complete = true`, org, device, space, family, scannedAt, settledIPs); err != nil {
		return fmt.Errorf("results: ensuring header for snapshot refresh: %w", err)
	}
	return copyLiveServicesToLast(ctx, tx, org, device, space, family)
}

// copyLiveServicesToLast replaces device_last_services for (org, device, space, family) from the
// device's current open active_services plus unsettled doubted_closings, and updates empty on the
// header (firing vuln_last_scan_changed so warm device matches stay current).
func copyLiveServicesToLast(ctx context.Context, tx *inventory.Tx, org identity.OrgID, device identity.DeviceID, space string, family int16) error {
	if _, err := tx.Exec(ctx, `
		DELETE FROM device_last_services WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND family = $4`,
		org, device, space, family); err != nil {
		return fmt.Errorf("results: clearing prior last-known services: %w", err)
	}
	// Postgres can't take a stored service apart, so this returns those that have more to keep than their columns.
	rows, _ := tx.Query(ctx, `
		WITH live AS MATERIALIZED (
			SELECT DISTINCT ON (s.ip, s.transport, s.port) s.*
			FROM bindings b
			JOIN active_services s ON s.org_id = b.org_id AND s.address_space_id = b.address_space_id
				AND s.ip = b.ip AND s.generation = b.generation
			WHERE b.org_id = $1 AND b.address_space_id = $3 AND family(b.ip)::smallint = $4::smallint
				AND b.closed_at IS NULL AND NOT b.contested AND `+partOf("b.device_id", "$2")+`
			ORDER BY s.ip, s.transport, s.port, s.last_seen DESC
		), kept AS (
			INSERT INTO device_last_services (org_id, device_id, address_space_id, family, ip, transport, port,
				protocol, product, version, cpes, os, data, worker_id, first_seen, since, last_seen)
			SELECT $1, $2, $3, $4::smallint, s.ip, s.transport, s.port, s.protocol, s.product, s.version, s.cpes, s.os,
				`+bannerSQL("s.data")+`, s.worker_id, s.first_seen, s.since, s.last_seen
			FROM live s
		)
		SELECT s.ip, s.transport, s.port, CASE WHEN `+hasSigns+` THEN s.service END FROM live s`,
		org, device, space, family)
	var count int64
	var ips []netip.Addr
	var transports []string
	var ports []int32
	var signs [][]byte
	var at netip.Addr
	var transport string
	var port int32
	var stored []byte
	if _, err := pgx.ForEachRow(rows, []any{&at, &transport, &port, &stored}, func() error {
		count++
		b, err := signsIn(stored)
		if b != nil {
			ips, transports, ports, signs = append(ips, at), append(transports, transport), append(ports, port), append(signs, b)
		}
		return err
	}); err != nil {
		return fmt.Errorf("results: writing last-known services: %w", err)
	}
	if len(signs) > 0 {
		if _, err := tx.Exec(ctx, `
			UPDATE device_last_services l SET signs = n.signs FROM unnest($5::inet[], $6::text[], $7::integer[], $8::bytea[]) AS n (ip, transport, port, signs)
			WHERE l.org_id = $1 AND l.device_id = $2 AND l.address_space_id = $3 AND l.family = $4 AND l.ip = n.ip AND l.transport = n.transport AND l.port = n.port`,
			org, device, space, family, ips, transports, ports, signs); err != nil {
			return fmt.Errorf("results: writing how to compare last-known services: %w", err)
		}
	}

	// Retain any port whose closing is still within sameTime (doubted_closings with NOT held AND NOT told)
	// so an IPS lockout does not wipe it before bringBack can reopen it.
	rows, _ = tx.Query(ctx, `
		SELECT DISTINCT ON (h.ip, h.transport, h.port)
			h.ip, h.transport, h.port, h.protocol, h.product, h.version, h.data, h.service, h.worker_id, h.since, h.last_seen
		FROM doubted_closings d
		JOIN active_service_history h ON h.org_id = d.org_id AND h.address_space_id = d.address_space_id
			AND h.ip = d.ip AND h.transport = d.transport AND h.port = d.port
			AND h.ended_at = d.at AND h.end_reason = 'closed'
		WHERE d.org_id = $1 AND d.address_space_id = $3 AND family(d.ip)::smallint = $4::smallint
			AND NOT d.held AND NOT d.told AND `+partOf("d.device_id", "$2")+`
		ORDER BY h.ip, h.transport, h.port, h.last_seen DESC`, org, device, space, family)
	type doubtedRow struct {
		ip                               netip.Addr
		transport                        string
		port                             int32
		protocol, product, version, data string
		service                          []byte
		worker                           string
		since, lastSeen                  time.Time
	}
	doubted, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (d doubtedRow, err error) {
		return d, row.Scan(&d.ip, &d.transport, &d.port, &d.protocol, &d.product, &d.version, &d.data, &d.service, &d.worker, &d.since, &d.lastSeen)
	})
	if err != nil {
		return fmt.Errorf("results: reading doubted closings for last-known snapshot: %w", err)
	}
	for _, d := range doubted {
		var svc enrichv1.Service
		_ = proto.Unmarshal(d.service, &svc)
		cpes := svc.GetCpes()
		if cpes == nil {
			cpes = []string{}
		}
		kept, err := signsOf(&svc)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO device_last_services (org_id, device_id, address_space_id, family, ip, transport, port,
				protocol, product, version, cpes, os, data, worker_id, first_seen, since, last_seen, signs)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $15, $16, $17)
			ON CONFLICT (org_id, device_id, address_space_id, family, ip, transport, port) DO NOTHING`,
			org, device, space, family, d.ip, d.transport, d.port,
			d.protocol, d.product, d.version, cpes, svc.GetOs(), trimLastBanner(d.data), d.worker, d.since, d.lastSeen, kept)
		if err != nil {
			return fmt.Errorf("results: retaining doubted closing in last-known services: %w", err)
		}
		count += tag.RowsAffected()
	}

	if _, err := tx.Exec(ctx, `
		UPDATE device_last_scans SET empty = $5
		WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND family = $4`,
		org, device, space, family, count == 0); err != nil {
		return fmt.Errorf("results: updating last-known scan empty flag: %w", err)
	}
	return nil
}

// forgetElsewhere is for a device that a complete scan has just found somewhere. What it ran where it was before, in address spaces that
// it's gone from, doesn't count any more, or else a laptop that was repaired at one site would get its old vulnerabilities back from
// another as soon as it's off. That needs a row that says so, because its services there stay as long as nobody else has the address.
// The rows of the devices that were merged into it stay what they are, for when somebody undoes that.
//
// The other family of addresses in the same address space isn't somewhere else: that's another way to the same device.
func forgetElsewhere(ctx context.Context, tx *inventory.Tx, org identity.OrgID, device identity.DeviceID, space string, at time.Time) error {
	rows, _ := tx.Query(ctx, `
		INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
		SELECT $1::text, $2::text, o.address_space_id, o.family, $4::timestamptz, true, '{}'::inet[], true FROM (
			SELECT l.address_space_id, l.family FROM device_last_scans l WHERE l.org_id = $1 AND `+partOf("l.device_id", "$2")+`
			UNION
			SELECT b.address_space_id, family(b.ip)::smallint FROM bindings b JOIN active_services s USING (org_id, address_space_id, ip, generation)
				WHERE b.org_id = $1 AND `+partOf("b.device_id", "$2")+` AND b.closed_at IS NOT NULL) o
		WHERE o.address_space_id <> $3
			AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND `+partOf("b.device_id", "$2")+` AND b.address_space_id = o.address_space_id
				AND family(b.ip) = o.family AND b.closed_at IS NULL AND NOT b.contested)
			AND NOT EXISTS (SELECT 1 FROM device_last_scans_now n WHERE n.org_id = $1 AND n.device_id = $2 AND n.address_space_id = o.address_space_id AND n.family = o.family
				AND n.source_device_id = $2 AND n.complete AND n.empty AND n.settled_ips = '{}' AND n.in_use)
		ORDER BY 3, 4
		ON CONFLICT (org_id, device_id, address_space_id, family) DO UPDATE SET scanned_at = EXCLUDED.scanned_at, empty = true, settled_ips = '{}', complete = true
		RETURNING address_space_id, family`, org, device, space, at)
	type where struct {
		Space  string
		Family int16
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[where])
	if err != nil {
		return fmt.Errorf("results: noting where a device isn't any more: %w", err)
	}
	for _, w := range list {
		if _, err := tx.Exec(ctx, `DELETE FROM device_last_services WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND family = $4`, org, device, w.Space, w.Family); err != nil {
			return fmt.Errorf("results: forgetting what a device ran where it isn't any more: %w", err)
		}
	}
	return nil
}

// refreshLastServicesBlock updates an already-settled live (in_use = false) snapshot after a
// whole-block scan got answers, so newly discovered non-common ports survive a move without advancing
// scanned_at or dropping other settled addresses.
func (a *applier) refreshLastServicesBlock(ctx context.Context, ip netip.Addr) error {
	dev, err := nowPartOf(ctx, a.Tx, string(a.org), a.job.GetDeviceId())
	if err != nil {
		return err
	}
	gone, err := deletion.Held(ctx, a.Tx, string(a.org), []string{dev})
	if err != nil || gone[dev] {
		return err
	}
	return refreshLastServicesRows(ctx, a.Tx, a.org, identity.DeviceID(dev), a.space, ipFamily(ip))
}

// snapshotMoved captures services that endMoved or load is about to delete for devices that have never
// completed a scan in that (space, family). Multiple batches for one device accumulate into the same
// complete=false header; a device that already has a complete=true header is untouched.
// Callers that lock active_services before calling end() (endMoved) acquire deletion.Held first;
// FOR KEY SHARE SKIP LOCKED below guarantees we never invert devices -> active_services locks if a
// concurrent deletion races on a newly appearing device.
func snapshotMoved(ctx context.Context, tx *inventory.Tx, gone []ended) error {
	type groupKey struct {
		org, device, space string
		family             int16
	}
	var movedRows []ended
	for _, e := range gone {
		if e.Reason == "moved" {
			movedRows = append(movedRows, e)
		}
	}
	if len(movedRows) == 0 {
		return nil
	}

	resolved := map[[2]string]string{}
	byOrgDevices := map[string][]string{}
	for _, e := range movedRows {
		holderID := string(e.Holder)
		k := [2]string{e.Org, holderID}
		if _, ok := resolved[k]; !ok {
			dev, err := nowPartOf(ctx, tx, e.Org, holderID)
			if err != nil {
				return err
			}
			resolved[k] = dev
			byOrgDevices[e.Org] = append(byOrgDevices[e.Org], dev)
		}
	}

	alive := map[[2]string]bool{}
	for org, devs := range byOrgDevices {
		slices.Sort(devs)
		devs = slices.Compact(devs)
		rows, _ := tx.Query(ctx, `
			SELECT device_id FROM devices
			WHERE org_id = $1 AND device_id = ANY($2) AND status IN ('active', 'stale')
			ORDER BY device_id COLLATE "C" FOR KEY SHARE SKIP LOCKED`, org, devs)
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("results: checking device status for moved snapshot: %w", err)
		}
		for _, id := range ids {
			alive[[2]string{org, id}] = true
		}
	}

	groups := map[groupKey][]ended{}
	for _, e := range movedRows {
		dev := resolved[[2]string{e.Org, string(e.Holder)}]
		if !alive[[2]string{e.Org, dev}] {
			continue
		}
		k := groupKey{e.Org, dev, e.Space, ipFamily(e.IP)}
		groups[k] = append(groups[k], e)
	}
	keys := make([]groupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b groupKey) int {
		return cmp.Or(cmp.Compare(a.org, b.org), cmp.Compare(a.device, b.device), cmp.Compare(a.space, b.space), cmp.Compare(a.family, b.family))
	})

	for _, k := range keys {
		// If it was scanned somewhere else since, that made up for whatever it ran here before, but not for what was found here later.
		var hasComplete bool
		var elsewhere *time.Time
		if err := tx.QueryRow(ctx, `
			SELECT coalesce(bool_or(cardinality(l.settled_ips) > 0), false), max(l.scanned_at) FROM device_last_scans l
			WHERE l.org_id = $1 AND `+partOf("l.device_id", "$2")+` AND l.address_space_id = $3 AND l.family = $4 AND l.complete`,
			k.org, k.device, k.space, k.family).Scan(&hasComplete, &elsewhere); err != nil {
			return fmt.Errorf("results: checking complete snapshot before moved fallback: %w", err)
		}
		list := slices.DeleteFunc(groups[k], func(e ended) bool { return hasComplete || elsewhere != nil && !e.LastSeen.After(*elsewhere) })
		if len(list) == 0 {
			continue
		}
		latest := slices.MaxFunc(list, func(a, b ended) int { return a.LastSeen.Compare(b.LastSeen) }).LastSeen
		if _, err := tx.Exec(ctx, `
			INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
			VALUES ($1, $2, $3, $4, $5, false, '{}'::inet[], false)
			ON CONFLICT (org_id, device_id, address_space_id, family) DO UPDATE SET
				scanned_at = greatest(device_last_scans.scanned_at, EXCLUDED.scanned_at), empty = false, complete = false`, k.org, k.device, k.space, k.family, latest); err != nil {
			return fmt.Errorf("results: writing fallback header for moved services: %w", err)
		}
		batch := &pgx.Batch{}
		for _, e := range list {
			cpes := e.CPEs
			if cpes == nil {
				cpes = []string{}
			}
			kept, err := signsIn(e.Service)
			if err != nil {
				return err
			}
			batch.Queue(`
				INSERT INTO device_last_services (org_id, device_id, address_space_id, family, ip, transport, port,
					protocol, product, version, cpes, os, data, worker_id, first_seen, since, last_seen, signs)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
				ON CONFLICT (org_id, device_id, address_space_id, family, ip, transport, port) DO UPDATE SET
					protocol = EXCLUDED.protocol, product = EXCLUDED.product, version = EXCLUDED.version,
					cpes = EXCLUDED.cpes, os = EXCLUDED.os, data = EXCLUDED.data, signs = EXCLUDED.signs, signs_whole = false, worker_id = EXCLUDED.worker_id,
					first_seen = least(device_last_services.first_seen, EXCLUDED.first_seen),
					since = EXCLUDED.since, last_seen = EXCLUDED.last_seen
				WHERE EXCLUDED.last_seen >= device_last_services.last_seen`,
				k.org, k.device, k.space, k.family, e.IP, e.Transport, e.Port,
				e.Protocol, e.Product, e.Version, cpes, e.OS, trimLastBanner(e.Data), e.Worker, e.FirstSeen, e.Since, e.LastSeen, kept)
		}
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return fmt.Errorf("results: writing moved fallback services: %w", err)
		}
		// An address that it had before it got the newest of these says nothing any more, now that something was found there. Else a device
		// that no scan ever gets through would collect the software of every address that it ever had.
		if _, err := tx.Exec(ctx, `
			DELETE FROM device_last_services s USING (
				SELECT max(b.opened_at) AS since FROM bindings b WHERE b.org_id = $1 AND `+partOf("b.device_id", "$2")+` AND b.address_space_id = $3 AND b.ip = (
					SELECT n.ip FROM device_last_services n WHERE n.org_id = $1 AND n.device_id = $2 AND n.address_space_id = $3 AND n.family = $4 ORDER BY n.last_seen DESC, n.ip LIMIT 1)) newest
			WHERE s.org_id = $1 AND s.device_id = $2 AND s.address_space_id = $3 AND s.family = $4 AND s.last_seen < newest.since`, k.org, k.device, k.space, k.family); err != nil {
			return fmt.Errorf("results: forgetting what a device ran at earlier addresses: %w", err)
		}
	}
	return nil
}

// removeConfirmedClosedFromLast drops ports that tellClosings has settled as closed from
// device_last_services and flips empty=true if no services remain for that header.
func removeConfirmedClosedFromLast(ctx context.Context, tx *inventory.Tx, org identity.OrgID, device, space string, ip netip.Addr, p place) error {
	fam := ipFamily(ip)
	tag, err := tx.Exec(ctx, `
		DELETE FROM device_last_services s
		WHERE s.org_id = $1 AND `+partOf("s.device_id", "$2")+` AND s.address_space_id = $3 AND s.family = $4
			AND s.ip = $5 AND s.transport = $6 AND s.port = $7`,
		org, device, space, fam, ip, p.transport, p.port)
	if err != nil {
		return fmt.Errorf("results: removing confirmed closing from last-known services: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `
		UPDATE device_last_scans l SET empty = NOT EXISTS (
			SELECT 1 FROM device_last_services s
			WHERE s.org_id = l.org_id AND s.device_id = l.device_id AND s.address_space_id = l.address_space_id AND s.family = l.family
		)
		WHERE l.org_id = $1 AND `+partOf("l.device_id", "$2")+` AND l.address_space_id = $3 AND l.family = $4`,
		org, device, space, fam); err != nil {
		return fmt.Errorf("results: updating last-known empty state after closing: %w", err)
	}
	return nil
}

// restoreReopenedToLast ensures a port reopened by bringBack is also present in an existing settled
// snapshot for that (device, space, family). s is the service there.
func restoreReopenedToLast(ctx context.Context, tx *inventory.Tx, org identity.OrgID, device identity.DeviceID, space string, ip netip.Addr, p place, s *enrichv1.Service) error {
	dev, err := nowPartOf(ctx, tx, string(org), string(device))
	if err != nil {
		return err
	}
	kept, err := signsOf(s)
	if err != nil {
		return err
	}
	fam := ipFamily(ip)
	tag, err := tx.Exec(ctx, `
		INSERT INTO device_last_services (org_id, device_id, address_space_id, family, ip, transport, port,
			protocol, product, version, cpes, os, data, signs, worker_id, first_seen, since, last_seen)
		SELECT l.org_id, l.device_id, l.address_space_id, l.family, s.ip, s.transport, s.port,
			s.protocol, s.product, s.version, s.cpes, s.os, `+bannerSQL("s.data")+`, $8::bytea,
			s.worker_id, s.first_seen, s.since, s.last_seen
		FROM device_last_scans l
		JOIN active_services s ON s.org_id = l.org_id AND s.address_space_id = l.address_space_id
			AND s.ip = $5 AND s.transport = $6 AND s.port = $7
		WHERE l.org_id = $1 AND l.device_id = $2 AND l.address_space_id = $3 AND l.family = $4
			AND $5::inet = ANY(l.settled_ips)
		ON CONFLICT (org_id, device_id, address_space_id, family, ip, transport, port) DO UPDATE SET
			protocol = EXCLUDED.protocol, product = EXCLUDED.product, version = EXCLUDED.version,
			cpes = EXCLUDED.cpes, os = EXCLUDED.os, data = EXCLUDED.data, signs = EXCLUDED.signs, signs_whole = false, worker_id = EXCLUDED.worker_id,
			since = EXCLUDED.since, last_seen = EXCLUDED.last_seen`,
		org, dev, space, fam, ip, p.transport, p.port, kept)
	if err != nil {
		return fmt.Errorf("results: restoring reopened port to last-known services: %w", err)
	}
	if tag.RowsAffected() > 0 {
		if _, err := tx.Exec(ctx, `
			UPDATE device_last_scans SET empty = false
			WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND family = $4`,
			org, dev, space, fam); err != nil {
			return fmt.Errorf("results: marking last-known scan non-empty after reopen: %w", err)
		}
	}
	return nil
}

// partLastServices moves last-known headers and services that went along with a split or undone merge
// to the parted device. Headers move by settled_ips as well as service rows (so empty/port-less IPs
// are partitioned too), and when from's newer header wins over to's pre-merge header, to's stale rows
// are cleared first so ports closed during the merge do not come back.
func partLastServices(ctx context.Context, tx *inventory.Tx, org identity.OrgID, from, to identity.DeviceID) error {
	wentRow := inventory.WentAlong("x.last_seen")
	wentHeader := inventory.WentAlong("x.scanned_at")

	type movedHeader struct {
		space       string
		family      int16
		scannedAt   time.Time
		complete    bool
		movedIPs    []netip.Addr
		hasMovedRow bool
		toHasHeader bool
		toComplete  bool
		toScannedAt time.Time
	}
	rows, _ := tx.Query(ctx, `
		SELECT h.address_space_id, h.family, h.scanned_at, h.complete,
			coalesce(ARRAY(
				SELECT DISTINCT ip FROM (
					SELECT x.ip FROM (SELECT h.org_id, h.device_id, h.address_space_id, u.ip, h.scanned_at FROM unnest(h.settled_ips) AS u(ip)) x
					WHERE `+wentHeader+`
					UNION
					SELECT x.ip FROM device_last_services x
					WHERE x.org_id = h.org_id AND x.device_id = h.device_id
						AND x.address_space_id = h.address_space_id AND x.family = h.family AND `+wentRow+`
				) m ORDER BY ip
			), '{}'::inet[]) AS moved_ips,
			EXISTS (
				SELECT 1 FROM device_last_services x
				WHERE x.org_id = h.org_id AND x.device_id = h.device_id
					AND x.address_space_id = h.address_space_id AND x.family = h.family AND `+wentRow+`
			) AS has_moved_row,
			cur.device_id IS NOT NULL AS to_has_header,
			coalesce(cur.complete, false) AS to_complete,
			coalesce(cur.scanned_at, 'epoch'::timestamptz) AS to_scanned_at
		FROM device_last_scans h
		LEFT JOIN device_last_scans cur ON cur.org_id = h.org_id AND cur.device_id = $3
			AND cur.address_space_id = h.address_space_id AND cur.family = h.family
		WHERE h.org_id = $1 AND h.device_id = $2
		ORDER BY h.address_space_id, h.family`, org, from, to)
	headers, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (m movedHeader, err error) {
		return m, row.Scan(&m.space, &m.family, &m.scannedAt, &m.complete, &m.movedIPs, &m.hasMovedRow, &m.toHasHeader, &m.toComplete, &m.toScannedAt)
	})
	if err != nil {
		return fmt.Errorf("results: reading last-known headers to part from %s to %s: %w", from, to, err)
	}

	for _, h := range headers {
		if len(h.movedIPs) == 0 && !h.hasMovedRow {
			continue
		}
		newer := !h.toHasHeader ||
			(h.complete && !h.toComplete) ||
			(h.complete == h.toComplete && !h.scannedAt.Before(h.toScannedAt))
		if newer {
			// Clear to's older snapshot rows first so ports closed while merged cannot reappear.
			if _, err := tx.Exec(ctx, `
				DELETE FROM device_last_services
				WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND family = $4`,
				org, to, h.space, h.family); err != nil {
				return fmt.Errorf("results: clearing older last-known services on %s: %w", to, err)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
				ON CONFLICT (org_id, device_id, address_space_id, family) DO UPDATE SET
					scanned_at = EXCLUDED.scanned_at,
					empty = EXCLUDED.empty,
					settled_ips = EXCLUDED.settled_ips,
					complete = EXCLUDED.complete`,
				org, to, h.space, h.family, h.scannedAt, !h.hasMovedRow, h.movedIPs, h.complete); err != nil {
				return fmt.Errorf("results: moving last-known header to device %s: %w", to, err)
			}
			if h.hasMovedRow {
				if _, err := tx.Exec(ctx, `
					INSERT INTO device_last_services (org_id, device_id, address_space_id, family, ip, transport, port,
						protocol, product, version, cpes, os, data, signs, signs_whole, worker_id, first_seen, since, last_seen)
					SELECT x.org_id, $3, x.address_space_id, x.family, x.ip, x.transport, x.port,
						x.protocol, x.product, x.version, x.cpes, x.os, x.data, x.signs, x.signs_whole, x.worker_id, x.first_seen, x.since, x.last_seen
					FROM device_last_services x
					WHERE x.device_id = $2 AND x.address_space_id = $4 AND x.family = $5 AND `+wentRow+`
					ON CONFLICT (org_id, device_id, address_space_id, family, ip, transport, port) DO UPDATE SET
						protocol = EXCLUDED.protocol, product = EXCLUDED.product, version = EXCLUDED.version,
						cpes = EXCLUDED.cpes, os = EXCLUDED.os, data = EXCLUDED.data, signs = EXCLUDED.signs, signs_whole = EXCLUDED.signs_whole, worker_id = EXCLUDED.worker_id,
						first_seen = least(device_last_services.first_seen, EXCLUDED.first_seen),
						since = EXCLUDED.since, last_seen = EXCLUDED.last_seen`,
					org, from, to, h.space, h.family); err != nil {
					return fmt.Errorf("results: moving last-known services to device %s: %w", to, err)
				}
			}
		}
		if h.hasMovedRow {
			if _, err := tx.Exec(ctx, `DELETE FROM device_last_services x WHERE x.device_id = $2 AND x.address_space_id = $4 AND x.family = $5 AND `+wentRow,
				org, from, to, h.space, h.family); err != nil {
				return fmt.Errorf("results: removing parted last-known services from device %s: %w", from, err)
			}
		}
		// Remove moved IPs from from's settled_ips, update empty, and prune from's header if nothing remains.
		if _, err := tx.Exec(ctx, `
			UPDATE device_last_scans h SET
				settled_ips = coalesce(ARRAY(SELECT u FROM unnest(h.settled_ips) AS u WHERE NOT (u = ANY($5::inet[]))), '{}'::inet[]),
				empty = NOT EXISTS (
					SELECT 1 FROM device_last_services s
					WHERE s.org_id = h.org_id AND s.device_id = h.device_id
						AND s.address_space_id = h.address_space_id AND s.family = h.family
				)
			WHERE h.org_id = $1 AND h.device_id = $2 AND h.address_space_id = $3 AND h.family = $4`,
			org, from, h.space, h.family, h.movedIPs); err != nil {
			return fmt.Errorf("results: updating parted device header on %s: %w", from, err)
		}
		if _, err := tx.Exec(ctx, `
			DELETE FROM device_last_scans h
			WHERE h.org_id = $1 AND h.device_id = $2 AND h.address_space_id = $3 AND h.family = $4
				AND cardinality(h.settled_ips) = 0
				AND NOT EXISTS (
					SELECT 1 FROM device_last_services s
					WHERE s.org_id = h.org_id AND s.device_id = h.device_id
						AND s.address_space_id = h.address_space_id AND s.family = h.family
				)`,
			org, from, h.space, h.family); err != nil {
			return fmt.Errorf("results: pruning empty parted header on %s: %w", from, err)
		}
	}
	return nil
}

// cutDownLast makes proxies.Signs of the services that an upgrade has copied whole, because a migration can't. Comparing them gives
// the same before and after. It waits for nobody, and whoever writes one of these anew has cut it down already.
func cutDownLast(ctx context.Context, tx pgx.Tx, org string) error {
	fail := func(err error) error { return fmt.Errorf("results: cutting down what devices last ran: %w", err) }
	rows, _ := tx.Query(ctx, `
		SELECT device_id, address_space_id, family, ip, transport, port, signs FROM device_last_services WHERE org_id = $1 AND signs_whole LIMIT $2 FOR UPDATE SKIP LOCKED`, org, wholeAtOnce)
	batch := &pgx.Batch{}
	var device, space, transport string
	var family int16
	var ip netip.Addr
	var port int32
	var stored []byte
	if _, err := pgx.ForEachRow(rows, []any{&device, &space, &family, &ip, &transport, &port, &stored}, func() error {
		kept, err := signsIn(stored)
		batch.Queue(`
			UPDATE device_last_services SET signs = $8, signs_whole = false
			WHERE org_id = $1 AND device_id = $2 AND address_space_id = $3 AND family = $4 AND ip = $5 AND transport = $6 AND port = $7`,
			org, device, space, family, ip, transport, port, kept)
		return err
	}); err != nil {
		return fail(err)
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return fail(err)
	}
	return nil
}

// cleanLastScans forgets what retired devices ran, and hands over what devices ran that were merged, once nobody can undo that any more.
// That's so for those that were merged before a time. It has a transaction of its own, so that it holds all of its devices at once, in one order.
func cleanLastScans(ctx context.Context, tx *inventory.Tx, org identity.OrgID, before time.Time) error {
	fail := func(err error) error { return fmt.Errorf("results: cleaning up what devices last ran: %w", err) }
	rows, _ := tx.Query(ctx, `
		SELECT DISTINCT d.device_id FROM device_last_scans l JOIN devices d USING (org_id, device_id) WHERE l.org_id = $1 AND d.status = 'retired' ORDER BY 1 LIMIT $2`, org, lastScansAtOnce)
	forget, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fail(err)
	}
	rows, _ = tx.Query(ctx, `
		SELECT a.old_device_id, a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.merged_at < $2
			AND EXISTS (SELECT 1 FROM device_last_scans l WHERE l.org_id = a.org_id AND l.device_id = a.old_device_id) ORDER BY 2, 1 LIMIT $3`, org, before, lastScansAtOnce)
	type pair struct{ Old, New string }
	merged, err := pgx.CollectRows(rows, pgx.RowToStructByPos[pair])
	if err != nil {
		return fail(err)
	}
	parts, heirs := []string{}, []string{}
	for _, m := range merged {
		parts, heirs = append(parts, m.Old), append(heirs, m.New)
	}
	gone, err := deletion.Held(ctx, tx, string(org), slices.Concat(forget, parts, heirs))
	if err != nil {
		return err
	}
	there := func(list []string) []string {
		return slices.DeleteFunc(list, func(id string) bool { return gone[id] })
	}
	forget, parts, heirs = there(forget), there(parts), there(heirs)

	// What counts for a device has to be its own from now on, but only if it still fills a gap: it mustn't hide what the device has at another
	// address, just because it isn't a part's any more.
	rows, _ = tx.Query(ctx, `
		SELECT n.source_device_id, n.device_id, n.address_space_id, n.family FROM device_last_scans_now n
		WHERE n.org_id = $1 AND n.device_id = ANY ($2) AND n.source_device_id = ANY ($3)
			AND NOT EXISTS (SELECT 1 FROM bindings b JOIN active_services s USING (org_id, address_space_id, ip, generation)
				WHERE b.org_id = $1 AND b.device_id = n.device_id AND b.address_space_id = n.address_space_id AND family(b.ip) = n.family
					AND b.closed_at IS NULL AND NOT b.contested AND NOT b.ip = ANY (n.settled_ips))
		ORDER BY 2, 3, 4`, org, heirs, parts)
	type legacy struct {
		Old, New, Space string
		Family          int16
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[legacy])
	if err != nil {
		return fail(err)
	}
	for _, l := range list {
		for _, sql := range []string{
			`DELETE FROM device_last_services WHERE org_id = $1 AND device_id = $3 AND address_space_id = $4 AND family = $5 AND $2 <> $3`,
			`INSERT INTO device_last_scans (org_id, device_id, address_space_id, family, scanned_at, empty, settled_ips, complete)
				SELECT org_id, $3, address_space_id, family, scanned_at, empty, settled_ips, complete FROM device_last_scans
				WHERE org_id = $1 AND device_id = $2 AND address_space_id = $4 AND family = $5
				ON CONFLICT (org_id, device_id, address_space_id, family) DO UPDATE SET scanned_at = EXCLUDED.scanned_at, empty = EXCLUDED.empty,
					settled_ips = EXCLUDED.settled_ips, complete = EXCLUDED.complete`,
			`INSERT INTO device_last_services (org_id, device_id, address_space_id, family, ip, transport, port,
					protocol, product, version, cpes, os, data, signs, signs_whole, worker_id, first_seen, since, last_seen)
				SELECT org_id, $3, address_space_id, family, ip, transport, port, protocol, product, version, cpes, os, data, signs, signs_whole, worker_id, first_seen, since, last_seen
				FROM device_last_services WHERE org_id = $1 AND device_id = $2 AND address_space_id = $4 AND family = $5`,
		} {
			if _, err := tx.Exec(ctx, sql, org, l.Old, l.New, l.Space, l.Family); err != nil {
				return fail(err)
			}
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM device_last_scans WHERE org_id = $1 AND device_id = ANY ($2)`, org, slices.Concat(forget, parts)); err != nil {
		return fail(err)
	}
	return nil
}
