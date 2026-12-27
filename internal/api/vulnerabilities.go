package api

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/vulns"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// maxAbout is how much of a CVE's description goes into a list, in characters.
const maxAbout = 1000

type vulnerabilityService struct{ *Server }

// GetVulnerabilityOverview implements the service.
func (s vulnerabilityService) GetVulnerabilityOverview(ctx context.Context, _ *connect.Request[apiv1.GetVulnerabilityOverviewRequest]) (*connect.Response[apiv1.GetVulnerabilityOverviewResponse], error) {
	resp := &apiv1.GetVulnerabilityOverviewResponse{Attributions: feed.Attributions}
	// The devices and services are those that a search finds: package indexer reads the same view.
	err := s.pool.QueryRow(ctx, `
		WITH every AS MATERIALIZED (
			SELECT h.device_id, h.address_space_id, family(h.ip) AS family, false AS last, m.cve_id, m.port, k.cve_id IS NOT NULL AS kev, c.severity = 'critical' AS critical
			FROM vuln_matches m JOIN vuln_cves c USING (cve_id) LEFT JOIN vuln_kev k USING (cve_id)
			JOIN active_services s USING (org_id, address_space_id, ip, transport, port)
			JOIN service_holders h USING (org_id, address_space_id, ip, generation)
			WHERE m.org_id = $1 AND m.confidence = 'likely' AND (c.severity = 'critical' OR k.cve_id IS NOT NULL)
			UNION ALL
			SELECT m.device_id, m.address_space_id, family(m.ip), CASE WHEN m.kind = 'last_service' THEN true END, m.cve_id, m.port, k.cve_id IS NOT NULL, c.severity = 'critical'
			FROM vuln_device_matches m JOIN vuln_cves c USING (cve_id) LEFT JOIN vuln_kev k USING (cve_id)
			WHERE m.org_id = $1 AND m.confidence = 'likely' AND (c.severity = 'critical' OR k.cve_id IS NOT NULL)),
		-- Whether it's what a device was last known to run that counts. That's only asked about those that are in question.
		snap AS MATERIALIZED (
			SELECT p.* FROM (SELECT DISTINCT device_id, address_space_id, family FROM every) p CROSS JOIN LATERAL (
				SELECT FROM device_last_scans_now l
				WHERE l.org_id = $1 AND l.device_id = p.device_id AND l.address_space_id = p.address_space_id AND l.family = p.family AND l.in_use OFFSET 0) l),
		bad AS (SELECT DISTINCT e.device_id, e.cve_id, e.port, e.kev, e.critical FROM every e LEFT JOIN snap USING (device_id, address_space_id, family)
			WHERE e.last IS NULL OR e.last = (snap.device_id IS NOT NULL)),
		open AS (SELECT bad.* FROM bad JOIN devices d ON d.org_id = $1 AND d.device_id = bad.device_id AND d.status NOT IN ('retired', 'merged')
			AND NOT (d.visitor_since IS NOT NULL AND is_visitor(d.org_id, d.device_id))
			WHERE NOT `+vulns.Suppressed("$1", "bad.device_id", "bad.cve_id", "bad.port", "$2::timestamptz")+`)
		SELECT (SELECT count(DISTINCT device_id) FROM open WHERE kev), (SELECT count(DISTINCT device_id) FROM open WHERE critical),
			(SELECT count(*) FROM vuln_kev k WHERE NOT EXISTS (SELECT 1 FROM vuln_cve_products p WHERE p.cve_id = k.cve_id))`,
		caller(ctx).orgID, s.now()).Scan(&resp.DevicesWithKev, &resp.DevicesWithCritical, &resp.KevWithoutCriteria)
	if err != nil {
		return nil, fmt.Errorf("counting vulnerabilities: %w", err)
	}
	today, until := query.SupportWindow(s.now())
	err = s.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE ends < $2::text::date),
			count(*) FILTER (WHERE regular BETWEEN $2::text::date AND $3::text::date),
 count(*) FILTER (WHERE regular < $2::text::date AND ends >= $2::text::date)
		FROM device_support s JOIN devices d USING (org_id, device_id)
		WHERE s.org_id = $1 AND NOT s.probable AND d.status NOT IN ('retired', 'merged')
			AND NOT (d.visitor_since IS NOT NULL AND is_visitor(d.org_id, d.device_id))`, caller(ctx).orgID, today, until).Scan(&resp.DevicesSupportEnded, &resp.DevicesSupportEnding, &resp.DevicesSupportPaid)
	if err != nil {
		return nil, fmt.Errorf("counting support dates: %w", err)
	}
	sources, err := catalog.Sources(ctx, s.pool)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{catalog.NVD, catalog.Exploited, catalog.Scores, catalog.Support, catalog.Debian, catalog.Ubuntu} {
		if (name == catalog.Support || name == catalog.Debian || name == catalog.Ubuntu) && sources[name].TriedAt.IsZero() && sources[name].AsOf.IsZero() {
			continue
		}
		o := sources[name]
		resp.Sources = append(resp.Sources, &apiv1.VulnerabilitySource{
			Name: name, Version: o.Version, AsOf: timestamp(&o.AsOf), Records: uint32(o.Records), TriedAt: timestamp(&o.TriedAt), Problem: o.Error, //nolint:gosec // it's a count
			Unread: uint32(len(o.Unread)), //nolint:gosec // it's a count
			Old:    o.Age(s.now()) == catalog.Old, Quiet: o.Age(s.now()) == catalog.Quiet,
		})
	}
	return connect.NewResponse(resp), nil
}

// ListDeviceVulnerabilities implements the service.
func (s vulnerabilityService) ListDeviceVulnerabilities(ctx context.Context, req *connect.Request[apiv1.ListDeviceVulnerabilitiesRequest]) (*connect.Response[apiv1.ListDeviceVulnerabilitiesResponse], error) {
	orgID := caller(ctx).orgID
	id, err := resolve(ctx, s.pool, orgID, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListDeviceVulnerabilitiesResponse{Attributions: feed.Attributions}
	if resp.Suppressions, err = listSuppressions(ctx, s.pool, orgID, id, "", s.now()); err != nil {
		return nil, err
	}
	var after *standing
	if c := req.Msg.GetCursor(); c != "" {
		if after, err = parseStanding(c); err != nil {
			return nil, err
		}
	}
	all, exploited, err := s.standings(ctx, orgID, id, resp.GetSuppressions())
	if err != nil {
		return nil, err
	}
	resp.Counts, resp.ExploitedPorts = &apiv1.VulnerabilityCounts{}, exploited
	for _, v := range all {
		switch {
		case v.Likely > 0:
			resp.Counts.Likely++
		case v.Possible > 0:
			resp.Counts.Possible++
		default:
			resp.Counts.Suppressed++
		}
	}
	matches := maxMatches
	if one := req.Msg.GetCveId(); one != "" {
		all, matches = slices.DeleteFunc(all, func(v *standing) bool { return v.ID != one }), math.MaxInt32
	} else {
		all, resp.NextCursor = page(all, after)
		if after == nil {
			if resp.Repairs, err = s.repairs(ctx, orgID, id, resp.GetSuppressions()); err != nil {
				return nil, err
			}
		}
	}
	if resp.Vulnerabilities, err = s.described(ctx, orgID, id, all, matches, resp.GetSuppressions()); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

const (
	// maxVulnerabilities is how many a device's list has in one answer, and maxMatches how many matches of each.
	maxVulnerabilities = 100
	maxMatches         = 10
)

// ListVulnerabilitiesByName implements the service.
func (s vulnerabilityService) ListVulnerabilitiesByName(ctx context.Context, req *connect.Request[apiv1.ListVulnerabilitiesByNameRequest]) (*connect.Response[apiv1.ListVulnerabilitiesByNameResponse], error) {
	orgID := caller(ctx).orgID
	id, err := resolve(ctx, s.pool, orgID, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	list, err := vulns.NamedFor(ctx, s.pool, orgID, id, s.now())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListVulnerabilitiesByNameResponse{}
	for _, software := range list {
		one := &apiv1.VulnerabilitiesByName{Product: software.Product, Version: software.Version, Total: uint32(software.Total), Exploited: uint32(software.Exploited)} //nolint:gosec // counts
		for _, port := range software.Ports {
			one.Ports = append(one.Ports, uint32(port)) //nolint:gosec // a port
		}
		for _, c := range software.CVEs {
			v := &apiv1.VulnerabilityByName{CveId: c.ID, Severity: c.Severity, Epss: c.EPSS, Description: c.Description, PublishedAt: timestamp(&c.Published), VendorSays: c.Says}
			if c.CVSS != nil && c.CVSSVersion != nil && c.CVSSVector != nil {
				v.Cvss = &apiv1.Cvss{Version: *c.CVSSVersion, Score: *c.CVSS, Vector: *c.CVSSVector}
			}
			if x := c.Exploited; x != nil {
				v.Exploited = &apiv1.Exploited{Name: x.Name, AddedOn: x.Added.Format(time.DateOnly), Action: x.Action, Ransomware: x.Ransomware}
				if x.Due != nil {
					v.Exploited.DueOn = x.Due.Format(time.DateOnly)
				}
			}
			for _, port := range c.OpenPorts {
				v.OpenPorts = append(v.OpenPorts, uint32(port)) //nolint:gosec // a port
			}
			one.Vulnerabilities = append(one.Vulnerabilities, v)
		}
		resp.Software = append(resp.Software, one)
	}
	return connect.NewResponse(resp), nil
}

// maxRepairs is for how many pieces of software an answer says what to update.
const maxRepairs = 10

var updateKinds = map[vulns.UpdateKind]apiv1.NeededUpdate_Kind{
	vulns.SoftwareUpdate: apiv1.NeededUpdate_KIND_SOFTWARE, vulns.PackageUpdate: apiv1.NeededUpdate_KIND_PACKAGE, vulns.SystemUpdate: apiv1.NeededUpdate_KIND_SYSTEM,
	vulns.FirmwareUpdate: apiv1.NeededUpdate_KIND_FIRMWARE, vulns.StorageUpdate: apiv1.NeededUpdate_KIND_STORAGE,
}

var without = map[vulns.Without]apiv1.NeededUpdate_Without{
	vulns.NotYet: apiv1.NeededUpdate_WITHOUT_NOT_YET, vulns.NoMore: apiv1.NeededUpdate_WITHOUT_NO_MORE,
}

const (
	// firstNeeding is how many devices of an update somebody sees at first, and mostNeeding how many there are at most.
	firstNeeding = 20
	mostNeeding  = 1000
)

// updates returns what to update for whoever asks.
func (s vulnerabilityService) updates(ctx context.Context) ([]vulns.Update, error) {
	now := s.now()
	return vulns.Updates(ctx, s.pool, s.repairsKnown, caller(ctx).orgID, now, now.AddDate(0, 0, -s.cfg.WindowDays))
}

func updateParts(parts []vulns.UpdatePart) []*apiv1.NeededUpdate_Part {
	var out []*apiv1.NeededUpdate_Part
	for _, p := range parts {
		out = append(out, &apiv1.NeededUpdate_Part{Product: p.Product, Version: p.Version, Devices: asCount(p.Devices), AtLeast: p.AtLeast, Included: p.Included})
	}
	return out
}

// ListUpdates implements the service.
func (s vulnerabilityService) ListUpdates(ctx context.Context, _ *connect.Request[apiv1.ListUpdatesRequest]) (*connect.Response[apiv1.ListUpdatesResponse], error) {
	list, err := s.updates(ctx)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListUpdatesResponse{}
	for _, u := range list {
		resp.Updates = append(resp.Updates, &apiv1.NeededUpdate{
			UpdateId: u.ID, Kind: updateKinds[u.Kind], Name: u.Name, AtLeast: u.AtLeast, Later: u.Later, Distribution: u.Distribution, Without: without[u.Without], Maker: u.Maker, DeviceType: u.Type,
			Devices: asCount(u.Devices), DevicesProbably: asCount(u.Probably), Vulnerabilities: asCount(u.Vulnerabilities), Critical: asCount(u.Critical), High: asCount(u.High), Exploited: asCount(u.Exploited),
			Open: asCount(u.Open), OpenExploited: asCount(u.OpenExploited), HereSince: timestamp(&u.Since), Parts: updateParts(u.Parts),
		})
	}
	return connect.NewResponse(resp), nil
}

// ListUpdateDevices implements the service.
func (s vulnerabilityService) ListUpdateDevices(ctx context.Context, req *connect.Request[apiv1.ListUpdateDevicesRequest]) (*connect.Response[apiv1.ListUpdateDevicesResponse], error) {
	list, err := s.updates(ctx)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(list, func(u vulns.Update) bool { return u.ID == req.Msg.GetUpdateId() })
	if i < 0 {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no device needs that any more"))
	}
	most := firstNeeding
	if req.Msg.GetAll() {
		most = mostNeeding
	}
	devices, err := vulns.DevicesOf(ctx, s.pool, caller(ctx).orgID, list[i], most)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListUpdateDevicesResponse{Total: asCount(list[i].Devices)}
	for _, d := range devices {
		resp.Devices = append(resp.Devices, &apiv1.ListUpdateDevicesResponse_Device{DeviceId: d.ID, Name: d.Name, Ip: d.IP, LastKnownIp: d.LastKnownIP, Parts: updateParts(d.Parts)})
	}
	return connect.NewResponse(resp), nil
}

var firmwares = map[classify.Comes]apiv1.VulnerabilityFirmware{
	classify.WithFirmware: apiv1.VulnerabilityFirmware_VULNERABILITY_FIRMWARE_YES, classify.MaybeWithFirmware: apiv1.VulnerabilityFirmware_VULNERABILITY_FIRMWARE_MAYBE,
}

// repairs returns what to update on a device, the worst first.
func (s vulnerabilityService) repairs(ctx context.Context, orgID, id string, suppressions []*apiv1.Suppression) ([]*apiv1.VulnerabilityRepair, error) {
	cves, ports := suppressedOf(suppressions)
	rows, _ := s.pool.Query(ctx, `
		SELECT m.cpe, m.os, min(m.product), min(m.version), count(DISTINCT m.cve_id COLLATE "C"), count(DISTINCT m.cve_id COLLATE "C") FILTER (WHERE k.cve_id IS NOT NULL),
			count(DISTINCT m.cve_id COLLATE "C") FILTER (WHERE c.severity = 'critical'), coalesce(array_agg(DISTINCT m.cve_id) FILTER (WHERE m.caveats <> '{}'), '{}'),
			coalesce(array_agg(DISTINCT m.port ORDER BY m.port) FILTER (WHERE m.port > 0), '{}'), m.said, array_agg(DISTINCT m.cve_id)
		FROM (
			SELECT m.cpe, s.os, s.product, s.version, m.cve_id, m.port, m.caveats, `+vulns.SaysItsPackage+` AS said
			FROM `+matched+` AND m.confidence = 'likely'
			JOIN active_services s ON (s.org_id, s.address_space_id, s.ip, s.transport, s.port) = (m.org_id, m.address_space_id, m.ip, m.transport, m.port)
			WHERE NOT `+hidden+`
			UNION ALL
			SELECT m.cpe, coalesce(s.os, ''), m.product, m.version, m.cve_id, m.port, m.caveats, `+vulns.SaysItsPackage+` AS said
			FROM active_device_vulns m
			LEFT JOIN (SELECT * FROM device_last_services_now WHERE org_id = $1 AND device_id = $2 OFFSET 0) s
				ON (s.address_space_id, s.ip, s.transport, s.port) = (m.address_space_id, m.ip, m.transport, m.port)
			WHERE m.org_id = $1 AND m.device_id = $2 AND m.confidence = 'likely' AND NOT `+hidden+`) m
		JOIN vuln_cves c ON c.cve_id = m.cve_id LEFT JOIN vuln_kev k ON k.cve_id = m.cve_id
		GROUP BY m.cpe, m.os, m.said ORDER BY 6 DESC, 7 DESC, 5 DESC, 1, 2, 10 LIMIT $5`, orgID, id, cves, ports, maxRepairs)
	type software struct {
		cpe, os, said string
		cves, endless []string
		repair        *apiv1.VulnerabilityRepair
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (software, error) {
		x := software{repair: &apiv1.VulnerabilityRepair{}}
		return x, row.Scan(&x.cpe, &x.os, &x.repair.Product, &x.repair.Version, &x.repair.Vulnerabilities, &x.repair.Exploited, &x.repair.Critical, &x.endless, &x.repair.Ports, &x.said, &x.cves)
	})
	if err != nil {
		return nil, fmt.Errorf("listing what to update: %w", err)
	}
	maker, err := vulns.MadeBy(ctx, s.pool, orgID, id)
	if err != nil {
		return nil, err
	}
	firmware, err := vulns.FirmwareOf(ctx, s.pool, orgID, id)
	if err != nil {
		return nil, err
	}
	// It may have changed since the matches were found, and then they'll change as well.
	itself, _, ok, err := vulns.ItselfOf(ctx, s.pool, orgID, id)
	if err != nil {
		return nil, err
	}
	about := make([]vulns.Affected, len(list))
	for i, x := range list {
		about[i] = vulns.Affected{
			CPE: x.cpe, OS: x.os, Says: x.said, CVEs: x.cves, Endless: x.endless, OwnSystem: len(x.repair.GetPorts()) == 0, Firmware: firmware, Maker: maker,
		}
		if about[i].OwnSystem && ok && itself.CPE == x.cpe {
			about[i].Itself = &itself
		}
	}
	remedies, err := s.repairsKnown.Remedies(ctx, s.pool, s.now(), about)
	if err != nil {
		return nil, err
	}
	var out []*apiv1.VulnerabilityRepair
	for i, x := range list {
		r := remedies[i]
		x.repair.AtLeast, x.repair.Later, x.repair.OldestCounted, x.repair.Unrepaired = r.Version, r.Later, r.Counted, uint32(len(r.Stays)) //nolint:gosec // it's a part of them
		if x.repair.Firmware = firmwares[r.Firmware]; r.Without == vulns.Unknown {
			x.repair.Package, x.repair.Distribution = r.Package, r.Distribution
		}
		out = append(out, x.repair)
	}
	// What it runs itself can also have none because nobody looks at it any more. That's no good news, so people hear of it.
	if !ok || !match.BranchesEnd(itself.CPE) || slices.ContainsFunc(list, func(x software) bool { return x.cpe == itself.CPE }) {
		return out, nil
	}
	r, err := vulns.RepairOf(ctx, s.pool, itself.Service())
	if err != nil {
		return nil, err
	}
	if r.Counted != "" {
		out = append(out, &apiv1.VulnerabilityRepair{Product: itself.Product, Version: itself.Version, OldestCounted: r.Counted})
	}
	return out, nil
}

// standing is what decides where a vulnerability comes in a device's list.
type standing struct {
	ID       string  `json:"id"`
	Severity string  `json:"severity"`
	KEV      bool    `json:"kev"`
	CVSS     float32 `json:"cvss"`
	EPSS     float32 `json:"epss"`
	// Likely, Possible and Suppressed are how many matches there are of each kind.
	Likely     uint32 `json:"likely"`
	Possible   uint32 `json:"possible"`
	Suppressed uint32 `json:"suppressed"`
	// open are the ports where nobody has suppressed it.
	open []uint32
}

// urgent reports whether it's one that has to be in the first answer.
func (v *standing) urgent() bool { return v.KEV && v.Likely+v.Possible > 0 }

// mattersMore sorts a device's list.
func mattersMore(a, b *standing) int {
	part := func(v *standing) int {
		switch {
		case v.urgent():
			return 0
		case v.Likely > 0:
			return 1
		case v.Possible > 0:
			return 2
		}
		return 3
	}
	first := func(yes bool) int {
		if yes {
			return 0
		}
		return 1
	}
	return cmp.Or(cmp.Compare(part(a), part(b)), cmp.Compare(first(a.KEV), first(b.KEV)), cmp.Compare(first(a.Likely > 0), first(b.Likely > 0)),
		cmp.Compare(slices.Index(severities, a.Severity), slices.Index(severities, b.Severity)),
		cmp.Compare(b.CVSS, a.CVSS), cmp.Compare(b.EPSS, a.EPSS), cmp.Compare(b.ID, a.ID))
}

// page returns what goes into one answer of a sorted list, and the cursor for the next one. after is the last one
// of the answer before. The list can have changed since, so it needn't be there any more.
func page(all []*standing, after *standing) (some []*standing, next string) {
	if after != nil {
		at, found := slices.BinarySearchFunc(all, after, mattersMore)
		if found {
			at++
		}
		all = all[at:]
	}
	n := min(len(all), maxVulnerabilities)
	for n < len(all) && all[n].urgent() {
		n++
	}
	if n < len(all) {
		next = all[n-1].cursor()
	}
	return all[:n], next
}

func (v *standing) cursor() string {
	b, err := json.Marshal(v)
	if err != nil {
		return "" // the database has no such numbers
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func parseStanding(cursor string) (*standing, error) {
	b, err := base64.RawURLEncoding.DecodeString(cursor)
	v := &standing{}
	if err == nil {
		err = json.Unmarshal(b, v)
	}
	if err != nil || v.ID == "" {
		return nil, refuse(connect.CodeInvalidArgument, "the cursor isn't one from an answer before")
	}
	return v, nil
}

// matchesOf returns a query for a device's matches that also fit a condition about m. It has the parameters $1 to
// $4: the organization, the device, and the CVEs that somebody has suppressed, with the ports, or 0 for every
// port. hidden says that one of these is.
// There can be hundreds of thousands, so it only has what tells them apart and what decides about their order, and
// compares the CVEs by their bytes. By the rules of a language, that takes many times as long.
func matchesOf(condition string) string {
	return `
	SELECT m.address_space_id, m.ip, m.transport, m.port, m.cve_id COLLATE "C" AS cve_id, m.confidence, ` + hidden + ` AS hidden, ''::text AS subject_key
	FROM ` + matched + ` AND ` + condition + `
	UNION ALL
	SELECT m.address_space_id, m.ip, m.transport, m.port, m.cve_id COLLATE "C" AS cve_id, m.confidence, ` + hidden + ` AS hidden, m.subject_key
	FROM active_device_vulns m WHERE m.org_id = $1 AND m.device_id = $2 AND ` + condition
}

// matched are the matches m of what a device runs now, and hidden is a condition: that somebody has suppressed one of them.
const (
	matched = `(` + vulns.ServicesOf + `) o JOIN vuln_matches m ON m.org_id = $1 AND (m.address_space_id, m.ip, m.transport, m.port) = (o.address_space_id, o.ip, o.transport, o.port)`
	hidden  = `(m.cve_id IN (SELECT cve FROM unnest($3::text[], $4::integer[]) AS x (cve, port) WHERE port = 0)
		OR (m.cve_id, m.port) IN (SELECT cve, port FROM unnest($3::text[], $4::integer[]) AS x (cve, port)))`
)

// suppressedOf returns the last two of these.
func suppressedOf(suppressions []*apiv1.Suppression) (cves []string, ports []int32) {
	cves, ports = []string{}, []int32{}
	for _, x := range suppressions {
		cves, ports = append(cves, x.GetCveId()), append(ports, int32(x.GetPort())) //nolint:gosec // a port
	}
	return cves, ports
}

// standings returns all of a device's vulnerabilities in order, and the ports with a likely one that's exploited.
func (s vulnerabilityService) standings(ctx context.Context, orgID, id string, suppressions []*apiv1.Suppression) (all []*standing, exploited []uint32, err error) {
	cves, ports := suppressedOf(suppressions)
	rows, _ := s.pool.Query(ctx, `
		SELECT c.cve_id, c.severity, k.cve_id IS NOT NULL, coalesce(c.cvss, 0)::real, coalesce(e.score, 0)::real, g.likely, g.possible, g.suppressed, g.open, g.sure
		FROM (SELECT cve_id, count(*) FILTER (WHERE NOT hidden AND confidence = 'likely') AS likely, count(*) FILTER (WHERE NOT hidden AND confidence <> 'likely') AS possible,
				count(*) FILTER (WHERE hidden) AS suppressed, coalesce(array_agg(port) FILTER (WHERE NOT hidden AND port > 0), '{}') AS open,
				coalesce(array_agg(port) FILTER (WHERE NOT hidden AND confidence = 'likely' AND port > 0), '{}') AS sure
			FROM (`+matchesOf("true")+`) m GROUP BY cve_id) g
		JOIN vuln_cves c USING (cve_id) LEFT JOIN vuln_epss e USING (cve_id) LEFT JOIN vuln_kev k USING (cve_id)`, orgID, id, cves, ports)
	all, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*standing, error) {
		v := &standing{}
		var sure []uint32
		err := row.Scan(&v.ID, &v.Severity, &v.KEV, &v.CVSS, &v.EPSS, &v.Likely, &v.Possible, &v.Suppressed, &v.open, &sure)
		slices.Sort(v.open)
		if v.open = slices.Compact(v.open); v.KEV { // two addresses can have the same port
			exploited = append(exploited, sure...)
		}
		return v, err
	})
	if err != nil {
		return nil, nil, fmt.Errorf("counting vulnerabilities: %w", err)
	}
	slices.SortFunc(all, mattersMore)
	slices.Sort(exploited)
	return all, slices.Compact(exploited), nil
}

// described returns what there is to say about some of a device's vulnerabilities, in the same order, with this many
// matches of each at most.
func (s vulnerabilityService) described(ctx context.Context, orgID, id string, some []*standing, most int, suppressions []*apiv1.Suppression) ([]*apiv1.DeviceVulnerability, error) {
	ids := make([]string, len(some))
	for i, v := range some {
		ids[i] = v.ID
	}
	rows, _ := s.pool.Query(ctx, `
		SELECT c.cve_id, c.severity, c.cvss_version, c.cvss, c.cvss_vector, e.score, e.percentile, k.name, k.added_on, k.due_on, k.action, k.ransomware,
			left(c.description, $2), c.links, c.cwes, c.published_at, c.modified_at, c.configurations, c.vendor_configurations
		FROM vuln_cves c LEFT JOIN vuln_epss e USING (cve_id) LEFT JOIN vuln_kev k USING (cve_id) WHERE c.cve_id = ANY ($1)`, ids, maxAbout)
	type said struct{ nvd, vendor []match.Configuration }
	about := map[string]said{} // by CVE
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.DeviceVulnerability, error) {
		v := &apiv1.DeviceVulnerability{}
		var nvd, vendor []byte
		var what said
		var version, vector, name, action *string
		var score *float32
		var added, due *time.Time
		var ransomware *bool
		var published, modified time.Time
		if err := row.Scan(&v.CveId, &v.Severity, &version, &score, &vector, &v.Epss, &v.EpssPercentile, &name, &added, &due, &action, &ransomware,
			&v.Description, &v.Links, &v.Cwes, &published, &modified, &nvd, &vendor); err != nil {
			return nil, err
		}
		if err := errors.Join(json.Unmarshal(nvd, &what.nvd), json.Unmarshal(vendor, &what.vendor)); err != nil {
			return nil, err
		}
		about[v.GetCveId()] = what
		if score != nil {
			v.Cvss = &apiv1.Cvss{Version: *version, Score: *score, Vector: *vector}
		}
		if name != nil {
			v.Exploited = &apiv1.Exploited{Name: *name, AddedOn: added.Format(time.DateOnly), Action: *action, Ransomware: *ransomware}
			if due != nil {
				v.Exploited.DueOn = due.Format(time.DateOnly)
			}
		}
		v.PublishedAt, v.ModifiedAt = timestamp(&published), timestamp(&modified)
		return v, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing vulnerabilities: %w", err)
	}
	byID := map[string]*apiv1.DeviceVulnerability{}
	for _, v := range list {
		byID[v.GetCveId()] = v
	}

	banners, err := s.bannersOf(ctx, orgID, id)
	if err != nil {
		return nil, err
	}
	cves, ports := suppressedOf(suppressions)
	rows, _ = s.pool.Query(ctx, `
		WITH picked AS (
			SELECT *, row_number() OVER (PARTITION BY cve_id ORDER BY hidden, confidence, ip, port, transport, address_space_id, subject_key) AS n
			FROM (`+matchesOf("m.cve_id = ANY ($5)")+`) m
		),
		detailed AS (
			SELECT m.cve_id, a.address_space_id, a.name AS space_name, host(m.ip) AS ip, m.transport, m.port, s.product, s.version, m.confidence, m.caveats, m.platform,
				m.cpe, m.criterion, m.first_matched_at, m.source, ''::text AS stored_evidence, false AS has_evidence, '' AS system_source
			FROM picked w
			JOIN vuln_matches m ON w.subject_key = '' AND m.org_id = $1 AND (m.address_space_id, m.ip, m.transport, m.port, m.cve_id) = (w.address_space_id, w.ip, w.transport, w.port, w.cve_id)
			JOIN active_services s ON (s.org_id, s.address_space_id, s.ip, s.transport, s.port) = (m.org_id, m.address_space_id, m.ip, m.transport, m.port)
			JOIN address_spaces a ON a.org_id = m.org_id AND a.address_space_id = m.address_space_id
			WHERE w.n <= $6
			UNION ALL
			SELECT m.cve_id, m.address_space_id, coalesce(a.name, '') AS space_name, coalesce(host(m.ip), '') AS ip, m.transport, m.port, m.product, m.version, m.confidence, m.caveats, m.platform,
				m.cpe, m.criterion, m.first_matched_at, m.source, m.evidence AS stored_evidence, true AS has_evidence, CASE WHEN m.kind = 'system' THEN m.source_clue ELSE '' END AS system_source
			FROM picked w
			JOIN vuln_device_matches m ON w.subject_key <> '' AND m.org_id = $1 AND m.device_id = $2 AND m.subject_key = w.subject_key AND m.cve_id = w.cve_id
			LEFT JOIN address_spaces a ON a.org_id = m.org_id AND a.address_space_id = m.address_space_id
			WHERE w.n <= $6
		)
		SELECT cve_id, address_space_id, space_name, ip, transport, port, product, version, confidence, caveats, platform,
			cpe, criterion, first_matched_at, source, stored_evidence, has_evidence, system_source
		FROM detailed ORDER BY space_name, ip, port, transport`, orgID, id, cves, ports, ids, most) // likely comes before possible
	_, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (struct{}, error) {
		m := &apiv1.VulnerabilityMatch{AddressSpace: &apiv1.Named{}}
		var cve, confidence, platform, source, storedEvidence string
		var hasEvidence bool
		var caveats []string
		var raw []byte
		var first time.Time
		if err := row.Scan(&cve, &m.AddressSpace.Id, &m.AddressSpace.Name, &m.Ip, &m.Transport, &m.Port, &m.Product, &m.Version, &confidence, &caveats, &platform,
			&m.Cpe, &raw, &first, &source, &storedEvidence, &hasEvidence, &m.SystemSource); err != nil {
			return struct{}{}, err
		}
		var c match.Criterion
		if err := json.Unmarshal(raw, &c); err != nil {
			return struct{}{}, err
		}
		m.Criterion, m.FirstMatchedAt = criterionText(c), timestamp(&first)
		if hasEvidence {
			m.Evidence = storedEvidence
		} else {
			m.Evidence = vulns.Evidence(m.GetProduct(), m.GetVersion(), banners[bannerOf{m.GetAddressSpace().GetId(), m.GetIp(), m.GetTransport(), m.GetPort()}], m.GetCpe())
		}
		m.Confidence = apiv1.VulnerabilityConfidence_VULNERABILITY_CONFIDENCE_LIKELY
		if confidence == string(match.Possible) {
			m.Confidence = apiv1.VulnerabilityConfidence_VULNERABILITY_CONFIDENCE_POSSIBLE
		}
		m.Witness = witnesses[match.Source(source)]
		if n, ok := match.NoticeFor(cve, m.GetCpe(), about[cve].nvd); ok && match.Source(source) == match.Vendor {
			m.Notice = &apiv1.VulnerabilityNotice{By: n.By, Url: n.Link}
			if n.Affected() {
				m.Notice.Versions = criterionText(c)
			}
		}
		m.NvdVersions = versionsOf(match.About(m.GetCpe(), about[cve].nvd))
		m.VendorVersions = versionsOf(match.About(m.GetCpe(), about[cve].vendor))
		for _, caveat := range caveats {
			if match.Caveat(caveat) == match.System {
				says := about[cve].nvd
				if match.Source(source) == match.Vendor {
					says = about[cve].vendor
				}
				names, software := match.Needs(c, says)
				if on := match.OnlyOn(cve); on != nil {
					names, software = on, false
				}
				m.Caveats = append(m.Caveats, systemText(names, software))
				platform = "" // that says it better
				continue
			}
			m.Caveats = append(m.Caveats, caveatText(match.Caveat(caveat)))
		}
		switch match.Platform(platform) {
		case match.Confirmed:
			m.Platform = apiv1.VulnerabilityPlatform_VULNERABILITY_PLATFORM_CONFIRMED
		case match.Unconfirmed:
			m.Platform = apiv1.VulnerabilityPlatform_VULNERABILITY_PLATFORM_UNCONFIRMED
		}
		for _, x := range suppressions {
			if x.GetCveId() == cve && (x.GetPort() == 0 || x.GetPort() == m.GetPort()) {
				m.SuppressionId = x.GetSuppressionId()
				break
			}
		}
		if v := byID[cve]; v != nil { // it's there unless it has just come in
			v.Matches = append(v.Matches, m)
		}
		return struct{}{}, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing matches: %w", err)
	}
	list = list[:0]
	for _, x := range some {
		if v := byID[x.ID]; v != nil && len(v.GetMatches()) > 0 { // it's there unless it has just gone
			v.MatchCounts = &apiv1.VulnerabilityCounts{Likely: x.Likely, Possible: x.Possible, Suppressed: x.Suppressed}
			v.OpenPorts = x.open
			list = append(list, v)
		}
	}
	return list, nil
}

// bannerOf is the service that a banner is of.
type bannerOf struct {
	space, ip, transport string
	port                 uint32
}

// bannersOf returns what each of a device's services says now.
func (s vulnerabilityService) bannersOf(ctx context.Context, orgID, id string) (map[bannerOf]string, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT o.address_space_id, host(o.ip), o.transport, o.port, s.data FROM (`+vulns.ServicesOf+`) o
		JOIN active_services s ON s.org_id = $1 AND (s.address_space_id, s.ip, s.transport, s.port) = (o.address_space_id, o.ip, o.transport, o.port)`, orgID, id)
	banners := map[bannerOf]string{}
	var p bannerOf
	var data string
	if _, err := pgx.ForEachRow(rows, []any{&p.space, &p.ip, &p.transport, &p.port, &data}, func() error {
		banners[p] = data
		return nil
	}); err != nil {
		return nil, fmt.Errorf("listing banners: %w", err)
	}
	return banners, nil
}

var severities = []string{"critical", "high", "medium", "low", "unknown"}

var witnesses = map[match.Source]apiv1.VulnerabilityWitness{
	match.NVD: apiv1.VulnerabilityWitness_VULNERABILITY_WITNESS_NVD, match.Vendor: apiv1.VulnerabilityWitness_VULNERABILITY_WITNESS_VENDOR,
	match.Both: apiv1.VulnerabilityWitness_VULNERABILITY_WITNESS_BOTH,
}

// maxVersions is how many ranges of versions a match lists. Some CVEs have one for each update.
const maxVersions = 10

func versionsOf(list []match.Criterion) []string {
	var out []string
	for _, c := range list {
		if s := criterionText(c); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if more := len(out) - maxVersions; more > 0 {
		out = append(out[:maxVersions], fmt.Sprintf("%d more", more))
	}
	return out
}

// criterionText says which versions a criterion means.
func criterionText(c match.Criterion) string {
	var bounds []string
	for _, b := range [][2]string{{"from ", c.StartIncluding}, {"after ", c.StartExcluding}, {"up to ", c.EndIncluding}, {"before ", c.EndExcluding}} {
		if b[1] != "" {
			bounds = append(bounds, b[0]+b[1])
		}
	}
	name, err := cpe.Parse(c.Criteria)
	switch {
	case c.StartIncluding != "" && c.StartIncluding == c.EndIncluding:
		return c.StartIncluding
	case len(bounds) > 0:
		return strings.Join(bounds, " ")
	case err != nil:
		return c.Criteria
	case !name.HasVersion():
		return "every version"
	}
	if start, ok := name.VersionPrefix(); ok {
		return start + ".x"
	}
	if name.Update != cpe.Any && name.Update != cpe.NA {
		return name.Version + " " + name.Update
	}
	return name.Version
}

// systemText says what a vulnerability needs that nobody has seen on the device: one of some systems, or of other software.
func systemText(names []string, software bool) string {
	const most = 3
	list := strings.Join(names[:min(len(names), most)], ", ")
	switch more := len(names) - most; {
	case len(names) == 0:
		return caveatText(match.System)
	case more > 0:
		list += fmt.Sprintf(", or %d more", more)
	default:
		list = strings.Join(names, " or ")
	}
	if software {
		return "It only matters together with " + list + ", and Panoptes hasn't seen that here."
	}
	return "It only matters on " + list + ", and Panoptes doesn't know this device's system."
}

func caveatText(c match.Caveat) string {
	switch c {
	case match.Packaged:
		return "It comes with the system, and whoever makes that may have repaired it without changing the version."
	case match.PartOfVersion:
		return "The service only gives a part of its version, and not every version like that has it."
	case match.Update:
		return "It depends on an update or a service pack, which the version doesn't tell."
	case match.Edition:
		return "Only some editions have it."
	case match.Unspecific:
		return "The NVD doesn't say which versions have it."
	case match.EveryVersion:
		return "The NVD says that every version has it, so nobody has named one that repairs it."
	case match.Conditional:
		return "Only a part of the software has it, or only on some systems."
	case match.Branches:
		return "Only the newest repair is known. Older branches may have been repaired too."
	case match.Loose:
		return "Only the vendor says so."
	case match.Unrepaired:
		return "The vendor hasn't named a version that repairs it, and may not have said so if there's one now."
	case match.FIPS:
		return "Its maker says that the repair only works with FIPS mode on, and the version doesn't tell whether it is."
	case match.Model:
		return "Only some versions of this model have it, and Panoptes doesn't know which one this is."
	case match.OlderLine:
		return "Its maker only names the repair in a newer line of this software, and says nothing about the one that's on here."
	case match.Disputed:
		return "The NVD and the vendor don't agree on whether this version has it."
	case match.PassedOn:
		return "Passed on by this proxy. This may run on another machine, or on this one."
	case match.System:
		return "It only matters on some systems, or together with other software, and Panoptes doesn't know whether that's so here."
	case match.HTTP2:
		return "It's only affected if HTTP/2 is on, and it didn't offer that here."
	case match.GSSAPI:
		return "It's only affected if GSSAPI login is on, and Panoptes can't see that here."
	case match.Setting:
		return "It's only affected with a setting that's off by default, and Panoptes can't see that here."
	case match.Ciphers:
		return "Only some ciphers make it possible, and Panoptes hasn't seen those here."
	case match.Client:
		return "Only the programs that connect to other servers have it, and not the server that was found here. It matters if somebody uses them on this device."
	case match.OtherNumbers:
		return "Only a version of Apple's own package is named, and those have other numbers than CUPS itself."
	}
	return string(c)
}

// listSuppressions returns those of a device that count now: one, or all of them if one is empty.
func listSuppressions(ctx context.Context, q db.Querier, orgID, deviceID, one string, now time.Time) ([]*apiv1.Suppression, error) {
	rows, _ := q.Query(ctx, `
		SELECT x.suppression_id, x.cve_id, coalesce(x.port, 0), x.reason, x.note, u.user_id, u.username, x.created_at, x.expires_at
		FROM vuln_suppressions x JOIN users u ON u.org_id = x.org_id AND u.user_id = x.created_by
		WHERE x.org_id = $1 AND x.ended_at IS NULL AND (x.expires_at IS NULL OR x.expires_at > $4) AND ($3 = '' OR x.suppression_id = $3)
			AND (x.device_id = $2 OR x.device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2))
		ORDER BY x.cve_id, x.port NULLS FIRST, x.suppression_id`, orgID, deviceID, one, now)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Suppression, error) {
		x := &apiv1.Suppression{By: &apiv1.Named{}, Reason: apiv1.SuppressionReason_SUPPRESSION_REASON_ACCEPTED}
		var reason string
		var created time.Time
		var expires *time.Time
		err := row.Scan(&x.SuppressionId, &x.CveId, &x.Port, &reason, &x.Note, &x.By.Id, &x.By.Name, &created, &expires)
		if reason == vulns.FalsePositive {
			x.Reason = apiv1.SuppressionReason_SUPPRESSION_REASON_FALSE_POSITIVE
		}
		x.CreatedAt, x.ExpiresAt = timestamp(&created), timestamp(expires)
		return x, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing suppressions: %w", err)
	}
	return list, nil
}

// SuppressVulnerability implements the service.
func (s vulnerabilityService) SuppressVulnerability(ctx context.Context, req *connect.Request[apiv1.SuppressVulnerabilityRequest]) (*connect.Response[apiv1.SuppressVulnerabilityResponse], error) {
	r, who, now := req.Msg, caller(ctx), s.now()
	reason := map[apiv1.SuppressionReason]string{
		apiv1.SuppressionReason_SUPPRESSION_REASON_ACCEPTED: vulns.Accepted, apiv1.SuppressionReason_SUPPRESSION_REASON_FALSE_POSITIVE: vulns.FalsePositive,
	}[r.GetReason()]
	if reason == "" {
		return nil, refuse(connect.CodeInvalidArgument, "say whether it's accepted or a false positive")
	}
	x := vulns.Suppression{OrgID: who.orgID, CVE: r.GetCveId(), Port: int(r.GetPort()), Reason: reason, Note: strings.ReplaceAll(r.GetNote(), "\r\n", "\n"), By: who.id}
	if r.GetExpiresAt() != nil {
		if r.GetExpiresAt().CheckValid() != nil {
			return nil, refuse(connect.CodeInvalidArgument, "that's no time for it to expire")
		}
		x.Expires = r.GetExpiresAt().AsTime()
	}
	resp := &apiv1.SuppressVulnerabilityResponse{}
	err := s.write(ctx, func(tx pgx.Tx) error {
		device, err := resolve(ctx, tx, who.orgID, r.GetDeviceId())
		if err != nil {
			return err
		}
		x.DeviceID = device
		id, err := vulns.Suppress(ctx, tx, x, now)
		if err != nil {
			return err
		}
		list, err := listSuppressions(ctx, tx, who.orgID, device, id, now)
		if err != nil {
			return err
		}
		if len(list) == 1 {
			resp.Suppression = list[0]
		}
		name, err := deviceNamed(ctx, tx, who.orgID, device)
		if err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"device.vulnerability_suppressed", device, name, compare(nil, suppressionFacts(resp.GetSuppression()))})
	})
	var invalid *vulns.InvalidError
	switch {
	case errors.As(err, &invalid):
		return nil, refuse(connect.CodeInvalidArgument, "%s", invalid.Problem)
	case errors.Is(err, vulns.ErrNotFound):
		return nil, refuse(connect.CodeNotFound, "there's no such device, or no such vulnerability")
	case errors.Is(err, vulns.ErrSuppressed):
		return nil, refuse(connect.CodeAlreadyExists, "%s is suppressed there already", x.CVE)
	case err != nil:
		return nil, err
	}
	s.log.InfoContext(ctx, "suppressed a vulnerability", "device", x.DeviceID, "cve", x.CVE, "port", x.Port, "reason", x.Reason, "by", who.id)
	return connect.NewResponse(resp), nil
}

// UnsuppressVulnerability implements the service.
func (s vulnerabilityService) UnsuppressVulnerability(ctx context.Context, req *connect.Request[apiv1.UnsuppressVulnerabilityRequest]) (*connect.Response[apiv1.UnsuppressVulnerabilityResponse], error) {
	who, id := caller(ctx), req.Msg.GetSuppressionId()
	err := s.write(ctx, func(tx pgx.Tx) error {
		if err := vulns.Unsuppress(ctx, tx, who.orgID, id, s.now()); err != nil {
			return err
		}
		var device, cve string
		if err := tx.QueryRow(ctx, `SELECT coalesce(a.new_device_id, x.device_id), x.cve_id FROM vuln_suppressions x
			LEFT JOIN device_aliases a ON a.org_id = x.org_id AND a.old_device_id = x.device_id WHERE x.org_id = $1 AND x.suppression_id = $2`, who.orgID, id).Scan(&device, &cve); err != nil {
			return fmt.Errorf("looking up a suppression: %w", err)
		}
		name, err := deviceNamed(ctx, tx, who.orgID, device)
		if err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"device.vulnerability_unsuppressed", device, name, compare(nil, facts{"vulnerability": cve})})
	})
	if errors.Is(err, vulns.ErrNotFound) {
		return nil, refuse(connect.CodeNotFound, "there's no such suppression, or it's over")
	}
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "took back a suppression", "suppression", id, "by", who.id)
	return connect.NewResponse(&apiv1.UnsuppressVulnerabilityResponse{}), nil
}

// foundVuln is a vulnerability in an answer of the lookup API.
type foundVuln struct {
	ID string `json:"id" doc:"Its number, such as a CVE"`
	// KEV is whether it's known to be exploited.
	KEV      bool   `json:"kev" doc:"It's known to be used somewhere"`
	Severity string `json:"severity" doc:"critical, high, medium or low"`
	// Confidence is likely or possible.
	Confidence string `json:"confidence" doc:"likely or possible"`
	Ports      []int  `json:"ports" doc:"The ports that have it"`
}

// addressVulns returns what the services at each holder's address have, without what's suppressed.
// It's about the address as its holder has it, so nothing of an earlier holder is in there.
func (s *Server) addressVulns(ctx context.Context, orgID string, holders []holder, ips []string) ([][]foundVuln, error) {
	n := len(holders)
	spaces, addresses, devices, generations := make([]string, n), make([]string, n), make([]string, n), make([]int64, n)
	for i, h := range holders {
		spaces[i], addresses[i], devices[i], generations[i] = h.space.ID, ips[h.request], h.deviceID, h.generation
	}
	rows, _ := s.pool.Query(ctx, `
		SELECT w.n - 1, m.cve_id, k.cve_id IS NOT NULL, c.severity, min(m.confidence),
			coalesce(array_agg(DISTINCT m.port ORDER BY m.port) FILTER (WHERE m.port > 0), '{}')
		FROM unnest($2::text[], $3::text[], $4::text[], $5::bigint[]) WITH ORDINALITY w (space, ip, device, generation, n)
		JOIN LATERAL (
			SELECT m.cve_id, m.confidence, m.port
			FROM active_services s
			JOIN vuln_matches m ON (m.org_id, m.address_space_id, m.ip, m.transport, m.port) = (s.org_id, s.address_space_id, s.ip, s.transport, s.port)
			WHERE s.org_id = $1 AND s.address_space_id = w.space AND s.ip = w.ip::inet AND s.generation = w.generation
				AND NOT EXISTS (SELECT 1 FROM device_last_scans_now l
					WHERE l.org_id = $1 AND l.device_id = w.device AND l.address_space_id = w.space AND l.family = family(w.ip::inet) AND l.in_use)
			UNION ALL
			SELECT m.cve_id, m.confidence, m.port
			FROM active_device_vulns m
			WHERE m.org_id = $1 AND m.device_id = w.device
				AND (m.address_space_id = '' OR m.address_space_id = w.space)
				AND (m.ip IS NULL OR family(m.ip) = family(w.ip::inet))
		) m ON true
		JOIN vuln_cves c USING (cve_id) LEFT JOIN vuln_kev k USING (cve_id)
		WHERE NOT `+vulns.Suppressed("$1", "w.device", "m.cve_id", "m.port", "$6::timestamptz")+`
		GROUP BY w.n, m.cve_id, k.cve_id, c.severity
		ORDER BY w.n, k.cve_id IS NULL, array_position($7::text[], c.severity), c.severity, m.cve_id DESC`, // likely comes before possible
		orgID, spaces, addresses, devices, generations, s.now(), severities)
	out := make([][]foundVuln, n)
	for i := range out {
		out[i] = []foundVuln{}
	}
	_, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (struct{}, error) {
		var i int
		var v foundVuln
		if err := row.Scan(&i, &v.ID, &v.KEV, &v.Severity, &v.Confidence, &v.Ports); err != nil {
			return struct{}{}, err
		}
		out[i] = append(out[i], v)
		return struct{}{}, nil
	})
	if err != nil {
		return nil, fmt.Errorf("looking up vulnerabilities: %w", err)
	}
	return out, nil
}
