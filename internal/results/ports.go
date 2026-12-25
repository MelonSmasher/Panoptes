package results

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enrich/profile"
	"github.com/melonsmasher/panoptes/internal/identity"
)

const (
	// maxKnown and maxAnnounced are how many TCP ports a job tries at most besides those of its profile:
	// ones that were open on the device, and ones that it announces. Even if nothing answers there, that
	// takes two minutes for each address.
	maxKnown     = 1024
	maxAnnounced = 64
	// lately is how long a port is still tried after it was open for the last time. Some services are only
	// there now and then.
	lately = 30 * 24 * time.Hour
)

// takesAnything are the services that act on whatever arrives, or that harmless questions can stop:
// they're on the ports that dial.ReadOnly has, by their names in IANA's registry. An announcement can put
// one on any other port, where a worker would ask it for a web page, and a printer would print that.
var takesAnything = []string{
	"_pdl-datastream._tcp", "_printer._tcp",
	"_iso-tsap._tcp", "_mbap._tcp", "_mbap-s._tcp", "_modbus._tcp", "_iec-104._tcp", "_iec-104-sec._tcp", "_dnp._tcp", "_dnp-sec._tcp",
	"_ethernet-ip-1._tcp", "_ethernet-ip-2._tcp", "_bacnet._tcp", "_opcua-tcp._tcp", "_opcua-tls._tcp", "_hart-ip._tcp", "_dlms-cosem._tcp", "_efcp._tcp",
	"_acr-nema._tcp", "_dicom._tcp", "_dicom-iscl._tcp", "_dicom-tls._tcp", "_hl7._tcp",
}

// addPorts adds the TCP ports to a job that are worth a try on its device in particular: those that are open
// there as far as anybody knows, or were until lately, and those that the device announces. Otherwise, one that
// somebody has found by trying all of them would stay open for ever.
//
// If somebody waits for the result, it also says which ports to try first: those that most devices have open, and
// those that this one announces.
//
// They're for all of the device's addresses, and only for those: an announcement that names somebody
// else's address is that one's.
func addPorts(ctx context.Context, q db.Querier, job *enrichv1.Job, now time.Time) error {
	ports, err := contract.PortsIn(job.GetProfile().GetTcpPorts())
	if err != nil {
		return err
	}
	announced, not, err := announcedPorts(ctx, q, job)
	if err != nil {
		return err
	}
	// The ones that are open come first, and of those the ones that nobody has seen for the longest time. So
	// each has its turn, however many there are.
	rows, _ := q.Query(ctx, `
		SELECT port FROM (
			SELECT port, 'infinity'::timestamptz AS ended_at, last_seen FROM active_services
				WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND address_space_id = $3 AND transport = 'tcp'
			UNION ALL
			SELECT port, ended_at, last_seen FROM active_service_history
				WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND address_space_id = $3 AND transport = 'tcp'
					AND ended_at > $4 AND end_reason IN ('closed', 'filtered', 'moved')) p
		GROUP BY port ORDER BY max(ended_at) DESC, max(last_seen), port`, job.GetOrgId(), job.GetDeviceId(), job.GetAddressSpaceId(), now.Add(-lately))
	known, err := pgx.CollectRows(rows, pgx.RowTo[int32])
	if err == nil {
		known, err = withoutUnasked(ctx, q, job, known)
	}
	if err != nil {
		return fmt.Errorf("results: looking for the ports that a device had open: %w", err)
	}
	first := contract.Ports(profile.First()...)
	add := func(list []int32, most int) {
		for _, p := range list {
			port := uint16(p) //nolint:gosec // the database has only ports
			if most == 0 {
				return
			}
			if !ports.Has(port) && !not.Has(port) {
				ports.Add(port)
				most--
			}
		}
	}
	add(known, maxKnown)
	add(announced, maxAnnounced)
	job.Profile.TcpPorts = ports.Ranges()
	if job.GetReason() == enrichv1.JobReason_JOB_REASON_SCHEDULED {
		return nil // nobody waits for it, and what's sent first is stored twice
	}
	for _, p := range announced {
		first.Add(uint16(p)) //nolint:gosec // the database has only ports
	}
	job.Profile.FirstTcpPorts = contract.Ports(slices.DeleteFunc(first.List(), func(p uint16) bool { return !ports.Has(p) })...).Ranges()
	return nil
}

// withoutUnasked leaves out the ports that a block has only listened to, because nobody knows what kind of device it is, and that said nothing. A
// usual scan would ask them for a web page, and what listens there could be a controller. Once the type is known, or if the next block hears
// something, they're in again. That goes on if somebody has switched blocks off since, and never begins where there were none.
func withoutUnasked(ctx context.Context, q db.Querier, job *enrichv1.Job, ports []int32) ([]int32, error) {
	var err error
	if ports, err = withoutAdapters(ctx, q, job, ports); err != nil {
		return nil, err
	}
	if job.GetProfile().GetName() == "full" || !slices.ContainsFunc(ports, func(p int32) bool { return !profile.IsUsualTCP(uint16(p)) }) { //nolint:gosec // the database has only ports
		return ports, nil
	}
	const hadBlocks = `EXISTS (SELECT 1 FROM device_block_state l WHERE l.org_id = $1 AND l.last_block_at IS NOT NULL AND `
	rows, _ := q.Query(ctx, `SELECT DISTINCT s.port FROM active_services s WHERE `+hadBlocks+partOf("l.device_id", "$2")+`) AND s.org_id = $1 AND `+isDevice("s.device_id", "$2")+` AND s.address_space_id = $3 AND s.transport = 'tcp' AND s.protocol = '' AND s.data = ''
			AND NOT EXISTS (SELECT 1 FROM device_types_now t WHERE t.org_id = $1 AND t.device_id = $2 AND t.type IS NOT NULL AND t.type <> '')
		UNION SELECT DISTINCT h.port FROM active_service_history h WHERE `+hadBlocks+partOf("l.device_id", "$2")+`) AND h.org_id = $1 AND `+isDevice("h.device_id", "$2")+` AND h.address_space_id = $3 AND h.transport = 'tcp' AND h.protocol = '' AND h.data = ''
			AND NOT EXISTS (SELECT 1 FROM device_types_now t WHERE t.org_id = $1 AND t.device_id = $2 AND t.type IS NOT NULL AND t.type <> '')
			AND NOT EXISTS (SELECT 1 FROM active_services s WHERE s.org_id = $1 AND `+isDevice("s.device_id", "$2")+` AND s.address_space_id = $3 AND s.transport = 'tcp' AND s.port = h.port)`,
		job.GetOrgId(), job.GetDeviceId(), job.GetAddressSpaceId())
	quiet, err := pgx.CollectRows(rows, pgx.RowTo[int32])
	if err != nil {
		return nil, fmt.Errorf("results: looking for ports that said nothing: %w", err)
	}
	return slices.DeleteFunc(ports, func(p int32) bool { return slices.Contains(quiet, p) && !profile.IsUsualTCP(uint16(p)) }), nil //nolint:gosec // the database has only ports
}

// withoutAdapters leaves out the ports that no usual scan has, and that only the longer list of scannedLonger can have found: those of serial
// adapters and some printers, if they weren't known before somebody switched blocks on for the first time. They're only asked by a scan that has them
// in its list anyway, and not by every one from then on.
func withoutAdapters(ctx context.Context, q db.Querier, job *enrichv1.Job, ports []int32) ([]int32, error) {
	var some []int32
	for _, p := range ports {
		if port := uint16(p); dial.ReadOnly(port) && !profile.IsUsualTCP(port) { //nolint:gosec // the database has only ports
			some = append(some, p)
		}
	}
	if len(some) == 0 {
		return ports, nil
	}
	rows, _ := q.Query(ctx, `
		SELECT f.port FROM organizations o CROSS JOIN LATERAL (
			SELECT port, first_seen AS at FROM active_services WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND address_space_id = $3 AND transport = 'tcp' AND port = ANY ($4)
			UNION ALL SELECT port, since FROM active_service_history WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND address_space_id = $3 AND transport = 'tcp' AND port = ANY ($4)) f
		WHERE o.org_id = $1 GROUP BY f.port, o.every_port_since HAVING min(f.at) >= o.every_port_since`, job.GetOrgId(), job.GetDeviceId(), job.GetAddressSpaceId(), some)
	found, err := pgx.CollectRows(rows, pgx.RowTo[int32])
	if err != nil {
		return nil, fmt.Errorf("results: looking for ports that only the longer list has: %w", err)
	}
	return slices.DeleteFunc(ports, func(p int32) bool { return slices.Contains(found, p) }), nil
}

// announcedPorts returns the TCP ports that a job's device announces, the oldest first, so that nothing that
// it adds pushes out what was there. not are the ones that a worker had better leave alone.
func announcedPorts(ctx context.Context, q db.Querier, job *enrichv1.Job) (list []int32, not *contract.PortSet, err error) {
	rows, _ := q.Query(ctx, `
		SELECT protocol, port, coalesce(fields ->> 'service', ''), coalesce(fields ->> 'location', '') FROM passive_services
		WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND address_space_id = $3 AND (protocol = 'mdns' AND transport = 'tcp' OR protocol = 'upnp')
		ORDER BY first_seen, port, instance`, job.GetOrgId(), job.GetDeviceId(), job.GetAddressSpaceId())
	not = &contract.PortSet{}
	var protocol, service, location string
	var port int32
	if _, err := pgx.ForEachRow(rows, []any{&protocol, &port, &service, &location}, func() error {
		if protocol == "upnp" {
			port = describedAt(location)
		}
		if port == 0 {
			return nil
		}
		if n := uint16(port); slices.Contains(takesAnything, strings.ToLower(service)) && !dial.ReadOnly(n) { //nolint:gosec // it's a port
			not.Add(n)
		}
		list = append(list, port)
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("results: looking for the ports that a device announces: %w", err)
	}
	return list, not, nil
}

// describedAt returns the TCP port of a UPnP device's description, or 0 if its location doesn't name one.
func describedAt(location string) int32 {
	u, err := url.Parse(location)
	if err != nil {
		return 0
	}
	n, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil {
		return 0
	}
	return int32(n) //nolint:gosec // it has 16 bits
}

// moved reports whether a service that a device announces has gone from one port to another, and this is the one it
// went to, or with from, the one it came from. Many have another port after each restart, and that's no news.
//
// It goes by the kind of service, since some have another name each time too. But a device can have several of one
// kind, such as web servers: so the old one has to be over, and the new one has to have come after it. Where a UPnP
// device had its description before isn't kept, so that isn't noticed.
func moved(ctx context.Context, q db.Querier, org, device string, p place, from bool) (bool, error) {
	if p.transport != "tcp" {
		return false, nil
	}
	column := "now.port"
	if from {
		column = "old.port"
	}
	const ofDevice = `org_id = $1 AND protocol = 'mdns' AND transport = 'tcp' AND `
	var is bool
	if err := q.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM passive_service_history old JOIN (
				SELECT port, fields ->> 'service' AS service, first_seen FROM passive_services WHERE `+ofDevice+isDevice("device_id", "$2")+`
				UNION ALL SELECT port, fields ->> 'service', first_seen FROM passive_service_history WHERE `+ofDevice+isDevice("device_id", "$2")+`) now
			ON now.service = old.fields ->> 'service' AND now.port <> old.port AND now.first_seen > old.first_seen
		WHERE old.org_id = $1 AND old.protocol = 'mdns' AND old.transport = 'tcp' AND `+isDevice("old.device_id", "$2")+` AND `+column+` = $3
			AND NOT EXISTS (SELECT 1 FROM passive_services s WHERE s.org_id = $1 AND s.protocol = 'mdns' AND s.transport = 'tcp' AND `+isDevice("s.device_id", "$2")+`
				AND s.port = old.port AND s.fields ->> 'service' = old.fields ->> 'service'))`, org, device, p.port).Scan(&is); err != nil {
		return false, fmt.Errorf("results: finding out whether a service has moved to another port: %w", err)
	}
	return is, nil
}

// reopened reports whether a port that isn't a usual one had the same service until lately. Some are only there now
// and then.
func (a *applier) reopened(ctx context.Context, device identity.DeviceID, p place, s *enrichv1.Service, at time.Time) (bool, error) {
	if s.GetProtocol() == "" || usual().of(p.transport).Has(uint16(p.port)) { //nolint:gosec // it has been checked
		return false, nil
	}
	var is bool
	if err := a.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM active_service_history WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND address_space_id = $3
			AND transport = $4 AND port = $5 AND protocol = $6 AND product = $7 AND ended_at > $8 AND end_reason IN ('closed', 'filtered'))`,
		a.org, device, a.space, p.transport, p.port, s.GetProtocol(), s.GetProduct(), at.Add(-lately)).Scan(&is); err != nil {
		return false, fmt.Errorf("results: finding out whether a service was there before: %w", err)
	}
	return is, nil
}

// nothingNew reports whether it's no news that a port is open which wasn't, as far as anybody knew.
func (a *applier) nothingNew(ctx context.Context, device identity.DeviceID, p place, s *enrichv1.Service, at time.Time, before tried) (bool, error) {
	if !before.of(p.transport).Has(uint16(p.port)) { //nolint:gosec // it has been checked
		return true, nil // nobody has tried it here before, so there's no telling since when it's open
	}
	if again, err := a.reopened(ctx, device, p, s, at); err != nil || again {
		return again, err
	}
	return moved(ctx, a.Tx, string(a.org), string(device), p, false)
}
