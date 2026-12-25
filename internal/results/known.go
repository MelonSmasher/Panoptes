package results

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// addKnown tells a job what's known of its device's ports, and what an eye has heard from it. A worker has no database, so
// it can only go by what it's told. The ports have to be in the job's profile by now.
func addKnown(ctx context.Context, q db.Querier, job *enrichv1.Job) error {
	tried, err := contract.PortsIn(job.GetProfile().GetTcpPorts())
	if err != nil {
		return err
	}
	// The same port can speak something else at another address. Then what was seen last counts, and what nobody could tell
	// only if there's nothing better.
	rows, _ := q.Query(ctx, `
		SELECT DISTINCT ON (transport, port) transport, port, CASE WHEN length(protocol) <= 64 THEN protocol ELSE '' END FROM active_services
		WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND address_space_id = $3
		ORDER BY transport, port, protocol = '', last_seen DESC, ip`, job.GetOrgId(), job.GetDeviceId(), job.GetAddressSpaceId())
	var transport, protocol string
	var port uint32
	if _, err := pgx.ForEachRow(rows, []any{&transport, &port, &protocol}, func() error {
		tcp := transport == "tcp"
		if tcp && !tried.Has(uint16(port)) || len(job.GetKnownPorts()) == contract.MaxKnownPorts { //nolint:gosec // the database has only ports
			return nil
		}
		k := &enrichv1.KnownPort{Transport: enrichv1.Transport_TRANSPORT_UDP, Port: port, Protocol: protocol}
		if tcp {
			k.Transport = enrichv1.Transport_TRANSPORT_TCP
		}
		job.KnownPorts = append(job.KnownPorts, k)
		return nil
	}); err != nil {
		return fmt.Errorf("results: looking for what a device's ports are: %w", err)
	}
	rows, _ = q.Query(ctx, `
		SELECT DISTINCT lower(fields ->> 'service') COLLATE "C" AS kind FROM passive_services
		WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND address_space_id = $3 AND protocol = 'mdns' AND lower(fields ->> 'service') ~ $4
		ORDER BY kind LIMIT $5`, job.GetOrgId(), job.GetDeviceId(), job.GetAddressSpaceId(), contract.ServiceType.String(), contract.MaxHeard)
	if job.Heard, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return fmt.Errorf("results: looking for what a device announces: %w", err)
	}
	return nil
}
