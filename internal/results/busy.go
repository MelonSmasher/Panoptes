package results

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Controllers, medical devices and adapters often take one connection at a time. While somebody else has it, they refuse the worker, and that
// looks as if the port were closed. So such a port only closes once it has been refused at every look for busyFor. Until then, it goes on
// counting as open, nobody hears of anything, and the device's page says why.

const (
	// busyFor is how long that goes on, and busyForgotten how long after the last look nothing is known any more.
	busyFor       = 7 * 24 * time.Hour
	busyForgotten = 8 * 24 * time.Hour
)

// mayBeBusy reports whether a service is one of those. A port that has said what it is, such as an SSH server on 2222, isn't: the ones that are
// say nothing by themselves, and nobody asks them.
func mayBeBusy(p place, s *enrichv1.Service) bool {
	return p.transport == "tcp" && s.GetProtocol() == "" && dial.Machine(uint16(p.port)) //nolint:gosec // it has been checked
}

// isBusy is the same as an SQL condition about a line d of doubted_closings, whose service still counts as open.
var isBusy = func() string {
	var ports []string
	for _, p := range dial.AllReadOnly() {
		if dial.Machine(p) {
			ports = append(ports, fmt.Sprint(p))
		}
	}
	return `(d.held AND d.transport = 'tcp' AND d.port IN (` + strings.Join(ports, ", ") + `) AND EXISTS (SELECT 1 FROM active_services b WHERE b.org_id = d.org_id
		AND b.address_space_id = d.address_space_id AND b.ip = d.ip AND b.transport = d.transport AND b.port = d.port AND b.protocol = ''))`
}()

// busy decides about such a port that has just been refused. first says that it's the first look at the address.
func (a *applier) busy(ctx context.Context, ip netip.Addr, device identity.DeviceID, p place, at time.Time, first bool) (verdict, error) {
	var job string
	var since time.Time
	var told bool
	err := a.QueryRow(ctx, `
		INSERT INTO doubted_closings AS d (org_id, address_space_id, ip, transport, port, device_id, worker_id, job_id, first_at, at, held, told) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9, true, $10)
		ON CONFLICT (org_id, address_space_id, ip, transport, port) DO UPDATE SET device_id = EXCLUDED.device_id, worker_id = EXCLUDED.worker_id, job_id = EXCLUDED.job_id, at = greatest(d.at, EXCLUDED.at),
			first_at = CASE WHEN d.held AND `+strings.ReplaceAll(isDevice("d.device_id", "$6"), "$6", "EXCLUDED.device_id")+` THEN d.first_at ELSE EXCLUDED.first_at END, told = CASE WHEN d.held THEN d.told ELSE EXCLUDED.told END, held = true, back = false
		RETURNING job_id, first_at, told`,
		a.org, a.space, ip, p.transport, p.port, device, a.worker, a.job.GetJobId(), at, first).Scan(&job, &since, &told)
	if err != nil {
		return waits, fmt.Errorf("results: noting that a port may be busy: %w", err)
	}
	if at.Sub(since) < busyFor {
		return waits, nil
	}
	if _, err := a.settled(ctx, ip, p); err != nil {
		return waits, err
	}
	if told {
		return closesUntold, nil
	}
	return closes, nil
}

// notRefused has the week begin anew for such a port that didn't refuse this time, and isn't open either.
func (a *applier) notRefused(ctx context.Context, ip netip.Addr, p place) error {
	if _, err := a.Exec(ctx, `DELETE FROM doubted_closings WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = $4 AND port = $5 AND held`, a.org, a.space, ip, p.transport, p.port); err != nil {
		return fmt.Errorf("results: noting that a port wasn't refused: %w", err)
	}
	return nil
}

// BusyPort is a port that refused the last look, and most likely only because somebody else is connected to it.
type BusyPort struct {
	SpaceID, SpaceName string
	IP                 netip.Addr
	Port               int32
	// Since is when it was refused for the first time in a row, and Last when it was the last time.
	Since, Last time.Time
}

// BusyPorts returns those of a device.
func BusyPorts(ctx context.Context, q db.Querier, org identity.OrgID, device identity.DeviceID) ([]BusyPort, error) {
	rows, _ := q.Query(ctx, `SELECT d.address_space_id, s.name, d.ip, d.port, d.first_at, d.at FROM doubted_closings d JOIN address_spaces s USING (org_id, address_space_id)
		WHERE d.org_id = $1 AND `+isDevice("d.device_id", "$2")+` AND `+isBusy+` ORDER BY lower(s.name), d.address_space_id, d.ip, d.port`, org, device)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[BusyPort])
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("results: looking for busy ports of device %s: %w", device, err)
	}
	return list, nil
}
