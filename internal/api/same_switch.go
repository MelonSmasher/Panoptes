package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Somebody adds a switch again that was taken out of service, and says later that it's the same one. Then its two
// records become one. The one in service goes on as it is: its name, its address, its eye and its login stay, so
// nothing is sent anywhere because of it. The other one becomes a part of it, and keeps what was read under it.

// polledRecord is a row of infrastructure_devices.
type polledRecord struct {
	ID, Name, Device, SameAs string
	Added                    time.Time
	Out                      bool
	// Eye is the one that reads it, or "".
	Eye string
}

// polledPair is what a merge keeps of two records of one switch, for undoing it. There's nothing secret in it.
type polledPair struct {
	// Kept is the record that goes on, and Part the one that's a part of it now.
	Kept, Part string
	// KeptDevice and PartDevice are what they were in the inventory.
	KeptDevice, PartDevice string
	// Parts are the records that were a part of Part. Each leads to the one that goes on, so nobody has to follow them.
	Parts []string `json:",omitempty"`
	// Ports are those whose setting came along from the part.
	Ports []string `json:",omitempty"`
	// stops says that the part was in service until now, and eye which one has read it.
	stops bool
	eye   string
	at    time.Time
}

// lockSwitches makes this take turns with ingest, which has to be before anything else is locked.
func lockSwitches(ctx context.Context, tx pgx.Tx, orgID string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('switches ' || $1, 0))`, orgID); err != nil {
		return fmt.Errorf("waiting for the switches: %w", err)
	}
	return nil
}

// lockIfPolled is lockSwitches for two devices that are both switches.
func lockIfPolled(ctx context.Context, tx pgx.Tx, orgID, a, b string) error {
	var both bool
	if err := tx.QueryRow(ctx, `SELECT count(*) = 2 FROM devices WHERE org_id = $1 AND device_id IN ($2, $3) AND kind = 'infrastructure'`, orgID, a, b).Scan(&both); err != nil {
		return fmt.Errorf("looking whether two devices are switches: %w", err)
	}
	if !both {
		return nil
	}
	// One of them may not be read any more after this, and its eye has to know.
	if err := server.LockSettings(ctx, tx, orgID); err != nil {
		return err
	}
	return lockSwitches(ctx, tx, orgID)
}

// polledAs returns the record that a device is polled under, or was, or nil.
func polledAs(ctx context.Context, tx pgx.Tx, orgID, device string) (*polledRecord, error) {
	p := &polledRecord{}
	err := tx.QueryRow(ctx, `SELECT infrastructure_device_id, name, device_id, coalesce(same_as, ''), created_at, out_of_service_at IS NOT NULL, coalesce(poller_eye_id, '')
		FROM infrastructure_devices WHERE org_id = $1 AND device_id = $2`, orgID, device).Scan(&p.ID, &p.Name, &p.Device, &p.SameAs, &p.Added, &p.Out, &p.Eye)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil //nolint:nilnil // see above
	}
	if err != nil {
		return nil, fmt.Errorf("reading how a device is polled: %w", err)
	}
	return p, nil
}

// oneSwitch says which of two polled devices stays in the inventory if they're one, and which of their records goes on.
// If both are in service, the one that was added first goes on, and the other one isn't read any more: a person says that
// it's the same switch at another address. If something still answers there, people are asked about it. See tender.place.
func oneSwitch(a, b *polledRecord) (stays string, pair *polledPair, err error) {
	switch {
	case a == nil || b == nil:
		return "", nil, refuse(connect.CodeFailedPrecondition, "both are switches or routers that Panoptes reads, or did until a moment ago, and one of them isn't in the settings any more; try again in a few minutes")
	}
	older, kept, part := a, a, b
	if b.Added.Before(a.Added) {
		older = b
	}
	if a.Out && !b.Out || a.Out == b.Out && older == b {
		kept, part = b, a
	}
	pair = &polledPair{Kept: kept.ID, Part: part.ID, KeptDevice: kept.Device, PartDevice: part.Device}
	if !part.Out {
		pair.stops, pair.eye = true, part.Eye
	}
	return older.Device, pair, nil
}

// join makes one record a part of the other. device is what they are in the inventory from now on.
func (p *polledPair) join(ctx context.Context, tx pgx.Tx, orgID, device string) error {
	rows, _ := tx.Query(ctx, `UPDATE infrastructure_devices SET same_as = $3 WHERE org_id = $1 AND same_as = $2 RETURNING infrastructure_device_id`, orgID, p.Part, p.Kept)
	var err error
	if p.Parts, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return fmt.Errorf("taking along the parts of a record: %w", err)
	}
	if p.stops {
		if err := callOff(ctx, tx, orgID, p.Part); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE infrastructure_devices SET out_of_service_at = $3, displaced_at = NULL WHERE org_id = $1 AND infrastructure_device_id = $2`, orgID, p.Part, p.at); err != nil {
			return fmt.Errorf("taking the other record of a switch out of service: %w", err)
		}
	}
	// One device has one record.
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE infrastructure_devices SET device_id = NULL, same_as = $3 WHERE org_id = $1 AND infrastructure_device_id = $2`, []any{orgID, p.Part, p.Kept}},
		{`UPDATE infrastructure_devices SET device_id = $3 WHERE org_id = $1 AND infrastructure_device_id = $2`, []any{orgID, p.Kept, device}},
	} {
		if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
			return fmt.Errorf("making one record of two: %w", err)
		}
	}
	// What people have said about its ports counts again, unless they've said something else since.
	rows, _ = tx.Query(ctx, `INSERT INTO port_overrides (org_id, infrastructure_device_id, port, treat_as)
		SELECT org_id, $3, port, treat_as FROM port_overrides WHERE org_id = $1 AND infrastructure_device_id = $2 ON CONFLICT DO NOTHING RETURNING port`, orgID, p.Part, p.Kept)
	if p.Ports, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return fmt.Errorf("taking along what ports are: %w", err)
	}
	return nil
}

// separate takes that back. If somebody has deleted the record meanwhile, its part has gone with it.
func (p *polledPair) separate(ctx context.Context, tx pgx.Tx, orgID string) error {
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM port_overrides k USING port_overrides p WHERE k.org_id = $1 AND k.infrastructure_device_id = $2 AND k.port = ANY ($4)
			AND p.org_id = $1 AND p.infrastructure_device_id = $3 AND p.port = k.port AND p.treat_as = k.treat_as`, []any{orgID, p.Kept, p.Part, p.Ports}},
		{`UPDATE infrastructure_devices SET device_id = NULL WHERE org_id = $1 AND infrastructure_device_id = $2`, []any{orgID, p.Kept}},
		{`UPDATE infrastructure_devices SET device_id = $3, same_as = NULL WHERE org_id = $1 AND infrastructure_device_id = $2`, []any{orgID, p.Part, p.PartDevice}},
		{`UPDATE infrastructure_devices SET device_id = $3 WHERE org_id = $1 AND infrastructure_device_id = $2`, []any{orgID, p.Kept, p.KeptDevice}},
		{`UPDATE infrastructure_devices SET same_as = $2 WHERE org_id = $1 AND infrastructure_device_id = ANY ($3) AND EXISTS (SELECT 1 FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = $2)`, []any{orgID, p.Part, p.Parts}},
	} {
		if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
			return fmt.Errorf("making two records of one: %w", err)
		}
	}
	return nil
}

// polledIn returns what the record of a merge says about two records of one switch, or nil.
func polledIn(r *inventory.Record) (*polledPair, error) {
	if r == nil || len(r.Polled) == 0 {
		return nil, nil //nolint:nilnil // see above
	}
	p := &polledPair{}
	if err := json.Unmarshal(r.Polled, p); err != nil {
		return nil, fmt.Errorf("reading which records were one switch: %w", err)
	}
	return p, nil
}
