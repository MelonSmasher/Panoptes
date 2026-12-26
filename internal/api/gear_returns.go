package api

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
)

// A known stack can answer before all its members have started.
func wholeAgain(old, now hardware.Facts) bool {
	part, _ := old.HasPart(now)
	return !part && !old.LessThanHalf(now) && (len(old.Serials) < 2 || len(now.Serials) >= len(old.Serials))
}

// returning runs under the settings and switches locks, in the same transaction
// as assigning the eye. Only an automatic retirement can be undone here.
func (t *tender) returning(ctx context.Context, id, address, site string) error {
	var was, name, siteID, network string
	err := t.tx.QueryRow(ctx, `SELECT d.name,s.site_id,s.name FROM infrastructure_devices d JOIN sites s
        ON s.org_id=d.org_id AND s.site_id=coalesce(nullif($3,''),d.site_id)
        WHERE d.org_id=$1 AND d.infrastructure_device_id=$2 AND d.retired_after IS NOT NULL AND d.out_of_service_at IS NOT NULL AND d.same_as IS NULL AND `+mayuse.NobodyDeleted("d"), t.org, id, site).Scan(&was, &siteID, &network)
	if err != nil {
		return fmt.Errorf("looking up a retired switch: %w", err)
	}
	name = was
	for n := 2; ; n++ {
		var taken bool
		if err := t.tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM infrastructure_devices WHERE org_id=$1 AND name=$2 AND out_of_service_at IS NULL)`, t.org, name).Scan(&taken); err != nil {
			return fmt.Errorf("checking the old name: %w", err)
		}
		if !taken {
			break
		}
		suffix := fmt.Sprintf(" (%d)", n)
		name = cutTo(was, maxSettingName-len(suffix)) + suffix
	}
	if err := t.exec(ctx, "restoring the name", `UPDATE infrastructure_devices SET name=$3,site_id=$4,displaced_at=NULL,other_at=NULL,unheard_since=NULL WHERE org_id=$1 AND infrastructure_device_id=$2`, id, name, siteID); err != nil {
		return err
	}
	t.round.gone = slices.DeleteFunc(slices.Clone(t.round.gone), func(g goneGear) bool { return g.id == id })
	why := ""
	details := map[string]any{"address": address}
	if name != was {
		details["previous_name"] = was
		why = fmt.Sprintf("the name %s was taken, so it's now called %s", was, name)
	}
	if err := t.logged(ctx, logged{"switch.brought_back", id, name, details}); err != nil {
		return err
	}
	t.back = append(t.back, returnedGear{siteID, network, address, name, why})
	return nil
}

// tookTurn is called only after a signed first look. An address can pass
// from one switch to another without the two being a pair. Wait until it
// passes back, and forget both sides of the link if either changes address.
func (t *tender) tookTurn(ctx context.Context, id string, a answeredTry) error {
	var previous, name string
	var back bool
	err := t.tx.QueryRow(ctx, `SELECT d.infrastructure_device_id,d.name,coalesce(d.followed_id=$2,false)
        FROM infrastructure_devices d JOIN infrastructure_snmp s USING(org_id,infrastructure_device_id)
        JOIN LATERAL (SELECT * FROM infrastructure_hardware h WHERE h.org_id=d.org_id AND h.infrastructure_device_id=d.infrastructure_device_id ORDER BY first_at DESC LIMIT 1) h ON true
        WHERE d.org_id=$1 AND d.infrastructure_device_id<>$2 AND d.address_space_id=$3 AND d.address=$4 AND d.by_network AND d.same_as IS NULL
        AND (d.retired_after IS NOT NULL OR d.other_at IS NOT NULL AND d.displaced_at IS NOT NULL)
        AND h.engine_id=s.engine_id AND s.version='v3' AND h.part_since IS NULL AND h.unclear_since IS NULL AND d.split_into IS NULL
        AND greatest(h.identity_at,h.last_at)<$5
        ORDER BY greatest(h.identity_at,h.last_at) DESC LIMIT 1`, t.org, id, a.space, a.At, a.first).Scan(&previous, &name, &back)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("looking who had the address before: %w", err)
	}
	if err := t.exec(ctx, "remembering who takes turns at an address", `UPDATE infrastructure_devices SET
        followed_id=CASE WHEN infrastructure_device_id=$2 THEN $3 END,
        partner_id=CASE WHEN $4 AND infrastructure_device_id=$2 THEN $3 WHEN $4 AND infrastructure_device_id=$3 THEN $2 ELSE partner_id END
        WHERE org_id=$1 AND address_space_id=$5 AND address=$6 AND (infrastructure_device_id IN ($2,$3) OR followed_id IS NOT NULL)`, id, previous, back, a.space, a.At); err != nil {
		return err
	}
	if !back {
		return nil
	}
	return t.logged(ctx, logged{"switch.changed", id, a.name, map[string]any{"partner": name, "address": a.At.String()}})
}
