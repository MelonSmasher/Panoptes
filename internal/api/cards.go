package api

import (
	"context"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
)

// maxCards is more than a computer has.
const maxCards = 32

// namedCards returns the MAC addresses in a heartbeat that can be a network card's.
func namedCards(h *eyev1.Heartbeat) (all []string) {
	for _, b := range h.GetOwnMacs() {
		mac := net.HardwareAddr(b)
		if len(mac) == 6 && mac[0]&1 == 0 && !slices.Equal(mac, make([]byte, 6)) && len(all) < maxCards && !slices.Contains(all, mac.String()) {
			all = append(all, mac.String())
		}
	}
	return all
}

// storeCards writes down which MAC addresses an eye says are its own computer's. An eye that says nothing couldn't
// read them, or is too old to, so what it said before stays.
func storeCards(ctx context.Context, tx pgx.Tx, beat *bus.Heartbeat, received time.Time) error {
	cards := namedCards(beat.Heartbeat)
	if len(cards) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `DELETE FROM eye_cards WHERE org_id = $1 AND eye_id = $2 AND mac <> ALL ($3::text[]::macaddr[])`, beat.OrgID, beat.EyeID, cards); err != nil {
		return fmt.Errorf("forgetting an eye's network cards: %w", err)
	}
	// Nearly every time, there's nothing to write.
	if _, err := tx.Exec(ctx, `INSERT INTO eye_cards (org_id, eye_id, mac, since) SELECT $1, $2, m, $4 FROM unnest($3::text[]::macaddr[]) m
		WHERE NOT EXISTS (SELECT 1 FROM eye_cards c WHERE c.org_id = $1 AND c.eye_id = $2 AND c.mac = m) ON CONFLICT DO NOTHING`, beat.OrgID, beat.EyeID, cards, received); err != nil {
		return fmt.Errorf("storing an eye's network cards: %w", err)
	}
	return nil
}
