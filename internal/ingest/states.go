package ingest

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// statedEntry is an IPv4 entry of a router's cache, and whether the router says how sure it is of it.
type statedEntry struct {
	space string
	ip    netip.Addr
	mac   identity.MAC
	// stated says that the router said how sure it is, and that it's written down whom it reaches there.
	stated bool
}

// says takes in what a router says of one more entry.
func says(s absence.Said, state *envelopev1.RouterNeighborState) absence.Said {
	switch {
	case state == nil:
	case *state == envelopev1.RouterNeighborState_ROUTER_NEIGHBOR_STATE_REACHABLE:
		s.Told, s.Reached = true, true
	default:
		s.Told, s.Otherwise = true, true
	}
	return s
}

// statesRead is a reading of a router's cache that says so of some of its entries.
type statesRead struct {
	router, context string
	at              time.Time
	// newest says that no later one has come before it.
	newest  bool
	entries []statedEntry
}

// noteStates writes down since when a router has told how sure it is of its entries. What goes for each of them is up to noteStated.
// every is how often it's to be read. It returns whether "reachable" means anything.
func (s *switches) noteStates(ctx context.Context, router, instance string, entries []statedEntry, said absence.Said, at time.Time, every time.Duration) (bool, error) {
	var from, until, anybody *time.Time
	var pauses []int32
	var shown bool
	err := s.QueryRow(ctx, `SELECT told_from, told_until, pauses, reached_at, shown FROM router_states WHERE org_id = $1 AND infrastructure_device_id = $2 AND context = $3 FOR UPDATE`,
		s.org, router, instance).Scan(&from, &until, &pauses, &anybody, &shown)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, fmt.Errorf("ingest: reading since when a router tells: %w", err)
	}
	t := absence.Telling{From: timeOf(from), Until: timeOf(until), Reached: timeOf(anybody), Shown: shown}
	for _, p := range pauses {
		t.Pauses = append(t.Pauses, time.Duration(p)*time.Second)
	}
	said.Told = said.Told || len(entries) == 0
	newest := at.After(t.Until)
	t = t.Read(at, every, said)
	pauses = []int32{}
	for _, p := range t.Pauses {
		pauses = append(pauses, int32(p/time.Second)) //nolint:gosec // it's a few times how often a router is read
	}
	orNull := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	if _, err := s.Exec(ctx, `INSERT INTO router_states (org_id, infrastructure_device_id, context, told_from, told_until, pauses, reached_at, shown, reaches) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (org_id, infrastructure_device_id, context) DO UPDATE SET told_from = EXCLUDED.told_from, told_until = EXCLUDED.told_until, pauses = EXCLUDED.pauses,
			reached_at = EXCLUDED.reached_at, shown = EXCLUDED.shown, reaches = router_states.reaches OR EXCLUDED.reaches`, s.org, router, instance, orNull(t.From), t.Until, pauses, orNull(t.Reached), t.Shown, said.Reached); err != nil {
		return false, fmt.Errorf("ingest: writing down since when a router tells: %w", err)
	}
	if said.Told && len(entries) > 0 { // if it doesn't tell at all, it starts over as a whole
		s.evidence.states = append(s.evidence.states, statesRead{router, instance, at, newest, entries})
	}
	return t.Shown, nil
}

// noteStated writes down since when a router has told how sure it is of each entry. Without that, an entry says nothing against
// its host: some give it for a part of their entries only. It's only written when that changes, and after what routers list.
func (e *evidence) noteStated(ctx context.Context, tx pgx.Tx) error {
	for _, r := range e.states {
		stated := map[statedEntry]bool{} // an entry can be there twice, on two interfaces
		for _, x := range r.entries {
			k := statedEntry{space: x.space, ip: x.ip, mac: x.mac}
			stated[k] = stated[k] || x.stated
		}
		var spaces, macs [2][]string
		var ips [2][]netip.Addr
		for x, yes := range stated {
			n := 0
			if yes {
				n = 1
			}
			spaces[n], ips[n], macs[n] = append(spaces[n], x.space), append(ips[n], x.ip), append(macs[n], x.mac.String())
		}
		for n, set := range []string{
			`stated_from = NULL FROM unnest($4::text[], $5::inet[], $6::text[]) u (space, ip, mac) WHERE l.stated_from IS NOT NULL AND $7::timestamptz IS NOT NULL`,
			`stated_from = $7 FROM unnest($4::text[], $5::inet[], $6::text[]) u (space, ip, mac) WHERE l.stated_from IS NULL`,
		} {
			if len(ips[n]) == 0 || n == 1 && !r.newest {
				continue
			}
			if _, err := tx.Exec(ctx, `UPDATE router_listings l SET `+set+` AND l.org_id = $1 AND l.infrastructure_device_id = $2 AND l.context = $3 AND l.end_at IS NULL
				AND l.address_space_id = u.space AND l.ip = u.ip AND l.mac = u.mac::macaddr`, string(e.batch.Org), r.router, r.context, spaces[n], ips[n], macs[n], r.at); err != nil {
				return fmt.Errorf("ingest: writing down since when a router tells of an entry: %w", err)
			}
		}
	}
	return nil
}
