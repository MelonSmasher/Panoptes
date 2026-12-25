package ingest

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
)

const (
	// reachedApart is how far apart two readings can be at which a router had just reached a host, for it to have been there
	// all the time. Somebody who only comes by between two sweeps isn't hidden from anybody.
	reachedApart = 70 * time.Minute
	// reachedEach is how often it's written that a router goes on reaching a host.
	reachedEach = 4 * time.Minute
	// sweepsLate is how late a sweep can arrive and still be compared.
	sweepsLate = 3 * time.Hour
)

// reached is a host that a router had just reached when it was read.
type reached struct {
	router, context, space string
	ip                     netip.Addr
	mac                    identity.MAC
	at                     time.Time
}

// stated is a reading of a router that says of its entries whether it had just reached them.
type stated struct {
	router, context string
	at              time.Time
}

// reach notes a host that a router has just reached.
func (e *evidence) reach(r reached) {
	r.ip = r.ip.Unmap()
	if r.ip.Is4() && !r.mac.IsZero() && !e.proxies[place{r.space, r.mac}] && len(e.net.covering(r.space, r.ip)) > 0 {
		e.reached = append(e.reached, r)
	}
}

// noteReached writes down whom routers reach, and who of them doesn't answer an eye that asks. It comes after noteAnswers.
func (e *evidence) noteReached(ctx context.Context, tx pgx.Tx) error {
	org := string(e.batch.Org)
	for _, t := range e.told {
		if _, err := tx.Exec(ctx, `
			INSERT INTO router_days AS d (org_id, infrastructure_device_id, context, day, hours, told)
			SELECT $1, $2, $3, ($4::timestamptz AT TIME ZONE 'UTC')::date, h.hour, h.hour FROM (SELECT 1 << extract(hour FROM $4::timestamptz AT TIME ZONE 'UTC')::integer AS hour) h
			ON CONFLICT (org_id, infrastructure_device_id, context, day) DO UPDATE SET hours = d.hours | EXCLUDED.hours, told = d.told | EXCLUDED.told
				WHERE d.told | EXCLUDED.told <> d.told`, org, t.router, t.context, t.at); err != nil {
			return fmt.Errorf("ingest: writing down what a router can say: %w", err)
		}
	}
	if len(e.reached) > 0 {
		// In the order in which they were read, so that each one goes on from the one before.
		slices.SortStableFunc(e.reached, func(a, b reached) int {
			return cmp.Or(a.at.Compare(b.at), strings.Compare(a.router, b.router), strings.Compare(a.context, b.context), strings.Compare(a.space, b.space), a.ip.Compare(b.ip))
		})
		for start := 0; start < len(e.reached); {
			end := start
			for end < len(e.reached) && e.reached[end].at.Equal(e.reached[start].at) && e.reached[end].router == e.reached[start].router && e.reached[end].context == e.reached[start].context {
				end++
			}
			if err := writeReached(ctx, tx, org, e.reached[start:end]); err != nil {
				return err
			}
			start = end
		}
	}
	// A sweep can arrive after both bracketing router readings, with no further reading after it.
	if len(e.batch.Sweeps) > 0 {
		ids := make([]string, len(e.batch.Sweeps))
		for i, s := range e.batch.Sweeps {
			ids[i] = s.ID
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO hidden_hosts AS h (org_id, address_space_id, ip, eye_id, mac, hidden_on)
			SELECT DISTINCT ON (r.address_space_id, r.ip, g.eye_id) $1, r.address_space_id, r.ip, g.eye_id, r.mac, (s.started_at AT TIME ZONE 'UTC')::date
			FROM arp_sweeps s
			JOIN ranges g ON g.org_id = $1 AND g.range_id = s.range_id
			JOIN router_reached r ON r.org_id = $1 AND r.address_space_id = s.address_space_id AND s.cidr >>= r.ip
				AND s.started_at > r.first_at AND s.finished_at < r.last_at AND NOT r.ip <<= ANY (s.skipped)
			WHERE s.org_id = $1 AND s.snapshot_id = ANY ($2)
				AND NOT EXISTS (SELECT 1 FROM eye_answers a WHERE a.org_id = $1 AND a.address_space_id = r.address_space_id AND a.net = set_masklen(r.ip, 24)::cidr AND a.eye_id = g.eye_id
					AND a.how IN ('arp_sweep', 'arp_refresh') AND a.day = (s.started_at AT TIME ZONE 'UTC')::date AND get_bit(a.hosts, split_part(host(r.ip), '.', 4)::integer) = 1)
			ORDER BY r.address_space_id, r.ip, g.eye_id, s.started_at DESC
			ON CONFLICT (org_id, address_space_id, ip, eye_id) DO UPDATE SET mac = EXCLUDED.mac, hidden_on = EXCLUDED.hidden_on WHERE EXCLUDED.hidden_on > h.hidden_on`,
			org, ids); err != nil {
			return fmt.Errorf("ingest: writing down who didn't answer a late sweep: %w", err)
		}
	}
	return nil
}

// writeReached is noteReached for one reading of one router.
func writeReached(ctx context.Context, tx pgx.Tx, org string, list []reached) error {
	router, instance, at := list[0].router, list[0].context, list[0].at
	var spaces, macs []string
	var ips []netip.Addr
	for i, r := range list {
		if i > 0 && r.ip == list[i-1].ip && r.space == list[i-1].space {
			continue // it lists the address twice
		}
		spaces, ips, macs = append(spaces, r.space), append(ips, r.ip), append(macs, r.mac.String())
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO router_reached AS r (org_id, infrastructure_device_id, context, address_space_id, ip, mac, first_at, last_at)
		SELECT $1, $2, $3, u.space, u.ip, u.mac::macaddr, $4, $4 FROM unnest($5::text[], $6::inet[], $7::text[]) u (space, ip, mac)
		ON CONFLICT (org_id, infrastructure_device_id, context, address_space_id, ip) DO UPDATE SET mac = EXCLUDED.mac, last_at = EXCLUDED.last_at,
			first_at = CASE WHEN r.mac = EXCLUDED.mac AND EXCLUDED.last_at - r.last_at <= $8 THEN r.first_at ELSE EXCLUDED.first_at END
			WHERE EXCLUDED.last_at - r.last_at >= $9 OR r.mac <> EXCLUDED.mac AND EXCLUDED.last_at > r.last_at`,
		org, router, instance, at, spaces, ips, macs, reachedApart, reachedEach); err != nil {
		return fmt.Errorf("ingest: writing down whom a router reaches: %w", err)
	}
	// A sweep has to have begun and ended while the router went on reaching the host. What says that it answered is by the
	// day, so somebody who answered any sweep of that day isn't hidden.
	if _, err := tx.Exec(ctx, `
		INSERT INTO hidden_hosts AS h (org_id, address_space_id, ip, eye_id, mac, hidden_on)
		SELECT DISTINCT ON (r.address_space_id, r.ip, g.eye_id) $1, r.address_space_id, r.ip, g.eye_id, r.mac, (s.started_at AT TIME ZONE 'UTC')::date
		FROM unnest($4::text[], $5::inet[]) u (space, ip)
		JOIN router_reached r ON r.org_id = $1 AND r.infrastructure_device_id = $2 AND r.context = $3 AND r.address_space_id = u.space AND r.ip = u.ip
		JOIN arp_sweeps s ON s.org_id = $1 AND s.address_space_id = r.address_space_id AND s.cidr >>= r.ip AND s.started_at > r.first_at AND s.finished_at < r.last_at
			AND s.finished_at > $6::timestamptz - $7::interval AND NOT r.ip <<= ANY (s.skipped)
		JOIN ranges g ON g.org_id = $1 AND g.range_id = s.range_id
		WHERE NOT EXISTS (SELECT 1 FROM eye_answers a WHERE a.org_id = $1 AND a.address_space_id = r.address_space_id AND a.net = set_masklen(r.ip, 24)::cidr AND a.eye_id = g.eye_id
			AND a.how IN ('arp_sweep', 'arp_refresh') AND a.day = (s.started_at AT TIME ZONE 'UTC')::date AND get_bit(a.hosts, split_part(host(r.ip), '.', 4)::integer) = 1)
		ORDER BY r.address_space_id, r.ip, g.eye_id, s.started_at DESC
		ON CONFLICT (org_id, address_space_id, ip, eye_id) DO UPDATE SET mac = EXCLUDED.mac, hidden_on = EXCLUDED.hidden_on WHERE EXCLUDED.hidden_on > h.hidden_on`,
		org, router, instance, spaces, ips, at, sweepsLate); err != nil {
		return fmt.Errorf("ingest: writing down who doesn't answer an eye: %w", err)
	}
	return nil
}
