package ingest

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
)

// namedDNS is a DNS server that a DHCP server or a router has named to the hosts of a network.
type namedDNS struct {
	heard
	ip netip.Addr
}

const (
	// namedAgain is how long a DNS server isn't written again. Each lease names it.
	namedAgain = time.Hour
	// maxNamed is how many are kept in an address space, the ones that were named last. Anybody can make them up.
	maxNamed = 100
	// namedKept is how long one that isn't named any more takes up room.
	namedKept = 90 * 24 * time.Hour
)

// addNamedDNS takes in the DNS servers that a message names.
func (e *evidence) addNamedDNS(h heard, ips [][]byte) {
	for _, b := range ips {
		if ip := ipOf(b); ip.IsValid() && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() {
			e.dns = append(e.dns, namedDNS{h, ip})
		}
	}
}

// writeNamedDNS keeps who was named, and when. That's only to tell the DNS server of a network from the addresses
// where a router answers in place of others: see internal/results/controls.go.
func (e *evidence) writeNamedDNS(ctx context.Context, tx pgx.Tx) error {
	type key struct {
		space string
		ip    netip.Addr
	}
	newest := map[key]time.Time{}
	for _, d := range e.dns {
		at, _ := hold(d.at, d.received)
		if k := (key{d.space, d.ip}); at.After(newest[k]) {
			newest[k] = at
		}
	}
	if len(newest) == 0 {
		return nil
	}
	var spaces []string
	var ips []netip.Addr
	var times []time.Time
	for k, at := range newest {
		spaces, ips, times = append(spaces, k.space), append(ips, k.ip), append(times, at)
	}
	if _, err := tx.Exec(ctx, `
		WITH named AS (SELECT * FROM unnest($2::text[], $3::inet[], $4::timestamptz[]) AS n (space, ip, at)),
		old AS (DELETE FROM named_dns_servers d USING (SELECT space, max(at) AS at FROM named GROUP BY space) n
			WHERE d.org_id = $1 AND d.address_space_id = n.space AND d.named_at < n.at - $6::interval)
		INSERT INTO named_dns_servers AS d (org_id, address_space_id, ip, named_at)
		SELECT $1, n.space, n.ip, n.at FROM named n ORDER BY n.space, n.ip
		ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET named_at = EXCLUDED.named_at WHERE d.named_at < EXCLUDED.named_at - $5::interval`,
		string(e.batch.Org), spaces, ips, times, namedAgain, namedKept); err != nil {
		return fmt.Errorf("ingest: writing the DNS servers that were named: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM named_dns_servers d USING (
			SELECT address_space_id, ip, row_number() OVER (PARTITION BY address_space_id ORDER BY named_at DESC, ip) AS n FROM named_dns_servers WHERE org_id = $1 AND address_space_id = ANY($2)) o
		WHERE d.org_id = $1 AND d.address_space_id = o.address_space_id AND d.ip = o.ip AND o.n > $3`, string(e.batch.Org), spaces, maxNamed); err != nil {
		return fmt.Errorf("ingest: forgetting DNS servers: %w", err)
	}
	return nil
}
