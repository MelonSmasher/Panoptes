//go:build integration

package leases

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/ingest/nps"
)

// takeOnce takes in a post as Import does, but doesn't try again. So two that get in each other's way are an error.
func takeOnce(ctx context.Context, tx pgx.Tx, server string, p Post, now time.Time) error {
	p.Form = 1
	list, unread, refused, err := read(p)
	if err != nil {
		return err
	}
	scopes, nets, gives, err := readScopes(p.Scopes)
	if err != nil {
		return err
	}
	return take(ctx, tx, nps.Hash(map[string]string{"one": key, "two": key + "2"}[server]), p, whole{list, unread, refused, len(p.Leases), scopes, nets, gives, setAside(p), describes(scopes)}, now.UTC().Truncate(time.Microsecond))
}

// The installed tasks of two failover partners run in the same second, and both have the same leases and networks.
func TestIntegrationPartnersInTheSameSecond(t *testing.T) {
	t.Parallel()
	w := pair(t)
	const devices, networks, rounds = 40, 12, 16
	mac := func(i int) string { return fmt.Sprintf("00:00:5e:00:55:%02x", i) }
	for i := range devices {
		w.device(fmt.Sprint("d", i), mac(i), "", "lan")
	}
	network := func(i int) string { return fmt.Sprintf("10.9.%d.0/24", i) }
	was := map[int]bool{}
	for round := range rounds {
		now := at(15 * round)
		// Every round, a few devices have another address and another name, and other networks are full.
		var leases []Lease
		var want []string
		for i := range devices {
			l := says(fmt.Sprintf("10.9.%d.%d", i%networks, 10+(i+round*(i%3))%200), mac(i), fmt.Sprintf("pc%d-%d", i, round*(i%2)))
			leases, want = append(leases, l), append(want, fmt.Sprintf("%s %s %s", l.IP, l.MAC, l.Name))
		}
		slices.Sort(want)
		var scopes []Scope
		full, freed := 0, 0
		for i := range networks {
			inUse := 50
			if (i+round)%3 == 0 {
				inUse = 99
			}
			switch {
			case inUse == 99 && !was[i]:
				full++
			case inUse == 50 && was[i]:
				freed++
			}
			was[i] = inUse == 99
			scopes = append(scopes, gives(network(i), inUse, 100-inUse, true))
		}
		start, errs := make(chan struct{}), make(chan error, 2)
		var both sync.WaitGroup
		for _, server := range []string{"one", "two"} {
			both.Go(func() {
				// The partners don't list anything in the same order, and send it in two parts.
				mine, nets := slices.Clone(leases), slices.Clone(scopes)
				if server == "two" {
					slices.Reverse(mine)
					slices.Reverse(nets)
				}
				<-start
				for part := 1; part <= 2; part++ {
					p := Post{Snapshot: fmt.Sprint(server, round), Part: part, Parts: 2, SentAt: now, Leases: mine[:devices/2]}
					if part == 1 {
						p.Scopes = nets
					} else {
						p.Leases = mine[devices/2:]
					}
					if err := pgx.BeginFunc(t.Context(), w.app, func(tx pgx.Tx) error { return takeOnce(t.Context(), tx, server, p, now) }); err != nil {
						errs <- fmt.Errorf("round %d, part %d of %s: %w", round, part, server, err)
						return
					}
				}
			})
		}
		close(start)
		both.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
		for _, server := range []string{"one", "two"} {
			w.want(fmt.Sprintf("the leases of %s, round %d", server, round), `SELECT host(ip) || ' ' || mac || ' ' || name FROM dhcp_leases WHERE server_id = '`+server+`' ORDER BY (host(ip) || ' ' || mac || ' ' || name) COLLATE "C"`, want...)
		}
		w.want("the lists are whole", `SELECT count(*) || ' ' || (SELECT count(*) FROM lease_parts) FROM lease_servers WHERE leases = 40 AND known = 40`, "2 0")
		w.want("each network once", `SELECT count(*) || ' ' || sum(in_use + free) || ' ' || min(cardinality(servers)) FROM dhcp_networks`, "12 1200 2")
		w.want(fmt.Sprintf("what people are told, round %d", round), `SELECT count(*) FILTER (WHERE type = 'dhcp.network_full') || ' ' || count(*) FILTER (WHERE type = 'dhcp.network_freed') FROM events`, fmt.Sprint(full, " ", freed))
		w.exec(`DELETE FROM events`)
	}
	w.want("the days", `SELECT DISTINCT in_use::text FROM dhcp_scope_days`, "99")
}

// Somebody removes the only network that two partners have, while it's nearly full. In the same second, neither of them sees that the
// other one doesn't have it any more either.
func TestIntegrationPartnersDropANetworkAtOnce(t *testing.T) {
	t.Parallel()
	w := pair(t)
	const net = "192.0.2.0/24"
	own := gives("198.51.100.0/24", 10, 90, false) // only the first one has this
	w.scopes("one", 0, gives(net, 95, 5, true), own)
	w.scopes("two", 0, gives(net, 95, 5, true))
	w.want("nearly full", asFull, net)
	first, err := w.app.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := first.Rollback(context.WithoutCancel(t.Context())); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			t.Error(err)
		}
	}()
	p := Post{Snapshot: "one15", Part: 1, Parts: 1, SentAt: at(15), Leases: []Lease{says("192.0.2.5", macA, "pc")}, Scopes: []Scope{own}}
	if err := takeOnce(t.Context(), first, "one", p, at(15)); err != nil {
		t.Fatal(err)
	}
	w.scopes("two", 15)
	if err := first.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.want("it's gone", `SELECT network::text FROM dhcp_networks`, "198.51.100.0/24")
	w.scopes("one", 30, own)
	w.want("nobody waits for it after the next list", asFull)
	w.exec(`DELETE FROM events`)
	w.exec(`DELETE FROM outbox`)
	w.scopes("one", 45, gives(net, 96, 4, true), own)
	w.told("dhcp.network_full " + net + " 96 4   baseline=false")
}
