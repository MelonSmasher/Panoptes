package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

// neighborStep is how far behind an eye's neighbor is at most. They announce themselves twice
// a minute, and that isn't worth a write each time.
const neighborStep = 5 * time.Minute

const (
	// neighborsEach is how many neighbors one sender can be on an interface, for each protocol. It's one,
	// unless it was plugged in elsewhere or got another name. But a device can say something else with
	// every frame, and the map and the suggestions read all of them.
	neighborsEach = 4
	// neighborsOn is how many an interface can have in all, since senders can be made up too. Behind a
	// simple switch, there can be several.
	neighborsOn = 256
)

// eyeNeighbor is a machine that announced itself over LLDP or CDP where an eye listens. Most of
// the time, that's the switch that the eye's host is plugged into.
type eyeNeighbor struct {
	origin
	iface string
	topology.Neighbor
	at     time.Time
	sender identity.MAC
}

func (e *evidence) addNeighbor(m *message) {
	p := m.passive
	var n topology.Neighbor
	switch ev := p.GetEvent().(type) {
	case *envelopev1.PassiveEvent_Lldp:
		if ev.Lldp.GetTtlSeconds() == 0 {
			return // it's saying goodbye, and nothing else
		}
		n = topology.FromLLDP("", ev.Lldp.GetSystem())
	case *envelopev1.PassiveEvent_Cdp:
		n = topology.FromCDP("", ev.Cdp.GetSystem())
	default:
		return
	}
	at, _ := hold(p.GetObservedAt().AsTime(), m.received)
	e.neighbors = append(e.neighbors, eyeNeighbor{m.origin, clean(p.GetInterface().GetName()), n, at, macOf(p.GetSource().GetMac())})
}

// writeNeighbors keeps who announced themselves to the eyes. The newest frame says best what
// they are.
func (e *evidence) writeNeighbors(ctx context.Context, tx pgx.Tx) error {
	type row struct {
		neighborRow
		Eye       string    `json:"eye_id"`
		Interface string    `json:"interface"`
		Sender    *string   `json:"sender"`
		First     time.Time `json:"first_seen"`
		Last      time.Time `json:"last_seen"`
	}
	type key struct{ eye, iface, protocol, neighbor, port string }
	rows := map[key]row{}
	slices.SortStableFunc(e.neighbors, func(a, b eyeNeighbor) int { return a.at.Compare(b.at) })
	for _, n := range e.neighbors {
		k := key{n.eye, n.iface, string(n.Protocol), n.ID, n.RemotePort}
		first := n.at
		if o, ok := rows[k]; ok {
			first = o.First
		}
		var sender *string
		if !n.sender.IsZero() {
			text := n.sender.String()
			sender = &text
		}
		rows[k] = row{rowOfNeighbor(n.Neighbor), n.eye, n.iface, sender, first, n.at}
	}
	if len(rows) == 0 {
		return nil
	}
	list := make([]row, 0, len(rows))
	for _, r := range rows {
		list = append(list, r)
	}
	slices.SortFunc(list, func(a, b row) int { // so that everyone locks them in the same order
		return slices.Compare([]string{a.Eye, a.Interface, a.Protocol, a.Neighbor, a.RemotePort}, []string{b.Eye, b.Interface, b.Protocol, b.Neighbor, b.RemotePort})
	})
	doc, err := json.Marshal(list)
	if err != nil {
		return fmt.Errorf("ingest: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO eye_neighbors AS o (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, description, capabilities, addresses, first_seen, last_seen, sender)
		SELECT $1::text, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, description, capabilities, addresses, first_seen, last_seen, sender
		FROM jsonb_populate_recordset(NULL::eye_neighbors, $2)
		ON CONFLICT (org_id, eye_id, interface, protocol, neighbor, remote_port) DO UPDATE SET first_seen = least(o.first_seen, EXCLUDED.first_seen), last_seen = greatest(o.last_seen, EXCLUDED.last_seen),
			sender = CASE WHEN EXCLUDED.last_seen >= o.last_seen THEN EXCLUDED.sender ELSE o.sender END,
			mac = CASE WHEN EXCLUDED.last_seen >= o.last_seen THEN EXCLUDED.mac ELSE o.mac END,
			system_name = CASE WHEN EXCLUDED.last_seen >= o.last_seen THEN EXCLUDED.system_name ELSE o.system_name END,
			description = CASE WHEN EXCLUDED.last_seen >= o.last_seen THEN EXCLUDED.description ELSE o.description END,
			capabilities = CASE WHEN EXCLUDED.last_seen >= o.last_seen THEN EXCLUDED.capabilities ELSE o.capabilities END,
			addresses = CASE WHEN EXCLUDED.last_seen >= o.last_seen THEN EXCLUDED.addresses ELSE o.addresses END
		WHERE EXCLUDED.first_seen < o.first_seen OR EXCLUDED.last_seen >= o.last_seen + $3::interval OR EXCLUDED.last_seen > o.last_seen
			AND (EXCLUDED.mac, EXCLUDED.system_name, EXCLUDED.description, EXCLUDED.capabilities, EXCLUDED.addresses) IS DISTINCT FROM (o.mac, o.system_name, o.description, o.capabilities, o.addresses)`,
		string(e.batch.Org), doc, neighborStep); err != nil {
		return fmt.Errorf("ingest: storing an eye's neighbors: %w", err)
	}
	var eyes, ifaces []string
	for _, r := range list {
		if n := len(eyes); n == 0 || eyes[n-1] != r.Eye || ifaces[n-1] != r.Interface {
			eyes, ifaces = append(eyes, r.Eye), append(ifaces, r.Interface)
		}
	}
	// Those that were heard last stay, whichever frame came first.
	done, err := tx.Exec(ctx, `DELETE FROM eye_neighbors n USING (
			SELECT eye_id, interface, protocol, neighbor, remote_port, sender IS NOT NULL
					AND row_number() OVER (PARTITION BY eye_id, interface, sender, protocol ORDER BY last_seen DESC, neighbor COLLATE "C", remote_port COLLATE "C") > $4
				OR row_number() OVER (PARTITION BY eye_id, interface ORDER BY last_seen DESC, protocol, neighbor COLLATE "C", remote_port COLLATE "C") > $5 AS over
			FROM eye_neighbors WHERE org_id = $1 AND (eye_id, interface) IN (SELECT * FROM unnest($2::text[], $3::text[]))) x
		WHERE x.over AND (n.org_id, n.eye_id, n.interface, n.protocol, n.neighbor, n.remote_port) = ($1, x.eye_id, x.interface, x.protocol, x.neighbor, x.remote_port)`,
		string(e.batch.Org), eyes, ifaces, neighborsEach, neighborsOn)
	if err != nil {
		return fmt.Errorf("ingest: forgetting an eye's neighbors: %w", err)
	}
	if done.RowsAffected() > 0 {
		e.ignore("too_many_neighbors")
	}
	return nil
}
