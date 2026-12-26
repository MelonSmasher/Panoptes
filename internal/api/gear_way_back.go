package api

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/enroll/silence"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
)

// What Panoptes takes out of service has to come back by itself when it answers again. There are two ways: its management network
// finds it, or its last eye checks the old address once a day. What has neither doesn't go out. Both the decision to retire and the
// daily check ask here, so nobody has to think of every kind of gear twice.

// lookedForByNetworks returns which of these devices, or of everything that Panoptes took out of service itself if ids is nil, a management network
// asks by itself when they turn up there. It's about now, and not about how the device was found: somebody can have chosen it one by one, or the
// network has stopped reading by itself since. Neither does a network find one again whose login is being changed: it only knows the new one, and
// that has never worked there.
//
// The networks are gone through once, and not for each device: with thousands that vouch for a login, that takes as long as everything else.
func (s infrastructureService) lookedForByNetworks(ctx context.Context, q db.Querier, org string, ids []string) ([]string, error) {
	if !s.cfg.ReadsGear {
		return nil, nil
	}
	const letIn = `EXISTS (SELECT 1 FROM management_network_eyes e JOIN eye_keys k USING (org_id, eye_id) WHERE e.org_id = m.org_id AND e.management_network_id = m.management_network_id AND k.revoked_at IS NULL AND k.approved`
	rows, _ := q.Query(ctx, `WITH gone AS MATERIALIZED (
			SELECT d.infrastructure_device_id AS id, d.address_space_id, d.address, s.version, s.login_id, cardinality(s.approved_macs) > 0 AS by_mac
			FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
			WHERE d.org_id = $1 AND ($2::text[] IS NULL AND d.retired_after IS NOT NULL OR d.infrastructure_device_id = ANY ($2)) AND d.by_network AND NOT `+mayuse.OldInUse("s")+` AND `+mayuse.NobodyDeleted("d")+`),
		ways AS MATERIALIZED (
			SELECT m.address_space_id, m.cidr, l.login_id, x.version, m.by_itself, r.many, r.one
			FROM management_networks m JOIN management_network_logins l USING (org_id, management_network_id) JOIN snmp_logins x USING (org_id, login_id)
				-- A network that was made because of gear that somebody has set up only tries the login as long as that's read with it. Two say enough:
				-- see below. The login is compared in a way that no index is for, or Postgres would go through all that take it, for each device.
				CROSS JOIN LATERAL (SELECT count(*) AS many, min(two.id) AS one FROM (SELECT d.infrastructure_device_id AS id `+mayuse.ReaderOfGear("$1")+`
					AND m.by_itself AND coalesce(s.login_id, '') = l.login_id AND `+letIn+` AND e.eye_id = d.poller_eye_id) LIMIT 2) two) r
			WHERE m.org_id = $1 AND EXISTS (SELECT 1 FROM gone g WHERE g.address_space_id = m.address_space_id AND g.address <<= m.cidr) AND `+letIn+`)
				AND CASE WHEN x.version = 'v3' THEN m.asks AND m.reads_since IS NOT NULL AND x.priv_protocol NOT IN ('', 'none')
					-- Only the first community string is sent by itself. That it's gear again is known by its MAC address: see find.goneSince.
					ELSE m.v2c_sent_by_itself_since IS NOT NULL AND x.version = 'v2c' AND `+mayuse.MACsSeen("m.org_id", "m.address_space_id", "m.cidr")+`
						AND NOT EXISTS (SELECT 1 FROM management_network_logins o JOIN snmp_logins ox USING (org_id, login_id) WHERE o.org_id = m.org_id AND o.management_network_id = m.management_network_id AND ox.version = 'v2c' AND o.place < l.place) END)
		SELECT g.id FROM gone g WHERE EXISTS (SELECT 1 FROM ways w WHERE w.address_space_id = g.address_space_id AND w.cidr >>= g.address
				-- The one that goes out can have been the last that vouched for the login, so it doesn't count.
				AND (NOT w.by_itself OR w.many > 1 OR w.one <> g.id)
				-- Over SNMPv3, any login of the network will do: it's known by its hardware once it has answered to one.
				AND CASE WHEN g.version = 'v3' THEN w.version = 'v3' ELSE w.version = 'v2c' AND w.login_id = g.login_id AND g.by_mac END)
		ORDER BY g.id COLLATE "C"`, org, ids)
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("looking which networks find their gear again: %w", err)
	}
	return found, nil
}

// lostWayBack returns which of these devices Panoptes couldn't bring back by itself, in service or out of it, and which of them nobody would take for
// another one by their hardware.
func (s infrastructureService) lostWayBack(ctx context.Context, q db.Querier, org string, ids []string) (lost, alone map[string]bool, err error) {
	found, err := s.lookedForByNetworks(ctx, q, org, ids)
	if err != nil {
		return nil, nil, err
	}
	checked, err := mayuse.DailyIfRetired(ctx, q, org, ids)
	if err != nil {
		return nil, nil, err
	}
	p, err := loadPlan(ctx, q, org)
	if err != nil {
		return nil, nil, err
	}
	if err := reachable(ctx, q, org, p, checked); err != nil {
		return nil, nil, err
	}
	if alone, err = knownByHardware(ctx, q, org, ids); err != nil {
		return nil, nil, err
	}
	lost = map[string]bool{}
	for _, id := range ids {
		_, daily := checked[id]
		lost[id] = !alone[id] || !daily && !slices.Contains(found, id)
	}
	return lost, alone, nil
}

// stuck says what mustn't go out of service: what has no way back, and what's back in service without having been read, until there has been one
// for a day.
func (s infrastructureService) stuck(org string, now time.Time) silence.WithoutWayBack {
	return func(ctx context.Context, q db.Querier, ids []string) ([]string, error) {
		lost, _, err := s.lostWayBack(ctx, q, org, ids)
		if err != nil {
			return nil, err
		}
		rows, _ := q.Query(ctx, `SELECT d.infrastructure_device_id FROM infrastructure_devices d WHERE d.org_id = $1 AND d.infrastructure_device_id = ANY ($2) AND `+mayuse.Unheard("d")+`
			AND NOT coalesce(d.way_back AND d.way_back_since <= $3, false)`, org, ids, now.Add(-wayBackFor))
		early, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, fmt.Errorf("looking what has only just been put back in service: %w", err)
		}
		return slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return !lost[id] && !slices.Contains(early, id) }), nil
	}
}

// reachable leaves out what its eye can't or mustn't reach at its old address any more. While gear is in service, nobody can change an
// eye's networks like that. Afterwards they can, and the same private address can be somebody else's then.
func reachable(ctx context.Context, q db.Querier, org string, p *plan, all map[string]mayuse.Device) error {
	ids := make([]string, 0, len(all))
	for id := range all {
		ids = append(ids, id)
	}
	rows, _ := q.Query(ctx, `SELECT infrastructure_device_id, address, address_space_id FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = ANY ($2)`, org, ids)
	at := struct {
		id, space string
		ip        netip.Addr
	}{}
	if _, err := pgx.ForEachRow(rows, []any{&at.id, &at.ip, &at.space}, func() error {
		if p.unreadable(all[at.id].Eye, at.ip.Unmap(), at.space, "its address space") != "" {
			delete(all, at.id)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("reading where retired gear was: %w", err)
	}
	return nil
}

// knownByHardware returns which of these devices nobody would take for another one, by what they're made of.
func knownByHardware(ctx context.Context, q db.Querier, org string, ids []string) (map[string]bool, error) {
	rows, _ := q.Query(ctx, `SELECT d.infrastructure_device_id, h.serial_numbers, h.port_macs, h.unclear_since IS NOT NULL OR h.part_since IS NOT NULL
		FROM infrastructure_devices d JOIN LATERAL (SELECT * FROM infrastructure_hardware h WHERE h.org_id = d.org_id AND h.infrastructure_device_id = d.infrastructure_device_id ORDER BY h.first_at DESC LIMIT 1) h ON true
		-- A person has said of a part that it's the same device as the one that it's a part of.
		WHERE d.org_id = $1 AND d.same_as IS NULL`, org)
	made, doubtful := map[string]hardware.Facts{}, map[string]bool{}
	serials, ports := map[string][]string{}, map[identity.MAC][]string{}
	var id string
	var numbers []string
	var macs []net.HardwareAddr
	var unclear bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &numbers, &macs, &unclear}, func() error {
		f := hardware.Facts{Serials: slices.Clone(numbers), Ports: macsOf(macs)}
		for _, n := range f.Serials {
			serials[n] = append(serials[n], id)
		}
		for _, m := range f.Ports {
			ports[m] = append(ports[m], id)
		}
		made[id], doubtful[id] = f, unclear
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading what gear is made of: %w", err)
	}
	known := map[string]bool{}
	for _, id := range ids {
		f := made[id]
		if doubtful[id] || hardware.CompareHere(f, f) != hardware.Same {
			continue // it says too little, even at its old address
		}
		// Only what has a number or a port in common can be the same.
		others := map[string]bool{}
		for _, n := range f.Serials {
			for _, o := range serials[n] {
				others[o] = true
			}
		}
		for _, m := range f.Ports {
			for _, o := range ports[m] {
				others[o] = true
			}
		}
		delete(others, id)
		known[id] = true
		for o := range others {
			if hardware.Compare(made[o], f) == hardware.Same {
				known[id] = false
				break
			}
		}
	}
	return known, nil
}

// returnedGear is something that has come back into service by itself.
type returnedGear struct{ site, network, address, name, why string }

// tellBack tells people what's back, with one message for each site.
func (t *tender) tellBack(ctx context.Context) error {
	bySite := map[string][]returnedGear{}
	for _, g := range t.back {
		bySite[g.site] = append(bySite[g.site], g)
	}
	t.back = nil
	var events []*eventsv1.Event
	for _, site := range slices.Sorted(maps.Keys(bySite)) {
		list := bySite[site]
		q := &eventsv1.GearQuestion{Cause: "returned", SiteId: site, Network: list[0].network, Total: uint32(len(list)), Why: list[0].why} //nolint:gosec // bounded by the inventory
		if slices.ContainsFunc(list, func(g returnedGear) bool { return g.why != list[0].why }) {
			q.Why = "" // each has its own
		}
		for _, g := range list[:min(len(list), maxNamed)] {
			q.Gear = append(q.Gear, &eventsv1.GearQuestion_Gear{Address: g.address, Name: g.name, Why: g.why})
		}
		events = append(events, &eventsv1.Event{OrgId: t.org, OccurredAt: timestamppb.New(t.at), Detail: &eventsv1.Event_GearQuestion{GearQuestion: q}})
	}
	return server.Tell(ctx, t.tx, events)
}

// answersAgain is for something that looks like gear that Panoptes took out of service itself. Only all of it brings it back. A part can be
// a stack that's still starting, so it's asked again, and a person only if that's so for a day.
func (t *tender) answersAgain(ctx context.Context, a answeredTry, is *knownGear, where hardware.Place, why string) error {
	early := !a.first.After(*is.retired)
	if where == hardware.OutOfService && !early && wholeAgain(is.Facts, a.Facts) {
		return t.move(ctx, a, is)
	}
	since := a.first
	if err := t.tx.QueryRow(ctx, `SELECT least($5, min(coalesce(first_answered_at, answered_at))) FROM gear_tries WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND looks_like = $4 AND answered_at > $6`,
		t.org, a.space, a.At, is.ID, a.first, *is.retired).Scan(&since); err != nil {
		return fmt.Errorf("looking since when something looks like retired gear: %w", err)
	}
	if early || t.at.Sub(since) < askPeopleAfter {
		return t.finish(ctx, a.id, a.eye, "dropped", partWords(is.name), is.ID)
	}
	if why == "" {
		why = fmt.Sprintf("it's a part of %s, which is out of service, and the rest of that hasn't answered", is.name)
	}
	t.ask(gearQuestion{cause: causeUnclear, network: a.network, address: a.At.String(), name: a.name, about: a.At.String(), why: why, help: "look at it in the list of network gear"})
	return t.finish(ctx, a.id, a.eye, "unclear", why, is.ID)
}

func partWords(name string) string {
	return "it looks like " + name + ", which Panoptes took out of service, and not all of that has answered yet, so it's asked again"
}

const (
	// askPeopleAfter is for how long something may look like a part of gear that's out of service before a person is asked.
	askPeopleAfter = 24 * time.Hour
	// quickParts is how often it's asked again after a few minutes, which is as long as a stack takes to start, and partAgain how long to
	// wait after that.
	quickParts, partAgain = 6, time.Hour
)
