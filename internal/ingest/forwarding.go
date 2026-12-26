package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

// takeForwarding works in a reading of a forwarding table. One that can't be placed on the
// device's interfaces waits for the next look at those.
func (s *switches) takeForwarding(ctx context.Context, p *polled, instance string, rows *envelopev1.SnmpFdbRows, at, received, round time.Time) error {
	if err := s.loadPorts(ctx, p); err != nil {
		return err
	}
	if err := s.loadNotOwn(ctx, p); err != nil {
		return err
	}
	var fwd topology.Forwarding
	err := topology.ErrRenumbered
	if p.ports != nil {
		fwd, err = topology.ReadForwarding(rows, at, p.ports, p.readAt["interfaces_at"], strings.HasPrefix(instance, ofVLAN))
	}
	// If the interfaces were read after the table and still don't fit, they never will.
	waits := errors.Is(err, topology.ErrRenumbered) && (p.ports == nil || at.After(p.readAt["interfaces_at"]))
	if _, dbErr := s.Exec(ctx, `UPDATE infrastructure_snapshots SET pending = $5
		WHERE org_id = $1 AND infrastructure_device_id = $2 AND method = 'snmp_fdb' AND context = $3 AND started_at = $4 AND pending <> $5`,
		s.org, p.ID, instance, at, waits); dbErr != nil {
		return fmt.Errorf("ingest: putting off a forwarding table: %w", dbErr)
	}
	if err != nil {
		if !waits {
			s.evidence.ignore("renumbered_interfaces")
		}
		return nil //nolint:nilerr // it's no use, or it waits
	}
	for range fwd.Skipped {
		s.evidence.ignore("unknown_port")
	}

	h, err := s.loadHistory(ctx, p, instance)
	if err != nil {
		return err
	}
	var newest time.Time
	if n := len(h.Polls); n > 0 {
		newest = h.Polls[n-1]
	}
	if !newest.IsZero() && at.Before(newest.Add(-runsKept)) {
		s.evidence.ignore("late_forwarding_table")
		return nil
	}
	if oldest, ok := s.forwardedAt[p.ID]; !ok || at.Before(oldest) {
		s.forwardedAt[p.ID] = at
	}
	was := maps.Clone(h.Spans)
	changed := h.Add(at, fwd.Entries)
	if err := s.storeHistory(ctx, p, instance, h, was, newest, changed, at, received, round); err != nil {
		return err
	}
	// An address that has now been quiet for long may turn out to be somewhere else.
	for e, spans := range h.Spans {
		last := spans[len(spans)-1].Last
		if at.Sub(last) > topology.Linger && newest.Sub(last) <= topology.Linger {
			changed = append(changed, e)
		}
	}
	s.hasNews(p, h, changed)
	if at.After(p.readAt["forwarding_at"]) {
		p.readAt["forwarding_at"] = at
	}
	there := heardThere{device: p, at: at, received: received}
	for _, e := range fwd.Entries {
		if fwd.Static[e] {
			continue
		}
		there.entries = append(there.entries, e)
	}
	s.heard = append(s.heard, there)
	// Q-BRIDGE-MIB has the devices of all VLANs in one table, and so has Extreme's own. One without VLANs can be all that a switch
	// shows of VLAN 1.
	all := rows.GetTable() == envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE || rows.GetTable() == envelopev1.FdbTable_FDB_TABLE_EXTREME
	return s.endOtherTables(ctx, p, instance, all && len(rows.GetEntries()) > 0, at, received, round)
}

// endOtherTables notes that a device that keeps a table for each VLAN doesn't have some of them
// any more. Nobody reads those again, so nobody would ever find out that their hosts are gone.
//
// The table of a VLAN that some port still carries is one that can't be read right now. That says
// nothing about who's in it, however long it lasts. The table of the whole switch doesn't either, unless it has all VLANs:
// a switch that doesn't answer for its VLANs right now still shows VLAN 1.
func (s *switches) endOtherTables(ctx context.Context, p *polled, instance string, all bool, at, received, round time.Time) error {
	rows, _ := s.Query(ctx, `SELECT context FROM forwarding_polls WHERE org_id = $1 AND infrastructure_device_id = $2 AND context <> $3
		GROUP BY context HAVING max(polled_at) < $4 AND EXISTS (SELECT 1 FROM forwarding_runs r WHERE r.org_id = $1 AND r.infrastructure_device_id = $2
			AND r.context = forwarding_polls.context AND r.last_at IS NULL)
			AND ($6 OR context = '' OR NOT EXISTS (SELECT 1 FROM infrastructure_vlans v
				WHERE v.org_id = $1 AND v.infrastructure_device_id = $2 AND $5 || v.vlan = context
				-- It isn't asked for either if no port has it, as far as the device says which ones do.
				AND (NOT EXISTS (SELECT 1 FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.infrastructure_device_id = $2 AND i.tagged_vlans || i.untagged_vlans <> '{}')
					OR EXISTS (SELECT 1 FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.infrastructure_device_id = $2 AND v.vlan = ANY (i.tagged_vlans || i.untagged_vlans)))))`,
		s.org, p.ID, instance, at.Add(-topology.Linger), ofVLAN, all)
	over, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("ingest: looking for tables that are gone: %w", err)
	}
	for _, c := range over {
		h, err := s.loadHistory(ctx, p, c)
		if err != nil {
			return err
		}
		was, newest := maps.Clone(h.Spans), h.Polls[len(h.Polls)-1]
		changed := h.Add(at, nil)
		if err := s.storeHistory(ctx, p, c, h, was, newest, changed, at, received, round); err != nil {
			return err
		}
		s.hasNews(p, h, changed)
	}
	return nil
}

// hasNews has some addresses in a forwarding table looked for again.
func (s *switches) hasNews(p *polled, h *topology.History, entries []topology.Entry) {
	s.forwarded[p.ID] = true
	for _, e := range entries {
		s.hosts[e.MAC] = true
	}
	for e := range h.Spans {
		if s.hosts[e.MAC] {
			s.on[e.MAC] = append(s.on[e.MAC], topology.Place{Device: p.ID, Port: e.Port})
		}
	}
}

func (s *switches) loadHistory(ctx context.Context, p *polled, instance string) (*topology.History, error) {
	h := &topology.History{Spans: map[topology.Entry][]topology.Span{}}
	rows, _ := s.Query(ctx, `SELECT polled_at FROM forwarding_polls WHERE org_id = $1 AND infrastructure_device_id = $2 AND context = $3 ORDER BY polled_at`,
		s.org, p.ID, instance)
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&at}, func() error { h.Polls = append(h.Polls, at.UTC()); return nil }); err != nil {
		return nil, fmt.Errorf("ingest: reading when a table was read: %w", err)
	}
	if len(h.Polls) == 0 {
		return h, nil
	}
	rows, _ = s.Query(ctx, `SELECT mac, vlan, port, first_at, coalesce(last_at, $4) FROM forwarding_runs
		WHERE org_id = $1 AND infrastructure_device_id = $2 AND context = $3 ORDER BY first_at`, s.org, p.ID, instance, h.Polls[len(h.Polls)-1])
	var mac net.HardwareAddr
	var e topology.Entry
	var span topology.Span
	if _, err := pgx.ForEachRow(rows, []any{&mac, &e.VLAN, &e.Port, &span.First, &span.Last}, func() error {
		e.MAC = macOf(mac)
		h.Spans[e] = append(h.Spans[e], topology.Span{First: span.First.UTC(), Last: span.Last.UTC()})
		return nil
	}); err != nil {
		return nil, fmt.Errorf("ingest: reading a forwarding table's history: %w", err)
	}
	return h, nil
}

// runRow is a row of forwarding_runs.
type runRow struct {
	MAC   string     `json:"mac"`
	VLAN  uint32     `json:"vlan"`
	Port  string     `json:"port"`
	First time.Time  `json:"first_at"`
	Last  *time.Time `json:"last_at"`
}

// storeHistory writes what has changed about some entries of a table, after a reading was added.
// was is how they were, when the newest reading was another one.
func (s *switches) storeHistory(ctx context.Context, p *polled, instance string, h *topology.History, was map[topology.Entry][]topology.Span, before time.Time,
	changed []topology.Entry, at, received, round time.Time) error {
	if _, err := s.Exec(ctx, `INSERT INTO forwarding_polls (org_id, infrastructure_device_id, context, polled_at, received_at, vlan_round)
		VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`, s.org, p.ID, instance, at, received, nilOr(round)); err != nil {
		return fmt.Errorf("ingest: noting that a table was read: %w", err)
	}
	gone, put := []runRow{}, []runRow{}
	for _, e := range changed {
		old := map[time.Time]*time.Time{}
		for _, r := range rowsOf(e, was[e], before) {
			old[r.First] = r.Last
		}
		for _, r := range rowsOf(e, h.Spans[e], h.Polls[len(h.Polls)-1]) {
			last, there := old[r.First]
			if same := there && (last == nil) == (r.Last == nil) && (last == nil || last.Equal(*r.Last)); !same {
				put = append(put, r)
			}
			delete(old, r.First)
		}
		for first := range old {
			gone = append(gone, runRow{MAC: e.MAC.String(), VLAN: e.VLAN, Port: e.Port, First: first})
		}
	}
	for _, q := range []struct {
		sql  string
		rows []runRow
	}{
		{`DELETE FROM forwarding_runs o USING jsonb_populate_recordset(NULL::forwarding_runs, $4) n
			WHERE o.org_id = $1 AND o.infrastructure_device_id = $2 AND o.context = $3 AND (o.mac, o.vlan, o.port, o.first_at) = (n.mac, n.vlan, n.port, n.first_at)`, gone},
		{`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, context, mac, vlan, port, first_at, last_at)
			SELECT $1::text, $2::text, $3::text, mac, vlan, port, first_at, last_at FROM jsonb_populate_recordset(NULL::forwarding_runs, $4)
			ON CONFLICT (org_id, infrastructure_device_id, context, mac, vlan, port, first_at) DO UPDATE SET last_at = EXCLUDED.last_at`, put},
	} {
		if len(q.rows) == 0 {
			continue
		}
		doc, err := json.Marshal(q.rows)
		if err != nil {
			return fmt.Errorf("ingest: %w", err)
		}
		if _, err := s.Exec(ctx, q.sql, s.org, p.ID, instance, doc); err != nil {
			return fmt.Errorf("ingest: storing a forwarding table: %w", err)
		}
	}
	return nil
}

// rowsOf returns the rows for an entry's spans. One that goes up to the newest reading has no
// end yet.
func rowsOf(e topology.Entry, spans []topology.Span, newest time.Time) []runRow {
	var out []runRow
	for _, span := range spans {
		r := runRow{MAC: e.MAC.String(), VLAN: e.VLAN, Port: e.Port, First: span.First}
		if !span.Last.Equal(newest) {
			r.Last = &span.Last
		}
		out = append(out, r)
	}
	return out
}

// listen has the identity engine know which hosts the switches have heard. That's only good
// for the ports where hosts are plugged in: behind an uplink, there's a switch that knows
// better. It says nothing about a host's addresses.
func (s *switches) listen() {
	for _, h := range s.heard {
		for _, e := range h.entries {
			if s.wiring.Role(h.device.ID, e.Port) != topology.Edge || s.owner(e.MAC) != "" {
				continue
			}
			s.evidence.batch.Observations = append(s.evidence.batch.Observations, identity.Observation{
				Space: identity.SpaceID(h.device.Space), Site: identity.SiteID(h.device.Site), MAC: e.MAC, Method: identity.MethodSNMPFDB, Reporter: h.device.ID,
				ObservedAt: h.at, ReceivedAt: h.received, Interval: defaultIntervals["snmp_fdb"], Baseline: h.device.baseline(h.at),
				Place: s.net.placeInVLAN(h.device.Space, e.VLAN),
			})
		}
	}
}
