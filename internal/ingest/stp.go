package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

const stpPrefix = "STP_PORT_STATE_"

// stpSwitchState holds switch-level spanning tree metadata for a polled switch.
type stpSwitchState struct {
	read            bool
	skipped         bool
	bridgeMAC       identity.MAC
	rootMAC         identity.MAC
	rootPriority    *int32
	isRoot          bool
	rootPort        string
	topologyChanged time.Time
	topologyChanges *int64
	multipleTrees   bool
	readAt          time.Time
	checkedAt       time.Time
}

type stpPortState struct {
	Port       string
	State      string
	Since      time.Time
	IsRootPort bool
	FirstRead  time.Time
	Missing    time.Time
}

func (s *switches) loadSTPState(ctx context.Context, p *polled) error {
	var bridgeMAC, rootMAC net.HardwareAddr
	var rootPrio *int32
	var tcAt, readAt, checkedAt *time.Time
	var tcCount *int64
	err := s.QueryRow(ctx, `SELECT stp_bridge_mac, stp_root_mac, stp_root_priority, stp_is_root, stp_root_port,
			stp_topology_changed_at, stp_topology_changes, stp_multiple_trees, stp_read_at, stp_checked_at
		FROM infrastructure_state WHERE org_id = $1 AND infrastructure_device_id = $2`, s.org, p.ID).
		Scan(&bridgeMAC, &rootMAC, &rootPrio, &p.stp.isRoot, &p.stp.rootPort, &tcAt, &tcCount, &p.stp.multipleTrees, &readAt, &checkedAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("ingest: reading spanning tree state: %w", err)
	}
	p.stp.bridgeMAC, p.stp.rootMAC = macOf(bridgeMAC), macOf(rootMAC)
	p.stp.rootPriority, p.stp.topologyChanges = rootPrio, tcCount
	p.stp.topologyChanged, p.stp.readAt, p.stp.checkedAt = zeroOr(tcAt), zeroOr(readAt), zeroOr(checkedAt)
	return nil
}

// takeSTP takes in what a switch says about spanning tree, for itself and for each port. If a reading of its interfaces has
// nothing about it, what's stored stays, and stp_checked_at says whether it still counts: if the eye left it out this time to
// spare a slow switch, stp_checked_at goes along with interfaces_at, and stp_read_at says how old it is. Otherwise
// stp_checked_at falls behind, and nobody shows it any more.
//
// It falls behind as well once the port that led to the root isn't up any more. Then the switch has another way within seconds,
// and what it blocked before can be the one that everything goes through now. Once it's behind, it stays so until spanning tree
// is read again. before is when the interfaces were read the last time.
//
// A batch can have several readings of a switch, and what's here is only stored at its end. So one without spanning tree leaves
// alone what an earlier one of the same batch has said.
func (s *switches) takeSTP(ctx context.Context, p *polled, rows *envelopev1.SnmpInterfacesRows, before, at time.Time) error {
	if len(rows.GetStpRootMac()) == 0 && len(rows.GetStpPorts()) == 0 && len(rows.GetStpBridgeMac()) == 0 {
		p.stp.skipped = rows.GetStpSkipped() && p.stp.checkedAt.Equal(before) && p.leadsToRoot()
		if p.stp.skipped {
			p.stp.checkedAt = at.UTC()
		}
		return nil
	}
	bridgeMAC := macOf(rows.GetStpBridgeMac())
	rootMAC := macOf(rows.GetStpRootMac())
	var rootPort string
	var rootPortZero bool
	if rows.StpRootIfIndex != nil {
		if *rows.StpRootIfIndex == 0 {
			rootPortZero = true
		} else if port := p.ports.ByIndex(*rows.StpRootIfIndex); port != nil {
			rootPort = port.Name
		}
	} else if rows.StpRootPort != nil {
		if *rows.StpRootPort == 0 {
			rootPortZero = true
		} else if port := p.ports.ByBridgePort(*rows.StpRootPort); port != nil {
			rootPort = port.Name
		}
	}
	var isRoot bool
	if !rootMAC.IsZero() {
		if !bridgeMAC.IsZero() {
			isRoot = bridgeMAC == rootMAC
		} else {
			isRoot = rootPortZero
		}
	}
	if isRoot {
		rootPort = ""
	}

	var rootPrio *int32
	if rows.StpRootPriority != nil && *rows.StpRootPriority <= 65535 {
		v := int32(*rows.StpRootPriority) //nolint:gosec // bounded <= 65535
		rootPrio = &v
	}
	var tcCount *int64
	if rows.StpTopologyChanges != nil {
		v := int64(*rows.StpTopologyChanges)
		tcCount = &v
	}
	tcChanged := p.stp.topologyChanged
	if rows.StpTimeSinceTopologyChange != nil {
		if rows.StpTopologyChanges != nil && *rows.StpTopologyChanges == 0 {
			tcChanged = time.Time{}
		} else {
			cand := at.Add(-time.Duration(*rows.StpTimeSinceTopologyChange) * 10 * time.Millisecond).UTC()
			sameCount := tcCount != nil && p.stp.topologyChanges != nil && *tcCount == *p.stp.topologyChanges
			if !sameCount || tcChanged.IsZero() || cand.Sub(tcChanged).Abs() > sameStart {
				tcChanged = cand
			}
		}
	}

	p.stp = stpSwitchState{
		read:            true,
		bridgeMAC:       bridgeMAC,
		rootMAC:         rootMAC,
		rootPriority:    rootPrio,
		isRoot:          isRoot,
		rootPort:        rootPort,
		topologyChanged: tcChanged,
		topologyChanges: tcCount,
		multipleTrees:   rows.GetStpMultipleTrees(),
		readAt:          at.UTC(),
		checkedAt:       at.UTC(),
	}

	// Resolve STP port rows to interface names.
	seen := map[string]envelopev1.StpPortState{}
	for _, row := range rows.GetStpPorts() {
		if row.GetState() == envelopev1.StpPortState_STP_PORT_STATE_UNSPECIFIED {
			continue
		}
		var port *topology.Port
		if row.IfIndex != nil && *row.IfIndex > 0 {
			port = p.ports.ByIndex(*row.IfIndex)
		} else if row.BridgePort > 0 {
			port = p.ports.ByBridgePort(row.BridgePort)
		}
		if port == nil {
			continue
		}
		st := row.GetState()
		if prev, dup := seen[port.Name]; dup && prev != st {
			st = envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN
		}
		seen[port.Name] = st
	}

	known, err := s.loadSTPPortStates(ctx, p.ID)
	if err != nil {
		return err
	}

	var upserts []stpPortState
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	slices.Sort(names)

	for _, name := range names {
		stateName := enumName(seen[name], stpPrefix)
		isRP := rootPort != "" && name == rootPort
		was, exists := known[name]
		if !exists {
			upserts = append(upserts, stpPortState{
				Port:       name,
				State:      stateName,
				Since:      at.UTC(),
				IsRootPort: isRP,
				FirstRead:  at.UTC(),
			})
			continue
		}
		next := was
		next.IsRootPort = isRP
		next.Missing = time.Time{}
		if was.State != stateName {
			next.State = stateName
			next.Since = at.UTC()
		}
		if next != was {
			upserts = append(upserts, next)
		}
	}

	// Mark ports absent from this reading as missing (without losing their state or first_read).
	for name, was := range known {
		if _, ok := seen[name]; !ok && was.Missing.IsZero() {
			was.Missing = at.UTC()
			upserts = append(upserts, was)
		}
	}

	return s.storeSTPPortStates(ctx, p.ID, upserts)
}

// leadsToRoot reports whether the port that led to the root is still up, or whether there was none, as on the root itself.
func (p *polled) leadsToRoot() bool {
	return p.stp.rootPort == "" || slices.ContainsFunc(p.ports.List, func(x topology.Port) bool {
		return x.Name == p.stp.rootPort && x.Oper == envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP
	})
}

func (s *switches) loadSTPPortStates(ctx context.Context, device string) (map[string]stpPortState, error) {
	rows, _ := s.Query(ctx, `SELECT port, state, since, is_root_port, first_read, missing_since
		FROM stp_port_states WHERE org_id = $1 AND infrastructure_device_id = $2`, s.org, device)
	known := map[string]stpPortState{}
	var x stpPortState
	var missing *time.Time
	_, err := pgx.ForEachRow(rows, []any{&x.Port, &x.State, &x.Since, &x.IsRootPort, &x.FirstRead, &missing}, func() error {
		x.Since, x.FirstRead, x.Missing = x.Since.UTC(), x.FirstRead.UTC(), zeroOr(missing)
		known[x.Port] = x
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("ingest: reading spanning tree port states: %w", err)
	}
	return known, nil
}

func (s *switches) storeSTPPortStates(ctx context.Context, device string, list []stpPortState) error {
	if len(list) == 0 {
		return nil
	}
	type row struct {
		Port       string     `json:"port"`
		State      string     `json:"state"`
		Since      time.Time  `json:"since"`
		IsRootPort bool       `json:"is_root_port"`
		FirstRead  time.Time  `json:"first_read"`
		Missing    *time.Time `json:"missing_since"`
	}
	rows := make([]row, len(list))
	for i, x := range list {
		rows[i] = row{
			Port: x.Port, State: x.State, Since: x.Since, IsRootPort: x.IsRootPort,
			FirstRead: x.FirstRead, Missing: nilOr(x.Missing),
		}
	}
	doc, err := json.Marshal(rows)
	if err != nil {
		return fmt.Errorf("ingest: %w", err)
	}
	if _, err := s.Exec(ctx, `
		INSERT INTO stp_port_states (org_id, infrastructure_device_id, port, state, since, is_root_port, first_read, missing_since)
		SELECT $1::text, $2::text, port, state, since, is_root_port, first_read, missing_since
		FROM jsonb_populate_recordset(NULL::stp_port_states, $3)
		ON CONFLICT (org_id, infrastructure_device_id, port) DO UPDATE SET
			state = EXCLUDED.state, since = EXCLUDED.since, is_root_port = EXCLUDED.is_root_port,
			first_read = EXCLUDED.first_read, missing_since = EXCLUDED.missing_since`, s.org, device, doc); err != nil {
		return fmt.Errorf("ingest: storing spanning tree port states: %w", err)
	}
	return nil
}

// resolveSTPRoots maps each switch's stp_root_mac to the known polled switch that owns that bridge
// (or interface) MAC, updating stp_root_infrastructure_device_id across all in-service switches.
func (s *switches) resolveSTPRoots(ctx context.Context) error {
	type stpRow struct {
		id        string
		bridgeMAC identity.MAC
		rootMAC   identity.MAC
		isRoot    bool
		fresh     bool
		wasRootID string
	}
	rows, _ := s.Query(ctx, `SELECT infrastructure_device_id, stp_bridge_mac, stp_root_mac, stp_is_root,
			(stp_checked_at = interfaces_at) AS stp_fresh, coalesce(stp_root_infrastructure_device_id, '')
		FROM infrastructure_state t WHERE org_id = $1 AND `+inService("t")+` AND stp_read_at IS NOT NULL`, s.org)
	var list []stpRow
	var id, wasRootID string
	var bMAC, rMAC net.HardwareAddr
	var isRoot, fresh bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &bMAC, &rMAC, &isRoot, &fresh, &wasRootID}, func() error {
		list = append(list, stpRow{id: id, bridgeMAC: macOf(bMAC), rootMAC: macOf(rMAC), isRoot: isRoot, fresh: fresh, wasRootID: wasRootID})
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: reading spanning tree roots: %w", err)
	}
	if len(list) == 0 {
		return nil
	}

	bridgeOwners := map[identity.MAC]string{}
	claim := func(m identity.MAC, dev string) {
		if m.IsZero() {
			return
		}
		if prev, taken := bridgeOwners[m]; taken && prev != dev {
			bridgeOwners[m] = "several"
		} else {
			bridgeOwners[m] = dev
		}
	}
	for _, x := range list {
		claim(x.bridgeMAC, x.id)
		if x.isRoot && x.fresh {
			claim(x.rootMAC, x.id)
		}
	}

	lookup := func(x stpRow) string {
		if x.isRoot && x.fresh {
			return x.id
		}
		if x.rootMAC.IsZero() {
			return ""
		}
		if dev := bridgeOwners[x.rootMAC]; dev != "" && dev != "several" {
			return dev
		}
		if dev := s.owners[x.rootMAC]; dev != "" && dev != "several" {
			return dev
		}
		return ""
	}

	var devIDs []string
	var rootIDs []*string
	for _, x := range list {
		want := lookup(x)
		if want == x.wasRootID {
			continue
		}
		devIDs = append(devIDs, x.id)
		if want == "" {
			rootIDs = append(rootIDs, nil)
		} else {
			v := want
			rootIDs = append(rootIDs, &v)
		}
	}
	if len(devIDs) == 0 {
		return nil
	}
	if _, err := s.Exec(ctx, `UPDATE infrastructure_state s SET stp_root_infrastructure_device_id = n.root
		FROM unnest($2::text[], $3::text[]) AS n (device, root)
		WHERE s.org_id = $1 AND s.infrastructure_device_id = n.device`, s.org, devIDs, rootIDs); err != nil {
		return fmt.Errorf("ingest: resolving spanning tree roots: %w", err)
	}
	return nil
}
