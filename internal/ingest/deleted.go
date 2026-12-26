package ingest

import (
	"context"
	"encoding/hex"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

// The observation stream has no maximum age. After a prolonged outage a
// deletion can outlive the keyed hashes. Reject only evidence old enough
// to predate both the admission window and an actual deletion. If the clock
// jumps ahead, everything seems that old, so it goes by the trusted time.
const lateReadings = longestWait + 24*time.Hour

func (e *evidence) tooOld(at time.Time) bool {
	now := e.batch.Now
	if e.trusted.Before(now) {
		now = e.trusted
	}
	if e.lastDeletion != nil && at.Before(e.lastDeletion.Add(clockTolerance)) && at.Before(now.Add(-lateReadings)) {
		e.ignore("too_old_after_deletion")
		return true
	}
	return false
}

// lookForDeletions finds out whether there's anything to look out for. Nearly always there isn't, and then only deletedSince
// asks the database again.
func (e *evidence) lookForDeletions(ctx context.Context, tx pgx.Tx) error {
	if err := tx.QueryRow(ctx, `SELECT max(deleted_at),coalesce(max(deleted_at)>trusted_now()-interval '11 days',false),trusted_now() FROM deleted_devices WHERE org_id=$1`, string(e.batch.Org)).Scan(&e.lastDeletion, &e.deletions, &e.trusted); err != nil {
		return fmt.Errorf("ingest: looking for deleted devices: %w", err)
	}
	return nil
}

// deletedAmong returns those of the MAC addresses that were deleted lately, and when.
func (e *evidence) deletedAmong(ctx context.Context, tx pgx.Tx, space string, macs []identity.MAC) (map[identity.MAC]time.Time, error) {
	if e.checked == nil {
		e.checked = map[string]map[identity.MAC]time.Time{}
	}
	if e.checked[space] == nil {
		e.checked[space] = map[identity.MAC]time.Time{}
	}
	for _, m := range macs {
		if _, ok := e.checked[space][m]; !ok && !m.IsZero() {
			e.checked[space][m] = time.Time{}
		}
	}
	if !e.deletions {
		return nil, nil
	}
	gone, err := deletedAt(ctx, tx, e.batch.Org, space, macs)
	if err != nil {
		return nil, err
	}
	for m, at := range gone {
		e.checked[space][m] = at
		gone[m] = at.Add(clockTolerance) // an eye's clock can be a little ahead
	}
	return gone, nil
}

func deletedAt(ctx context.Context, tx pgx.Tx, org identity.OrgID, space string, macs []identity.MAC) (map[identity.MAC]time.Time, error) {
	rows, _ := tx.Query(ctx, `SELECT mac::text, deleted_at FROM deleted_among($1, $2::text[]::macaddr[],$3)`, string(org), textsOf(macs), space)
	out := map[identity.MAC]time.Time{}
	var mac string
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&mac, &at}, func() error {
		out[identity.MustParseMAC(mac)] = at
		return nil
	}); err != nil {
		return nil, fmt.Errorf("ingest: asking which MAC addresses were deleted: %w", err)
	}
	return out, nil
}

// deleting is the lock that whoever deletes something holds alone, from the first moment on.
const deleting = `hashtextextended('deleting ' || $1, 0)`

// noDeletions waits until nobody deletes anything any more, and then nobody does until the transaction is over. Nothing may be held
// before this.
func noDeletions(ctx context.Context, tx pgx.Tx, org string) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(`+deleting+`)`, org); err != nil {
		return fmt.Errorf("ingest: waiting for deletions: %w", err)
	}
	return nil
}

// deletedSince ends with ErrConflict if somebody has deleted a device that the messages are about since they were looked at. What
// has been made of them has to go then, and they're looked at again. Nothing may be written about a device after this.
func (e *evidence) deletedSince(ctx context.Context, tx pgx.Tx) error {
	if len(e.checked) == 0 {
		return nil
	}
	// With the lock, nobody is in the middle of a deletion, and nobody begins with one before this transaction is over.
	var nobody bool
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock_shared(`+deleting+`)`, string(e.batch.Org)).Scan(&nobody); err != nil {
		return fmt.Errorf("ingest: asking whether anybody deletes a device: %w", err)
	}
	var macs []identity.MAC
	for _, byMAC := range e.checked {
		macs = slices.AppendSeq(macs, maps.Keys(byMAC))
	}
	if !nobody {
		// If it's one of these, this waits until it's gone. If it's another one, it's held until this is over. Nearly all of them are
		// held already.
		if _, err := tx.Exec(ctx, `SELECT FROM devices WHERE org_id = $1 AND device_id IN (SELECT device_id FROM device_macs WHERE org_id = $1 AND mac = ANY ($2::text[]::macaddr[]))
			ORDER BY device_id COLLATE "C" FOR KEY SHARE`, string(e.batch.Org), textsOf(macs)); err != nil {
			return fmt.Errorf("ingest: waiting for a deletion: %w", err)
		}
	}
	if !e.deletions {
		if err := e.lookForDeletions(ctx, tx); err != nil || !e.deletions {
			return err
		}
	}
	for space, checked := range e.checked {
		gone, err := deletedAt(ctx, tx, e.batch.Org, space, slices.Collect(maps.Keys(checked)))
		if err != nil {
			return err
		}
		for m, at := range gone {
			if !at.Equal(checked[m]) {
				return inventory.ErrConflict
			}
		}
	}
	return nil
}

func textsOf(macs []identity.MAC) []string {
	out := make([]string, 0, len(macs))
	for _, m := range macs {
		if !m.IsZero() {
			out = append(out, m.String())
		}
	}
	return out
}

// aboutDeleted reports whether an event is from before a device was deleted that it's about.
func (e *evidence) aboutDeleted(ctx context.Context, tx pgx.Tx, p *envelopev1.PassiveEvent, received time.Time) (bool, error) {
	macs := []identity.MAC{macOf(p.GetSource().GetMac()), macOf(p.GetArp().GetSenderMac()), macOf(p.GetDhcp().GetClientMac()), macOf(p.GetNetbios().GetUnitMac())}
	for _, mac := range lldpMACs {
		macs = append(macs, mac(p.GetLldp().GetSystem()))
	}
	for _, mac := range cdpMACs {
		macs = append(macs, mac(p.GetCdp().GetSystem()))
	}
	gone, err := e.deletedAmong(ctx, tx, p.GetInterface().GetAddressSpaceId(), macs)
	if err != nil {
		return false, err
	}
	at, _ := hold(p.GetObservedAt().AsTime(), received) // as whatever is made of it has it
	if e.tooOld(at) {
		return true, nil
	}
	for _, until := range gone {
		if at.Before(until) {
			e.ignore("deleted_device")
			return true, nil
		}
	}
	return false, nil
}

// dropDeleted takes the rows out of a list that are from before their device was deleted. A row without a time of its own is as old
// as the start of the run.
func (e *evidence) dropDeleted(ctx context.Context, tx pgx.Tx, list *envelopev1.SnapshotChunk, space string, started, finished, received time.Time) error {
	c := dropping{e, tx, received, space}
	switch rows := list.GetRows().(type) {
	case *envelopev1.SnapshotChunk_ArpSweep:
		return without(ctx, c, &rows.ArpSweep.Rows, (*envelopev1.ArpSweepRow).GetMac, func(x *envelopev1.ArpSweepRow) time.Time { return x.GetRepliedAt().AsTime() })
	case *envelopev1.SnapshotChunk_ArpRefresh:
		return without(ctx, c, &rows.ArpRefresh.Rows, (*envelopev1.ArpRefreshRow).GetMac, func(x *envelopev1.ArpRefreshRow) time.Time {
			if x.GetRepliedAt() == nil {
				return finished
			}
			return x.GetRepliedAt().AsTime()
		})
	case *envelopev1.SnapshotChunk_Ipv6Probe:
		return without(ctx, c, &rows.Ipv6Probe.Rows, (*envelopev1.Ipv6ProbeRow).GetMac, func(x *envelopev1.Ipv6ProbeRow) time.Time { return x.GetRepliedAt().AsTime() })
	case *envelopev1.SnapshotChunk_NeighborTable:
		return without(ctx, c, &rows.NeighborTable.Rows, (*envelopev1.NeighborTableRow).GetMac, func(x *envelopev1.NeighborTableRow) time.Time {
			if x.GetConfirmedAt() == nil {
				return finished
			}
			return x.GetConfirmedAt().AsTime()
		})
	case *envelopev1.SnapshotChunk_SnmpFdb:
		return without(ctx, c, &rows.SnmpFdb.Entries, (*envelopev1.FdbRow).GetMac, func(*envelopev1.FdbRow) time.Time { return started })
	case *envelopev1.SnapshotChunk_SnmpLldp:
		for _, mac := range lldpMACs {
			if err := without(ctx, c, &rows.SnmpLldp.Neighbors, func(x *envelopev1.LldpNeighborRow) []byte { m := mac(x.GetSystem()); return m[:] }, func(*envelopev1.LldpNeighborRow) time.Time { return started }); err != nil {
				return err
			}
		}
	case *envelopev1.SnapshotChunk_SnmpCdp:
		for _, mac := range cdpMACs {
			if err := without(ctx, c, &rows.SnmpCdp.Neighbors, func(x *envelopev1.CdpNeighborRow) []byte { m := mac(x.GetSystem()); return m[:] }, func(*envelopev1.CdpNeighborRow) time.Time { return started }); err != nil {
				return err
			}
		}
	case *envelopev1.SnapshotChunk_SnmpEdp:
		return without(ctx, c, &rows.SnmpEdp.Neighbors, func(x *envelopev1.EdpNeighborRow) []byte { m := topology.FromEDP("", x).MAC; return m[:] }, func(*envelopev1.EdpNeighborRow) time.Time { return started })
	case *envelopev1.SnapshotChunk_SnmpNeighbors:
		return without(ctx, c, &rows.SnmpNeighbors.Entries, (*envelopev1.RouterNeighborRow).GetMac, func(*envelopev1.RouterNeighborRow) time.Time { return started })
	}
	return nil
}

// Where a neighbor can have a MAC address, each of which can be another one's: a telephone's is in its name and its port, and it goes by its IP address.
var (
	lldpMACs = []func(*envelopev1.LldpSystem) identity.MAC{
		chassisMAC, portMAC,
		func(s *envelopev1.LldpSystem) identity.MAC { return macIn(string(s.GetChassisId().GetValue())) },
		func(s *envelopev1.LldpSystem) identity.MAC { return macIn(string(s.GetPortId().GetValue())) },
		func(s *envelopev1.LldpSystem) identity.MAC { return macIn(s.GetSystemName()) },
	}
	cdpMACs = []func(*envelopev1.CdpSystem) identity.MAC{
		func(s *envelopev1.CdpSystem) identity.MAC { return macIn(s.GetDeviceId()) },
		func(s *envelopev1.CdpSystem) identity.MAC { return macIn(s.GetPortId()) },
	}

	delimitedMAC = regexp.MustCompile(`(?i)(?:^|[^0-9a-f])([0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})(?:$|[^0-9a-f])`)
	bareMAC      = regexp.MustCompile(`(?i)^(?:sep|ap|ata)?([0-9a-f]{12})(?:[.(:]|$)`)
)

// macIn finds the MAC address in what a neighbor calls itself or its port (such as Cisco's SEP001122334455, 001122334455:P1
// or delimited forms), or returns the zero MAC if there's none.
func macIn(field string) identity.MAC {
	if hw, err := net.ParseMAC(field); err == nil && len(hw) == 6 {
		return macOf(hw)
	}
	if m := delimitedMAC.FindStringSubmatch(field); m != nil {
		if hw, err := net.ParseMAC(m[1]); err == nil && len(hw) == 6 {
			return macOf(hw)
		}
	}
	if m := bareMAC.FindStringSubmatch(field); m != nil {
		if raw, err := hex.DecodeString(m[1]); err == nil && len(raw) == 6 {
			return macOf(raw)
		}
	}
	return identity.MAC{}
}

// chassisMAC is the MAC address that somebody announces for the whole of itself over LLDP, or none.
func chassisMAC(s *envelopev1.LldpSystem) identity.MAC {
	if id := s.GetChassisId(); id.GetSubtype() == envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS && len(id.GetValue()) == 6 {
		return macOf(id.GetValue())
	}
	return identity.MAC{}
}

// portMAC is the one that it announces for its port, or none. Telephones that go by their IP address have no other.
func portMAC(s *envelopev1.LldpSystem) identity.MAC {
	n := topology.FromLLDP("", s)
	return n.PortMAC()
}

type dropping struct {
	*evidence
	tx       pgx.Tx
	received time.Time
	space    string
}

func without[Row any](ctx context.Context, c dropping, rows *[]Row, mac func(Row) []byte, at func(Row) time.Time) error {
	macs := make([]identity.MAC, len(*rows))
	for i, row := range *rows {
		macs[i] = macOf(mac(row))
	}
	gone, err := c.deletedAmong(ctx, c.tx, c.space, macs)
	if err != nil || len(gone) == 0 && c.lastDeletion == nil {
		return err
	}
	*rows = slices.DeleteFunc(*rows, func(row Row) bool {
		until, ok := gone[macOf(mac(row))]
		when, _ := hold(at(row), c.received)
		if c.tooOld(when) {
			return true
		}
		if ok = ok && when.Before(until); ok {
			c.ignore("deleted_device")
		}
		return ok
	})
	return nil
}

// dropRemembered takes those entries out of a reading of a router's cache that it had when somebody deleted their device, and has had
// ever since. Many routers never forget one, so it says nothing of the host. It counts again from the reading on in which the router has
// reached the host, or if a device has that MAC address again, because somebody else has seen it. Once the router has forgotten it,
// whatever it lists after that is new. leftOut are the entries that the router has, too, and that don't count for something else: it
// hasn't forgotten those either.
func (s *switches) dropRemembered(ctx context.Context, poll *identity.CachePoll, leftOut []identity.CacheEntry, at time.Time) error {
	t := poll.Table
	var hasEntries bool
	if err := s.QueryRow(ctx, `SELECT has_deleted_entries($1, $2, $3)`, s.org, t.Router, t.Context).Scan(&hasEntries); err != nil {
		return fmt.Errorf("ingest: looking for deleted devices in a router's cache: %w", err)
	}
	if !hasEntries {
		return nil
	}
	var spaces, macs []string
	var ips []netip.Addr
	add := func(space string, x identity.CacheEntry) {
		spaces, ips, macs = append(spaces, space), append(ips, x.IP), append(macs, x.MAC.String())
	}
	for _, x := range poll.Entries {
		add(string(x.Space), x)
	}
	var all []string
	if slices.ContainsFunc(leftOut, func(x identity.CacheEntry) bool { return x.Space == "" }) {
		rows, _ := s.Query(ctx, `SELECT address_space_id FROM address_spaces WHERE org_id = $1`, s.org)
		var err error
		if all, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fmt.Errorf("ingest: loading the address spaces: %w", err)
		}
	}
	for _, x := range leftOut {
		if x.Space != "" {
			add(string(x.Space), x)
			continue
		}
		for _, space := range all { // it was in one of them when its VRF was known
			add(space, x)
		}
	}
	rows, _ := s.Query(ctx, `SELECT place, entry_id, until, known FROM deleted_entries_among($1, $2, $3, $4, $5, $6::text[]::macaddr[])`, s.org, t.Router, t.Context, spaces, ips, macs)
	listed, back, old := []int64{}, []int64{}, map[int]bool{}
	var place, id int64
	var until *time.Time
	var known bool
	if _, err := pgx.ForEachRow(rows, []any{&place, &id, &until, &known}, func() error {
		listed = append(listed, id)
		switch n := int(place) - 1; {
		case known || n < len(poll.Entries) && poll.Entries[n].Reached:
			back = append(back, id)
		case n >= len(poll.Entries): // it's left out anyway
		case until == nil || at.Before(*until):
			old[n] = true
			s.evidence.ignore("deleted_device")
		}
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: asking which entries of a router are of deleted devices: %w", err)
	}
	// A reading from before the deletion doesn't have them either, because dropDeleted has taken them out.
	if _, err := s.Exec(ctx, `SELECT release_deleted_entries($1, $2, $3, $4, $5, $6, $7)`, s.org, t.Router, t.Context, at, back, listed, at.Add(-clockTolerance)); err != nil {
		return fmt.Errorf("ingest: noting that a router has forgotten a deleted device: %w", err)
	}
	var left []identity.CacheEntry
	for n, x := range poll.Entries {
		if !old[n] {
			left = append(left, x)
		}
	}
	poll.Entries = left
	return nil
}
