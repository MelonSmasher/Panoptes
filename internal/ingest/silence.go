package ingest

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/silence"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// contact is what a batch says about how an eye got through to a polled device. The times are the latest ones, and zero if
// there's none.
type contact struct {
	tried, unanswered, refused, other time.Time
	looked, alone                     time.Time
	there, maybe                      time.Time
}

func (t *taking) contact(id string) *contact {
	if t.contacts == nil {
		t.contacts = map[string]*contact{}
	}
	if t.contacts[id] == nil {
		t.contacts[id] = &contact{}
	}
	return t.contacts[id]
}

// noteContact notes what came of a try to read a device, if it came to nothing. An eye that may not send anything, or has no way there, hasn't
// tried. If something else is at the address than what the login is for, that alone is no answer, and no silence either.
func (t *taking) noteContact(r *run) {
	has := func(codes ...envelopev1.SnapshotErrorCode) bool {
		return slices.ContainsFunc(r.header.GetErrors(), func(e *envelopev1.SnapshotError) bool { return slices.Contains(codes, e.GetCode()) })
	}
	if r.header.GetComplete() {
		return // only the reading path can confirm that it was this device
	}
	// A signed follow-up, even after a timeout, or part of a table means somebody answered. Eyes report
	// a closed UDP port as a timeout, too. None of this identifies the device.
	replied := engineOf(r.header) != nil || rowCount(r.rows) > 0 || proto.Size(r.rows.GetSnmpSystem()) > 0 ||
		has(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH) ||
		slices.ContainsFunc(r.header.GetErrors(), func(e *envelopev1.SnapshotError) bool {
			// The follow-up can succeed even if the table or context timed out.
			switch e.GetMessage() {
			case "nothing listens for SNMP on the device", "the device answers, but not for this table", "the device doesn't answer for this context":
				return true
			}
			return false
		})
	if !replied && has(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERFACE,
		envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL) {
		return
	}
	c := t.contact(r.header.GetTarget().GetDevice().GetInfrastructureDeviceId())
	switch {
	case replied:
		c.refused = latestOf(c.refused, r.started)
	case has(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE):
		c.other = latestOf(c.other, r.started)
		return // no login went out
	case has(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT):
		c.unanswered = latestOf(c.unanswered, r.started)
	}
	c.tried = latestOf(c.tried, r.started)
}

// lookForGear notes who answered at the addresses of polled devices when somebody looked at their network, and whether
// anybody else was there. Who sees nobody but gateways may be kept from the others: a router in the main building answers for a
// network whose building is cut off.
//
// That a network can be reached only counts for the eye that reads the device. Another one can have a way there while that one
// has none.
func (t *taking) lookForGear(ctx context.Context, r *run) error {
	var there []netip.Addr
	alike := map[netip.Addr]bool{} // with a MAC address that several share
	switch r.header.GetMethod() {
	case envelopev1.Method_METHOD_ARP_SWEEP:
		for _, row := range r.rows.GetArpSweep().GetRows() {
			if ip, mac := ipOf(row.GetIp()), macOf(row.GetMac()); !t.evidence.proxies[place{r.rng.Space, mac}] {
				there = append(there, ip)
				if _, virtual := identity.ParseVirtualGateway(mac); virtual {
					alike[ip] = true
				}
			}
		}
	case envelopev1.Method_METHOD_IP_SWEEP:
		if r.header.GetIpSweepRun().GetBlanketResponder() {
			return nil // it answers for everybody, so it says nothing of anybody
		}
		for _, row := range r.rows.GetIpSweep().GetRows() {
			there = append(there, ipOf(row.GetIp()))
		}
	case envelopev1.Method_METHOD_ENGINE_DISCOVERY:
		for _, row := range r.rows.GetEngineDiscovery().GetRows() {
			there = append(there, ipOf(row.GetIp()))
		}
	default:
		return nil
	}
	if len(there) > 0 {
		// Deduplicate before counting local respondents. Only accept answers inside this run.
		seen := make(map[netip.Addr]bool, len(there))
		there = slices.DeleteFunc(there, func(ip netip.Addr) bool {
			if seen[ip] || !r.rng.Prefix.Contains(ip) {
				return true
			}
			seen[ip] = true
			return false
		})
		// An answer is one, also if the run was cut short.
		for _, d := range t.net.devices {
			if d.Space == r.rng.Space && seen[d.Address] {
				c := t.contact(d.ID)
				c.there = latestOf(c.there, r.started)
			}
		}
		ids, err := silence.AnswersFor(ctx, t.Tx, r.org, r.rng.Space, there)
		if err != nil {
			return err
		}
		for _, id := range ids {
			c := t.contact(id)
			c.maybe = latestOf(c.maybe, r.started)
		}
	}
	skipped := r.skipped()
	var here []deviceRow
	for _, d := range t.net.devices {
		if d.Eye == r.eye && d.Space == r.rng.Space && r.rng.Prefix.Contains(d.Address) && !slices.ContainsFunc(skipped, func(p netip.Prefix) bool { return p.Contains(d.Address) }) {
			here = append(here, d)
		}
	}
	// A look at single addresses says nothing about the others there, and is no run of the network.
	if !r.header.GetComplete() || len(here) == 0 || r.header.GetTarget().GetAddresses() != nil {
		return nil
	}
	// Several buildings can share a /24. Group respondents by each mask that was
	// reported, so a /28 never borrows evidence from the next /28.
	local, known, err := silence.Local(ctx, t.Tx, r.org, r.eye, r.rng.Space, r.rng.Prefix)
	if err != nil {
		return err
	}
	byNetwork := make(map[netip.Prefix][]netip.Addr)
	masks := map[int]bool{}
	for _, d := range here {
		if key, ok := local[d.ID]; ok && key.Contains(d.Address) {
			byNetwork[key] = nil
			masks[key.Bits()] = true
		}
	}
	for _, ip := range there {
		if alike[ip] {
			continue
		}
		for bits := range masks {
			key := netip.PrefixFrom(ip, bits).Masked()
			if _, ok := byNetwork[key]; ok {
				byNetwork[key] = append(byNetwork[key], ip)
			}
		}
	}
	need := 2
	if r.rng.Attached {
		need = 1
	}
	for key, ips := range byNetwork {
		var others []netip.Addr
		for some := range slices.Chunk(ips, 100) {
			gateways, err := silence.Gateways(ctx, t.Tx, r.org, r.rng.Space, some)
			if err != nil {
				return err
			}
			for _, ip := range some {
				if !slices.Contains(gateways, ip) {
					others = append(others, ip)
					if len(others) == need+1 {
						break
					}
				}
			}
			if len(others) == need+1 {
				break
			}
		}
		byNetwork[key] = others
	}
	for _, d := range here {
		others, ok := byNetwork[local[d.ID]]
		if !ok {
			continue
		}
		n, read := 0, false
		for _, ip := range others {
			if ip != d.Address {
				n++
				read = read || known[ip]
			}
		}
		// A single unknown router doesn't prove reachability. Neither is that an empty
		// sweep that would cancel independent evidence from the same eye.
		if n >= need || read {
			c := t.contact(d.ID)
			c.looked = latestOf(c.looked, r.started)
		} else if n == 0 && r.header.GetMethod() != envelopev1.Method_METHOD_ENGINE_DISCOVERY {
			c := t.contact(d.ID)
			c.alone = latestOf(c.alone, r.started)
		}
	}
	return nil
}

// writeContacts writes that down, and counts the days on which a device was silent.
func (t *taking) writeContacts(ctx context.Context, org string) error {
	if len(t.contacts) == 0 {
		return nil
	}
	ids := slices.Sorted(maps.Keys(t.contacts)) // everyone locks them in this order
	// A sweep can race a move or a handover. Lock the parents in order and check the assignment again.
	// A reply to a secondary address can also belong to displaced gear, which isn't in net.devices.
	known := make(map[string]deviceRow, len(t.net.devices))
	for _, d := range t.net.devices {
		known[d.ID] = d
	}
	rows, _ := t.Query(ctx, `SELECT infrastructure_device_id, coalesce(poller_eye_id,''), address_space_id, address
		FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = ANY ($2) AND out_of_service_at IS NULL
		ORDER BY infrastructure_device_id COLLATE "C" FOR NO KEY UPDATE`, org, ids)
	var current deviceRow
	ids = ids[:0]
	if _, err := pgx.ForEachRow(rows, []any{&current.ID, &current.Eye, &current.Space, &current.Address}, func() error {
		old, ok := known[current.ID]
		if !ok || old.Eye == current.Eye && old.Address == current.Address && old.Space == current.Space {
			ids = append(ids, current.ID)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: checking which eye reads a device: %w", err)
	}
	if len(ids) == 0 {
		return nil
	}
	var at [8][]*time.Time
	for _, id := range ids {
		c := t.contacts[id]
		for i, v := range []time.Time{c.tried, c.unanswered, c.refused, c.looked, c.alone, c.other, c.there, c.maybe} {
			if v.IsZero() {
				at[i] = append(at[i], nil)
			} else {
				at[i] = append(at[i], &v)
			}
		}
	}
	return silence.Record(ctx, t.Tx, org, ids, at)
}

// noticeSilentGear writes down which of the polled devices that nobody reads are still there, and counts the days of those that
// are looked for.
func (i *Ingest) noticeSilentGear(ctx context.Context, org string, now time.Time) error {
	return i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
		if err := lockSwitches(ctx, tx, org); err != nil {
			return err
		}
		if err := silence.NoteSigns(ctx, tx, org, now); err != nil {
			return err
		}
		return silence.CountSought(ctx, tx, org)
	})
}

// noteUnanswered notes the day on which a device that's read over SNMPv2c was asked and didn't answer. A community string stops
// after enough of those since its last answer, see AddressOver in mayuse. An eye that's off, may not send or has no way there
// hasn't asked. Readings can come in any order, and a clock that jumps makes one such day.
func (r *run) noteUnanswered(ctx context.Context, tx pgx.Tx, device string) error {
	if r.header.GetComplete() || rowCount(r.rows) > 0 || !slices.ContainsFunc(r.header.GetErrors(), func(e *envelopev1.SnapshotError) bool {
		// What can't be understood, or turns the question down, is no answer from whoever this is for.
		return slices.Contains([]envelopev1.SnapshotErrorCode{envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER}, e.GetCode())
	}) {
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO infrastructure_unanswered_days AS u (org_id, infrastructure_device_id, day, at)
		SELECT s.org_id, s.infrastructure_device_id, ($3::timestamptz AT TIME ZONE 'UTC')::date, $3 FROM infrastructure_snmp s WHERE s.org_id = $1 AND s.infrastructure_device_id = $2 AND s.version <> 'v3'
		ON CONFLICT (org_id, infrastructure_device_id, day) DO UPDATE SET at = EXCLUDED.at WHERE u.at < EXCLUDED.at`, r.org, device, r.started); err != nil {
		return fmt.Errorf("ingest: noting a day without an answer: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM infrastructure_unanswered_days u USING infrastructure_state t WHERE u.org_id = $1 AND u.infrastructure_device_id = $2
		AND t.org_id = $1 AND t.infrastructure_device_id = $2 AND u.at <= t.answered_at`, r.org, device); err != nil {
		return fmt.Errorf("ingest: starting the days without an answer again: %w", err)
	}
	return nil
}
