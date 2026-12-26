package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/classify/devices"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/called"
	"github.com/melonsmasher/panoptes/internal/identity/conventions"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/whose"
	"github.com/melonsmasher/panoptes/internal/notifier/rules"
	"github.com/melonsmasher/panoptes/internal/oui"
	resultsdb "github.com/melonsmasher/panoptes/internal/results"
	"github.com/melonsmasher/panoptes/internal/vulns"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
)

const (
	// maxAsked is how many devices can be asked about at a time, and maxLikelySame how many are suggested to
	// be the same as one of them. A name that more than that have says nothing about any of them.
	maxAsked, maxLikelySame = 100, 5
	// maxDecisions is how many decisions about a device are listed, and maxSplitOff how much can be split off.
	maxDecisions, maxSplitOff = 100, 200
)

type sameDeviceService struct{ *Server }

// settlingAddress is what somebody does who has to confirm who they are for it.
const settlingAddress = "deciding who has the address of a switch"

// settles is for whatever makes one device of two. While two say that they have the address of a switch that's read, its
// login may be kept back. If somebody says that the two are one, it goes out again, to whichever of them answers.
func (s *Server) settles(ctx context.Context, tx pgx.Tx, a, b string) error {
	if !ctx.Value(progressKey{}).(*inProgress).rule.mayAsk {
		return nil // a preview changes nothing
	}
	is, err := mayuse.InContest(ctx, tx, caller(ctx).orgID, a, b)
	if err != nil {
		return err
	}
	if is && !caller(ctx).may(admins) {
		return refuse(connect.CodePermissionDenied, "deciding who has the address of a switch takes an administrator")
	}
	return s.asksIf(ctx, is, settlingAddress)
}

// newInventory is what changes which device is which, by the same rules as the role ingest.
func newInventory(pool *pgxpool.Pool) (*inventory.Store, *identity.Engine, error) {
	engine, err := identity.New(identity.Config{NewID: db.NewID})
	if err != nil {
		return nil, nil, fmt.Errorf("api: %w", err)
	}
	return inventory.New(pool, inventory.Config{
		Vendor: func(m identity.MAC) string { return oui.Embedded().Lookup(m).Name },
		Enrich: func(ctx context.Context, tx pgx.Tx, org identity.OrgID, r identity.EnrichRequest) error {
			return resultsdb.Ask(ctx, tx, org, r.Device, r.Space, r.Reason)
		},
	}), engine, nil
}

// errOnlyAsked ends a transaction that was only there to see what would come out.
var errOnlyAsked = errors.New("this was only a preview")

// preview runs fn as if it were a change, and takes everything back. So a preview can't say anything else
// than what would really happen.
func (s *Server) preview(ctx context.Context, fn func(ctx context.Context, tx *inventory.Tx) error) error {
	err := s.inventory.Update(ctx, identity.OrgID(caller(ctx).orgID), func(ctx context.Context, tx *inventory.Tx) error {
		if err := fn(ctx, tx); err != nil {
			return err
		}
		return errOnlyAsked
	})
	if errors.Is(err, errOnlyAsked) {
		return nil
	}
	return err
}

// decide is Server.write for changes of which device is which.
func (s *Server) decide(ctx context.Context, fn func(ctx context.Context, tx *inventory.Tx) error) error {
	// Whoever signed in on one of them has signed in on another one now.
	defer s.whoseSoon()
	orgID := caller(ctx).orgID
	return s.inventory.Update(ctx, identity.OrgID(orgID), func(ctx context.Context, tx *inventory.Tx) error {
		// The caller first and then the settings, as everybody does.
		return writeIn(ctx, tx, lockCaller(ctx), func(pgx.Tx) error {
			if err := server.LockSettings(ctx, tx, orgID); err != nil {
				return err
			}
			if err := fn(ctx, tx); err != nil {
				return err
			}
			// If a device was read over SNMP, that's over, and its eye is marked. Its config is for the Finisher, as when a device
			// is deleted: writing it takes everything that the eye reads, and devices are locked here already.
			if _, err := tx.Exec(ctx, `SELECT pg_notify('eye_config_incomplete', '') WHERE EXISTS (SELECT FROM eyes WHERE org_id = $1 AND config_incomplete_since IS NOT NULL)`, orgID); err != nil {
				return fmt.Errorf("having the configs of eyes finished: %w", err)
			}
			return nil
		})
	})
}

// said is what people have said about a device.
type said struct {
	Name  string   `json:"name"`
	Tags  []string `json:"tags"`
	Notes string   `json:"notes"`
	Known bool     `json:"known"`
	Type  string   `json:"type"`
	// Facts are its maker, model and system, as far as somebody said so. It's nil in records from before people could.
	Facts map[string]string `json:"facts"`
}

func (o *outline) said() said {
	return said{Name: o.ownName, Tags: append([]string{}, o.GetTags()...), Notes: o.GetNotes(), Known: o.GetKnown(), Type: o.GetType(), Facts: o.facts}
}

// outline is what a device is, in the transaction that asks.
type outline struct {
	*apiv1.DeviceOutline
	id, kind string
	// ownName is the one that a person gave it.
	ownName string
	// facts are what people said about its maker, model and system.
	facts map[string]string
}

func outlineOf(ctx context.Context, q db.Querier, orgID, id string) (*outline, error) {
	o := &outline{DeviceOutline: &apiv1.DeviceOutline{Device: &apiv1.Named{Id: id}}, id: id}
	fail := func(err error) (*outline, error) { return nil, fmt.Errorf("reading a device: %w", err) }
	var status string
	var siteID, site *string
	var first, last time.Time
	var randomized bool
	if err := q.QueryRow(ctx, `
		SELECT coalesce(`+calledName+`, ''), d.kind, d.status, s.site_id, s.name, d.notes, d.known, d.first_seen, d.last_seen, d.randomized,
			EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = $1 AND i.device_id = $2),
			ARRAY(SELECT t.tag FROM device_tags t WHERE t.org_id = $1 AND t.device_id = $2 ORDER BY t.tag),
			coalesce((SELECT n.name FROM device_names n WHERE n.org_id = $1 AND n.device_id = $2 AND n.source = 'user'), '')
		FROM devices d LEFT JOIN sites s ON s.org_id = d.org_id AND s.site_id = d.site_id WHERE d.org_id = $1 AND d.device_id = $2`, orgID, id).
		Scan(&o.Device.Name, &o.kind, &status, &siteID, &site, &o.Notes, &o.Known, &first, &last, &randomized, &o.Polled, &o.Tags, &o.ownName); err != nil {
		return fail(err)
	}
	if o.Status = statuses[status]; o.kind == string(identity.KindProvisional) && status == string(identity.StatusActive) {
		o.Status = apiv1.Status_STATUS_PROVISIONAL
	}
	if siteID != nil {
		o.Site = &apiv1.Named{Id: *siteID, Name: *site}
	}
	o.FirstSeenAt, o.LastSeenAt = timestamp(&first), timestamp(&last)
	var err error
	if o.Type, err = devices.Chosen(ctx, q, identity.OrgID(orgID), identity.DeviceID(id)); err != nil {
		return nil, err
	}
	if o.facts, err = devices.ChosenFacts(ctx, q, identity.OrgID(orgID), identity.DeviceID(id)); err != nil {
		return nil, err
	}

	rows, err := q.Query(ctx, `SELECT name FROM device_names WHERE org_id = $1 AND device_id = $2 GROUP BY name
		ORDER BY min(array_position(ARRAY['user', 'dhcp', 'lease', 'sign_in', 'mdns', 'netbios', 'rdns'], source)), max(last_seen) DESC, name`, orgID, id)
	if err != nil {
		return fail(err)
	}
	if o.Names, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return fail(err)
	}
	macs, err := conventions.Rules(ctx, q, orgID)
	if err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `SELECT m.mac::text, m.vendor, m.address_space_id, coalesce(s.name, '') FROM device_macs m
		LEFT JOIN address_spaces s ON s.org_id = m.org_id AND s.address_space_id = m.address_space_id WHERE m.org_id = $1 AND m.device_id = $2 ORDER BY m.mac, m.address_space_id`, orgID, id)
	if err != nil {
		return fail(err)
	}
	if o.MacAddresses, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.DeviceOutline_MacAddress, error) {
		m, spaceID, space := &apiv1.DeviceOutline_MacAddress{}, "", ""
		if err := row.Scan(&m.Mac, &m.Vendor, &spaceID, &space); err != nil {
			return nil, err
		}
		parsed, err := identity.ParseMAC(m.GetMac())
		if err != nil {
			return nil, err
		}
		m.Randomized = randomized || m.GetVendor() == "" && macs.Classify(parsed) == identity.MACRandomized
		if spaceID != "" {
			m.AddressSpace = &apiv1.Named{Id: spaceID, Name: space}
		}
		return m, nil
	}); err != nil {
		return fail(err)
	}
	rows, err = q.Query(ctx, `SELECT host(b.ip), b.address_space_id, s.name, coalesce(b.mac::text, '') FROM bindings b JOIN address_spaces s USING (org_id, address_space_id)
		WHERE b.org_id = $1 AND b.device_id = $2 AND b.closed_at IS NULL ORDER BY family(b.ip), b.ip, s.name`, orgID, id)
	if err != nil {
		return fail(err)
	}
	if o.IpAddresses, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.DeviceOutline_IpAddress, error) {
		a := &apiv1.DeviceOutline_IpAddress{AddressSpace: &apiv1.Named{}}
		return a, row.Scan(&a.Ip, &a.AddressSpace.Id, &a.AddressSpace.Name, &a.Mac)
	}); err != nil {
		return fail(err)
	}
	return o, nil
}

// bothAtOnce is an SQL expression: whether two devices have been heard at the same time. That's a MAC address of
// each, within the same stretch of time. Its arguments are expressions, too, with aliases other than has,
// seen and stretch.
func bothAtOnce(a, b string) string {
	heard := func(device string) string {
		return `SELECT (stretch ->> 'from')::timestamptz AS since, (stretch ->> 'until')::timestamptz AS until
			FROM device_macs has, jsonb_array_elements(has.presence) seen, jsonb_array_elements(CASE jsonb_typeof(seen -> 'spans') WHEN 'array' THEN seen -> 'spans' ELSE '[]' END) stretch
			WHERE has.org_id = $1 AND has.device_id = ` + device
	}
	return `EXISTS (SELECT 1 FROM (` + heard(a) + `) x JOIN (` + heard(b) + `) y ON x.since < y.until AND y.since < x.until)`
}

// had returns what a device would take along: its MAC addresses, and the addresses without one.
func had(ctx context.Context, tx pgx.Tx, orgID, id string) (off identity.SplitOff, err error) {
	rows, _ := tx.Query(ctx, `SELECT mac::text, address_space_id FROM device_macs WHERE org_id = $1 AND device_id = $2 ORDER BY mac, address_space_id`, orgID, id)
	var mac, space string
	if _, err := pgx.ForEachRow(rows, []any{&mac, &space}, func() error {
		m, err := identity.ParseMAC(mac)
		off.MACs = append(off.MACs, identity.OwnedMAC{MAC: m, Space: identity.SpaceID(space)})
		return err
	}); err != nil {
		return off, fmt.Errorf("reading a device's MAC addresses: %w", err)
	}
	rows, _ = tx.Query(ctx, `SELECT DISTINCT address_space_id, ip FROM bindings WHERE org_id = $1 AND device_id = $2 AND mac IS NULL ORDER BY 1, 2`, orgID, id)
	var ip netip.Addr
	if _, err := pgx.ForEachRow(rows, []any{&space, &ip}, func() error {
		off.Addrs = append(off.Addrs, identity.AddrKey{Space: identity.SpaceID(space), IP: ip})
		return nil
	}); err != nil {
		return off, fmt.Errorf("reading a device's addresses: %w", err)
	}
	return off, nil
}

// operate runs one of the engine's operations on some devices, and writes what comes of it. The devices are
// locked from then on.
func (s *Server) operate(ctx context.Context, tx *inventory.Tx, ids []string, prepare func() error, op func(e *identity.Engine, st *identity.State) (*identity.Changes, error)) error {
	return s.operateOn(ctx, tx, func(e *identity.Engine) (*identity.State, error) {
		var list []identity.DeviceID
		for _, id := range ids {
			list = append(list, identity.DeviceID(id))
		}
		return e.LoadDevices(ctx, tx, identity.OrgID(caller(ctx).orgID), list...)
	}, prepare, op)
}

// operateOn is operate for what load reads, and locks.
func (s *Server) operateOn(ctx context.Context, tx *inventory.Tx, load func(e *identity.Engine) (*identity.State, error), prepare func() error, op func(e *identity.Engine, st *identity.State) (*identity.Changes, error)) error {
	orgID := caller(ctx).orgID
	macs, err := conventions.Rules(ctx, tx, orgID)
	if err != nil {
		return err
	}
	engine := s.engine.With(macs)
	st, err := load(engine)
	if err != nil {
		return fmt.Errorf("loading devices: %w", err)
	}
	if err := prepare(); err != nil {
		return err
	}
	ch, err := op(engine, st)
	switch {
	case errors.Is(err, identity.ErrMerged), errors.Is(err, identity.ErrNotMerged):
		return inventory.ErrConflict // somebody was faster; then this starts over
	case errors.Is(err, identity.ErrLastMAC):
		return refuse(connect.CodeFailedPrecondition, "nothing would be left of the device: it needs a MAC address")
	case errors.Is(err, identity.ErrOneAddress):
		return refuse(connect.CodeFailedPrecondition, "an address without a MAC address is a device of its own, so they can only be split off one by one")
	case errors.Is(err, identity.ErrNotSeen):
		return refuse(connect.CodeFailedPrecondition, "nobody has seen all of that by itself in that address space, so there's nothing yet that could be a device of its own")
	case errors.Is(err, identity.ErrNothingSeen):
		return refuse(connect.CodeFailedPrecondition, "nobody has seen what would be left of the device, so nobody could tell whether it's still there")
	case errors.Is(err, identity.ErrNotOwned):
		return refuse(connect.CodeFailedPrecondition, "the device doesn't have all of that any more")
	case err != nil:
		return err
	}
	if err := tx.Write(ctx, ch); err != nil {
		return err
	}
	for _, change := range ch.Devices {
		if err := devices.UserEdit(ctx, tx, identity.OrgID(orgID), change.Device.ID); err != nil {
			return err
		}
	}
	return nil
}

// follow has what others know about a device go with the part that isn't its own any more.
//
// d is the merge that's undone, or nil for a split.
func follow(ctx context.Context, tx *inventory.Tx, orgID, from, to string, d *decision) error {
	org, a, b := identity.OrgID(orgID), identity.DeviceID(from), identity.DeviceID(to)
	var rec *inventory.Record
	var since time.Time
	if d != nil {
		rec, since = d.Record, d.At
	}
	// What's suppressed goes by the services, so those come first.
	if err := resultsdb.Parted(ctx, tx, org, a, b, rec); err != nil {
		return err
	}
	return errors.Join(vulns.Parted(ctx, tx, org, a, b, since), rules.Parted(ctx, tx, orgID, from, to))
}

// merger is what merging two devices does, whether it's meant or only asked about.
type merger struct {
	stays, goes, merged *outline
	swapped, atOnce     bool
	had                 identity.SplitOff
	past                identity.Past
	record              *inventory.Record
	polled              *polledPair // if both are records of one switch
}

// anyway is for merging two devices whatever was decided before.
func anyway() error { return nil }

// merge makes one device of two. first can refuse that, once the devices are locked.
func (s *Server) merge(ctx context.Context, tx *inventory.Tx, a, b string, first func() error) (*merger, error) {
	orgID := caller(ctx).orgID
	a, b, err := resolveTwo(ctx, tx, orgID, a, b)
	if err != nil {
		return nil, err
	}
	if err := s.settles(ctx, tx, a, b); err != nil {
		return nil, err
	}
	m := &merger{}
	if err := lockIfPolled(ctx, tx, orgID, a, b); err != nil {
		return nil, err
	}
	prepare := func() (err error) {
		if err := first(); err != nil {
			return err
		}
		if m.stays, err = outlineOf(ctx, tx, orgID, a); err != nil {
			return err
		}
		if m.goes, err = outlineOf(ctx, tx, orgID, b); err != nil {
			return err
		}
		const polled, provisional = string(identity.KindInfrastructure), string(identity.KindProvisional)
		switch x, y := m.stays, m.goes; {
		case x.GetSite() != nil && y.GetSite() != nil && x.GetSite().GetId() != y.GetSite().GetId():
			return refuse(connect.CodeFailedPrecondition, "one is at %s and the other at %s, so they can't be the same device", x.GetSite().GetName(), y.GetSite().GetName())
		case x.kind == polled && y.kind == polled:
			first, err := polledAs(ctx, tx, orgID, a)
			if err != nil {
				return err
			}
			second, err := polledAs(ctx, tx, orgID, b)
			if err != nil {
				return err
			}
			var stays string
			if stays, m.polled, err = oneSwitch(first, second); err != nil {
				return err
			}
			m.polled.at = s.now()
			if stays == b {
				m.stays, m.goes, m.swapped = y, x, true
			}
			if m.polled.stops && levels[caller(ctx).role] < admins {
				return refuse(connect.CodePermissionDenied, "Panoptes reads both of these switches, and stops reading one of them once they're one; that takes an administrator")
			}
		case y.kind == polled, x.kind == provisional && y.kind != provisional:
			m.stays, m.goes, m.swapped = y, x, true
		case x.kind == provisional:
			return refuse(connect.CodeFailedPrecondition, "nobody knows a MAC address of either, so Panoptes couldn't recognize the device")
		}
		if m.had, err = had(ctx, tx, orgID, m.goes.id); err != nil {
			return err
		}
		stays, goes := identity.DeviceID(m.stays.id), identity.DeviceID(m.goes.id)
		list, err := tx.Devices(ctx, identity.OrgID(orgID), nil, []identity.DeviceID{stays, goes})
		if err != nil || len(list) != 2 {
			return fmt.Errorf("reading the past of a device: %w", errors.Join(err, inventory.ErrConflict))
		}
		if list[0].ID != stays {
			slices.Reverse(list)
		}
		m.past = list[0].Past(&list[1])
		if m.record, err = tx.Record(ctx, stays, goes); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT `+bothAtOnce("$2", "$3"), orgID, a, b).Scan(&m.atOnce); err != nil {
			return fmt.Errorf("comparing when two devices were there: %w", err)
		}
		return nil
	}
	if err := s.operate(ctx, tx, []string{a, b}, prepare, func(e *identity.Engine, st *identity.State) (*identity.Changes, error) {
		if m.polled != nil {
			return e.MergePolled(st, identity.DeviceID(m.goes.id), identity.DeviceID(m.stays.id), s.now())
		}
		return e.Merge(st, identity.DeviceID(m.goes.id), identity.DeviceID(m.stays.id), s.now())
	}); err != nil {
		return nil, err
	}
	if m.polled != nil {
		if err := m.polled.join(ctx, tx, orgID, m.stays.id); err != nil {
			return nil, err
		}
		if err := m.record.KeepPolled(m.polled); err != nil {
			return nil, err
		}
		if m.polled.eye != "" {
			if err := s.tellEyes(ctx, tx, orgID, m.polled.eye); err != nil {
				return nil, err
			}
		}
	}
	m.merged, err = outlineOf(ctx, tx, orgID, m.stays.id)
	return m, err
}

// resolveTwo is resolve for two devices that have to be different ones.
func resolveTwo(ctx context.Context, q db.Querier, orgID, a, b string) (x, y string, err error) {
	if x, err = resolve(ctx, q, orgID, a); err != nil {
		return "", "", err
	}
	if y, err = resolve(ctx, q, orgID, b); err != nil {
		return "", "", err
	}
	if x == y {
		return "", "", refuse(connect.CodeFailedPrecondition, "that's one device already")
	}
	return x, y, nil
}

// PreviewMerge implements the service.
func (s sameDeviceService) PreviewMerge(ctx context.Context, req *connect.Request[apiv1.PreviewMergeRequest]) (*connect.Response[apiv1.PreviewMergeResponse], error) {
	var m *merger
	if err := s.preview(ctx, func(ctx context.Context, tx *inventory.Tx) (err error) {
		m, err = s.merge(ctx, tx, req.Msg.GetDeviceId(), req.Msg.GetOtherDeviceId(), anyway)
		return err
	}); err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.PreviewMergeResponse{
		Device: m.stays.DeviceOutline, Other: m.goes.DeviceOutline, Merged: m.merged.DeviceOutline, Swapped: m.swapped, BothAtOnce: m.atOnce,
	}), nil
}

// saidThen is what people had said when they merged two devices, and what came of it.
type saidThen struct {
	Device said `json:"device"`
	Other  said `json:"other"`
	Merged said `json:"merged"`
}

type heldAddr struct {
	space string
	ip    netip.Addr
}

// sharedHeldAddresses returns every (address_space_id, ip) with an active address contest or
// silent-eye contest hold where BOTH devices a and b were associated with that address before a
// merge (via switch device_id, bindings, binding_history, or addresses.contests).
func sharedHeldAddresses(ctx context.Context, tx *inventory.Tx, orgID, a, b string) ([]heldAddr, error) {
	wasAt := func(param string) string {
		return `(EXISTS (SELECT 1 FROM infrastructure_devices d WHERE d.org_id = $1 AND d.address_space_id = cand.address_space_id AND d.address = cand.ip AND d.device_id = ` + param + `)
			OR EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = cand.address_space_id AND b.ip = cand.ip AND b.device_id = ` + param + `)
			OR EXISTS (SELECT 1 FROM binding_history bh WHERE bh.org_id = $1 AND bh.address_space_id = cand.address_space_id AND bh.ip = cand.ip AND bh.device_id = ` + param + `)
			OR EXISTS (SELECT 1 FROM addresses n, jsonb_array_elements(n.contests) c, device_macs m
				WHERE n.org_id = $1 AND n.address_space_id = cand.address_space_id AND n.ip = cand.ip
					AND m.org_id = $1 AND m.address_space_id IN ('', cand.address_space_id) AND m.device_id = ` + param + ` AND c -> 'macs' ? m.mac::text))`
	}
	rows, err := tx.Query(ctx, `WITH cand AS (
			SELECT address_space_id, ip FROM addresses WHERE org_id = $1 AND contest_until IS NOT NULL
			UNION
			SELECT d.address_space_id, d.address AS ip FROM infrastructure_devices d
			JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
			WHERE s.org_id = $1 AND s.contest_held_at IS NOT NULL
		)
		SELECT cand.address_space_id, cand.ip FROM cand
		WHERE `+wasAt("$2")+` AND `+wasAt("$3"), orgID, a, b)
	if err != nil {
		return nil, fmt.Errorf("finding contested addresses shared by merged devices: %w", err)
	}
	var out []heldAddr
	var h heldAddr
	if _, err := pgx.ForEachRow(rows, []any{&h.space, &h.ip}, func() error {
		h.ip = h.ip.Unmap()
		out = append(out, h)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading contested addresses shared by merged devices: %w", err)
	}
	return out, nil
}

// clearSilentContestHold clears leftover addresses.contest_until / contests and
// infrastructure_snmp.contest_held_at after a password-confirmed merge (or undo of a split)
// brings two devices that were BOTH at that address back into one, provided no open contested
// binding or unmerged third device still contests that address.
func clearSilentContestHold(ctx context.Context, tx *inventory.Tx, orgID string, shared []heldAddr) error {
	for _, h := range shared {
		if _, err := tx.Exec(ctx, `UPDATE addresses n SET contest_until = NULL, contests = '[]'
			WHERE n.org_id = $1 AND n.address_space_id = $2 AND n.ip = $3 AND n.contest_until IS NOT NULL
				AND NOT EXISTS (SELECT 1 FROM bindings ob WHERE ob.org_id = $1 AND ob.address_space_id = n.address_space_id AND ob.ip = n.ip AND ob.closed_at IS NULL AND ob.contested)
				AND (SELECT count(DISTINCT coalesce(
					(SELECT m.device_id FROM device_macs m WHERE m.org_id = $1 AND m.mac = c_mac::macaddr AND m.address_space_id IN ('', n.address_space_id) ORDER BY m.address_space_id DESC LIMIT 1),
					c_mac))
					FROM jsonb_array_elements(n.contests) c, jsonb_array_elements_text(c -> 'macs') AS c_mac) <= 1`,
			orgID, h.space, h.ip); err != nil {
			return fmt.Errorf("clearing settled address contest after merge: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE infrastructure_snmp s SET contest_held_at = NULL
			FROM infrastructure_devices d
			WHERE s.org_id = $1 AND s.contest_held_at IS NOT NULL
				AND d.org_id = s.org_id AND d.infrastructure_device_id = s.infrastructure_device_id
				AND d.address_space_id = $2 AND d.address = $3
				AND NOT EXISTS (SELECT 1 FROM bindings ob WHERE ob.org_id = $1 AND ob.address_space_id = d.address_space_id AND ob.ip = d.address AND ob.closed_at IS NULL AND ob.contested)
				AND NOT EXISTS (SELECT 1 FROM addresses n WHERE n.org_id = $1 AND n.address_space_id = d.address_space_id AND n.ip = d.address AND n.contest_until IS NOT NULL)`,
			orgID, h.space, h.ip); err != nil {
			return fmt.Errorf("clearing silent contest hold after merge: %w", err)
		}
	}
	return nil
}

// mergeAnew makes one device of two, and writes down that somebody has said so.
func (s *Server) mergeAnew(ctx context.Context, tx *inventory.Tx, a, b string, first func() error) (*merger, *decision, error) {
	who := caller(ctx)
	ra, rb, err := resolveTwo(ctx, tx, who.orgID, a, b)
	if err != nil {
		return nil, nil, err
	}
	shared, err := sharedHeldAddresses(ctx, tx, who.orgID, ra, rb)
	if err != nil {
		return nil, nil, err
	}
	m, err := s.merge(ctx, tx, ra, rb, first)
	if err != nil {
		return nil, nil, err
	}
	// If somebody has said that they're two, that's over.
	if _, err := tx.Exec(ctx, `UPDATE device_decisions SET undone_by = $4, undone_at = $5
		WHERE org_id = $1 AND kind = 'apart' AND undone_at IS NULL AND (device_id, other_device_id) IN (($2, $3), ($3, $2))`, who.orgID, m.stays.id, m.goes.id, who.id, s.now()); err != nil {
		return nil, nil, fmt.Errorf("taking back that two devices are two: %w", err)
	}
	if err := clearSilentContestHold(ctx, tx, who.orgID, shared); err != nil {
		return nil, nil, err
	}
	d := &decision{Kind: "merge", Device: m.stays.id, Other: m.goes.id, OtherName: m.goes.GetDevice().GetName(), Had: &m.had, Past: &m.past, Record: m.record,
		Said: &saidThen{m.stays.said(), m.goes.said(), m.merged.said()}}
	if err := s.keep(ctx, tx, d); err != nil {
		return nil, nil, err
	}
	return m, d, nil
}

// MergeDevices implements the service.
func (s sameDeviceService) MergeDevices(ctx context.Context, req *connect.Request[apiv1.MergeDevicesRequest]) (*connect.Response[apiv1.MergeDevicesResponse], error) {
	resp := &apiv1.MergeDevicesResponse{}
	if err := s.decide(ctx, func(ctx context.Context, tx *inventory.Tx) error {
		m, d, err := s.mergeAnew(ctx, tx, req.Msg.GetDeviceId(), req.Msg.GetOtherDeviceId(), anyway)
		if err != nil {
			return err
		}
		resp.DeviceId, resp.DecisionId = m.stays.id, d.ID
		return s.record(ctx, tx, logged{"device.merged", m.stays.id, m.merged.GetDevice().GetName(), compare(nil, facts{"other": d.OtherName, "addresses": inWords(d.Had)})})
	}); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// splitter is what splitting a device does.
type splitter struct {
	device, left, off *outline
	// undid is the merge that it takes back, if it does.
	undid  *decision
	shared []sharedTime
}

// split makes a device of its own out of a part of one.
func (s *Server) split(ctx context.Context, tx *inventory.Tx, id string, off identity.SplitOff) (*splitter, error) {
	orgID := caller(ctx).orgID
	id, err := resolve(ctx, tx, orgID, id)
	if err != nil {
		return nil, err
	}
	x, made := &splitter{}, ""
	d, err := brought(ctx, tx, orgID, id, off)
	prepare := func() (err error) {
		// Until the devices were locked, somebody else could have merged, split or undone something.
		again, err := brought(ctx, tx, orgID, id, off)
		if err != nil {
			return err
		}
		if (d == nil) != (again == nil) || d != nil && d.ID != again.ID {
			return inventory.ErrConflict // then this starts over
		}
		x.device, err = outlineOf(ctx, tx, orgID, id)
		return err
	}
	switch {
	case err != nil:
		return nil, err
	case d != nil:
		made, x.undid = d.Other, d
		if _, err = s.takeAlong(ctx, tx, d); err == nil {
			x.shared, err = s.unmerge(ctx, tx, id, d, prepare)
		}
	default:
		if err = s.operate(ctx, tx, []string{id}, prepare, func(e *identity.Engine, st *identity.State) (*identity.Changes, error) {
			n, ch, err := e.Split(st, identity.DeviceID(id), off, s.now())
			made = string(n)
			if err == nil {
				x.shared = sharedIn(ch)
			}
			return ch, err
		}); err == nil {
			err = follow(ctx, tx, orgID, id, made, nil)
		}
	}
	if err != nil {
		return nil, err
	}
	if x.left, err = outlineOf(ctx, tx, orgID, id); err != nil {
		return nil, err
	}
	x.off, err = outlineOf(ctx, tx, orgID, made)
	return x, err
}

// brought returns the merge that brought just what's to be split off, or nil. Then it's that device again: it gets its
// ID back, with its events and all that people had said about it. That only goes for the newest decision about a device,
// as for undoing one, because what was said since then would get lost otherwise.
func brought(ctx context.Context, tx pgx.Tx, orgID, id string, off identity.SplitOff) (*decision, error) {
	rows, _ := tx.Query(ctx, itsParts+`SELECT d.decision_id, d.device_id, d.other_device_id, d.other_name, d.had, d.past, d.said, d.record, d.decided_at FROM device_decisions d
		WHERE `+concerns+` AND d.kind = 'merge' AND d.other_device_id IN (SELECT id FROM ids) AND NOT `+newerSQL, orgID, id)
	merges, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*decision, error) {
		d := &decision{Kind: "merge"}
		return d, row.Scan(&d.ID, &d.Device, &d.Other, &d.OtherName, &d.Had, &d.Past, &d.Said, &d.Record, &d.At)
	})
	if err != nil {
		return nil, fmt.Errorf("looking for the merge that a split undoes: %w", err)
	}
	if len(merges) == 0 {
		return nil, nil //nolint:nilnil // it's a split like any other
	}
	now, err := had(ctx, tx, orgID, id)
	if err != nil {
		return nil, err
	}
	var open []identity.AddrKey // the ones without a MAC address that it still has
	rows, _ = tx.Query(ctx, `SELECT address_space_id, ip FROM bindings WHERE org_id = $1 AND device_id = $2 AND mac IS NULL AND closed_at IS NULL`, orgID, id)
	var k identity.AddrKey
	if _, err := pgx.ForEachRow(rows, []any{(*string)(&k.Space), &k.IP}, func() error { open = append(open, k); return nil }); err != nil {
		return nil, fmt.Errorf("reading a device's addresses: %w", err)
	}
	same := func(a, b identity.SplitOff) bool {
		return len(a.MACs) == len(b.MACs) && len(a.Addrs) == len(b.Addrs) &&
			!slices.ContainsFunc(a.MACs, func(m identity.OwnedMAC) bool { return !slices.Contains(b.MACs, m) }) &&
			!slices.ContainsFunc(a.Addrs, func(k identity.AddrKey) bool { return !slices.Contains(b.Addrs, k) })
	}
	for _, d := range merges {
		left := d.Had.Left(now.MACs)
		left.Addrs = slices.DeleteFunc(slices.Clone(left.Addrs), func(k identity.AddrKey) bool { return !slices.Contains(open, k) })
		if same(left, off) {
			return d, nil
		}
	}
	return nil, nil //nolint:nilnil // it's a split like any other
}

// splitOff checks what's to be split off.
func splitOff(m *apiv1.SplitOff) (off identity.SplitOff, err error) {
	if n := len(m.GetMacs()) + len(m.GetAddresses()); n == 0 || n > maxSplitOff {
		return off, refuse(connect.CodeInvalidArgument, "say what to split off: between 1 and %d addresses", maxSplitOff)
	}
	for _, x := range m.GetMacs() {
		mac, err := identity.ParseMAC(x.GetMac())
		if err != nil {
			return off, refuse(connect.CodeInvalidArgument, "%q isn't a MAC address", x.GetMac())
		}
		if one := (identity.OwnedMAC{MAC: mac, Space: identity.SpaceID(x.GetAddressSpaceId())}); !slices.Contains(off.MACs, one) {
			off.MACs = append(off.MACs, one)
		}
	}
	for _, x := range m.GetAddresses() {
		ip, err := netip.ParseAddr(x.GetIp())
		if err != nil || ip.Zone() != "" {
			return off, refuse(connect.CodeInvalidArgument, "%q isn't an IP address", x.GetIp())
		}
		if one := (identity.AddrKey{Space: identity.SpaceID(x.GetAddressSpaceId()), IP: ip.Unmap()}); !slices.Contains(off.Addrs, one) {
			off.Addrs = append(off.Addrs, one)
		}
	}
	return off, nil
}

// PreviewSplit implements the service.
func (s sameDeviceService) PreviewSplit(ctx context.Context, req *connect.Request[apiv1.PreviewSplitRequest]) (*connect.Response[apiv1.PreviewSplitResponse], error) {
	off, err := splitOff(req.Msg.GetOff())
	if err != nil {
		return nil, err
	}
	var x *splitter
	if err := s.preview(ctx, func(ctx context.Context, tx *inventory.Tx) (err error) {
		x, err = s.split(ctx, tx, req.Msg.GetDeviceId(), off)
		return err
	}); err != nil {
		return nil, err
	}
	x.off.Device.Id = "" // it was only made to look at
	shared, err := inTimes(ctx, s.pool, caller(ctx).orgID, x.shared)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.PreviewSplitResponse{Device: x.device.DeviceOutline, Left: x.left.DeviceOutline, Off: x.off.DeviceOutline, Shared: shared}), nil
}

// SplitDevice implements the service.
func (s sameDeviceService) SplitDevice(ctx context.Context, req *connect.Request[apiv1.SplitDeviceRequest]) (*connect.Response[apiv1.SplitDeviceResponse], error) {
	off, err := splitOff(req.Msg.GetOff())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.SplitDeviceResponse{}
	if err := s.decide(ctx, func(ctx context.Context, tx *inventory.Tx) error {
		x, err := s.split(ctx, tx, req.Msg.GetDeviceId(), off)
		if err != nil {
			return err
		}
		d := decision{Kind: "split", Device: x.device.id, Other: x.off.id, OtherName: x.off.GetDevice().GetName(), Had: &off, Shared: x.shared}
		if x.undid != nil {
			// They're as they were, so nothing is in the way of undoing what was before the merge. What's left of it is
			// that somebody has said that they're two.
			if err := s.undone(ctx, tx, x.undid.ID, x.shared); err != nil {
				return err
			}
			d.Kind, d.Had, d.Shared, d.Instead = "apart", nil, nil, x.undid.ID
		}
		if err := s.keep(ctx, tx, &d); err != nil {
			return err
		}
		resp.NewDeviceId, resp.DecisionId = x.off.id, d.ID
		if resp.Shared, err = inTimes(ctx, tx, caller(ctx).orgID, x.shared); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"device.split", x.device.id, x.left.GetDevice().GetName(), compare(nil, facts{"other": d.OtherName, "addresses": inWords(&off)})})
	}); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// KeepApart implements the service.
func (s sameDeviceService) KeepApart(ctx context.Context, req *connect.Request[apiv1.KeepApartRequest]) (*connect.Response[apiv1.KeepApartResponse], error) {
	resp := &apiv1.KeepApartResponse{}
	if err := s.write(ctx, func(tx pgx.Tx) error {
		orgID := caller(ctx).orgID
		a, b, err := resolveTwo(ctx, tx, orgID, req.Msg.GetDeviceId(), req.Msg.GetOtherDeviceId())
		if err != nil {
			return err
		}
		// The devices' rows make two of these take turns.
		if _, err := tx.Exec(ctx, `SELECT FROM devices WHERE org_id = $1 AND device_id IN ($2, $3) ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE`, orgID, a, b); err != nil {
			return fmt.Errorf("locking two devices: %w", err)
		}
		err = tx.QueryRow(ctx, `SELECT decision_id FROM device_decisions WHERE org_id = $1 AND kind = 'apart' AND undone_at IS NULL
			AND (device_id, other_device_id) IN (($2, $3), ($3, $2)) LIMIT 1`, orgID, a, b).Scan(&resp.DecisionId)
		if err == nil {
			leaveOut(ctx) // it's known already
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("looking for a decision: %w", err)
		}
		name, err := deviceNamed(ctx, tx, orgID, a)
		if err != nil {
			return err
		}
		d := decision{Kind: "apart", Device: a, Other: b}
		if d.OtherName, err = deviceNamed(ctx, tx, orgID, b); err != nil {
			return err
		}
		if err := s.keep(ctx, tx, &d); err != nil {
			return err
		}
		off, err := had(ctx, tx, orgID, b)
		if err != nil {
			return err
		}
		resp.DecisionId = d.ID
		return s.record(ctx, tx, logged{"device.kept_apart", a, name, compare(nil, facts{"other": d.OtherName, "addresses": inWords(&off)})})
	}); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// inWords says which addresses a decision is about, for the log: two devices that are said to be one mostly
// have the same name.
func inWords(off *identity.SplitOff) string {
	if off == nil {
		return ""
	}
	var list []string
	for _, m := range off.MACs {
		list = append(list, m.MAC.String())
	}
	if len(list) == 0 {
		for _, a := range off.Addrs {
			list = append(list, a.IP.String())
		}
	}
	const most = 4
	if n := len(list) - most; n > 0 {
		list = append(list[:most:most], fmt.Sprintf("%d more", n))
	}
	return strings.Join(list, ", ")
}

// decision is a row of device_decisions.
type decision struct {
	ID, Kind, Device, Other, OtherName string
	Had                                *identity.SplitOff
	Past                               *identity.Past
	Record                             *inventory.Record
	Shared                             []sharedTime
	Instead                            string // apart: the merge that this has undone
	Said                               *saidThen
	By                                 string
	At                                 time.Time
}

// sharedTime is an address that two devices used while they were one, and when that was.
type sharedTime struct {
	Space string     `json:"space"`
	IP    netip.Addr `json:"ip"`
	From  time.Time  `json:"from"`
	To    time.Time  `json:"to"`
}

// sharedIn returns what a change says about that.
func sharedIn(ch *identity.Changes) (list []sharedTime) {
	for _, p := range ch.Partings {
		for _, x := range p.Shared {
			list = append(list, sharedTime{string(x.Addr.Space), x.Addr.IP, x.From, x.To})
		}
	}
	return list
}

// inTimes describes them for people.
func inTimes(ctx context.Context, q db.Querier, orgID string, list []sharedTime) ([]*apiv1.SharedTime, error) {
	names := newTimeline()
	var out []*apiv1.SharedTime
	for _, x := range list {
		out = append(out, &apiv1.SharedTime{Ip: x.IP.String(), AddressSpace: refTo(names.spaces, x.Space), From: timestamp(&x.From), To: timestamp(&x.To)})
	}
	return out, names.fill(ctx, q, orgID)
}

// keep writes a decision down, and gives it its ID.
func (s *Server) keep(ctx context.Context, tx pgx.Tx, d *decision) error {
	who := caller(ctx)
	d.ID, d.By, d.At = db.NewID(), who.id, s.now()
	if _, err := tx.Exec(ctx, `INSERT INTO device_decisions (org_id, decision_id, kind, device_id, other_device_id, other_name, had, past, said, decided_by, decided_at, record, shared, instead)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, nullif($14, ''))`, who.orgID, d.ID, d.Kind, d.Device, d.Other, d.OtherName, d.Had, d.Past, d.Said, d.By, d.At, d.Record, orNothing(d.Shared), d.Instead); err != nil {
		return fmt.Errorf("writing down a decision: %w", err)
	}
	return nil
}

// orNothing is NULL for a list that's empty.
func orNothing(list []sharedTime) any {
	if len(list) == 0 {
		return nil
	}
	return list
}

// undone writes down that a decision was taken back. Then nobody needs any more what there was before.
func (s *Server) undone(ctx context.Context, tx pgx.Tx, id string, shared []sharedTime) error {
	who := caller(ctx)
	if _, err := tx.Exec(ctx, `UPDATE device_decisions SET undone_by = $3, undone_at = $4, record = NULL, shared = coalesce($5, shared) WHERE org_id = $1 AND decision_id = $2`,
		who.orgID, id, who.id, s.now(), orNothing(shared)); err != nil {
		return fmt.Errorf("undoing a decision: %w", err)
	}
	return nil
}

// sinceSQL is an SQL condition: that n is a decision after d which is about one of its devices, and stands. That two devices are two
// changes nothing about them, unless that has undone a merge: taking it back merges them again, with all that they're a part of by then.
const sinceSQL = `((d.kind <> 'apart' OR d.instead IS NOT NULL) AND n.org_id = d.org_id AND n.undone_at IS NULL AND n.kind <> 'apart'
	AND (n.decided_at, n.decision_id) > (d.decided_at, d.decision_id) AND (n.device_id IN (d.device_id, d.other_device_id) OR n.other_device_id IN (d.device_id, d.other_device_id)))`

// newerSQL is an SQL condition: that a person has made such a decision after d. It has to be undone first. What Panoptes has found out itself
// since then isn't in the way: see takeAlong.
const newerSQL = `EXISTS (SELECT 1 FROM device_decisions n WHERE n.decided_by IS NOT NULL AND ` + sinceSQL + `)`

// takeAlong takes back what Panoptes has found out itself since a decision about its devices, the newest first, before that one is undone. Each
// merge is undone by what was so before it, so they have to go in that order. Nobody has said that these are wrong, so it's only remembered for the
// one that was meant: ingest makes the others again at the next reading, if they're still right. It returns how many there were.
func (s *Server) takeAlong(ctx context.Context, tx *inventory.Tx, d *decision) (n int, err error) {
	who := caller(ctx)
	for ; ; n++ {
		x := decision{Kind: "merge"}
		err := tx.QueryRow(ctx, `SELECT n.decision_id, n.device_id, n.other_device_id, n.other_name, n.had, n.past, n.said, n.record, n.decided_at FROM device_decisions d JOIN device_decisions n ON `+sinceSQL+`
			WHERE d.org_id = $1 AND d.decision_id = $2 AND n.decided_by IS NULL ORDER BY n.decided_at DESC, n.decision_id DESC LIMIT 1`, who.orgID, d.ID).
			Scan(&x.ID, &x.Device, &x.Other, &x.OtherName, &x.Had, &x.Past, &x.Said, &x.Record, &x.At)
		if errors.Is(err, pgx.ErrNoRows) {
			return n, nil
		}
		if err != nil {
			return n, fmt.Errorf("looking for what was found out since a decision: %w", err)
		}
		from, err := resolve(ctx, tx, who.orgID, x.Device)
		if err != nil {
			return n, err
		}
		first := func() error {
			var stands bool
			if err := tx.QueryRow(ctx, `SELECT undone_at IS NULL FROM device_decisions WHERE org_id = $1 AND decision_id = $2`, who.orgID, x.ID).Scan(&stands); err != nil {
				return fmt.Errorf("reading a decision: %w", err)
			}
			if !stands {
				return inventory.ErrConflict
			}
			return nil
		}
		now, err := had(ctx, tx, who.orgID, from)
		if err != nil {
			return n, err
		}
		if len(x.Had.MACs) == 0 || len(x.Had.Left(now.MACs).MACs) > 0 { // otherwise, others have all that it was by now
			if _, err := s.unmerge(ctx, tx, from, &x, first); err != nil {
				return n, err
			}
		}
		if err := s.undone(ctx, tx, x.ID, nil); err != nil {
			return n, err
		}
		if _, err := tx.Exec(ctx, `UPDATE device_decisions SET because = because || jsonb_build_object('along', $3::text) WHERE org_id = $1 AND decision_id = $2`, who.orgID, x.ID, d.ID); err != nil {
			return n, fmt.Errorf("noting why a decision was taken back: %w", err)
		}
		if err := undecide(ctx, tx, who.orgID, []string{x.Other}); err != nil {
			return n, err
		}
	}
}

// concerns is an SQL condition: that the decision d is about the device $2 of the organization $1, or about
// one that's a part of it now.
const concerns = `d.org_id = $1 AND d.undone_at IS NULL AND (d.device_id IN (SELECT id FROM ids) OR d.other_device_id IN (SELECT id FROM ids))`

const itsParts = `WITH ids AS MATERIALIZED (SELECT $2::text AS id UNION ALL SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2) `

// ListDecisions implements the service.
func (s sameDeviceService) ListDecisions(ctx context.Context, req *connect.Request[apiv1.ListDecisionsRequest]) (*connect.Response[apiv1.ListDecisionsResponse], error) {
	orgID := caller(ctx).orgID
	id, err := resolve(ctx, s.pool, orgID, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	rows, _ := s.pool.Query(ctx, itsParts+`
		SELECT d.decision_id, CASE WHEN d.instead IS NOT NULL THEN 'split' ELSE d.kind END, d.other_name,
			coalesce(d.had, (SELECT i.had FROM device_decisions i WHERE i.org_id = $1 AND i.decision_id = d.instead)), coalesce(u.username, ''), d.decided_at, NOT `+newerSQL+`,
			d.device_id IN (SELECT id FROM ids), x.now, coalesce((SELECT `+calledNameOf("x.now")+`), ''), d.decided_by IS NULL
		FROM device_decisions d LEFT JOIN users u ON u.org_id = d.org_id AND u.user_id = d.decided_by
		-- The one of the two that isn't this device, as it is now.
		CROSS JOIN LATERAL (SELECT coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = o.id), o.id) AS now
			FROM (SELECT CASE WHEN d.kind = 'merge' OR d.device_id IN (SELECT id FROM ids) THEN d.other_device_id ELSE d.device_id END AS id) o) x
		WHERE `+concerns+`
			-- An address that isn't the device's any more: there's nothing left to undo.
			AND NOT (d.because IS NOT NULL AND NOT d.because ? 'mac' AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(d.because -> 'at') a WHERE NOT a ? 'left'))
		ORDER BY d.decided_at DESC, d.decision_id DESC LIMIT $3`, orgID, id, maxDecisions)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Decision, error) {
		var kind, name, now, called string
		var off *identity.SplitOff
		var at time.Time
		var first bool
		d := &apiv1.Decision{}
		if err := row.Scan(&d.DecisionId, &kind, &name, &off, &d.DecidedBy, &at, &d.CanUndo, &first, &now, &called, &d.Itself); err != nil {
			return nil, err
		}
		d.DecidedAt = timestamp(&at)
		if off != nil {
			for _, m := range off.MACs {
				d.Macs = append(d.Macs, m.MAC.String())
			}
			for _, a := range off.Addrs {
				d.Ips = append(d.Ips, a.IP.String())
			}
		}
		switch other := (&apiv1.Named{Id: now, Name: called}); {
		case kind == "merge":
			d.What = &apiv1.Decision_Merged{Merged: &apiv1.Named{Id: now, Name: name}}
		case kind == "apart":
			d.What = &apiv1.Decision_KeptApart{KeptApart: other}
		case first:
			d.What = &apiv1.Decision_SplitOff{SplitOff: other}
		default:
			d.What = &apiv1.Decision_SplitFrom{SplitFrom: other}
		}
		return d, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing decisions: %w", err)
	}
	o, err := outlineOf(ctx, s.pool, orgID, id)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.ListDecisionsResponse{Decisions: list, Device: o.DeviceOutline}), nil
}

// UndoDecision implements the service.
func (s sameDeviceService) UndoDecision(ctx context.Context, req *connect.Request[apiv1.UndoDecisionRequest]) (*connect.Response[apiv1.UndoDecisionResponse], error) {
	resp := &apiv1.UndoDecisionResponse{}
	if err := s.decide(ctx, func(ctx context.Context, tx *inventory.Tx) error {
		who := caller(ctx)
		d := decision{ID: req.Msg.GetDecisionId()}
		var undone bool
		err := tx.QueryRow(ctx, `SELECT kind, device_id, other_device_id, other_name, had, past, said, record, decided_at, coalesce(instead, ''), undone_at IS NOT NULL FROM device_decisions
			WHERE org_id = $1 AND decision_id = $2 FOR UPDATE`, who.orgID, d.ID).Scan(&d.Kind, &d.Device, &d.Other, &d.OtherName, &d.Had, &d.Past, &d.Said, &d.Record, &d.At, &d.Instead, &undone)
		if errors.Is(err, pgx.ErrNoRows) {
			return refuse(connect.CodeNotFound, "there's no decision with the ID %q", d.ID)
		}
		if err != nil {
			return fmt.Errorf("reading a decision: %w", err)
		}
		if undone {
			return refuse(connect.CodeFailedPrecondition, "that has been undone already")
		}
		a, err := resolve(ctx, tx, who.orgID, d.Device)
		if err != nil {
			return err
		}
		b, err := resolve(ctx, tx, who.orgID, d.Other)
		if err != nil {
			return err
		}
		if err := s.asksIf(ctx, false, ""); err != nil { // it's decided below, if this makes one device of two
			return err
		}
		if d.Kind != "merge" && a != b {
			if err := s.settles(ctx, tx, a, b); err != nil {
				return err
			}
		}
		// Once the devices are locked, nobody can decide anything else about them.
		first := func() error {
			var newer, found bool
			if err := tx.QueryRow(ctx, `SELECT `+newerSQL+`, EXISTS (SELECT 1 FROM device_decisions n WHERE n.decided_by IS NULL AND `+sinceSQL+`) FROM device_decisions d WHERE d.org_id = $1 AND d.decision_id = $2`,
				who.orgID, d.ID).Scan(&newer, &found); err != nil {
				return fmt.Errorf("looking for newer decisions: %w", err)
			}
			switch {
			case newer:
				return refuse(connect.CodeFailedPrecondition, "somebody has merged or split one of these devices since; undo that first")
			case found:
				return inventory.ErrConflict // just now, so this starts over
			}
			return nil
		}
		if n, err := s.takeAlong(ctx, tx, &d); err != nil {
			return err
		} else if n > 0 { // the two can be parts of others now
			if a, err = resolve(ctx, tx, who.orgID, d.Device); err != nil {
				return err
			}
			if b, err = resolve(ctx, tx, who.orgID, d.Other); err != nil {
				return err
			}
		}
		var shared []sharedTime
		switch {
		case d.Kind == "merge":
			shared, err = s.unmerge(ctx, tx, a, &d, first)
			b = d.Other
		case d.Instead != "":
			// It has undone a merge, so taking it back merges them again.
			if a != b {
				var m *merger
				var again *decision
				if m, again, err = s.mergeAnew(ctx, tx, a, b, first); err == nil {
					a, b, resp.DecisionId = m.stays.id, m.stays.id, again.ID
				}
			}
		case d.Kind == "split":
			if a != b {
				var shared []heldAddr
				if shared, err = sharedHeldAddresses(ctx, tx, who.orgID, a, b); err == nil {
					err = s.operate(ctx, tx, []string{a, b}, first, func(e *identity.Engine, st *identity.State) (*identity.Changes, error) {
						return e.Merge(st, identity.DeviceID(b), identity.DeviceID(a), s.now())
					})
					if err == nil {
						err = clearSilentContestHold(ctx, tx, who.orgID, shared)
					}
				}
			}
			if errors.Is(err, identity.ErrInfrastructure) {
				err = refuse(connect.CodeFailedPrecondition, "%s is a switch or a router that Panoptes reads by now, so it can't become a part of another device", d.OtherName)
			}
			b = a
		}
		if err != nil {
			return err
		}
		if err := s.undone(ctx, tx, d.ID, shared); err != nil {
			return err
		}
		if resp.Shared, err = inTimes(ctx, tx, who.orgID, shared); err != nil {
			return err
		}
		if resp.DeviceIds = []string{a}; b != a {
			resp.DeviceIds = append(resp.DeviceIds, b)
		}
		if err := undecide(ctx, tx, who.orgID, resp.GetDeviceIds()); err != nil {
			return err
		}
		name, err := deviceNamed(ctx, tx, who.orgID, a)
		if err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"device.decision_undone", a, name, compare(nil, facts{"was": d.Kind, "other": d.OtherName, "addresses": inWords(d.Had)})})
	}); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// polledAt is an SQL query for the address where the device $2 is read, if one of the MAC addresses $3 is what an eye sees
// there now. Each is the other one's in the address space $5, or in all of them if that's empty. If the other device $4 was read too, it's one switch with two records, and that's no contradiction.
var polledAt = `SELECT host(i.address) FROM infrastructure_devices i WHERE i.org_id = $1 AND i.device_id = $2 AND ` + inventory.InService("i") + `
	AND EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = i.address_space_id AND b.ip = i.address AND b.closed_at IS NULL
		AND EXISTS (SELECT 1 FROM unnest($3::text[], $5::text[]) m (mac, space) WHERE m.mac::macaddr = b.mac AND m.space IN ('', i.address_space_id)))
	AND NOT EXISTS (SELECT 1 FROM devices o WHERE o.org_id = $1 AND o.device_id = $4 AND o.kind = 'infrastructure') LIMIT 1`

// unmerge gives a device back that was merged into another one, with what people had said about both.
func (s *Server) unmerge(ctx context.Context, tx *inventory.Tx, from string, d *decision, first func() error) (shared []sharedTime, err error) {
	// Undoing a merge can restore a system choice on either device.
	if err := catalog.HoldSupport(ctx, tx.Tx); err != nil {
		return nil, err
	}
	if err := d.Record.Check(); err != nil {
		return nil, refuse(connect.CodeFailedPrecondition, "a newer version of Panoptes has merged them, so this one can't undo it")
	}
	orgID := caller(ctx).orgID
	polled, err := polledIn(d.Record)
	if err != nil {
		return nil, err
	}
	if polled != nil {
		if err := lockSwitches(ctx, tx, orgID); err != nil {
			return nil, err
		}
	}
	prepare := func() error {
		if err := first(); err != nil {
			return err
		}
		// What others have by now stays there.
		now, err := had(ctx, tx, orgID, from)
		if err != nil {
			return err
		}
		had := len(d.Had.MACs)
		if *d.Had = d.Had.Left(now.MACs); had > 0 && len(d.Had.MACs) == 0 {
			return refuse(connect.CodeFailedPrecondition, "nothing is left of %s: its MAC addresses belong to other devices now", d.OtherName)
		}
		// Whatever answers where a device is read is that device.
		var ip string
		var macs, spaces []string
		for _, m := range d.Had.MACs {
			macs, spaces = append(macs, m.MAC.String()), append(spaces, string(m.Space))
		}
		if err := tx.QueryRow(ctx, polledAt, orgID, from, macs, d.Other, spaces).Scan(&ip); err == nil {
			return refuse(connect.CodeFailedPrecondition, "%s is what answers at %s, where Panoptes reads the two as one switch or router; stop reading it there first", d.OtherName, ip)
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("looking for where a device is read: %w", err)
		}
		return nil
	}
	tx.Undoing(d.Record, d.At, s.now())
	defer tx.Undoing(nil, time.Time{}, time.Time{})
	was := *d.Past
	was.Record = d.Record.Engine()
	if err := s.operateOn(ctx, tx, func(e *identity.Engine) (*identity.State, error) {
		return e.LoadUnmerge(ctx, tx, identity.OrgID(orgID), identity.DeviceID(from), identity.DeviceID(d.Other), was.Record, d.At.Add(-time.Minute))
	}, prepare, func(e *identity.Engine, st *identity.State) (*identity.Changes, error) {
		ch, err := e.Unmerge(st, identity.DeviceID(d.Other), *d.Had, was, s.now())
		if err == nil {
			shared = sharedIn(ch)
		}
		return ch, err
	}); err != nil {
		return nil, err
	}
	if polled != nil {
		if err := polled.separate(ctx, tx, orgID); err != nil {
			return nil, err
		}
	}
	if err := follow(ctx, tx, orgID, from, d.Other, d); err != nil {
		return nil, err
	}
	if err := devices.TakenApart(ctx, tx, identity.OrgID(orgID), identity.DeviceID(d.Other)); err != nil {
		return nil, err
	}
	if err := whose.TakenApart(ctx, tx, identity.OrgID(orgID), identity.DeviceID(d.Other), d.At); err != nil {
		return nil, err
	}
	is, err := outlineOf(ctx, tx, orgID, from)
	if err != nil {
		return nil, err
	}
	back, err := outlineOf(ctx, tx, orgID, d.Other)
	if err != nil {
		return nil, err
	}
	// A person may have deliberately chosen the same value again after the merge.
	// Compare the surviving device's own choices, not the ones it inherited.
	want := d.Said.without(is.said())
	rows, _ := tx.Query(ctx, `SELECT fact FROM device_fact_choices WHERE org_id = $1 AND device_id = $2 AND chosen_at > $3 AND NOT set_aside`, orgID, from, d.At)
	var fact string
	if _, err := pgx.ForEachRow(rows, []any{&fact}, func() error {
		want.Facts[fact] = is.facts[fact]
		return nil
	}); err != nil {
		return nil, err
	}
	return shared, errors.Join(s.say(ctx, tx, from, is.said(), want), s.say(ctx, tx, d.Other, back.said(), d.Said.Other))
}

// chosenFacts are those that people can correct.
var chosenFacts = []string{classify.Maker, classify.Model, classify.OS, classify.Virtual, classify.ReverseProxy}

// without is what people say about the device that stayed, once the other one isn't a part of it any more.
// What they've changed since then stays.
func (t *saidThen) without(now said) said {
	if now.Name == t.Merged.Name {
		now.Name = t.Device.Name
	}
	if now.Notes == t.Merged.Notes {
		now.Notes = t.Device.Notes
	}
	if now.Known == t.Merged.Known {
		now.Known = t.Device.Known
	}
	if now.Type == t.Merged.Type {
		now.Type = t.Device.Type
	}
	if t.Merged.Facts != nil {
		now.Facts = maps.Clone(now.Facts)
		for _, fact := range chosenFacts {
			if now.Facts[fact] == t.Merged.Facts[fact] {
				now.Facts[fact] = t.Device.Facts[fact]
			}
		}
	}
	now.Tags = slices.DeleteFunc(slices.Clone(now.Tags), func(tag string) bool {
		return slices.Contains(t.Other.Tags, tag) && !slices.Contains(t.Device.Tags, tag)
	})
	return now
}

// say changes what people have said about a device. The caller has it indexed again.
func (s *Server) say(ctx context.Context, tx pgx.Tx, id string, is, want said) error {
	who, now := caller(ctx), s.now().UTC()
	if is.Name != want.Name {
		if _, err := setName(ctx, tx, who.orgID, id, want.Name, now); err != nil {
			return fmt.Errorf("naming a device: %w", err)
		}
	}
	if !slices.Equal(is.Tags, want.Tags) {
		if _, err := setTags(ctx, tx, who.orgID, id, want.Tags, now); err != nil {
			return fmt.Errorf("tagging a device: %w", err)
		}
	}
	if is.Type != want.Type {
		if err := devices.Choose(ctx, tx, identity.OrgID(who.orgID), identity.DeviceID(id), want.Type, who.id, now); err != nil {
			return err
		}
	}
	for _, fact := range chosenFacts {
		if want.Facts == nil || is.Facts[fact] == want.Facts[fact] {
			continue
		}
		if err := devices.ChooseFact(ctx, tx, identity.OrgID(who.orgID), identity.DeviceID(id), fact, want.Facts[fact], who.id, now); err != nil {
			return err
		}
	}
	if is.Known != want.Known || is.Notes != want.Notes {
		if _, err := tx.Exec(ctx, `UPDATE devices SET known = $3, notes = $4 WHERE org_id = $1 AND device_id = $2`, who.orgID, id, want.Known, want.Notes); err != nil {
			return fmt.Errorf("editing a device: %w", err)
		}
	}
	return nil
}

// undecide leaves devices to the rules again that nobody has decided about any more. One that was taken out of a switch or
// a router stays decided: the next reading could merge it again otherwise, and nobody could undo that. Two records of one
// switch are different: no reading puts them together.
func undecide(ctx context.Context, tx *inventory.Tx, orgID string, ids []string) error {
	for _, id := range ids {
		var decided bool
		if err := tx.QueryRow(ctx, itsParts+`SELECT EXISTS (SELECT 1 FROM device_decisions d WHERE d.kind <> 'apart' AND `+concerns+`)
			OR EXISTS (SELECT 1 FROM device_decisions d JOIN infrastructure_devices i ON i.org_id = $1
					AND i.device_id = coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = d.device_id), d.device_id)
				WHERE d.org_id = $1 AND d.kind = 'merge' AND d.undone_at IS NOT NULL AND NOT coalesce(d.record ? 'Polled', false) AND NOT coalesce(d.because ? 'along', false) AND d.other_device_id IN (SELECT id FROM ids) AND i.device_id <> $2)`, orgID, id).Scan(&decided); err != nil {
			return fmt.Errorf("looking for other decisions: %w", err)
		}
		if decided {
			continue
		}
		if err := tx.Undecide(ctx, identity.DeviceID(id)); err != nil {
			return err
		}
	}
	return nil
}

// ListLikelySame implements the service.
func (s sameDeviceService) ListLikelySame(ctx context.Context, req *connect.Request[apiv1.ListLikelySameRequest]) (*connect.Response[apiv1.ListLikelySameResponse], error) {
	ids := req.Msg.GetDeviceIds()
	if len(ids) == 0 || len(ids) > maxAsked {
		return nil, refuse(connect.CodeInvalidArgument, "ask about 1 to %d devices", maxAsked)
	}
	rows, _ := s.pool.Query(ctx, likelySameSQL(), caller(ctx).orgID, ids, maxLikelySame)
	pairs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.LikelySame, error) {
		p, eye, l := &apiv1.LikelySame{Other: &apiv1.Named{}}, &apiv1.Named{}, &apiv1.ListedInterface{}
		if err := row.Scan(&p.DeviceId, &p.Other.Id, &p.Other.Name, &p.Name, &p.Sources, &p.SharedIps, &eye.Id, &eye.Name, &l.ByOther, &l.Interface, &l.Mac, &l.Ip, &p.BothAtOnce, &p.OtherIp, &p.OtherMac, &p.OtherVendor); err != nil {
			return nil, err
		}
		if eye.GetId() != "" {
			p.Eye = eye
		}
		if l.GetMac() != "" {
			p.Listed = l
		}
		return p, nil
	})
	if err != nil {
		return nil, fmt.Errorf("looking for devices that are probably one: %w", err)
	}
	return connect.NewResponse(&apiv1.ListLikelySameResponse{Pairs: pairs}), nil
}

// likelySameSQL finds up to $3 others for each of the devices $2 that are probably the same, and why:
//
//   - They call themselves the same, unless every device of a kind does. A reverse DNS name is an address's, and what
//     people call their devices is no evidence. Phones and tablets are never the same by name: somebody's old and new
//     one often are called the same, and so are two visitors'. Two made-up MAC addresses aren't either, since they're
//     there so that nobody can tell. With one of them it can be a computer's Wi-Fi and its cable, if both are computers.
//   - They share two addresses or more, and none that's a router's. See the decision record about two network cards.
//   - An eye says that both are its own computer's. See ownCards.
//   - One is a switch or a router, and lists the other one's MAC address as an interface's, and the address where an eye
//     has seen it. Whose that is, ingest couldn't tell: see the decision record about whose a MAC address is.
//
// Each step is looked up one by one for the step before, whatever Postgres guesses about the tables. So a name
// that half of the devices have costs no more than any other.
func likelySameSQL() string {
	const byName = `n.source IN ('dhcp', 'mdns', 'netbios')`
	return `
		WITH asked AS MATERIALIZED (SELECT q.asked, q.n, coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = q.asked), q.asked) AS id
			FROM unnest($2::text[]) WITH ORDINALITY AS q (asked, n)),
		mine AS MATERIALIZED (SELECT q.asked, q.n, q.id, d.kind, d.site_id, d.randomized FROM asked q
			CROSS JOIN LATERAL (SELECT d.kind, d.site_id, d.randomized FROM devices d WHERE d.org_id = $1 AND d.device_id = q.id AND d.status IN ('active', 'stale') OFFSET 0) d),
		names AS MATERIALIZED (SELECT q.n, q.id, q.randomized, x.short FROM mine q
			CROSS JOIN LATERAL (SELECT DISTINCT lower(split_part(n.name, '.', 1)) AS short FROM device_names n WHERE n.org_id = $1 AND n.device_id = q.id AND ` + byName + ` OFFSET 0) x),
		alike AS (SELECT m.n, o.id AS other, min(o.name) AS name, max(o.sources) AS sources
			FROM (SELECT * FROM names WHERE short <> '' AND NOT ` + called.Generic("short") + `) m CROSS JOIN LATERAL (
				SELECT x.device_id AS id, min(split_part(x.name, '.', 1)) AS name, array_agg(DISTINCT x.source ORDER BY x.source) AS sources, bool_and(d.randomized) AS randomized, count(*) OVER () AS all
				FROM (SELECT n.device_id, n.name, n.source FROM device_names n WHERE n.org_id = $1 AND lower(split_part(n.name, '.', 1)) = m.short AND ` + byName + ` LIMIT 100) x
				CROSS JOIN LATERAL (SELECT d.randomized FROM devices d WHERE d.org_id = $1 AND d.device_id = x.device_id AND d.status IN ('active', 'stale') OFFSET 0) d
				GROUP BY x.device_id) o
			CROSS JOIN LATERAL (SELECT coalesce(max(t.type) FILTER (WHERE t.device_id = m.id), '') AS mine, coalesce(max(t.type) FILTER (WHERE t.device_id = o.id), '') AS other
				FROM device_types_now t WHERE t.org_id = $1 AND t.device_id IN (m.id, o.id) OFFSET 0) t
			WHERE o.id <> m.id AND o.all <= $3 + 1 AND NOT (m.randomized AND o.randomized) AND t.mine NOT IN ('phone', 'PDA') AND t.other NOT IN ('phone', 'PDA')
				AND (NOT m.randomized AND NOT o.randomized OR t.mine = 'general purpose' AND t.other = 'general purpose') GROUP BY m.n, o.id),
		sharing AS (SELECT m.n, s.other, array_agg(host(s.ip) ORDER BY s.ip) AS ips
			FROM mine m CROSS JOIN LATERAL (
				SELECT s.other_device_id AS other, s.address_space_id, s.ip FROM shared_addresses s WHERE s.org_id = $1 AND s.holder_device_id = m.id
				UNION SELECT s.holder_device_id, s.address_space_id, s.ip FROM shared_addresses s WHERE s.org_id = $1 AND s.other_device_id = m.id OFFSET 0) s
			GROUP BY m.n, m.id, s.other HAVING count(*) > 1 AND NOT bool_or(` + isRouters("s") + `)
				AND NOT EXISTS (SELECT 1 FROM device_macs p JOIN responders r ON r.org_id = p.org_id AND r.kind = 'proxy_arp' AND r.mac = p.mac WHERE p.org_id = $1 AND p.device_id IN (m.id, s.other))),
		cards AS (` + ownCards + `),
		listed AS (SELECT DISTINCT ON (l.n, l.other) l.* FROM (
				SELECT m.n, i.device_id AS other, true AS by_other, i.infrastructure_device_id AS id, c.mac, c.listed_ip AS ip FROM mine m
					JOIN device_macs x ON x.org_id = $1 AND x.device_id = m.id
					JOIN infrastructure_claims c ON c.org_id = $1 AND c.mac = x.mac AND c.listed_ip IS NOT NULL AND x.address_space_id IN ('', c.listed_space_id)
					JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = c.infrastructure_device_id
				UNION ALL SELECT m.n, x.device_id, false, i.infrastructure_device_id, c.mac, c.listed_ip FROM mine m
					JOIN infrastructure_devices i ON i.org_id = $1 AND i.device_id = m.id
					JOIN infrastructure_claims c ON c.org_id = $1 AND c.infrastructure_device_id = i.infrastructure_device_id AND c.listed_ip IS NOT NULL
					JOIN device_macs x ON x.org_id = $1 AND x.mac = c.mac AND x.address_space_id IN ('', c.listed_space_id)) l
			JOIN mine m ON m.n = l.n WHERE l.other <> m.id ORDER BY l.n, l.other, l.ip, l.mac),
		-- What people have said to be two, by what the devices are a part of now.
		two AS MATERIALIZED (SELECT coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = d.device_id), d.device_id) AS a,
				coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = d.other_device_id), d.other_device_id) AS b
			FROM device_decisions d WHERE d.org_id = $1 AND d.undone_at IS NULL AND d.kind <> 'merge'),
		found AS MATERIALIZED (SELECT x.n, x.other, max(x.name) AS name, max(x.sources) AS sources, max(x.ips) AS ips, max(x.eye) AS eye,
				bool_or(x.by_other) AS by_other, max(x.lister) AS lister, max(x.mac) AS mac, max(x.ip) AS ip FROM (
				SELECT n, other, name, sources, NULL::text[] AS ips, NULL::text AS eye, NULL::boolean AS by_other, NULL::text AS lister, NULL::text AS mac, NULL::text AS ip FROM alike
				UNION ALL SELECT n, other, NULL, NULL, ips, NULL, NULL, NULL, NULL, NULL FROM sharing
				UNION ALL SELECT n, other, NULL, NULL, NULL, eye, NULL, NULL, NULL, NULL FROM cards
				UNION ALL SELECT n, other, NULL, NULL, NULL, NULL, by_other, id, mac::text, host(ip) FROM listed) x GROUP BY x.n, x.other),
		pairs AS MATERIALIZED (SELECT m.asked, m.id, f.*, row_number() OVER (PARTITION BY m.n ORDER BY f.eye IS NULL, f.ips IS NULL, f.lister IS NULL, o.last_seen DESC, f.other) AS rank
			FROM found f JOIN mine m ON m.n = f.n
			CROSS JOIN LATERAL (SELECT d.kind, d.site_id, d.last_seen FROM devices d WHERE d.org_id = $1 AND d.device_id = f.other AND d.status IN ('active', 'stale') OFFSET 0) o
			WHERE (o.site_id = m.site_id OR o.site_id IS NULL OR m.site_id IS NULL) AND (o.kind <> m.kind OR o.kind = 'mac')
				AND (m.id, f.other) NOT IN (SELECT a, b FROM two UNION ALL SELECT b, a FROM two))
		SELECT p.asked, p.other, coalesce((SELECT ` + calledNameOf("p.other") + `), ''), coalesce(p.name, ''), p.sources, p.ips,
			coalesce(p.eye, ''), coalesce((SELECT e.name FROM eyes e WHERE e.org_id = $1 AND e.eye_id = p.eye), ''),
			coalesce(p.by_other, false), coalesce((SELECT min(i.name) FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.infrastructure_device_id = p.lister AND i.mac = p.mac::macaddr), ''),
			coalesce(p.mac, ''), coalesce(p.ip, ''), ` + bothAtOnce("p.id", "p.other") + `,
			coalesce((SELECT host(b.ip) FROM bindings b WHERE b.org_id = $1 AND b.device_id = p.other AND b.closed_at IS NULL ORDER BY family(b.ip), b.last_observed DESC, b.ip LIMIT 1), ''),
			coalesce(c.mac::text, ''), coalesce(c.vendor, '')
		FROM pairs p LEFT JOIN LATERAL (SELECT m.mac, m.vendor FROM device_macs m WHERE m.org_id = $1 AND m.device_id = p.other ORDER BY m.mac, m.address_space_id LIMIT 1) c ON true WHERE p.rank <= $3 ORDER BY p.n, p.rank`
}

// isRouters is an SQL condition: that an address, with its address space, is one of a router that's read, or a default
// gateway of an eye's. Whoever answers there may get to see everybody's traffic, so it's never taken for harmless.
func isRouters(at string) string {
	return `EXISTS (SELECT 1 FROM addresses a WHERE (a.org_id, a.address_space_id, a.ip) = ($1, ` + at + `.address_space_id, ` + at + `.ip) AND a.router_device_id IS NOT NULL)
		OR EXISTS (SELECT 1 FROM eye_gateways g JOIN ranges r ON (r.org_id, r.eye_id, r.interface) = (g.org_id, g.eye_id, g.interface)
			WHERE g.org_id = $1 AND g.ip = ` + at + `.ip AND r.address_space_id = ` + at + `.address_space_id)`
}

// ownCards is a query for the devices that an eye says are its own computer, for each of mine. An eye can be in the
// wrong hands, and then it can name any MAC address. So it only counts in the eye's own surroundings:
//
//   - At least one of the two is in one of the eye's ranges, by the MAC address that the eye names. One that answers for
//     others, such as a router with proxy ARP, is in any range that it's asked in, so it's no such device.
//   - Both are at the site and in the address space of that range.
//   - Neither is at an address that's only in the range of another eye. That one would see it better.
//
// An eye that was shut out has no say.
const ownCards = `SELECT m.n, o.device_id AS other, min(c.eye_id) AS eye FROM mine m
	CROSS JOIN LATERAL (SELECT c.eye_id, c.mac FROM device_macs x JOIN eye_cards c ON c.org_id = $1 AND c.mac = x.mac WHERE x.org_id = $1 AND x.device_id = m.id
		AND EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = $1 AND k.eye_id = c.eye_id AND k.revoked_at IS NULL) OFFSET 0) c
	CROSS JOIN LATERAL (SELECT x.device_id, x.mac FROM eye_cards c2 JOIN device_macs x ON x.org_id = $1 AND x.mac = c2.mac
		WHERE c2.org_id = $1 AND c2.eye_id = c.eye_id AND x.device_id <> m.id OFFSET 0) o
	CROSS JOIN LATERAL (SELECT d.site_id FROM devices d WHERE d.org_id = $1 AND d.device_id = o.device_id OFFSET 0) d
	WHERE EXISTS (SELECT 1 FROM ranges r
			CROSS JOIN LATERAL (SELECT count(DISTINCT b.device_id) AS there, bool_or(b.ip <<= r.cidr AND NOT EXISTS (SELECT 1 FROM responders p
					WHERE p.org_id = $1 AND p.address_space_id = r.address_space_id AND p.kind = 'proxy_arp' AND p.mac = b.mac)) AS near
				FROM bindings b WHERE b.org_id = $1 AND b.closed_at IS NULL AND b.address_space_id = r.address_space_id AND (b.device_id = m.id AND b.mac = c.mac OR b.device_id = o.device_id AND b.mac = o.mac)) b
			WHERE r.org_id = $1 AND r.eye_id = c.eye_id AND r.site_id = m.site_id AND r.site_id = d.site_id AND b.there = 2 AND b.near)
		AND NOT EXISTS (SELECT 1 FROM bindings b JOIN ranges r ON r.org_id = $1 AND r.eye_id <> c.eye_id AND r.address_space_id = b.address_space_id AND b.ip <<= r.cidr
			WHERE b.org_id = $1 AND b.closed_at IS NULL AND b.device_id IN (m.id, o.device_id)
				AND NOT EXISTS (SELECT 1 FROM ranges own WHERE own.org_id = $1 AND own.eye_id = c.eye_id AND own.address_space_id = b.address_space_id AND b.ip <<= own.cidr))
	GROUP BY m.n, o.device_id`

// calledNameOf is calledName for a device whose ID is an SQL expression, as the rest of a SELECT.
func calledNameOf(id string) string {
	return calledName + ` FROM devices d WHERE d.org_id = $1 AND d.device_id = ` + id
}
