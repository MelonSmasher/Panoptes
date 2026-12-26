package api

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
	"github.com/melonsmasher/panoptes/internal/outbox"
	scanning "github.com/melonsmasher/panoptes/internal/results"
)

const (
	maxSettingName = 100
	maxSettingNote = 500
)

type settingsService struct{ *Server }

// change is write for a change to the settings. All of an organization's take turns, so what fn has
// checked stays true until it's done.
//
// If Postgres ends it because it and another one waited for each other, fn is called again, up to three times: ingest can have the eyes and what they
// read in another order (see internal/db/lock_order.go). So fn mustn't leave anything behind outside of the database that a second time
// would trip over. TestIntegrationEveryChangeIsTriedAgain calls every one of them twice.
func (s *Server) change(ctx context.Context, orgID string, fn func(tx pgx.Tx) error) error {
	return s.writeAgain(ctx, func(tx pgx.Tx) error {
		if err := server.LockSettings(ctx, tx, orgID); err != nil {
			return err
		}
		return fn(tx)
	})
}

// Config publication takes settings again. Take it first, then serialize
// with switch discovery before touching any of the switches it can change.
func lockSwitchSettings(ctx context.Context, tx pgx.Tx, orgID string) error {
	if err := server.LockSettings(ctx, tx, orgID); err != nil {
		return err
	}
	return lockSwitches(ctx, tx, orgID)
}

func (s infrastructureService) changeSwitch(ctx context.Context, orgID string, fn func(pgx.Tx) error) error {
	return s.writeAgain(ctx, func(tx pgx.Tx) error {
		if err := lockSwitchSettings(ctx, tx, orgID); err != nil {
			return err
		}
		return fn(tx)
	})
}

// tellEyes writes new configs for these eyes, in the transaction that changes what's in them.
func (s *Server) tellEyes(ctx context.Context, tx pgx.Tx, orgID string, eyeIDs ...string) error {
	slices.Sort(eyeIDs) // everyone locks them in this order
	// And before the first of them, what all of them read.
	if err := single.LockEyes(ctx, tx, orgID, single.Whose{Eyes: eyeIDs}); err != nil {
		return fmt.Errorf("locking what the eyes read: %w", err)
	}
	for _, id := range slices.Compact(eyeIDs) {
		if s.cfg.Configs == nil {
			var enrolled bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM eye_keys WHERE org_id = $1 AND eye_id = $2 AND revoked_at IS NULL)`,
				orgID, id).Scan(&enrolled); err != nil {
				return fmt.Errorf("looking for an eye's key: %w", err)
			}
			if enrolled {
				return refuse(connect.CodeFailedPrecondition, "this server can't tell the eyes about changes: its setting PANOPTES_CURVE_KEY is missing")
			}
			continue
		}
		// An eye that's shut out gets a config when it enrolls again.
		if _, err := s.cfg.Configs.Write(ctx, tx, orgID, id, 0); err != nil && !errors.Is(err, server.ErrNotEnrolled) {
			return fmt.Errorf("telling an eye about a change: %w", err)
		}
	}
	return nil
}

// eyesIn returns the eyes that have a range in an address space, poll a device or may read gear there, or all
// of them if it's nil.
func eyesIn(ctx context.Context, tx pgx.Tx, orgID string, space *string) ([]string, error) {
	rows, err := tx.Query(ctx, `
		SELECT eye_id FROM eyes e WHERE org_id = $1
			AND ($2::text IS NULL OR EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.eye_id = e.eye_id AND r.address_space_id = $2)
				OR EXISTS (SELECT 1 FROM infrastructure_devices d WHERE d.org_id = $1 AND d.poller_eye_id = e.eye_id AND d.address_space_id = $2)
				OR EXISTS (SELECT 1 FROM single_approvals sa WHERE sa.org_id = $1 AND sa.eye_id = e.eye_id AND sa.address_space_id = $2)
				OR EXISTS (SELECT 1 FROM management_networks m JOIN management_network_eyes x USING (org_id, management_network_id) WHERE m.org_id = $1 AND x.eye_id = e.eye_id AND m.address_space_id = $2))`, orgID, space)
	if err != nil {
		return nil, fmt.Errorf("listing eyes: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("listing eyes: %w", err)
	}
	return ids, nil
}

// The devices whose documents in the search index have the name of a site, an address space or
// an eye in them. $2 is its ID.
const (
	devicesAt      = `d.site_id = $2`
	devicesIn      = `EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id AND b.address_space_id = $2)`
	devicesKnownBy = `(EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id
				AND b.sources @> jsonb_build_array(jsonb_build_object('reporter', $2::text)))
			OR EXISTS (SELECT 1 FROM device_names n WHERE n.org_id = d.org_id AND n.device_id = d.device_id AND n.reporter = $2)
			OR EXISTS (SELECT 1 FROM passive_services p WHERE p.org_id = d.org_id AND p.device_id = d.device_id AND p.reporter = $2))`
)

// reindex gives the devices that a condition is true for a new version, and has them indexed
// again.
func reindex(ctx context.Context, tx pgx.Tx, orgID, which, id string) error {
	// In the order that ingest locks them in.
	rows, err := tx.Query(ctx, `
		SELECT d.device_id FROM devices d WHERE d.org_id = $1 AND d.status NOT IN ('merged', 'retired') AND `+which+`
		ORDER BY d.device_id COLLATE "C" FOR NO KEY UPDATE OF d`, orgID, id)
	if err != nil {
		return fmt.Errorf("finding the devices to index again: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("finding the devices to index again: %w", err)
	}
	return indexAgain(ctx, tx, orgID, ids)
}

// indexAgain is reindex for devices that are known already, and that this transaction holds.
func indexAgain(ctx context.Context, tx pgx.Tx, orgID string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE devices SET version = version + 1 WHERE org_id = $1 AND device_id = ANY ($2)`, orgID, ids); err != nil {
		return fmt.Errorf("giving devices a new version: %w", err)
	}
	var out outbox.Batch
	for _, id := range ids {
		out.IndexDevice(orgID, id)
	}
	return out.Write(ctx, tx)
}

func checkSettingName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if !printable(name, maxSettingName) {
		return "", refuse(connect.CodeInvalidArgument, "it needs a name, of up to %d characters", maxSettingName)
	}
	return name, nil
}

// checkNote is for a line of text that can be empty.
func checkNote(note string) (string, error) {
	note = strings.TrimSpace(note)
	if note != "" && !printable(note, maxSettingNote) {
		return "", refuse(connect.CodeInvalidArgument, "that text is one line of up to %d characters", maxSettingNote)
	}
	return note, nil
}

// parseNetwork reads a network, or a single address if that's allowed.
func parseNetwork(s string, single bool) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if single && !strings.Contains(s, "/") {
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
			a = a.Unmap()
			return netip.PrefixFrom(a, a.BitLen()), nil
		}
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() {
		return p, refuse(connect.CodeInvalidArgument, "%q isn't a network, such as 192.0.2.0/24", s)
	}
	// Somebody who types 192.0.2.7/24 means 192.0.2.0/24. Every answer says which network it became.
	return p.Masked(), nil
}

// users are what refers to sites and address spaces, by table, for a person to read.
var inUseBy = map[string]string{
	"sites": "a site", "eyes": "an eye", "ranges": "a range", "exclusions": "an exclusion", "lookup_key_spaces": "a lookup key",
	"infrastructure_devices": "a switch or router", "infrastructure_vrfs": "a VRF of a router",
	"alert_rules": "an alert rule", "worker_sites": "a worker", "lease_servers": "a DHCP server",
}

// inUse turns the failure to delete something that's referred to into an answer.
func inUse(err error, what string) error {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "23503" {
		return fmt.Errorf("deleting %s: %w", what, err)
	}
	if by := inUseBy[pe.TableName]; by != "" {
		return refuse(connect.CodeFailedPrecondition, "%s still uses this %s", by, what)
	}
	return refuse(connect.CodeFailedPrecondition, "devices have been found in this %s, so it has to stay", what)
}

func nameTaken(what, name string) error {
	return refuse(connect.CodeAlreadyExists, "there's already %s called %q", what, name)
}

var (
	errNoSite  = refuse(connect.CodeNotFound, "there's no such site")
	errNoSpace = refuse(connect.CodeNotFound, "there's no such address space")
)

// ---------------------------------------------------------------- everything

// GetSettings implements the service.
func (s settingsService) GetSettings(ctx context.Context, _ *connect.Request[apiv1.GetSettingsRequest]) (*connect.Response[apiv1.GetSettingsResponse], error) {
	orgID := caller(ctx).orgID
	resp := &apiv1.GetSettingsResponse{AttachedDefaults: attachedDefaults(), RoutedDefaults: routedDefaults()}
	// One moment for all of it.
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) (err error) {
		if resp.Sites, err = listSites(ctx, tx, orgID, ""); err != nil {
			return err
		}
		if resp.AddressSpaces, err = listSpaces(ctx, tx, orgID, ""); err != nil {
			return err
		}
		if resp.Ranges, err = s.listRanges(ctx, tx, orgID, "", s.now()); err != nil {
			return err
		}
		if resp.Exclusions, err = listExclusions(ctx, tx, orgID, ""); err != nil {
			return err
		}
		if resp.OwnedNetworks, err = listOwned(ctx, tx, orgID); err != nil {
			return err
		}
		if resp.MacConventions, err = listConventions(ctx, tx, orgID); err != nil {
			return err
		}
		if resp.WifiNames, err = listWifiNames(ctx, tx, orgID); err != nil {
			return err
		}
		resp.CommonPorts, err = listCommonPorts(ctx, tx, orgID)
		if err != nil {
			return err
		}
		resp.WholeBlocks, err = scanning.WholeBlocksEnabled(ctx, tx, identity.OrgID(orgID))
		return err
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// ---------------------------------------------------------------- sites

// listSites returns one site, or all of them if id is empty.
func listSites(ctx context.Context, q db.Querier, orgID, id string) ([]*apiv1.Site, error) {
	rows, err := q.Query(ctx, `
		SELECT s.site_id, s.name, s.created_at, a.address_space_id, a.name
		FROM sites s JOIN address_spaces a USING (org_id, address_space_id)
		WHERE s.org_id = $1 AND ($2 = '' OR s.site_id = $2) ORDER BY lower(s.name), s.site_id`, orgID, id)
	if err != nil {
		return nil, fmt.Errorf("listing sites: %w", err)
	}
	sites, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Site, error) {
		site := &apiv1.Site{AddressSpace: &apiv1.Named{}}
		var created time.Time
		err := row.Scan(&site.SiteId, &site.Name, &created, &site.AddressSpace.Id, &site.AddressSpace.Name)
		site.CreatedAt, site.Revision = timestamp(&created), revisionOf(site.GetName(), site.GetAddressSpace().GetId())
		return site, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing sites: %w", err)
	}
	return sites, nil
}

func getSite(ctx context.Context, q db.Querier, orgID, id string) (*apiv1.Site, error) {
	return only(id, errNoSite, func() ([]*apiv1.Site, error) { return listSites(ctx, q, orgID, id) })
}

// only returns the one thing that a list has for an ID.
func only[T any](id string, missing error, list func() ([]T, error)) (one T, err error) {
	if id == "" {
		return one, missing // it would list everything
	}
	all, err := list()
	if err != nil {
		return one, err
	}
	if len(all) != 1 {
		return one, missing
	}
	return all[0], nil
}

// CreateSite implements the service.
func (s settingsService) CreateSite(ctx context.Context, req *connect.Request[apiv1.CreateSiteRequest]) (*connect.Response[apiv1.CreateSiteResponse], error) {
	who := caller(ctx)
	name, err := checkSettingName(req.Msg.GetName())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.CreateSiteResponse{}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		spaceID := req.Msg.GetAddressSpaceId()
		if spaceID == "" {
			space, err := addSpace(ctx, tx, who.orgID, name)
			if err != nil {
				return err
			}
			spaceID = space.GetAddressSpaceId()
		} else if _, err := getSpace(ctx, tx, who.orgID, spaceID); err != nil {
			return err
		}
		id := db.NewID()
		_, err := tx.Exec(ctx, `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ($1, $2, $3, $4)`, who.orgID, id, name, spaceID)
		if isDuplicate(err) {
			return nameTaken("a site", name)
		}
		if err != nil {
			return fmt.Errorf("creating a site: %w", err)
		}
		if resp.Site, err = getSite(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"site.created", id, name, compare(nil, siteFacts(resp.GetSite()))})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "created a site", "site", resp.GetSite().GetSiteId(), "by", who.id)
	return connect.NewResponse(resp), nil
}

// UpdateSite implements the service.
func (s settingsService) UpdateSite(ctx context.Context, req *connect.Request[apiv1.UpdateSiteRequest]) (*connect.Response[apiv1.UpdateSiteResponse], error) {
	who, r := caller(ctx), req.Msg
	name, err := checkSettingName(r.GetName())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.UpdateSiteResponse{}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := getSite(ctx, tx, who.orgID, r.GetSiteId())
		if err != nil {
			return err
		}
		if err := unchanged(r.GetRevision(), old.GetRevision()); err != nil {
			return err
		}
		if _, err := getSpace(ctx, tx, who.orgID, r.GetAddressSpaceId()); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE sites SET name = $3, address_space_id = $4 WHERE org_id = $1 AND site_id = $2`, who.orgID, r.GetSiteId(), name, r.GetAddressSpaceId())
		if isDuplicate(err) {
			return nameTaken("a site", name)
		}
		if err != nil {
			return fmt.Errorf("changing a site: %w", err)
		}
		if old.GetName() != name {
			if err := reindex(ctx, tx, who.orgID, devicesAt, r.GetSiteId()); err != nil {
				return err
			}
		}
		if resp.Site, err = getSite(ctx, tx, who.orgID, r.GetSiteId()); err != nil {
			return err
		}
		return s.recordChange(ctx, tx, "site.changed", r.GetSiteId(), old.GetName(), siteFacts(old), siteFacts(resp.GetSite()))
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed a site", "site", r.GetSiteId(), "by", who.id)
	return connect.NewResponse(resp), nil
}

// DeleteSite implements the service.
func (s settingsService) DeleteSite(ctx context.Context, req *connect.Request[apiv1.DeleteSiteRequest]) (*connect.Response[apiv1.DeleteSiteResponse], error) {
	who, id := caller(ctx), req.Msg.GetSiteId()
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := getSite(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if err := s.record(ctx, tx, logged{"site.deleted", id, old.GetName(), compare(siteFacts(old), nil)}); err != nil {
			return err
		}
		// The devices lose their site with it.
		if err := reindex(ctx, tx, who.orgID, devicesAt, id); err != nil {
			return err
		}
		// A worker that nobody has chosen this site for is no reason to keep it.
		rows, _ := tx.Query(ctx, `DELETE FROM worker_sites l USING workers w WHERE l.org_id = $1 AND l.site_id = $2 AND w.org_id = l.org_id AND w.worker_id = l.worker_id AND w.site_choice = 'itself'
			RETURNING w.worker_id, w.name`, who.orgID, id)
		without, err := pgx.CollectRows(rows, pgx.RowToStructByPos[struct{ ID, Name string }])
		if err != nil {
			return fmt.Errorf("taking the site %s from workers: %w", id, err)
		}
		for _, w := range without {
			if err := s.record(ctx, tx, logged{"worker.changed", w.ID, w.Name, compare(facts{"site": old.GetName()}, facts{"site": ""})}); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sites WHERE org_id = $1 AND site_id = $2`, who.orgID, id); err != nil {
			return inUse(err, "site")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "deleted a site", "site", id, "by", who.id)
	return connect.NewResponse(&apiv1.DeleteSiteResponse{}), nil
}

// ---------------------------------------------------------------- address spaces

func listSpaces(ctx context.Context, q db.Querier, orgID, id string) ([]*apiv1.AddressSpace, error) {
	rows, err := q.Query(ctx, `
		SELECT address_space_id, name, created_at FROM address_spaces
		WHERE org_id = $1 AND ($2 = '' OR address_space_id = $2) ORDER BY lower(name), address_space_id`, orgID, id)
	if err != nil {
		return nil, fmt.Errorf("listing address spaces: %w", err)
	}
	spaces, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.AddressSpace, error) {
		space := &apiv1.AddressSpace{}
		var created time.Time
		err := row.Scan(&space.AddressSpaceId, &space.Name, &created)
		space.CreatedAt, space.Revision = timestamp(&created), revisionOf(space.GetName())
		return space, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing address spaces: %w", err)
	}
	return spaces, nil
}

func getSpace(ctx context.Context, q db.Querier, orgID, id string) (*apiv1.AddressSpace, error) {
	return only(id, errNoSpace, func() ([]*apiv1.AddressSpace, error) { return listSpaces(ctx, q, orgID, id) })
}

func addSpace(ctx context.Context, tx pgx.Tx, orgID, name string) (*apiv1.AddressSpace, error) {
	id := db.NewID()
	_, err := tx.Exec(ctx, `INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ($1, $2, $3)`, orgID, id, name)
	if isDuplicate(err) {
		return nil, nameTaken("an address space", name)
	}
	if err != nil {
		return nil, fmt.Errorf("creating an address space: %w", err)
	}
	return getSpace(ctx, tx, orgID, id)
}

// CreateAddressSpace implements the service.
func (s settingsService) CreateAddressSpace(ctx context.Context, req *connect.Request[apiv1.CreateAddressSpaceRequest]) (*connect.Response[apiv1.CreateAddressSpaceResponse], error) {
	who := caller(ctx)
	name, err := checkSettingName(req.Msg.GetName())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.CreateAddressSpaceResponse{}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) (err error) {
		if resp.AddressSpace, err = addSpace(ctx, tx, who.orgID, name); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"address_space.created", resp.GetAddressSpace().GetAddressSpaceId(), name, nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "created an address space", "address_space", resp.GetAddressSpace().GetAddressSpaceId(), "by", who.id)
	return connect.NewResponse(resp), nil
}

// UpdateAddressSpace implements the service.
func (s settingsService) UpdateAddressSpace(ctx context.Context, req *connect.Request[apiv1.UpdateAddressSpaceRequest]) (*connect.Response[apiv1.UpdateAddressSpaceResponse], error) {
	who, id := caller(ctx), req.Msg.GetAddressSpaceId()
	name, err := checkSettingName(req.Msg.GetName())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.UpdateAddressSpaceResponse{}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := getSpace(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if err := unchanged(req.Msg.GetRevision(), old.GetRevision()); err != nil {
			return err
		}
		if old.GetName() != name {
			_, err := tx.Exec(ctx, `UPDATE address_spaces SET name = $3 WHERE org_id = $1 AND address_space_id = $2`, who.orgID, id, name)
			if isDuplicate(err) {
				return nameTaken("an address space", name)
			}
			if err != nil {
				return fmt.Errorf("renaming an address space: %w", err)
			}
			if err := reindex(ctx, tx, who.orgID, devicesIn, id); err != nil {
				return err
			}
		}
		if resp.AddressSpace, err = getSpace(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.recordChange(ctx, tx, "address_space.changed", id, old.GetName(), facts{"name": old.GetName()}, facts{"name": name})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed an address space", "address_space", id, "by", who.id)
	return connect.NewResponse(resp), nil
}

// DeleteAddressSpace implements the service.
func (s settingsService) DeleteAddressSpace(ctx context.Context, req *connect.Request[apiv1.DeleteAddressSpaceRequest]) (*connect.Response[apiv1.DeleteAddressSpaceResponse], error) {
	who, id := caller(ctx), req.Msg.GetAddressSpaceId()
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := getSpace(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM address_spaces WHERE org_id = $1 AND address_space_id = $2`, who.orgID, id); err != nil {
			return inUse(err, "address space")
		}
		return s.record(ctx, tx, logged{"address_space.deleted", id, old.GetName(), nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "deleted an address space", "address_space", id, "by", who.id)
	return connect.NewResponse(&apiv1.DeleteAddressSpaceResponse{}), nil
}

// ---------------------------------------------------------------- exclusions

func listExclusions(ctx context.Context, q db.Querier, orgID, id string) ([]*apiv1.Exclusion, error) {
	rows, err := q.Query(ctx, `
		SELECT x.exclusion_id, x.cidr, x.reason, x.created_at, a.address_space_id, a.name
		FROM exclusions x LEFT JOIN address_spaces a USING (org_id, address_space_id)
		WHERE x.org_id = $1 AND ($2 = '' OR x.exclusion_id = $2) ORDER BY x.cidr, a.name NULLS FIRST`, orgID, id)
	if err != nil {
		return nil, fmt.Errorf("listing exclusions: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Exclusion, error) {
		x := &apiv1.Exclusion{}
		var cidr netip.Prefix
		var created time.Time
		var spaceID, space *string
		if err := row.Scan(&x.ExclusionId, &cidr, &x.Reason, &created, &spaceID, &space); err != nil {
			return nil, err
		}
		x.Cidr, x.CreatedAt = cidr.String(), timestamp(&created)
		if spaceID != nil {
			x.AddressSpace = &apiv1.Named{Id: *spaceID, Name: *space}
		}
		x.Revision = revisionOf(x.GetCidr(), spaceID, x.GetReason())
		return x, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing exclusions: %w", err)
	}
	return list, nil
}

func getExclusion(ctx context.Context, q db.Querier, orgID, id string) (*apiv1.Exclusion, error) {
	return only(id, refuse(connect.CodeNotFound, "there's no such exclusion"), func() ([]*apiv1.Exclusion, error) { return listExclusions(ctx, q, orgID, id) })
}

// exclusion is what an admin can say about one.
type exclusion struct {
	cidr   netip.Prefix
	space  *string // nil: in every address space
	reason string
}

func checkExclusion(cidr, space, reason string) (x exclusion, err error) {
	if x.cidr, err = parseNetwork(cidr, true); err != nil {
		return x, err
	}
	if space != "" {
		x.space = &space
	}
	x.reason, err = checkNote(reason)
	return x, err
}

// makeRoom checks an exclusion against the rest of the settings. A routed range can't be swept without its anchor, so if that's
// excluded, a switch or a router takes its place that Panoptes reads in the same range, and that has answered a sweep
// within the last day. Any other host may be switched off tonight, and then nothing in the range would count as gone.
func (s *Server) makeRoom(ctx context.Context, tx pgx.Tx, orgID string, x exclusion) error {
	if x.space != nil {
		if _, err := getSpace(ctx, tx, orgID, *x.space); err != nil {
			return err
		}
	}
	type moved struct {
		ID     string
		CIDR   netip.Prefix
		Anchor netip.Addr
		Next   *netip.Addr
	}
	rows, _ := tx.Query(ctx, `
		SELECT r.range_id, r.cidr, r.anchor, next.ip FROM ranges r LEFT JOIN LATERAL (
			SELECT p.ip FROM address_probes p
			WHERE p.org_id = r.org_id AND p.address_space_id = r.address_space_id AND p.ip <<= r.cidr AND p.answered_at > $4 AND NOT p.ip <<= $3::cidr
				AND EXISTS (SELECT 1 FROM infrastructure_devices d LEFT JOIN infrastructure_addresses a ON a.org_id = d.org_id AND a.infrastructure_device_id = d.infrastructure_device_id AND a.address_space_id = r.address_space_id AND a.ip = p.ip
					WHERE d.org_id = r.org_id AND `+inventory.InService("d")+` AND (a.ip IS NOT NULL OR d.address_space_id = r.address_space_id AND d.address = p.ip))
				AND NOT EXISTS (SELECT 1 FROM exclusions e WHERE e.org_id = r.org_id AND (e.address_space_id IS NULL OR e.address_space_id = r.address_space_id) AND e.cidr >>= p.ip)
			ORDER BY p.answered_at DESC, p.ip LIMIT 1) next ON true
		WHERE r.org_id = $1 AND r.kind = 'routed' AND ($2::text IS NULL OR r.address_space_id = $2) AND r.anchor <<= $3::cidr
		ORDER BY r.cidr, r.range_id`, orgID, x.space, x.cidr, s.now().Add(-24*time.Hour))
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[moved])
	if err != nil {
		return fmt.Errorf("looking for anchors: %w", err)
	}
	for _, r := range list {
		if r.Next == nil {
			return refuse(connect.CodeFailedPrecondition, "%s is the anchor of the range %s, and no switch or router there has answered in the last day that could take its place; give the range another anchor first", r.Anchor, r.CIDR)
		}
		if _, err := tx.Exec(ctx, `UPDATE ranges SET anchor = $3 WHERE org_id = $1 AND range_id = $2`, orgID, r.ID, *r.Next); err != nil {
			return fmt.Errorf("giving a range another anchor: %w", err)
		}
		if err := s.recordChange(ctx, tx, "range.changed", r.ID, r.CIDR.String(), facts{"anchor": r.Anchor.String()}, facts{"anchor": r.Next.String()}); err != nil {
			return err
		}
	}
	return nil
}

func (x exclusion) taken() error {
	return refuse(connect.CodeAlreadyExists, "%s is excluded already", x.cidr)
}

// CreateExclusion implements the service.
func (s settingsService) CreateExclusion(ctx context.Context, req *connect.Request[apiv1.CreateExclusionRequest]) (*connect.Response[apiv1.CreateExclusionResponse], error) {
	who, r := caller(ctx), req.Msg
	x, err := checkExclusion(r.GetCidr(), r.GetAddressSpaceId(), r.GetReason())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.CreateExclusionResponse{}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		if err := s.makeRoom(ctx, tx, who.orgID, x); err != nil {
			return err
		}
		id := db.NewID()
		_, err := tx.Exec(ctx, `INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr, reason) VALUES ($1, $2, $3, $4, $5)`,
			who.orgID, id, x.space, x.cidr, x.reason)
		if isDuplicate(err) {
			return x.taken()
		}
		if err != nil {
			return fmt.Errorf("creating an exclusion: %w", err)
		}
		eyes, err := eyesIn(ctx, tx, who.orgID, x.space)
		if err != nil {
			return err
		}
		if err := s.tellEyes(ctx, tx, who.orgID, eyes...); err != nil {
			return err
		}
		if resp.Exclusion, err = getExclusion(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"exclusion.created", id, x.cidr.String(), compare(nil, exclusionFacts(resp.GetExclusion()))})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "created an exclusion", "exclusion", resp.GetExclusion().GetExclusionId(), "by", who.id)
	return connect.NewResponse(resp), nil
}

// maxStopped is how many switches an answer names that an exclusion stops.
const maxStopped = 100

// PreviewExclusion implements the service.
func (s settingsService) PreviewExclusion(ctx context.Context, req *connect.Request[apiv1.PreviewExclusionRequest]) (*connect.Response[apiv1.PreviewExclusionResponse], error) {
	x, err := checkExclusion(req.Msg.GetCidr(), req.Msg.GetAddressSpaceId(), "")
	if err != nil {
		return nil, err
	}
	// The one that a device is read at, or for gear in a management network, just one of its others: see mayuse.
	// Single devices (printers, battery backups, storage boxes) whose active approval is covered are named too.
	rows, _ := s.pool.Query(ctx, `SELECT id, name, address, excluded FROM (
			SELECT id, name, address, excluded FROM (
				SELECT DISTINCT ON (lower(d.name), d.infrastructure_device_id)
					d.infrastructure_device_id AS id, d.name AS name, host(d.address) AS address, host(coalesce(a.ip, d.address)) AS excluded
				FROM infrastructure_devices d LEFT JOIN infrastructure_addresses a ON a.org_id = d.org_id AND a.infrastructure_device_id = d.infrastructure_device_id AND d.by_network AND a.ip <> d.address AND host(a.ip)::cidr = $3::cidr AND ($2::text IS NULL OR a.address_space_id = $2)
				WHERE d.org_id = $1 AND d.poller_eye_id IS NOT NULL AND `+inventory.InService("d")+` AND (a.ip IS NOT NULL OR d.address <<= $3::cidr AND ($2::text IS NULL OR d.address_space_id = $2))
				ORDER BY lower(d.name), d.infrastructure_device_id, a.ip
			) gear
			UNION ALL
			SELECT sa.device_id AS id, coalesce(`+calledName+`, '') AS name, host(sa.ip) AS address, host(sa.ip) AS excluded
			FROM single_approvals sa JOIN devices d ON d.org_id = sa.org_id AND d.device_id = sa.device_id
			WHERE sa.org_id = $1 AND NOT sa.auth_failed AND sa.restored_at IS NULL AND sa.ip <<= $3::cidr AND ($2::text IS NULL OR sa.address_space_id = $2)
		) stopped
		ORDER BY lower(name), id`, caller(ctx).orgID, x.space, x.cidr)
	resp := &apiv1.PreviewExclusionResponse{}
	if resp.Stopped, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.PreviewExclusionResponse_Stopped, error) {
		one := &apiv1.PreviewExclusionResponse_Stopped{Switch: &apiv1.Named{}}
		return one, row.Scan(&one.Switch.Id, &one.Switch.Name, &one.Address, &one.Excluded)
	}); err != nil {
		return nil, fmt.Errorf("looking which switches an exclusion stops: %w", err)
	}
	if n := len(resp.GetStopped()); n > maxStopped {
		resp.Stopped, resp.More = resp.GetStopped()[:maxStopped], uint32(n-maxStopped) //nolint:gosec // it's positive
	}
	return connect.NewResponse(resp), nil
}

// UpdateExclusion implements the service.
func (s settingsService) UpdateExclusion(ctx context.Context, req *connect.Request[apiv1.UpdateExclusionRequest]) (*connect.Response[apiv1.UpdateExclusionResponse], error) {
	who, r := caller(ctx), req.Msg
	x, err := checkExclusion(r.GetCidr(), r.GetAddressSpaceId(), r.GetReason())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.UpdateExclusionResponse{}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := getExclusion(ctx, tx, who.orgID, r.GetExclusionId())
		if err != nil {
			return err
		}
		if err := unchanged(r.GetRevision(), old.GetRevision()); err != nil {
			return err
		}
		if err := s.makeRoom(ctx, tx, who.orgID, x); err != nil {
			return err
		}
		next := &apiv1.Exclusion{Cidr: x.cidr.String()}
		if x.space != nil {
			next.AddressSpace = &apiv1.Named{Id: *x.space}
		}
		opens, err := opensManagement(ctx, tx, who.orgID, old, next)
		if err != nil {
			return err
		}
		if err := s.asksIf(ctx, opens, openingManagement); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE exclusions SET address_space_id = $3, cidr = $4, reason = $5 WHERE org_id = $1 AND exclusion_id = $2`,
			who.orgID, r.GetExclusionId(), x.space, x.cidr, x.reason)
		if isDuplicate(err) {
			return x.taken()
		}
		if err != nil {
			return fmt.Errorf("changing an exclusion: %w", err)
		}
		resp.Exclusion, err = getExclusion(ctx, tx, who.orgID, r.GetExclusionId())
		if err != nil {
			return err
		}
		if err := s.recordChange(ctx, tx, "exclusion.changed", r.GetExclusionId(), old.GetCidr(), exclusionFacts(old), exclusionFacts(resp.GetExclusion())); err != nil {
			return err
		}
		if old.GetCidr() == resp.GetExclusion().GetCidr() && old.GetAddressSpace().GetId() == resp.GetExclusion().GetAddressSpace().GetId() {
			return nil // only the reason, which isn't the eyes' business
		}
		return s.exclusionChanged(ctx, tx, who.orgID, old, resp.GetExclusion())
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed an exclusion", "exclusion", r.GetExclusionId(), "by", who.id)
	return connect.NewResponse(resp), nil
}

// exclusionChanged tells every eye that any of these exclusions matters to.
func (s *Server) exclusionChanged(ctx context.Context, tx pgx.Tx, orgID string, list ...*apiv1.Exclusion) error {
	var all []string
	for _, x := range list {
		var space *string
		if x.GetAddressSpace() != nil {
			space = &x.GetAddressSpace().Id
		}
		eyes, err := eyesIn(ctx, tx, orgID, space)
		if err != nil {
			return err
		}
		all = append(all, eyes...)
	}
	return s.tellEyes(ctx, tx, orgID, all...)
}

// DeleteExclusion implements the service.
func (s settingsService) DeleteExclusion(ctx context.Context, req *connect.Request[apiv1.DeleteExclusionRequest]) (*connect.Response[apiv1.DeleteExclusionResponse], error) {
	who, id := caller(ctx), req.Msg.GetExclusionId()
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		old, err := getExclusion(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		opens, err := opensManagement(ctx, tx, who.orgID, old, nil)
		if err != nil {
			return err
		}
		if err := s.asksIf(ctx, opens, openingManagement); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM exclusions WHERE org_id = $1 AND exclusion_id = $2`, who.orgID, id); err != nil {
			return fmt.Errorf("deleting an exclusion: %w", err)
		}
		if err := s.record(ctx, tx, logged{"exclusion.deleted", id, old.GetCidr(), compare(exclusionFacts(old), nil)}); err != nil {
			return err
		}
		return s.exclusionChanged(ctx, tx, who.orgID, old)
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "deleted an exclusion", "exclusion", id, "by", who.id)
	return connect.NewResponse(&apiv1.DeleteExclusionResponse{}), nil
}

// ---------------------------------------------------------------- owned networks

func listOwned(ctx context.Context, q db.Querier, orgID string) ([]*apiv1.OwnedNetwork, error) {
	rows, err := q.Query(ctx, `SELECT cidr, note, created_at FROM owned_networks WHERE org_id = $1 ORDER BY cidr`, orgID)
	if err != nil {
		return nil, fmt.Errorf("listing owned networks: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.OwnedNetwork, error) {
		n := &apiv1.OwnedNetwork{}
		var cidr netip.Prefix
		var created time.Time
		err := row.Scan(&cidr, &n.Note, &created)
		n.Cidr, n.CreatedAt = cidr.String(), timestamp(&created)
		return n, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing owned networks: %w", err)
	}
	return list, nil
}

// maxOwned and maxOwned6 are the largest networks that can be declared as owned. Nobody has a larger one,
// and 0.0.0.0/0 would switch the check off.
const maxOwned, maxOwned6 = 8, 16

// AddOwnedNetwork implements the service.
func (s settingsService) AddOwnedNetwork(ctx context.Context, req *connect.Request[apiv1.AddOwnedNetworkRequest]) (*connect.Response[apiv1.AddOwnedNetworkResponse], error) {
	who := caller(ctx)
	cidr, err := parseNetwork(req.Msg.GetCidr(), false)
	if err != nil {
		return nil, err
	}
	switch {
	case cidr.Bits() < maxOwned || !cidr.Addr().Is4() && cidr.Bits() < maxOwned6:
		return nil, refuse(connect.CodeInvalidArgument, "%s is larger than any organization's network", cidr)
	case neverSwept(cidr) != "":
		return nil, refuse(connect.CodeInvalidArgument, "%s can't be anyone's own: it has %s addresses in it", cidr, neverSwept(cidr))
	case (within(cidr, notInternet) || within(cidr, []netip.Prefix{uniqueLocal})) && !within(cidr, []netip.Prefix{shared}):
		return nil, refuse(connect.CodeInvalidArgument, "%s is private address space, which doesn't have to be declared", cidr)
	}
	note, err := checkNote(req.Msg.GetNote())
	if err != nil {
		return nil, err
	}
	n := &apiv1.OwnedNetwork{Cidr: cidr.String(), Note: note}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		var created time.Time
		err := tx.QueryRow(ctx, `INSERT INTO owned_networks (org_id, cidr, note) VALUES ($1, $2, $3) RETURNING created_at`, who.orgID, cidr, note).Scan(&created)
		if isDuplicate(err) {
			return refuse(connect.CodeAlreadyExists, "%s is declared already", cidr)
		}
		if err != nil {
			return fmt.Errorf("declaring a network: %w", err)
		}
		n.CreatedAt = timestamp(&created)
		if err := s.record(ctx, tx, logged{"owned_network.added", cidr.String(), cidr.String(), nil}); err != nil {
			return err
		}
		return s.ownedChanged(ctx, tx, who.orgID)
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "declared a public network as owned", "network", cidr.String(), "by", who.id)
	return connect.NewResponse(&apiv1.AddOwnedNetworkResponse{OwnedNetwork: n}), nil
}

func (s *Server) ownedChanged(ctx context.Context, tx pgx.Tx, orgID string) error {
	eyes, err := eyesIn(ctx, tx, orgID, nil)
	if err != nil {
		return err
	}
	return s.tellEyes(ctx, tx, orgID, eyes...)
}

// RemoveOwnedNetwork implements the service.
func (s settingsService) RemoveOwnedNetwork(ctx context.Context, req *connect.Request[apiv1.RemoveOwnedNetworkRequest]) (*connect.Response[apiv1.RemoveOwnedNetworkResponse], error) {
	who := caller(ctx)
	cidr, err := parseNetwork(req.Msg.GetCidr(), false)
	if err != nil {
		return nil, err
	}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		gone, err := tx.Exec(ctx, `DELETE FROM owned_networks WHERE org_id = $1 AND cidr = $2`, who.orgID, cidr)
		if err != nil {
			return fmt.Errorf("removing an owned network: %w", err)
		}
		if gone.RowsAffected() == 0 {
			return refuse(connect.CodeNotFound, "%s isn't declared as owned", cidr)
		}
		if err := s.record(ctx, tx, logged{"owned_network.removed", cidr.String(), cidr.String(), nil}); err != nil {
			return err
		}
		p, err := loadPlan(ctx, tx, who.orgID)
		if err != nil {
			return err
		}
		for _, r := range p.ranges {
			if err := p.ours(r); err != nil {
				return refuse(connect.CodeFailedPrecondition, "the range %s needs it", r.cidr)
			}
		}
		if err := stillRead(ctx, tx, who.orgID); err != nil {
			return err
		}
		return s.ownedChanged(ctx, tx, who.orgID)
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "removed an owned network", "network", cidr.String(), "by", who.id)
	return connect.NewResponse(&apiv1.RemoveOwnedNetworkResponse{}), nil
}
