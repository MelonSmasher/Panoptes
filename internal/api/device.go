package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/classify/devices"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/conventions"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
)

const (
	// maxBindings is how many addresses a device's page lists.
	maxBindings = 300

	maxDeviceName = 200
	maxNotes      = 10000
	maxTags       = 100
	maxTag        = 100
)

type deviceService struct{ *Server }

func noDevice(id string) error {
	return refuse(connect.CodeNotFound, "there's no device with the ID %q", id)
}

// resolve returns the device that an ID stands for now: its own, or the one it was merged
// into.
func resolve(ctx context.Context, q db.Querier, orgID, id string) (string, error) {
	var now string
	err := q.QueryRow(ctx, `
		SELECT coalesce(a.new_device_id, d.device_id) FROM devices d
		LEFT JOIN device_aliases a ON a.org_id = d.org_id AND a.old_device_id = d.device_id
		WHERE d.org_id = $1 AND d.device_id = $2`, orgID, id).Scan(&now)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", noDevice(id)
	}
	if err != nil {
		return "", fmt.Errorf("looking up a device: %w", err)
	}
	return now, nil
}

// GetDevice implements the service.
func (s deviceService) GetDevice(ctx context.Context, req *connect.Request[apiv1.GetDeviceRequest]) (*connect.Response[apiv1.GetDeviceResponse], error) {
	d, err := s.device(ctx, caller(ctx).orgID, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.GetDeviceResponse{Device: d}), nil
}

func (s *Server) device(ctx context.Context, orgID, id string) (*apiv1.Device, error) {
	id, err := resolve(ctx, s.pool, orgID, id)
	if err != nil {
		return nil, err
	}
	found, err := indexer.NewPostgres(s.pool).Devices(ctx, []indexer.Key{{OrgID: orgID, DeviceID: id}})
	if err != nil {
		return nil, err
	}
	if len(found) != 1 {
		return nil, noDevice(id)
	}
	doc := indexer.Project(found[0])
	d := &apiv1.Device{
		DeviceId: id, Status: statuses[doc.Status], Site: named(doc.Site), Edits: &apiv1.Edits{Known: doc.Known, Tags: doc.Tags}, RuleTags: doc.RuleTags,
		FirstSeenAt: timestamp(&doc.FirstSeen), LastSeenAt: timestamp(&doc.LastSeen), IsNew: doc.IsNew(s.minute()),
	}
	if found[0].Gone {
		d.Status = apiv1.Status_STATUS_RETIRED
	}
	names, err := calledAs(ctx, s.pool, orgID, []indexer.Document{doc})
	if err != nil {
		return nil, err
	}
	d.Name = names[id]
	if d.AutomaticTags, err = automaticTags(ctx, s.pool, orgID, id); err != nil {
		return nil, err
	}
	var unwatchedBy []string
	var hiddenAt, visitorSince, joinedAt *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT notes, unwatched_by, CASE status WHEN 'retired' THEN status_at END, CASE WHEN is_visitor(org_id, device_id) THEN visitor_since END, joined_at,
		EXISTS (SELECT 1 FROM deletion_settings x WHERE x.org_id = $1 AND x.by_hand) FROM devices WHERE org_id = $1 AND device_id = $2`, orgID, id).
		Scan(&d.Edits.Notes, &unwatchedBy, &hiddenAt, &visitorSince, &joinedAt, &d.Deletable); err != nil {
		return nil, fmt.Errorf("reading a device: %w", err)
	}
	for _, x := range []struct {
		at *time.Time
		to **timestamppb.Timestamp
	}{{hiddenAt, &d.HiddenAt}, {visitorSince, &d.VisitorSince}, {joinedAt, &d.JoinedAt}} {
		if x.at != nil {
			*x.to = timestamp(x.at)
		}
	}
	if hiddenAt != nil {
		goes, err := s.goesAt(ctx, orgID, id)
		if err != nil {
			return nil, err
		}
		d.GoesAt = timestamp(goes)
	}
	for _, v := range fieldValues(doc, nil) {
		if strings.HasPrefix(v.GetFilter(), "dhcp.") {
			d.Dhcp = append(d.Dhcp, v)
		}
	}
	for _, sv := range doc.Services {
		one := service(sv)
		one.Logo, one.Technologies = s.cfg.Logos.named(sv.Product), s.cfg.Logos.technologies(sv)
		d.Services = append(d.Services, one)
	}
	if err := s.addSites(ctx, orgID, d, doc.Services); err != nil {
		return nil, err
	}

	eyes, err := s.eyes(ctx, orgID)
	if err != nil {
		return nil, err
	}
	if d.GetStatus() == apiv1.Status_STATUS_STALE { // it stays there when the device comes back
		for _, eye := range unwatchedBy {
			d.UnwatchedBy = append(d.UnwatchedBy, &apiv1.Named{Id: eye, Name: cmp.Or(eyes[eye], eye)})
		}
	}
	if d.Disputes, err = s.disputes(ctx, orgID, id, eyes); err != nil {
		return nil, err
	}
	if d.SharedAddresses, err = s.shared(ctx, orgID, id); err != nil {
		return nil, err
	}
	bySource, err := s.bindings(ctx, orgID, d, eyes)
	if err != nil {
		return nil, err
	}
	if err := s.unwatchedDevice(ctx, orgID, d); err != nil {
		return nil, err
	}
	var remembered *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT coalesce((SELECT max(`+inventory.Remembered+`) FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id AND b.closed_at IS NULL), `+inventory.GoneSince+`)
		FROM devices d WHERE d.org_id = $1 AND d.device_id = $2`, orgID, id).Scan(&remembered); err != nil {
		return nil, fmt.Errorf("asking whether only a router remembers a device: %w", err)
	}
	d.RememberedSince = timestamp(remembered)
	if err := s.hostnames(ctx, orgID, d, doc.Hostnames, eyes); err != nil {
		return nil, err
	}
	if err := s.ownWifi(ctx, orgID, d); err != nil {
		return nil, err
	}
	if err := s.locations(ctx, orgID, d); err != nil {
		return nil, err
	}
	var complete bool
	if err := s.pool.QueryRow(ctx, ownNames, orgID, id).Scan(&d.Polled, &d.WifiNames, &complete); err != nil {
		return nil, fmt.Errorf("reading a device: %w", err)
	}
	d.MoreWifiNames = len(d.GetWifiNames()) > 0 && !complete
	places, err := s.accessPointPlaces(ctx, orgID, id)
	if err != nil {
		return nil, err
	}
	if d.AccessPoint, err = s.isAccessPoint(ctx, orgID, id, places); err != nil {
		return nil, err
	}
	strange, err := s.notOurs(ctx, orgID, id)
	if err != nil {
		return nil, err
	}
	d.NotOurs = strange[id]
	if d.Kind, err = s.kind(ctx, orgID, id); err != nil {
		return nil, err
	}
	if d.Facts, err = s.facts(ctx, orgID, id); err != nil {
		return nil, err
	}
	if d.GetKind().GetChosen() {
		d.Edits.Type = d.GetKind().GetType()
	}
	said, err := devices.ChosenFacts(ctx, s.pool, identity.OrgID(orgID), identity.DeviceID(id))
	if err != nil {
		return nil, err
	}
	d.Edits.Maker, d.Edits.Model, d.Edits.System, d.Edits.Virtual = said[classify.Maker], said[classify.Model], said[classify.OS], said[classify.Virtual]
	d.Edits.ReverseProxy = said[classify.ReverseProxy]
	d.Edits.Revision = editsRevision(d.GetEdits())
	if d.SearchGap, err = s.searchGap(ctx, orgID, id); err != nil {
		return nil, err
	}
	if d.SpeaksForOthers, err = s.speakForOthers(ctx, orgID, id, ""); err != nil {
		return nil, err
	}
	readings, err := single.Current(ctx, s.pool, orgID, id, s.now())
	if err != nil {
		return nil, err
	}
	d.Readings = readingsOut(readings)
	return d, s.macs(ctx, orgID, d, doc.Randomized, bySource, eyes)
}

func readingsOut(readings []single.Reading) []*apiv1.Device_Reading {
	out := make([]*apiv1.Device_Reading, 0, len(readings))
	for _, r := range readings {
		out = append(out, &apiv1.Device_Reading{
			Label: r.Label, Value: r.Value, ObservedAt: timestamp(&r.At), Stale: r.Stale, OtherDisk: r.Other,
			Kind: r.Kind, MibObject: r.Object, Sequence: r.Sequence, Percent: r.Percent, OnBattery: r.OnBattery, DiskToken: r.Token, Hidden: r.Hidden, Measure: r.Field,
		})
	}
	return out
}

var gapLacks = map[string]apiv1.Device_SearchGap_Lacks{
	"some": apiv1.Device_SearchGap_LACKS_SOME, "details": apiv1.Device_SearchGap_LACKS_DETAILS, "all": apiv1.Device_SearchGap_LACKS_ALL,
}

// searchGap returns what the search doesn't have of a device, or nil.
func (s *Server) searchGap(ctx context.Context, orgID, id string) (*apiv1.Device_SearchGap, error) {
	var lacks string
	var since time.Time
	err := s.pool.QueryRow(ctx, `SELECT lacks, since FROM search_gaps WHERE org_id = $1 AND device_id = $2`, orgID, id).Scan(&lacks, &since)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil //nolint:nilnil // see above
	}
	if err != nil {
		return nil, fmt.Errorf("reading what the search lacks: %w", err)
	}
	return &apiv1.Device_SearchGap{Lacks: gapLacks[lacks], Since: timestamp(&since)}, nil
}

// whyRules returns why each rule for the types of devices is right.
var whyRules = sync.OnceValue(func() map[string]string {
	why := map[string]string{}
	for _, r := range classify.Default().Rules() {
		why[r.ID] = r.Why
	}
	why[classify.ByDirectory], why[classify.BySignIn] = classify.WhyByDirectory, classify.WhyBySignIn
	return why
})

// kind returns what kind of device something is, and why. It's nil if nothing says anything about that.
func (s *Server) kind(ctx context.Context, orgID, id string) (*apiv1.Device_Kind, error) {
	k := &apiv1.Device_Kind{}
	var raw []byte
	// The view leaves out devices of an unknown type, and those have reasons too.
	err := s.pool.QueryRow(ctx, `
		SELECT coalesce(n.type, ''), coalesce(n.chosen, false), coalesce(t.type, ''), coalesce(t.confidence, 0), coalesce(t.reasons, '[]')
		FROM devices d LEFT JOIN device_types_now n USING (org_id, device_id) LEFT JOIN device_types t USING (org_id, device_id)
		WHERE d.org_id = $1 AND d.device_id = $2`, orgID, id).Scan(&k.Type, &k.Chosen, &k.WorkedOut, &k.Confidence, &raw)
	if err != nil {
		return nil, fmt.Errorf("reading what kind of device it is: %w", err)
	}
	var reasons []classify.Reason
	if err := json.Unmarshal(raw, &reasons); err != nil {
		return nil, fmt.Errorf("reading what kind of device it is: %w", err)
	}
	for _, r := range reasons {
		k.Reasons = append(k.Reasons, &apiv1.Device_Reason{
			Rule: r.Rule, Type: r.Type, Because: r.Because, Overruled: r.Overruled, Why: whyRules()[r.Rule],
		})
	}
	if k.GetType() == "" && len(k.GetReasons()) == 0 {
		return nil, nil
	}
	return k, nil
}

// eyes returns the names of an organization's eyes, and of the switches and sign-in servers that report too, by
// ID.
func (s *Server) eyes(ctx context.Context, orgID string) (map[string]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT infrastructure_device_id, name FROM infrastructure_devices WHERE org_id = $1
		UNION ALL SELECT server_id, name FROM signin_servers WHERE org_id = $1
		UNION ALL SELECT eye_id, name FROM eyes WHERE org_id = $1`, orgID)
	if err != nil {
		return nil, fmt.Errorf("reading eyes: %w", err)
	}
	names := map[string]string{"lease": "the leases of DHCP servers"} // see ingest.leaseReporter
	var id, name string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error { names[id] = name; return nil }); err != nil {
		return nil, fmt.Errorf("reading eyes: %w", err)
	}
	return names, nil
}

func report(method, reporter string, eyes map[string]string, first, last time.Time) *apiv1.Report {
	return &apiv1.Report{
		Method: method, Reporter: &apiv1.Named{Id: reporter, Name: cmp.Or(eyes[reporter], reporter)},
		FirstSeenAt: timestamp(&first), LastSeenAt: timestamp(&last),
	}
}

// identities is the start of a query that needs the IDs of a device and of all that were
// merged into it. History stays under the old ones. $1 is the organization and $2 the device.
const identities = `WITH ids AS (
	SELECT $2::text AS device_id UNION ALL SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2) `

// neverHeld are the reasons for closing a binding that say the device never really had the
// address.
const neverHeld = `('contested', 'merged')`

// source is who reported something, as the inventory has it.
type source struct {
	Method, Reporter string
	First, Last      time.Time
}

// bindings fills in the device's addresses. It returns who reported each MAC address in them.
func (s *Server) bindings(ctx context.Context, orgID string, d *apiv1.Device, eyes map[string]string) (map[string][]*apiv1.Report, error) {
	rows, err := s.pool.Query(ctx, identities+`
		SELECT host(b.ip), b.address_space_id, coalesce(s.name, b.address_space_id), coalesce(b.mac::text, ''), b.opened_at, b.closed_at, b.contested, b.sources
		FROM (
			SELECT ip, address_space_id, mac, opened_at, closed_at, contested, sources, close_reason, CASE WHEN closed_at IS NULL THEN `+inventory.AddressRank+` END AS rank
			FROM bindings b WHERE org_id = $1 AND device_id IN (SELECT device_id FROM ids)
			UNION ALL
			SELECT ip, address_space_id, mac, opened_at, closed_at, false, sources, close_reason, NULL
			FROM binding_history WHERE org_id = $1 AND device_id IN (SELECT device_id FROM ids)
		) b LEFT JOIN address_spaces s ON s.org_id = $1 AND s.address_space_id = b.address_space_id
		WHERE b.closed_at IS NULL OR b.close_reason NOT IN `+neverHeld+`
		ORDER BY b.closed_at DESC NULLS FIRST, b.rank, b.opened_at DESC, b.ip LIMIT $3`, orgID, d.GetDeviceId(), maxBindings)
	if err != nil {
		return nil, fmt.Errorf("reading bindings: %w", err)
	}
	reports := map[string][]*apiv1.Report{} // by MAC
	var ip, spaceID, space, mac string
	var opened time.Time
	var closed *time.Time
	var contested bool
	var sources []source
	_, err = pgx.ForEachRow(rows, []any{&ip, &spaceID, &space, &mac, &opened, &closed, &contested, &sources}, func() error {
		b := &apiv1.Device_Binding{
			Ip: ip, AddressSpace: &apiv1.Named{Id: spaceID, Name: space}, From: timestamp(&opened), To: timestamp(closed), Contested: contested,
		}
		for _, src := range sources {
			r := report(src.Method, src.Reporter, eyes, src.First, src.Last)
			b.Reports = append(b.Reports, r)
			if mac != "" {
				reports[mac] = merge(reports[mac], r)
			}
		}
		d.Bindings = append(d.Bindings, b)
		sources = nil // the next row gets a list of its own
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading bindings: %w", err)
	}
	return reports, nil
}

// merge adds a report to a list that has one for each method and reporter.
func merge(list []*apiv1.Report, r *apiv1.Report) []*apiv1.Report {
	for _, o := range list {
		if o.GetMethod() != r.GetMethod() || o.GetReporter().GetId() != r.GetReporter().GetId() {
			continue
		}
		if r.GetFirstSeenAt().AsTime().Before(o.GetFirstSeenAt().AsTime()) {
			o.FirstSeenAt = r.GetFirstSeenAt()
		}
		if r.GetLastSeenAt().AsTime().After(o.GetLastSeenAt().AsTime()) {
			o.LastSeenAt = r.GetLastSeenAt()
		}
		return list
	}
	return append(list, proto.CloneOf(r))
}

func (s *Server) hostnames(ctx context.Context, orgID string, d *apiv1.Device, names []string, eyes map[string]string) error {
	for i, name := range names {
		d.Hostnames = append(d.Hostnames, &apiv1.Device_Hostname{Name: name, Primary: i == 0})
	}
	rows, err := s.pool.Query(ctx, `
		SELECT name, CASE source WHEN 'snmp' THEN 'snmp_system' ELSE source END, reporter, first_seen, last_seen FROM all_device_names
		WHERE org_id = $1 AND device_id = $2 ORDER BY last_seen DESC, source`, orgID, d.GetDeviceId())
	if err != nil {
		return fmt.Errorf("reading names: %w", err)
	}
	var name, source, reporter string
	var first, last time.Time
	_, err = pgx.ForEachRow(rows, []any{&name, &source, &reporter, &first, &last}, func() error {
		switch source {
		case "user":
			d.Edits.Name = name
			return nil
		case "settings":
			return nil // nobody reported it either
		}
		for _, h := range d.GetHostnames() {
			if strings.EqualFold(h.GetName(), name) {
				h.Reports = append(h.Reports, report(source, reporter, eyes, first, last))
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("reading names: %w", err)
	}
	return nil
}

func (s *Server) macs(ctx context.Context, orgID string, d *apiv1.Device, allRandomized bool, reports map[string][]*apiv1.Report, eyes map[string]string) error {
	rules, err := conventions.Rules(ctx, s.pool, orgID)
	if err != nil {
		return err
	}
	// A MAC that's only been overheard, or that only a switch has, isn't in any binding.
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (mac) mac::text, vendor, coalesce((SELECT jsonb_agg(r) FROM jsonb_array_elements(presence) p, jsonb_array_elements(coalesce(p -> 'sources', '[]')) r), '[]'),
			coalesce(p.maker, ''), coalesce(p.because, '')
		FROM device_macs LEFT JOIN probable_makers p USING (org_id, device_id, mac) WHERE org_id = $1 AND device_id = $2 ORDER BY mac, vendor DESC`,
		orgID, d.GetDeviceId())
	if err != nil {
		return fmt.Errorf("reading MAC addresses: %w", err)
	}
	var mac, vendor, maker, because string
	var sources []source
	_, err = pgx.ForEachRow(rows, []any{&mac, &vendor, &sources, &maker, &because}, func() error {
		parsed, err := identity.ParseMAC(mac)
		if err != nil {
			return err
		}
		for _, src := range sources {
			reports[mac] = merge(reports[mac], report(src.Method, src.Reporter, eyes, src.First, src.Last))
		}
		sources = nil
		d.Macs = append(d.Macs, &apiv1.Device_Mac{
			Mac: mac, Vendor: vendor, PartBy: classify.PartBy(vendor), Reports: reports[mac],
			// Ingest has said what it makes of all of the device's together. After a change to the
			// conventions, that's from before, until the device is seen again.
			Randomized: allRandomized || vendor == "" && rules.Classify(parsed) == identity.MACRandomized,
		})
		if vendor == "" && maker != "" {
			d.Macs[len(d.Macs)-1].ProbableMaker = probableMaker(maker, because)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("reading MAC addresses: %w", err)
	}
	if len(d.GetMacs()) == 1 {
		d.Macs[0].Randomized = allRandomized
	}
	return nil
}

// probableMaker takes the evidence apart, which package classify writes as in: title "Example".
func probableMaker(name, because string) *apiv1.Device_ProbableMaker {
	sign, said, _ := strings.Cut(because, " ")
	if plain, err := strconv.Unquote(said); err == nil {
		said = plain
	}
	return &apiv1.Device_ProbableMaker{Name: name, Sign: sign, Said: said}
}

// GetDocument implements the service.
func (s deviceService) GetDocument(ctx context.Context, req *connect.Request[apiv1.GetDocumentRequest]) (*connect.Response[apiv1.GetDocumentResponse], error) {
	orgID := caller(ctx).orgID
	id, err := resolve(ctx, s.pool, orgID, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	if s.cfg.Search == nil {
		return nil, errNoSearch
	}
	var doc struct {
		Source json.RawMessage `json:"_source"`
	}
	path := "/" + s.cfg.Index + "/_doc/" + url.PathEscape(orgID+"."+id)
	if without := besides(ctx, nil); len(without) > 0 {
		path += "?_source_excludes=" + strings.Join(without, ",")
	}
	err = s.cfg.Search.Do(ctx, http.MethodGet, path, nil, &doc)
	var answer *opensearch.Error
	if errors.As(err, &answer) && answer.Status == http.StatusNotFound && answer.Type == "" {
		return nil, refuse(connect.CodeNotFound, "this device isn't in the search index")
	}
	if err != nil {
		return nil, s.indexProblem(ctx, err)
	}
	return connect.NewResponse(&apiv1.GetDocumentResponse{Json: string(doc.Source)}), nil
}

// UpdateDevice implements the service.
func (s deviceService) UpdateDevice(ctx context.Context, req *connect.Request[apiv1.UpdateDeviceRequest]) (*connect.Response[apiv1.UpdateDeviceResponse], error) {
	e, err := checkEdit(req.Msg)
	if err != nil {
		return nil, err
	}
	who := caller(ctx)
	var id string
	err = s.writeAgain(ctx, func(tx pgx.Tx) (err error) {
		// Snapshot replacement takes the support lock before queuing devices.
		if slices.ContainsFunc(e.facts, func(c choice) bool { return c.fact == classify.OS }) {
			if err := catalog.HoldSupport(ctx, tx); err != nil {
				return err
			}
		}
		// Somebody can be merging it just now. Then this is about what it's a part of.
		list, _, err := lockMany(ctx, tx, who.orgID, []string{req.Msg.GetDeviceId()})
		if err != nil {
			return err
		}
		if len(list) != 1 {
			return noDevice(req.Msg.GetDeviceId())
		}
		id = list[0].id
		if req.Msg.GetRevision() != "" {
			is, err := editsOf(ctx, tx, who.orgID, id)
			if err != nil {
				return err
			}
			if err := unchangedFields(req.Msg.GetRevision(), editsRevision(is), e.fields()); err != nil {
				return err
			}
		}
		if disk := req.Msg.GetDisk(); disk != nil {
			ok, err := single.HideDisk(ctx, tx, who.orgID, id, disk.GetToken(), disk.GetHidden(), s.now())
			if err != nil {
				return err
			}
			if !ok {
				return refuse(connect.CodeFailedPrecondition, "the disk list changed. Reload this device and choose the disk again")
			}
		}
		return s.edit(ctx, tx, who, id, e)
	})
	if err != nil {
		return nil, err
	}
	d, err := s.device(ctx, who.orgID, id)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.UpdateDeviceResponse{Device: d}), nil
}

// edit is what a user wants to change. Nil means no change.
type edit struct {
	name, notes *string
	known       *bool
	kind        *string  // "": whatever the rules say
	facts       []choice // the same for its maker, model, system, and whether it's a virtual machine or a reverse proxy
	tags        []string // sorted
	setTags     bool
	add, remove []string // tags, whatever others there are
}

// fields lists what's set, by the names that Edits has for them. Tags aren't among them: see unchangedFields.
func (e edit) fields() (list []string) {
	for name, set := range map[string]bool{"name": e.name != nil, "notes": e.notes != nil, "known": e.known != nil, "type": e.kind != nil} {
		if set {
			list = append(list, name)
		}
	}
	for _, c := range e.facts {
		list = append(list, c.field)
	}
	return list
}

// editsOf returns what people have said about a device, but for its tags.
func editsOf(ctx context.Context, tx pgx.Tx, orgID, id string) (*apiv1.Edits, error) {
	e := &apiv1.Edits{}
	if err := tx.QueryRow(ctx, `SELECT notes, known, coalesce((SELECT name FROM device_names n WHERE n.org_id = $1 AND n.device_id = $2 AND n.source = 'user'), '')
		FROM devices WHERE org_id = $1 AND device_id = $2`, orgID, id).Scan(&e.Notes, &e.Known, &e.Name); err != nil {
		return nil, fmt.Errorf("reading what people say about a device: %w", err)
	}
	org, device := identity.OrgID(orgID), identity.DeviceID(id)
	var err error
	if e.Type, err = devices.Chosen(ctx, tx, org, device); err != nil {
		return nil, err
	}
	said, err := devices.ChosenFacts(ctx, tx, org, device)
	if err != nil {
		return nil, err
	}
	e.Maker, e.Model, e.System, e.Virtual, e.ReverseProxy = said[classify.Maker], said[classify.Model], said[classify.OS], said[classify.Virtual], said[classify.ReverseProxy]
	return e, nil
}

// choice is what a user says about a device besides its type.
type choice struct{ fact, field, value string }

func checkEdit(r *apiv1.UpdateDeviceRequest) (edit, error) {
	e := edit{known: r.Known} //nolint:protogetter // unset isn't false
	if r.Name != nil {
		name := strings.TrimSpace(r.GetName())
		if name != "" && !printable(name, maxDeviceName) {
			return e, refuse(connect.CodeInvalidArgument, "a name is one line of up to %d characters", maxDeviceName)
		}
		e.name = &name
	}
	if r.Notes != nil {
		notes := strings.TrimSpace(strings.ReplaceAll(r.GetNotes(), "\r\n", "\n"))
		bad := func(c rune) bool { return unicode.IsControl(c) && c != '\n' && c != '\t' }
		if !utf8.ValidString(notes) || utf8.RuneCountInString(notes) > maxNotes || strings.ContainsFunc(notes, bad) {
			return e, refuse(connect.CodeInvalidArgument, "notes are text of up to %d characters", maxNotes)
		}
		e.notes = &notes
	}
	if r.Type != nil {
		kind := strings.TrimSpace(r.GetType())
		if kind != "" {
			var ok bool
			if kind, ok = classify.ParseType(kind); !ok {
				return e, refuse(connect.CodeInvalidArgument, "there's no such type of device")
			}
		}
		e.kind = &kind
	}
	for _, c := range []struct {
		fact, field string
		to          *string
		wrong       string
	}{
		{classify.Maker, "maker", r.Maker, "who made it is one line of up to 64 characters"},
		{classify.Model, "model", r.Model, "a model is one line of up to 64 characters"},
		{classify.OS, "system", r.System, "there's no such system"},
		{classify.Virtual, "virtual", r.Virtual, "nothing like that runs virtual machines"},
		{classify.ReverseProxy, "reverse_proxy", r.ReverseProxy, "there's no such reverse proxy"},
	} {
		if c.to == nil {
			continue
		}
		value := strings.TrimSpace(*c.to)
		if value != "" {
			var ok bool
			if value, ok = classify.ParseChoice(c.fact, value); !ok {
				return e, refuse(connect.CodeInvalidArgument, "%s", c.wrong)
			}
		}
		e.facts = append(e.facts, choice{c.fact, c.field, value})
	}
	checkTags := func(list []string) (tags []string, err error) {
		for _, tag := range list {
			tag = strings.TrimSpace(tag)
			if !printable(tag, maxTag) {
				return nil, refuse(connect.CodeInvalidArgument, "a tag has from 1 to %d characters", maxTag)
			}
			// Searches don't tell tags apart by case either.
			if !slices.ContainsFunc(tags, func(t string) bool { return sameTag(t, tag) }) {
				tags = append(tags, tag)
			}
		}
		return tags, nil
	}
	if c := r.GetChangeTags(); c != nil {
		if r.Tags != nil {
			return e, refuse(connect.CodeInvalidArgument, "either replace the tags, or add and remove some")
		}
		var err error
		if e.add, err = checkTags(c.GetAdd()); err != nil {
			return e, err
		}
		if e.remove, err = checkTags(c.GetRemove()); err != nil {
			return e, err
		}
	}
	if r.Tags != nil {
		e.setTags = true
		var err error
		if e.tags, err = checkTags(r.GetTags().GetTags()); err != nil {
			return e, err
		}
		if len(e.tags) > maxTags {
			return e, refuse(connect.CodeInvalidArgument, "a device can have up to %d tags", maxTags)
		}
		slices.Sort(e.tags)
	}
	return e, nil
}

// edit changes what users say about a device, and tells everyone who needs to know: the
// index, by a trigger, and the rest by an event. If nothing is different, it does nothing.
func (s *Server) edit(ctx context.Context, tx pgx.Tx, who user, id string, e edit) error {
	var known bool
	var notes string
	before, after := facts{}, facts{}
	if err := tx.QueryRow(ctx, `SELECT known, notes FROM devices WHERE org_id = $1 AND device_id = $2 FOR NO KEY UPDATE`, who.orgID, id).Scan(&known, &notes); err != nil {
		return fmt.Errorf("locking a device: %w", err)
	}
	now := s.now().UTC()
	var fields, touched []string
	if e.name != nil {
		old, err := setName(ctx, tx, who.orgID, id, *e.name, now)
		if err != nil {
			return fmt.Errorf("naming a device: %w", err)
		}
		if old != *e.name {
			fields = append(fields, "name")
			before["name"], after["name"] = old, *e.name
		}
	}
	if e.setTags || len(e.add)+len(e.remove) > 0 {
		rows, _ := tx.Query(ctx, `SELECT tag FROM device_tags WHERE org_id = $1 AND device_id = $2`, who.orgID, id)
		old, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("tagging a device: %w", err)
		}
		if !e.setTags {
			among := func(list []string) func(string) bool {
				return func(tag string) bool {
					return slices.ContainsFunc(list, func(t string) bool { return sameTag(t, tag) })
				}
			}
			e.tags = slices.DeleteFunc(slices.Clone(old), among(e.remove))
			e.tags = append(e.tags, slices.DeleteFunc(slices.Clone(e.add), among(e.tags))...)
			if len(e.tags) > maxTags {
				return refuse(connect.CodeInvalidArgument, "a device can have up to %d tags", maxTags)
			}
			slices.Sort(e.tags)
		}
		changed, err := setTags(ctx, tx, who.orgID, id, e.tags, now)
		if err != nil {
			return fmt.Errorf("tagging a device: %w", err)
		}
		if changed {
			fields = append(fields, "tags")
			var gone, new []string
			for _, t := range slices.Concat(old, e.tags) {
				switch {
				case !slices.Contains(e.tags, t):
					gone, touched = append(gone, t), append(touched, foldTag(t))
				case !slices.Contains(old, t):
					new, touched = append(new, t), append(touched, foldTag(t))
				}
			}
			// One is worth naming. Of several, it's enough to know how many.
			if len(gone)+len(new) == 1 {
				before["tag"], after["tag"] = strings.Join(gone, ""), strings.Join(new, "")
			} else {
				before["tags"], after["tags"] = listOf(old), listOf(e.tags)
			}
		}
	}
	if e.notes != nil && *e.notes != notes {
		before["notes"], after["notes"] = long(notes), long(*e.notes)
		fields, notes = append(fields, "notes"), *e.notes
	}
	if e.known != nil && *e.known != known {
		before["known"], after["known"] = yes(known), yes(*e.known)
		fields, known = append(fields, "known"), *e.known
	}
	if e.kind != nil {
		device := identity.DeviceID(id)
		chosen, err := devices.Chosen(ctx, tx, identity.OrgID(who.orgID), device)
		if err != nil {
			return err
		}
		if chosen != *e.kind {
			if err := devices.Choose(ctx, tx, identity.OrgID(who.orgID), device, *e.kind, who.id, now); err != nil {
				return err
			}
			fields = append(fields, "type")
			before["type"], after["type"] = chosen, *e.kind
		}
	}
	if len(e.facts) > 0 {
		org, device := identity.OrgID(who.orgID), identity.DeviceID(id)
		said, err := devices.ChosenFacts(ctx, tx, org, device)
		if err != nil {
			return err
		}
		shown, err := shownFacts(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		for _, c := range e.facts {
			if said[c.fact] == c.value {
				continue
			}
			if err := devices.ChooseFact(ctx, tx, org, device, c.fact, c.value, who.id, now); err != nil {
				return err
			}
			fields = append(fields, c.field)
			before[c.field], after[c.field] = shown[c.fact], nameOfFact(c.fact, c.value) // empty: whatever the rules say
			if c.fact == classify.ReverseProxy && said[c.fact] == "" && before[c.field] == after[c.field] {
				before[c.field] = "Panoptes found a " + shown[c.fact]
			}
		}
	}
	if len(fields) == 0 {
		leaveOut(ctx)
		return nil
	}
	called, err := deviceNamed(ctx, tx, who.orgID, id)
	if err != nil {
		return err
	}
	if err := s.recordChange(ctx, tx, "device.changed", id, called, before, after); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE devices SET version = version + 1, known = $3, notes = $4 WHERE org_id = $1 AND device_id = $2`,
		who.orgID, id, known, notes); err != nil {
		return fmt.Errorf("editing a device: %w", err)
	}

	var out outbox.Batch
	ev := &eventsv1.Event{
		OrgId: who.orgID, OccurredAt: timestamppb.New(now), DeviceId: &id,
		Detail: &eventsv1.Event_DeviceUpdated{DeviceUpdated: &eventsv1.DeviceUpdated{
			Reason: eventsv1.DeviceUpdated_REASON_USER_EDIT, Fields: fields,
		}},
	}
	out.Event(ev) // this gives it its ID
	out.IndexDevice(who.orgID, id)
	raw, err := proto.Marshal(ev)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO events (org_id, event_id, occurred_at, type, device_id, event) VALUES ($1, $2, $3, $4, $5, $6)`,
		who.orgID, ev.GetEventId(), now, wire.EventType(ev), id, raw); err != nil {
		return fmt.Errorf("recording an event: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_edits (org_id, event_id, device_id, user_id, edited_at, fields, tags) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		who.orgID, ev.GetEventId(), id, who.id, now, fields, touched); err != nil {
		return fmt.Errorf("recording an edit: %w", err)
	}
	return out.Write(ctx, tx)
}

// setName sets the name that a user gave a device, or removes it if it's empty. It returns the one that it
// had.
func setName(ctx context.Context, tx pgx.Tx, orgID, id, name string, now time.Time) (old string, err error) {
	err = tx.QueryRow(ctx, `SELECT name FROM device_names WHERE org_id = $1 AND device_id = $2 AND source = 'user'`, orgID, id).Scan(&old)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if old == name {
		return old, nil
	}
	if old != "" {
		if _, err := tx.Exec(ctx, `
			WITH gone AS (DELETE FROM device_names WHERE org_id = $1 AND device_id = $2 AND source = 'user' RETURNING *)
			INSERT INTO device_name_history (org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen)
			SELECT org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, greatest(first_seen, $3) FROM gone`,
			orgID, id, now); err != nil {
			return "", err
		}
	}
	if name != "" {
		if _, err := tx.Exec(ctx, `
			INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ($1, $2, 'user', $3, $4, $4)`,
			orgID, id, name, now); err != nil {
			return "", err
		}
	}
	return old, devices.UserEdit(ctx, tx, identity.OrgID(orgID), identity.DeviceID(id))
}

// setTags replaces a device's tags.
func setTags(ctx context.Context, tx pgx.Tx, orgID, id string, tags []string, now time.Time) (changed bool, err error) {
	if tags == nil {
		tags = []string{} // NULL would match nothing
	}
	gone, err := tx.Exec(ctx, `DELETE FROM device_tags WHERE org_id = $1 AND device_id = $2 AND tag <> ALL ($3)`, orgID, id, tags)
	if err != nil {
		return false, err
	}
	added, err := tx.Exec(ctx, `
		INSERT INTO device_tags (org_id, device_id, tag, created_at) SELECT $1, $2, t, $4 FROM unnest($3::text[]) t
		ON CONFLICT DO NOTHING`, orgID, id, tags, now)
	if err != nil {
		return false, err
	}
	return gone.RowsAffected()+added.RowsAffected() > 0, nil
}
