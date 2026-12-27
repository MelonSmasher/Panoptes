package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

// timelinePage is how many entries come at a time.
const timelinePage = 50

// timelineParts are the places that a device's history is in. Each query returns a time, a
// key that's unique over all of them, what kind of entry it is, and its details as JSON or as
// an event. Its conditions go on to end with "AND (time, key) < …".
//
// Gaining and losing addresses comes from the bindings, not from the events, which leave out
// IPv6. The events of a device that was merged into this one count, apart from its coming
// and going.
var timelineParts = []string{
	`SELECT occurred_at AS at, 'e' || event_id AS key, 'event' AS kind,
			CASE WHEN type='service.page_changed' THEN (SELECT jsonb_build_object('before',p.before_shot_id)
				FROM web_pages p WHERE p.org_id=$1 AND p.before_event_id=events.event_id AND p.device_id IN (SELECT device_id FROM ids)) END AS detail, event
		FROM events WHERE org_id = $1 AND device_id IN (SELECT device_id FROM ids)
			AND ($6 OR type <> 'device.whose_changed')
			AND (type IN ('device.ip_conflict', 'device.hostname_changed', 'device.classified', 'device.whose_changed', 'device.moved', 'device.vlan_changed', 'device.new_on_port', 'service.page_changed', 'service.site_changed', 'switch.on_port', 'vuln.new', 'vuln.kev', 'vuln.epss')
				OR device_id = $2 AND type IN ('device.new', 'device.stale', 'device.returned', 'device.merged', 'device.retired'))`,

	bindingTimes(`opened_at`, `gained`, `bindings`, ``),
	bindingTimes(`opened_at`, `gained`, `binding_history`, ``),
	bindingTimes(`closed_at`, `lost`, `bindings`, `AND closed_at IS NOT NULL`),
	bindingTimes(`closed_at`, `lost`, `binding_history`, ``),

	serviceTimes(`first_seen`, `started`, `passive_services`),
	serviceTimes(`first_seen`, `started`, `passive_service_history`),
	serviceTimes(`ended_at`, `ended`, `passive_service_history`),
	portTimes(`first_seen`, `started`, `active_services`, `false`, ``),
	portTimes(`since`, `started`, `active_service_history`, `false`, `AND end_reason NOT IN ('changed', 'stand_in')`),
	portTimes(`ended_at`, `ended`, `active_service_history`, `end_reason = 'filtered'`, `AND end_reason NOT IN ('changed', 'stand_in')`),

	// Whose it is and who has it is only for administrators, also that somebody has said something about it.
	`SELECT d.edited_at, 'u' || d.event_id, 'edited', jsonb_build_object('by', u.username, 'fields', CASE WHEN $6 THEN d.fields ELSE array_remove(array_remove(d.fields, 'ownership'), 'person') END,
			'what', coalesce(b.what, ''), 'name', coalesce(b.tag, ''), 'others', coalesce(b.devices - 1, 0), 'undone', b.undoes IS NOT NULL), NULL::bytea
		FROM device_edits d JOIN users u USING (org_id, user_id) LEFT JOIN device_batches b USING (org_id, batch_id) WHERE org_id = $1 AND device_id IN (SELECT device_id FROM ids)
			AND ($6 OR NOT d.fields <@ ARRAY['ownership', 'person'])`,

	decisionTimes(`decided`, `true`),
	// If a split has undone a merge, the split says that. And taking that back is another merge.
	decisionTimes(`undone`, `d.undone_at IS NOT NULL AND d.instead IS NULL AND NOT EXISTS (SELECT 1 FROM device_decisions s WHERE s.org_id = $1 AND s.instead = d.decision_id)`),
}

// decisionTimes is for what people have said about which devices are one. first says whether this device is, or
// has in it, the first one of the decision. The other one can be a part of it as well, and then it has no page.
func decisionTimes(verb, also string) string {
	return `SELECT d.` + verb + `_at, '` + verb + `' || d.decision_id, 'decided', jsonb_build_object('by', u.username, 'undone', '` + verb + `' = 'undone', 'itself', '` + verb + `' = 'decided' AND d.decided_by IS NULL,
			'what', CASE WHEN d.kind = 'merge' AND x.first THEN 'merged' WHEN d.kind = 'merge' THEN 'merged_into' WHEN d.kind = 'apart' AND d.instead IS NULL THEN 'kept_apart' WHEN x.first THEN 'split_off' ELSE 'split_from' END,
			'device', CASE WHEN NOT x.first THEN d.device_id WHEN d.other_device_id NOT IN (SELECT device_id FROM ids) THEN d.other_device_id END, 'name', d.other_name), NULL::bytea
		FROM device_decisions d CROSS JOIN LATERAL (SELECT d.device_id IN (SELECT device_id FROM ids) AS first) x LEFT JOIN users u ON u.org_id = d.org_id AND u.user_id = d.` + verb + `_by
		WHERE d.org_id = $1 AND (x.first OR d.other_device_id IN (SELECT device_id FROM ids)) AND ` + also
}

func bindingTimes(at, kind, table, also string) string {
	return `SELECT ` + at + `, '` + kind + `' || binding_id, '` + kind + `',
			jsonb_build_object('ip', host(ip), 'space', address_space_id), NULL::bytea
		FROM ` + table + ` WHERE org_id = $1 AND device_id IN (SELECT device_id FROM ids)
			AND (close_reason IS NULL OR close_reason NOT IN ` + neverHeld + `) ` + also
}

func serviceTimes(at, kind, table string) string {
	return `SELECT ` + at + `, '` + kind + `' || concat_ws(' ', device_id, protocol, port, transport, instance), '` + kind + `',
			jsonb_build_object('protocol', protocol, 'port', port, 'transport', transport, 'label', fields ->> 'name'), NULL::bytea
		FROM ` + table + ` WHERE org_id = $1 AND device_id IN (SELECT device_id FROM ids)`
}

// portTimes is for what workers found. A port that only has another service on it now counts as
// open all along. silent says whether it ended without an answer that it's closed.
func portTimes(at, kind, table, silent, also string) string {
	return `SELECT ` + at + `, '` + kind + `' || concat_ws(' ', 'active', address_space_id, host(ip), port, transport), '` + kind + `',
			jsonb_build_object('protocol', protocol, 'port', port, 'transport', transport, 'label', nullif(product, ''), 'silent', ` + silent + `), NULL::bytea
		FROM ` + table + ` WHERE org_id = $1 AND device_id IN (SELECT device_id FROM ids) ` + also
}

// timelineQuery takes the organization, the device, where to go on from, how many entries to return, and whether the caller is
// an administrator: only they get to see who signs in, so whose a device has become is only for them, too.
var timelineQuery = timelineOf(timelineParts)

// timelineWithRounds is the same where every port is tried. Whatever a round came across may have been open for long, so it says
// that it was found, and not that it was opened.
var timelineWithRounds = func() string {
	parts := slices.Clone(timelineParts)
	for i, p := range parts {
		if strings.Contains(p, "'started'") && (strings.Contains(p, "FROM active_services ") || strings.Contains(p, "FROM active_service_history ")) {
			at := "first_seen"
			if strings.Contains(p, "FROM active_service_history ") {
				at = "since"
			}
			parts[i] = p + ` AND NOT EXISTS (SELECT 1 FROM round_finds f WHERE f.org_id = $1 AND f.device_id IN (SELECT device_id FROM ids) AND transport = 'tcp'
				AND f.address_space_id = active.address_space_id AND f.ip = active.ip AND f.port = active.port AND f.found_at = active.` + at + `)`
			parts[i] = strings.NewReplacer("FROM active_services ", "FROM active_services active ", "FROM active_service_history ", "FROM active_service_history active ").Replace(parts[i])
		}
	}
	return timelineOf(append(parts, roundTimes))
}()

// maxFinds is how many of the ports that a round came across are named.
const maxFinds = 50

// roundTimes is for what a round over every port came across that no usual scan would have found, one entry for each part of it.
var roundTimes = fmt.Sprintf(`SELECT f.ended_at, 'round' || f.job_id, 'found', jsonb_build_object('total', count(DISTINCT f.port),
			'ports', (SELECT jsonb_agg(p ORDER BY p.port) FROM (
				SELECT DISTINCT ON (o.port) o.port, coalesce(s.protocol, '') AS protocol, coalesce(s.product, '') AS label FROM round_finds o
				LEFT JOIN active_services s ON s.org_id = o.org_id AND s.address_space_id = o.address_space_id AND s.ip = o.ip AND s.transport = 'tcp' AND s.port = o.port AND s.device_id IN (SELECT device_id FROM ids)
				WHERE o.org_id = $1 AND o.job_id = f.job_id AND o.device_id IN (SELECT device_id FROM ids) ORDER BY o.port, s.port IS NULL LIMIT %d) p)), NULL::bytea
		FROM round_finds f WHERE f.org_id = $1 AND f.device_id IN (SELECT device_id FROM ids) GROUP BY f.job_id, f.ended_at`, maxFinds)

func timelineOf(all []string) string {
	var b strings.Builder
	b.WriteString(identities + ` SELECT at, key, kind, coalesce(detail, '{}'), event FROM (`)
	for i, part := range all {
		if i > 0 {
			b.WriteString(" UNION ALL ")
		}
		// The limit is on each part, so that a long history is read only as far as it's shown.
		fmt.Fprintf(&b, `SELECT * FROM (SELECT * FROM (%s) p (at, key, kind, detail, event)
			WHERE ($3::timestamptz IS NULL OR (at, key) < ($3, $4::text COLLATE "C")) ORDER BY at DESC, key COLLATE "C" DESC LIMIT $5) q%d`, part, i)
	}
	b.WriteString(`) t ORDER BY at DESC, key COLLATE "C" DESC LIMIT $5`)
	return b.String()
}

// position is where a page of the timeline ended.
type position struct {
	at  time.Time
	key string
}

func (p position) String() string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(p.at.UnixMicro(), 10) + " " + p.key))
}

func parsePosition(s string) (*position, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	at, key, ok := strings.Cut(string(raw), " ")
	micro, numErr := strconv.ParseInt(at, 10, 64)
	if err != nil || !ok || numErr != nil || strings.ContainsRune(key, 0) {
		return nil, refuse(connect.CodeInvalidArgument, "that cursor isn't from a timeline")
	}
	return &position{time.UnixMicro(micro), strings.ToValidUTF8(key, "")}, nil
}

// ListTimeline implements the service.
func (s deviceService) ListTimeline(ctx context.Context, req *connect.Request[apiv1.ListTimelineRequest]) (*connect.Response[apiv1.ListTimelineResponse], error) {
	orgID := caller(ctx).orgID
	id, err := resolve(ctx, s.pool, orgID, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	var from *time.Time
	var key string
	if c := req.Msg.GetCursor(); c != "" {
		p, err := parsePosition(c)
		if err != nil {
			return nil, err
		}
		from, key = &p.at, p.key
	}
	query := timelineQuery
	if s.everyPort() {
		query = timelineWithRounds
	}
	rows, err := s.pool.Query(ctx, query, orgID, id, from, key, timelinePage+1, caller(ctx).may(admins))
	if err != nil {
		return nil, fmt.Errorf("reading a timeline: %w", err)
	}
	type row struct {
		position
		kind          string
		detail, event []byte
	}
	list, err := pgx.CollectRows(rows, func(c pgx.CollectableRow) (r row, err error) {
		return r, c.Scan(&r.at, &r.key, &r.kind, &r.detail, &r.event)
	})
	if err != nil {
		return nil, fmt.Errorf("reading a timeline: %w", err)
	}
	resp := &apiv1.ListTimelineResponse{}
	if len(list) > timelinePage {
		list = list[:timelinePage]
		resp.NextCursor = list[timelinePage-1].String()
	}
	t := newTimeline()
	if t.byHand, err = mergedByHand(ctx, s.pool, orgID, id); err != nil {
		return nil, err
	}
	for _, r := range list {
		var e *apiv1.TimelineEntry
		if r.kind == "event" {
			ev := &eventsv1.Event{}
			if err = proto.Unmarshal(r.event, ev); err == nil {
				e = t.event(id, ev)
				if page := e.GetPageChanged(); page != nil {
					var picture struct{ Before string }
					err = json.Unmarshal(r.detail, &picture)
					page.BeforeScreenshotId = picture.Before
				}
			}
		} else {
			e, err = t.change(r.kind, r.detail)
		}
		if err != nil {
			return nil, fmt.Errorf("reading a timeline: entry %s: %w", r.key, err)
		}
		if e != nil {
			e.At = timestamp(&r.at)
			resp.Entries = append(resp.Entries, e)
		}
	}
	if err := t.fill(ctx, s.pool, orgID); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// timeline remembers which names are missing from the entries, to look them all up at once.
type timeline struct {
	names, spaces, switches map[string]*apiv1.Named // by ID
	moves                   []moveAt
	conflicts               map[string]bool // the devices in conflicts, any of which somebody can have deleted since
	byHand                  []string        // devices that people made a part of this one: what they decided says more than the event
}

// mergedByHand returns the devices that a person made a part of one, also by taking back that they're two.
func mergedByHand(ctx context.Context, q db.Querier, orgID, id string) ([]string, error) {
	rows, _ := q.Query(ctx, `SELECT DISTINCT other_device_id FROM device_decisions WHERE org_id = $1 AND device_id = $2 AND (kind = 'merge' OR kind = 'split' AND undone_at IS NOT NULL)`, orgID, id)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("reading what people merged: %w", err)
	}
	return ids, nil
}

func newTimeline() *timeline {
	return &timeline{names: map[string]*apiv1.Named{}, spaces: map[string]*apiv1.Named{}, switches: map[string]*apiv1.Named{}, conflicts: map[string]bool{}}
}

func refTo(m map[string]*apiv1.Named, id string) *apiv1.Named {
	if deletion.Deleted(id) {
		return &apiv1.Named{} // nobody knows any more who that was
	}
	if m[id] == nil {
		m[id] = &apiv1.Named{Id: id}
	}
	return m[id]
}

// change describes an entry that isn't from an event.
func (t *timeline) change(kind string, detail []byte) (*apiv1.TimelineEntry, error) {
	var d struct {
		IP, Space                  string
		Protocol, Transport, Label string
		Port, Others               uint32
		By                         string
		Fields                     []string
		Silent, Undone, Itself     bool
		What, Device, Name         string
		Total                      uint32
		Ports                      []struct {
			Port            uint32
			Protocol, Label string
		}
	}
	if err := json.Unmarshal(detail, &d); err != nil {
		return nil, err
	}
	address := func() *apiv1.TimelineEntry_AddressChange {
		return &apiv1.TimelineEntry_AddressChange{Ip: d.IP, AddressSpace: refTo(t.spaces, d.Space)}
	}
	service := &apiv1.TimelineEntry_ServiceChange{Protocol: d.Protocol, Port: d.Port, Transport: d.Transport, Label: d.Label, Silent: d.Silent}
	switch kind {
	case "gained":
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_AddressGained{AddressGained: address()}}, nil
	case "lost":
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_AddressLost{AddressLost: address()}}, nil
	case "started":
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_ServiceStarted{ServiceStarted: service}}, nil
	case "ended":
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_ServiceEnded{ServiceEnded: service}}, nil
	case "decided":
		other := &apiv1.Named{Name: d.Name}
		if d.Device != "" {
			other = refTo(t.names, d.Device)
		}
		return decided(d.What, d.By, d.Undone, d.Itself, other), nil
	case "found":
		found := &apiv1.TimelineEntry_PortsFound{Total: d.Total}
		for _, p := range d.Ports {
			found.Ports = append(found.Ports, &apiv1.TimelineEntry_PortsFound_Port{Port: p.Port, Protocol: p.Protocol, Label: p.Label})
		}
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_PortsFound_{PortsFound: found}}, nil
	case "edited":
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_Edited_{Edited: &apiv1.TimelineEntry_Edited{By: d.By, Fields: d.Fields, Together: together(d.What, d.Name, d.Others, d.Undone)}}}, nil
	}
	return nil, fmt.Errorf("there's no kind %q", kind)
}

// together describes a change to many devices at once. It's nil for one to this device alone.
func together(what, tag string, others uint32, undone bool) *apiv1.TimelineEntry_Together {
	t := &apiv1.TimelineEntry_Together{Others: others, Undone: undone}
	switch what {
	case tagged:
		t.What = &apiv1.TimelineEntry_Together_TagAdded{TagAdded: tag}
	case untagged:
		t.What = &apiv1.TimelineEntry_Together_TagRemoved{TagRemoved: tag}
	case known, notKnown:
		t.What = &apiv1.TimelineEntry_Together_Known{Known: what == known}
	default:
		return nil
	}
	return t
}

// decided describes what somebody said about this device and another one.
func decided(what, by string, undone, itself bool, other *apiv1.Named) *apiv1.TimelineEntry {
	d := &apiv1.TimelineEntry_Decided{By: by, Undone: undone, Itself: itself}
	switch what {
	case "merged":
		d.What = &apiv1.TimelineEntry_Decided_Merged{Merged: other}
	case "merged_into":
		d.What = &apiv1.TimelineEntry_Decided_MergedInto{MergedInto: other}
	case "split_off":
		d.What = &apiv1.TimelineEntry_Decided_SplitOff{SplitOff: other}
	case "split_from":
		d.What = &apiv1.TimelineEntry_Decided_SplitFrom{SplitFrom: other}
	case "kept_apart":
		d.What = &apiv1.TimelineEntry_Decided_KeptApart{KeptApart: other}
	}
	return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_Decided_{Decided: d}}
}

// event describes an entry from an event about the device with this ID. It returns nil for
// one that this program doesn't know.
func (t *timeline) event(id string, ev *eventsv1.Event) *apiv1.TimelineEntry {
	switch d := ev.GetDetail().(type) {
	case *eventsv1.Event_DeviceNew:
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_Appeared_{Appeared: &apiv1.TimelineEntry_Appeared{VisitorSince: d.DeviceNew.GetVisitorSince()}}}
	case *eventsv1.Event_DeviceStale:
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_WentStale_{WentStale: &apiv1.TimelineEntry_WentStale{}}}
	case *eventsv1.Event_DeviceRetired:
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_Retired_{Retired: &apiv1.TimelineEntry_Retired{}}}
	case *eventsv1.Event_DeviceReturned:
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_Returned_{Returned: &apiv1.TimelineEntry_Returned{
			LastSeenAt: d.DeviceReturned.GetLastSeenAt(),
		}}}
	case *eventsv1.Event_DeviceMerged:
		if slices.Contains(t.byHand, d.DeviceMerged.GetMergedDeviceId()) {
			return nil
		}
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_Merged_{Merged: &apiv1.TimelineEntry_Merged{
			DeviceId: d.DeviceMerged.GetMergedDeviceId(),
		}}}
	case *eventsv1.Event_DeviceHostnameChanged:
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_HostnameChanged_{HostnameChanged: &apiv1.TimelineEntry_HostnameChanged{
			From: d.DeviceHostnameChanged.GetOldHostname(), To: d.DeviceHostnameChanged.GetNewHostname(),
		}}}
	case *eventsv1.Event_DeviceClassified:
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_Classified_{Classified: &apiv1.TimelineEntry_Classified{
			From: d.DeviceClassified.GetOldType(), To: d.DeviceClassified.GetNewType(),
		}}}
	case *eventsv1.Event_DeviceWhoseChanged:
		c := d.DeviceWhoseChanged
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_WhoseChanged_{WhoseChanged: &apiv1.TimelineEntry_WhoseChanged{
			Ownership: c.GetOwnership(), OldOwnership: c.GetOldOwnership(), Account: c.GetAccount(), OldAccount: c.GetOldAccount(),
		}}}
	case *eventsv1.Event_DeviceMoved:
		m := t.moved(ev, d.DeviceMoved.GetFrom(), d.DeviceMoved.GetTo())
		m.Roamed = d.DeviceMoved.GetRoamed()
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_Moved_{Moved: m}}
	case *eventsv1.Event_DeviceVlanChanged:
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_VlanChanged{VlanChanged: t.moved(ev, d.DeviceVlanChanged.GetFrom(), d.DeviceVlanChanged.GetTo())}}
	case *eventsv1.Event_ServicePageChanged:
		c := d.ServicePageChanged
		ip, _ := netip.AddrFromSlice(c.GetIp())
		page := func(p *eventsv1.PageSummary) *apiv1.TimelineEntry_PageChanged_Page {
			return &apiv1.TimelineEntry_PageChanged_Page{Title: p.GetTitle(), App: p.GetApp(), Login: p.GetLogin()}
		}
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_PageChanged_{PageChanged: &apiv1.TimelineEntry_PageChanged{
			Ip: ip.Unmap().String(), AddressSpace: refTo(t.spaces, c.GetAddressSpaceId()), Port: c.GetPort(), Old: page(c.GetOld()), New: page(c.GetNew()), PassedOn: c.GetPassedOn(),
		}}}
	case *eventsv1.Event_ServiceSiteChanged:
		c := d.ServiceSiteChanged
		ip, _ := netip.AddrFromSlice(c.GetIp())
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_SiteChanged_{SiteChanged: &apiv1.TimelineEntry_SiteChanged{
			Ip: ip.Unmap().String(), AddressSpace: refTo(t.spaces, c.GetAddressSpaceId()), Port: c.GetPort(), Name: c.GetName(), Title: c.GetTitle(), Gone: c.GetGone(),
		}}}
	case *eventsv1.Event_DeviceNewOnPort:
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_NewOnPort{NewOnPort: t.moved(ev, nil, d.DeviceNewOnPort.GetLocation())}}
	case *eventsv1.Event_SwitchOnPort:
		o := d.SwitchOnPort
		on := &apiv1.TimelineEntry_SwitchOnPort{Port: t.port(o.GetLocation()), ByCrowd: o.GetByCrowd(), WasType: o.GetWasType(), Computer: o.GetComputer()}
		if to := o.GetLeadsToDeviceId(); to != "" {
			on.LeadsTo, on.Unasked = t.port(&eventsv1.Location{SwitchDeviceId: to}).GetDevice(), o.GetUnasked()
		}
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_SwitchOnPort_{SwitchOnPort: on}}
	case *eventsv1.Event_VulnNew:
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_Vulnerable{Vulnerable: vulnerabilities(d.VulnNew.GetVulnerabilities(), d.VulnNew.GetTotal())}}
	case *eventsv1.Event_VulnKev:
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_Exploited{Exploited: vulnerabilities(d.VulnKev.GetVulnerabilities(), d.VulnKev.GetTotal())}}
	case *eventsv1.Event_VulnEpss:
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_LikelyExploited{LikelyExploited: vulnerabilities(d.VulnEpss.GetVulnerabilities(), d.VulnEpss.GetTotal())}}
	case *eventsv1.Event_DeviceIpConflict:
		ip, _ := netip.AddrFromSlice(d.DeviceIpConflict.GetIp())
		c := &apiv1.TimelineEntry_AddressContested{Ip: ip.Unmap().String(), AddressSpace: refTo(t.spaces, d.DeviceIpConflict.GetAddressSpaceId())}
		seen := map[string]bool{id: true, ev.GetDeviceId(): true}
		if polled := d.DeviceIpConflict.GetPolledDeviceId(); polled != "" && !deletion.Deleted(polled) {
			c.Polled = refTo(t.names, polled)
		}
		for _, b := range d.DeviceIpConflict.GetAlsoIps() {
			also, _ := netip.AddrFromSlice(b)
			c.AlsoIps = append(c.AlsoIps, also.Unmap().String())
		}
		for _, h := range d.DeviceIpConflict.GetHosts() {
			if h.GetGateway() != nil {
				c.Gateways = append(c.Gateways, gatewayOf(h.GetGateway(), h.GetMac()))
				continue
			}
			if deletion.Deleted(h.GetDeviceId()) {
				c.Others = append(c.Others, &apiv1.Named{}) // nobody knows any more who that was
				continue
			}
			if other := h.GetDeviceId(); !seen[other] {
				seen[other] = true
				t.conflicts[other] = true
				c.Others = append(c.Others, refTo(t.names, other))
			}
		}
		return &apiv1.TimelineEntry{What: &apiv1.TimelineEntry_AddressContested_{AddressContested: c}}
	}
	return nil
}

// vulnerabilities describes the worst ones, which come first in the event.
func vulnerabilities(list []*eventsv1.Vulnerability, total uint32) *apiv1.TimelineEntry_Vulnerabilities {
	all := &apiv1.TimelineEntry_Vulnerabilities{Total: total}
	for _, v := range list[:min(len(list), maxEventVulns)] {
		one := &apiv1.TimelineEntry_Vulnerability{CveId: v.GetCveId(), Severity: v.GetSeverity(), Epss: v.Epss, PassedOn: v.GetPassedOn()} //nolint:protogetter // unset isn't zero
		if name := v.GetSoftware(); name != "" {
			one.Software = append(one.Software, name)
		}
		for _, s := range v.GetServices() {
			if name := strings.TrimSpace(s.GetProduct() + " " + s.GetVersion()); name != "" && !slices.Contains(one.Software, name) {
				one.Software = append(one.Software, name)
			}
		}
		all.Vulnerabilities = append(all.Vulnerabilities, one)
	}
	return all
}

// port is where something is plugged in, or nil.
func (t *timeline) port(l *eventsv1.Location) *apiv1.PortRef {
	if l == nil {
		return nil
	}
	return &apiv1.PortRef{Device: refTo(t.switches, l.GetSwitchDeviceId()), Port: l.GetPort(), SomewhereBehind: l.GetSomewhereBehind()}
}

func gatewayOf(g *eventsv1.VirtualGateway, mac []byte) *apiv1.VirtualGateway {
	// People don't care which version of a protocol it is.
	protocol := strings.TrimRight(strings.TrimPrefix(g.GetProtocol().String(), "PROTOCOL_"), "0123456789")
	return &apiv1.VirtualGateway{Protocol: strings.ToLower(protocol), Group: g.GetGroup(), Mac: net.HardwareAddr(mac).String()}
}

// moveAt is a move, and when it happened.
type moveAt struct {
	*apiv1.TimelineEntry_Moved
	at time.Time
}

func (t *timeline) moved(ev *eventsv1.Event, from, to *eventsv1.Location) *apiv1.TimelineEntry_Moved {
	m := &apiv1.TimelineEntry_Moved{From: t.port(from), To: t.port(to)}
	t.moves = append(t.moves, moveAt{m, ev.GetOccurredAt().AsTime()})
	if from != nil {
		m.FromVlan = from.Vlan
	}
	if to != nil {
		m.ToVlan = to.Vlan
	}
	return m
}

// fill looks up the names that are missing.
func (t *timeline) fill(ctx context.Context, q db.Querier, orgID string) error {
	for _, l := range []struct {
		missing map[string]*apiv1.Named
		sql     string
		devices bool
	}{
		{t.spaces, `SELECT address_space_id, name FROM address_spaces WHERE org_id = $1 AND address_space_id = ANY ($2)`, false},
		{t.switches, `SELECT device_id, name FROM infrastructure_devices WHERE org_id = $1 AND device_id = ANY ($2)`, false},
		{t.names, `SELECT i.id, coalesce(` + calledName + `, '') FROM unnest($2::text[]) i (id)
			LEFT JOIN device_aliases a ON a.org_id = $1 AND a.old_device_id = i.id
			JOIN devices d ON d.org_id = $1 AND d.device_id = coalesce(a.new_device_id, i.id)`, true},
	} {
		if len(l.missing) == 0 {
			continue
		}
		var ids []string
		for id := range l.missing {
			ids = append(ids, id)
		}
		rows, err := q.Query(ctx, l.sql, orgID, ids)
		if err != nil {
			return fmt.Errorf("looking up names: %w", err)
		}
		var id, name string
		found := map[string]bool{}
		if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error { found[id], l.missing[id].Name = true, name; return nil }); err != nil {
			return fmt.Errorf("looking up names: %w", err)
		}
		if l.devices {
			// Somebody deleted it since. Its ID leads nowhere, and soon it won't be in the event any more either.
			for id, n := range l.missing {
				if !found[id] && t.conflicts[id] {
					n.Id = ""
				}
			}
		}
	}
	return t.fillAccessPoints(ctx, q, orgID)
}

// fillAccessPoints finds the access points that were on the ports that devices went from and to. It's worked out from
// what's known now about back then. So a move is also known for roaming if that wasn't clear at the time.
func (t *timeline) fillAccessPoints(ctx context.Context, q db.Querier, orgID string) error {
	var moves []int32
	var to []bool
	var devices, ports []string
	var times []time.Time
	for i, m := range t.moves {
		for isTo, p := range map[bool]*apiv1.PortRef{false: m.GetFrom(), true: m.GetTo()} {
			if p != nil {
				moves, to, times = append(moves, int32(i)), append(to, isTo), append(times, m.at) //nolint:gosec // a page is small
				devices, ports = append(devices, p.GetDevice().GetId()), append(ports, p.GetPort())
			}
		}
	}
	if len(moves) == 0 {
		return nil
	}
	rows, err := q.Query(ctx, `
		SELECT x.move, x."to", CASE WHEN o.itself THEN w.device_id ELSE coalesce(a.device_id, '') END, CASE WHEN o.itself THEN w.name ELSE a.name END
		FROM unnest($2::integer[], $3::boolean[], $4::text[], $5::text[], $6::timestamptz[]) x (move, "to", device, port, at)
		JOIN infrastructure_devices w ON w.org_id = $1 AND w.device_id = x.device
		CROSS JOIN LATERAL (SELECT is_access_point($1, w.infrastructure_device_id) AS itself) o
		LEFT JOIN LATERAL announced_on_port($1, w.infrastructure_device_id, x.port, x.at) a ON a.how_many = 1 AND a.access_point
		WHERE o.itself OR a.how_many = 1`, orgID, moves, to, devices, ports, times)
	if err != nil {
		return fmt.Errorf("looking up access points: %w", err)
	}
	var move int32
	var isTo bool
	var id, name string
	if _, err := pgx.ForEachRow(rows, []any{&move, &isTo, &id, &name}, func() error {
		if m, ap := t.moves[move], (&apiv1.Named{Id: id, Name: name}); isTo {
			m.ToAccessPoint = ap
		} else {
			m.FromAccessPoint = ap
		}
		return nil
	}); err != nil {
		return fmt.Errorf("looking up access points: %w", err)
	}
	for _, m := range t.moves {
		if from, to := m.GetFrom(), m.GetTo(); from != nil && to != nil && socketOf(from) != socketOf(to) {
			m.Roamed = m.GetRoamed() || m.GetFromAccessPoint() != nil && m.GetToAccessPoint() != nil
		}
	}
	return nil
}
