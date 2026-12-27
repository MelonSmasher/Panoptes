package api

import (
	"cmp"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

const (
	defaultEvents = 50
	maxEvents     = 200
	maxEventIDs   = 100 // in one filter
	maxEventVulns = 10  // in one event, which can have a hundred
)

// whoseChanged and guessing are what only administrators get to see, as the sign-ins that they come from.
const (
	whoseChanged = "device.whose_changed"
	guessing     = "signin.guessing"
)

var aboutPeople = []string{whoseChanged, guessing}

// eventTypes are the types that something writes to the log, in the order to show them.
var eventTypes = []string{
	"device.new", "device.returned", "device.stale", "device.ip_changed", "device.ip_conflict", "device.hostname_changed", "device.classified", whoseChanged,
	"device.moved", "device.vlan_changed", "device.new_on_port",
	"dhcp.rogue_server", "gateway.new", guessing, "dhcp.network_full", "dhcp.network_freed", "service.opened", "service.closed", "service.uncommon", "service.database_open", "service.cert_changed",
	"service.cert_expiring", "service.hostkey_changed", "service.page_changed", "service.site_changed", "vuln.new", "vuln.kev", "vuln.named", "vuln.epss", "rule.matched", "rule.failing", "rule.works_again", "device.conflict", "device.updated", "device.merged", "device.retired",
	"eye.offline", "eye.online", "eye.unapproved", "eye.copied", "eye.elsewhere", "eye.back", "eye.overrun", "eye.last_watch", "eye.disagreement", "switch.claims_host", "switch.unread", "switch.read_again", "switch.on_port", "gear.question", "switch.port_errors", "switch.power_short", "switch.power_refused", "device.single_unread", "device.single_read_again", "bus.filling", "bus.set_aside", "disk.filling", "disk.freed", "search.unreliable", "search.reliable", "deletion.announced", "deletion.done",
	"bus.suspended", "bus.unguarded", "bus.guarded", "worker.unguarded", "worker.guarded",
	"worker.shut_out", "range.rounds_stopped", "device.rounds_off",
	"notification.failed",
}

type eventService struct{ *Server }

const (
	// fewDevices is how many devices a site can have for their events to be looked up one by one. In a larger
	// one, some event of theirs is never far.
	fewDevices = 200
	// fewEvents is how many events there can be of some types to look through all of those.
	fewEvents = 20000
)

// eventsWanted are the events that somebody asks for.
type eventsWanted struct {
	orgID        string
	types, sites []string
	device       string
	from, until  *time.Time
	hideBaseline bool
	// before and key are where to go on in the list.
	before *time.Time
	key    string

	// few says that the sites have few devices, and rare that there are few events of these types.
	few, rare bool
	// noPeople leaves out what only administrators get to see: see aboutPeople.
	noPeople bool
}

// newestFirst is the order of the list.
const newestFirst = ` ORDER BY ev.occurred_at DESC, ev.event_id COLLATE "C" DESC`

// sql returns the FROM clause for the events, as "ev", what has to come before the SELECT, and the
// arguments. limit is for the newest ones only. Zero: all of them.
//
// A year of a large network has millions of events. So each filter has a condition only if it's there:
// Postgres can't use an index for a condition that may have to be true for everything. And with a
// filter for sites, it can't tell how far back it has to go until it has found enough. If the sites have
// few devices, or if there are few events of these types, it's better to start with those.
//
// A rogue DHCP server isn't a device, so it's where the eye is that heard it. An event about eyes
// is where they are. The eye's ID is in the event itself, and so is the site's if an alert rule matched
// several devices. IDs are unique enough that finding one there is as good as decoding it.
func (w eventsWanted) sql(limit int) (before, from string, args []any) {
	args = []any{w.orgID}
	arg := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	conditions := " WHERE ev.org_id = $1"
	and := func(condition string) { conditions += " AND " + condition }
	if w.device != "" {
		a := arg(w.device)
		and(`(ev.device_id = ` + a + ` OR ev.device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = ` + a + `))`)
	}
	if w.from != nil {
		and("ev.occurred_at >= " + arg(*w.from))
	}
	if w.until != nil {
		and("ev.occurred_at < " + arg(*w.until))
	}
	if w.noPeople {
		and("ev.type NOT IN ('" + strings.Join(aboutPeople, "', '") + "')")
	}
	if w.hideBaseline {
		and("NOT ev.baseline")
	}
	if w.before != nil {
		a := arg(*w.before)
		and(`ev.occurred_at <= ` + a + ` AND (ev.occurred_at, ev.event_id) < (` + a + `, ` + arg(w.key) + `::text COLLATE "C")`)
	}
	newest := ""
	if limit > 0 {
		newest = newestFirst + fmt.Sprintf(" LIMIT %d", limit)
	}
	// with returns the events with another condition, one type after the other if that's what's asked for.
	with := func(condition string) string {
		if len(w.types) == 0 {
			return "SELECT ev.* FROM events ev" + conditions + condition + newest
		}
		return "SELECT ev.* FROM unnest(" + arg(w.types) + "::text[]) wanted (type) CROSS JOIN LATERAL (SELECT ev.* FROM events ev" + conditions + " AND ev.type = wanted.type" + condition + newest + ") ev"
	}
	if len(w.sites) == 0 {
		return "", "FROM (" + with("") + ") ev", args
	}
	sites := arg(w.sites)
	// A device that's part of another one now is where that one is.
	before = `WITH there AS MATERIALIZED (SELECT d.device_id FROM devices d WHERE d.org_id = $1 AND d.site_id = ANY (` + sites + `) AND NOT EXISTS (SELECT 1 FROM device_aliases al WHERE al.org_id = $1 AND al.old_device_id = d.device_id)
		UNION SELECT al.old_device_id FROM device_aliases al JOIN devices d ON d.org_id = $1 AND d.device_id = al.new_device_id WHERE al.org_id = $1 AND d.site_id = ANY (` + sites + `)) `
	var theirs string
	if !w.few || w.rare {
		// IS TRUE keeps Postgres from making a join of it. It would compare every event with every device.
		theirs = with(" AND (ev.device_id IN (SELECT device_id FROM there)) IS TRUE")
	} else {
		one := conditions + " AND ev.device_id = there.device_id"
		if len(w.types) > 0 {
			one += " AND ev.type = ANY (" + arg(w.types) + ")"
		}
		theirs = "SELECT ev.* FROM there CROSS JOIN LATERAL (SELECT ev.* FROM events ev" + one + newest + ") ev"
	}
	others := with(` AND ev.device_id IS NULL AND (
		ev.type <> 'rule.matched' AND EXISTS (SELECT 1 FROM eyes e WHERE e.org_id = $1 AND e.site_id = ANY (` + sites + `) AND position(convert_to(e.eye_id, 'UTF8') IN ev.event) > 0)
		OR ev.type IN ('rule.matched','gear.question') AND EXISTS (SELECT 1 FROM unnest(` + sites + `::text[]) w (id) WHERE position(convert_to(w.id, 'UTF8') IN ev.event) > 0))`)
	return before, "FROM (SELECT * FROM (" + theirs + ") a UNION ALL SELECT * FROM (" + others + ") b) ev", args
}

// list returns the query for the newest events.
func (w eventsWanted) list(limit int) (string, []any) {
	with, from, args := w.sql(limit)
	return with + `
	SELECT ev.event_id, ev.type, ev.occurred_at, ev.baseline, ev.event, d.device_id, s.site_id, s.name, u.username, ed.fields
	FROM (SELECT ev.* ` + from + newestFirst + fmt.Sprintf(" LIMIT %d", limit) + `) ev
	LEFT JOIN device_aliases al ON al.org_id = ev.org_id AND al.old_device_id = ev.device_id
	LEFT JOIN devices d ON d.org_id = ev.org_id AND d.device_id = coalesce(al.new_device_id, ev.device_id)
	LEFT JOIN sites s ON s.org_id = ev.org_id AND s.site_id = d.site_id
	LEFT JOIN device_edits ed ON ed.org_id = ev.org_id AND ed.event_id = ev.event_id
	LEFT JOIN users u ON u.org_id = ed.org_id AND u.user_id = ed.user_id` + newestFirst, args
}

// counts returns the query for how many there are in each step of so many seconds since from. It leaves
// out the steps without any.
func (w eventsWanted) counts(seconds uint32) (string, []any) {
	with, from, args := w.sql(0)
	args = append(args, *w.from, seconds)
	at := fmt.Sprintf("$%d::timestamptz", len(args)-1)
	step := fmt.Sprintf("$%d::integer", len(args))
	// Times are whole numbers to Postgres, and seconds with a fraction are something slow.
	return with + `SELECT round(extract(epoch FROM step - ` + at + `) / ` + step + `)::integer, n
		FROM (SELECT date_bin(make_interval(secs => ` + step + `), ev.occurred_at, ` + at + `) AS step, count(*) AS n ` + from + ` GROUP BY 1) counted`, args
}

const (
	minStep, maxStep = 60, 24 * 60 * 60 // seconds
	maxSteps         = 100
)

// ListEvents implements the service.
func (s eventService) ListEvents(ctx context.Context, req *connect.Request[apiv1.ListEventsRequest]) (*connect.Response[apiv1.ListEventsResponse], error) {
	r, orgID := req.Msg, caller(ctx).orgID
	size := int(min(r.GetPageSize(), maxEvents))
	if size == 0 {
		size = defaultEvents
	}
	want, err := s.eventFilter(ctx, r)
	if err != nil {
		return nil, err
	}
	want.from, want.until, want.hideBaseline = timeOf(r.GetFrom()), timeOf(r.GetUntil()), r.GetHideBaseline()
	if c := r.GetCursor(); c != "" {
		p, err := parsePosition(c)
		if err != nil {
			return nil, err
		}
		want.before, want.key = &p.at, p.key
	}
	sql, args := want.list(size + 1)
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("reading the events: %w", err)
	}
	type row struct {
		id, typ              string
		at                   time.Time
		baseline             bool
		raw                  []byte
		device, siteID, site *string
		by                   *string
		fields               []string
	}
	list, err := pgx.CollectRows(rows, func(c pgx.CollectableRow) (r row, err error) {
		return r, c.Scan(&r.id, &r.typ, &r.at, &r.baseline, &r.raw, &r.device, &r.siteID, &r.site, &r.by, &r.fields)
	})
	if err != nil {
		return nil, fmt.Errorf("reading the events: %w", err)
	}
	resp := &apiv1.ListEventsResponse{Types: s.eventTypes()}
	if want.noPeople {
		resp.Types = slices.DeleteFunc(resp.Types, func(t string) bool { return slices.Contains(aboutPeople, t) })
	}
	if len(list) > size {
		list = list[:size]
		resp.NextCursor = position{list[size-1].at, list[size-1].id}.String()
	}
	l := &eventLog{timeline: *newTimeline()}
	for _, r := range list {
		ev := &eventsv1.Event{}
		if err := proto.Unmarshal(r.raw, ev); err != nil {
			return nil, fmt.Errorf("reading event %s: %w", r.id, err)
		}
		e := &apiv1.Event{EventId: r.id, Type: r.typ, OccurredAt: timestamp(&r.at), Baseline: r.baseline, QuietBecause: whyQuiet(ev)}
		if r.device != nil {
			e.Device = refTo(l.names, *r.device)
		}
		if r.siteID != nil && r.site != nil {
			e.Site = &apiv1.Named{Id: *r.siteID, Name: *r.site}
		}
		if r.by != nil {
			e.Detail = &apiv1.Event_Edited{Edited: &apiv1.TimelineEntry_Edited{By: *r.by, Fields: r.fields}}
		}
		l.describe(e, ev)
		resp.Events = append(resp.Events, e)
	}
	if err := l.fill(ctx, s.pool, orgID); err != nil {
		return nil, err
	}
	if err := l.fillEyes(ctx, s.pool, orgID); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

var eventReasons = map[eventsv1.QuietReason]apiv1.EventReason{
	eventsv1.QuietReason_QUIET_REASON_UNSPECIFIED:    apiv1.EventReason_EVENT_REASON_UNSPECIFIED,
	eventsv1.QuietReason_QUIET_REASON_NEW_COVERAGE:   apiv1.EventReason_EVENT_REASON_FIRST_LOOK,
	eventsv1.QuietReason_QUIET_REASON_FIRST_SCAN:     apiv1.EventReason_EVENT_REASON_FIRST_SCAN,
	eventsv1.QuietReason_QUIET_REASON_NEW_DATA:       apiv1.EventReason_EVENT_REASON_NEW_DATA,
	eventsv1.QuietReason_QUIET_REASON_NEW_RULES:      apiv1.EventReason_EVENT_REASON_NEW_RULES,
	eventsv1.QuietReason_QUIET_REASON_VISITOR:        apiv1.EventReason_EVENT_REASON_VISITOR,
	eventsv1.QuietReason_QUIET_REASON_UPDATE:         apiv1.EventReason_EVENT_REASON_UPDATE,
	eventsv1.QuietReason_QUIET_REASON_ONLY_SIGNED_IN: apiv1.EventReason_EVENT_REASON_ONLY_SIGNED_IN,
	eventsv1.QuietReason_QUIET_REASON_OTHER_SITE:     apiv1.EventReason_EVENT_REASON_OTHER_SITE,
	eventsv1.QuietReason_QUIET_REASON_ONLY_POSSIBLE:  apiv1.EventReason_EVENT_REASON_ONLY_POSSIBLE,
}

// whyQuiet returns why nobody was told of an event at once.
func whyQuiet(ev *eventsv1.Event) apiv1.EventReason { return eventReasons[outbox.WhyQuiet(ev)] }

// eventFilter reads what the list and the counts can be asked for alike.
func (s eventService) eventFilter(ctx context.Context, r interface {
	GetTypes() []string
	GetSiteIds() []string
	GetDeviceId() string
}) (w eventsWanted, err error) {
	w = eventsWanted{orgID: caller(ctx).orgID, types: slices.Compact(slices.Sorted(slices.Values(r.GetTypes()))), sites: r.GetSiteIds(), device: r.GetDeviceId(), noPeople: !caller(ctx).may(admins)}
	if len(r.GetTypes()) > maxEventIDs || len(w.sites) > maxEventIDs {
		return w, refuse(connect.CodeInvalidArgument, "a filter takes up to %d values", maxEventIDs)
	}
	if w.device != "" {
		if w.device, err = resolve(ctx, s.pool, w.orgID, w.device); err != nil {
			return w, err
		}
	}
	if len(w.sites) > 0 && w.device == "" {
		if err := s.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM (SELECT 1 FROM devices WHERE org_id = $1 AND site_id = ANY ($2) LIMIT $4 + 1) d) <= $4,
				cardinality($3::text[]) > 0 AND (SELECT count(*) FROM (SELECT 1 FROM unnest($3::text[]) wanted (type)
					CROSS JOIN LATERAL (SELECT 1 FROM events ev WHERE ev.org_id = $1 AND ev.type = wanted.type ORDER BY ev.occurred_at LIMIT $5 + 1) e LIMIT $5 + 1) e) <= $5`,
			w.orgID, w.sites, append([]string{}, w.types...), fewDevices, fewEvents).Scan(&w.few, &w.rare); err != nil {
			return w, fmt.Errorf("looking at how many devices there are: %w", err)
		}
	}
	return w, nil
}

// CountEvents implements the service.
func (s eventService) CountEvents(ctx context.Context, req *connect.Request[apiv1.CountEventsRequest]) (*connect.Response[apiv1.CountEventsResponse], error) {
	r := req.Msg
	switch {
	case r.GetFrom() == nil || r.GetFrom().CheckValid() != nil:
		return nil, refuse(connect.CodeInvalidArgument, "say where the first step starts")
	case r.GetStepSeconds() < minStep || r.GetStepSeconds() > maxStep:
		return nil, refuse(connect.CodeInvalidArgument, "a step has %d to %d seconds", minStep, maxStep)
	case r.GetSteps() == 0 || r.GetSteps() > maxSteps:
		return nil, refuse(connect.CodeInvalidArgument, "there can be 1 to %d steps", maxSteps)
	}
	want, err := s.eventFilter(ctx, r)
	if err != nil {
		return nil, err
	}
	from := r.GetFrom().AsTime().Truncate(time.Microsecond) // as the database has it
	until := from.Add(time.Duration(r.GetSteps()) * time.Duration(r.GetStepSeconds()) * time.Second)
	want.from, want.until, want.hideBaseline = &from, &until, r.GetHideBaseline()
	sql, args := want.counts(r.GetStepSeconds())
	rows, _ := s.pool.Query(ctx, sql, args...)
	resp := &apiv1.CountEventsResponse{Counts: make([]uint32, r.GetSteps())}
	var step int
	var count uint32
	if _, err := pgx.ForEachRow(rows, []any{&step, &count}, func() error { resp.Counts[step] = count; return nil }); err != nil {
		return nil, fmt.Errorf("counting events: %w", err)
	}
	return connect.NewResponse(resp), nil
}

// eventLog remembers what's missing from the events, to look it all up at once.
type eventLog struct {
	timeline
	rogues []rogue
	// gateways are the events about new ones, whose eyes have to be looked up.
	gateways []*apiv1.Event
	placed   []placed
}

// placed is an event that isn't about one device, and where it happened.
type placed struct {
	event  *apiv1.Event
	siteID string
}

// rogue is an event about a DHCP server, and the range that it was heard in.
type rogue struct {
	event   *apiv1.Event
	rangeID string
}

// describe fills in an event's detail. It leaves out what this program doesn't know.
func (l *eventLog) describe(e *apiv1.Event, ev *eventsv1.Event) {
	text := func(ip []byte) string {
		if a, ok := netip.AddrFromSlice(ip); ok {
			return a.Unmap().String()
		}
		return ""
	}
	switch d := ev.GetDetail().(type) {
	case *eventsv1.Event_DeviceNew:
		if since := d.DeviceNew.GetVisitorSince(); since != nil {
			e.Detail = &apiv1.Event_Appeared{Appeared: &apiv1.TimelineEntry_Appeared{VisitorSince: since}}
		}
	case *eventsv1.Event_DeviceIpChanged:
		c := d.DeviceIpChanged
		e.Detail = &apiv1.Event_IpChanged_{IpChanged: &apiv1.Event_IpChanged{
			OldIp: text(c.GetOldIp()), NewIp: text(c.GetNewIp()), AddressSpace: refTo(l.spaces, c.GetAddressSpaceId()),
		}}
	case *eventsv1.Event_DeviceStale:
		e.Detail = &apiv1.Event_Stale{Stale: &apiv1.Event_LastSeen{LastSeenAt: d.DeviceStale.GetLastSeenAt()}}
	case *eventsv1.Event_DeviceConflict:
		m := &apiv1.Event_MacConflict{Mac: net.HardwareAddr(d.DeviceConflict.GetMac()).String()}
		for _, id := range d.DeviceConflict.GetAddressSpaceIds() {
			m.AddressSpaces = append(m.AddressSpaces, refTo(l.spaces, id))
		}
		e.Detail = &apiv1.Event_MacConflict_{MacConflict: m}
	case *eventsv1.Event_DhcpRogueServer:
		s := d.DhcpRogueServer
		r := &apiv1.Event_RogueDhcp{Server: text(s.GetServerIp()), Eye: &apiv1.Named{Id: s.GetEyeId()}, Interface: s.GetInterface()}
		if duid := s.GetServerDuid(); len(duid) > 0 {
			r.Server = hex.EncodeToString(duid)
		}
		e.Detail = &apiv1.Event_RogueDhcp_{RogueDhcp: r}
		l.rogues = append(l.rogues, rogue{e, s.GetRangeId()})
	case *eventsv1.Event_GatewayNew:
		g := d.GatewayNew
		about := &apiv1.Event_Gateway{
			Ip: text(g.GetIp()), AddressSpace: refTo(l.spaces, g.GetAddressSpaceId()), Gateway: gatewayOf(g.GetGateway(), g.GetMac()),
			Eye: &apiv1.Named{Id: g.GetEyeId()}, Interface: g.GetInterface(), PluggedIn: l.port(g.GetPluggedIn()),
		}
		if g.SaidBy != nil {
			about.SaidBy = net.HardwareAddr(g.GetSaidBy()).String()
		}
		e.Detail = &apiv1.Event_Gateway_{Gateway: about}
		l.gateways = append(l.gateways, e)
	case *eventsv1.Event_NotificationFailed:
		f := d.NotificationFailed
		e.Detail = &apiv1.Event_NotificationFailed_{NotificationFailed: &apiv1.Event_NotificationFailed{
			Channel: &apiv1.Named{Id: f.GetChannelId(), Name: f.GetChannelName()}, Error: f.GetError(),
		}}
	case *eventsv1.Event_ServiceOpened:
		e.Detail = &apiv1.Event_Service{Service: l.service(d.ServiceOpened, "")}
	case *eventsv1.Event_ServiceClosed:
		place := l.service(d.ServiceClosed, "")
		place.Silent = d.ServiceClosed.GetSilent()
		e.Detail = &apiv1.Event_Service{Service: place}
	case *eventsv1.Event_ServiceUncommon:
		e.Detail = &apiv1.Event_Service{Service: l.service(d.ServiceUncommon, d.ServiceUncommon.GetProtocol())}
	case *eventsv1.Event_ServiceDatabaseOpen:
		place := l.service(d.ServiceDatabaseOpen, d.ServiceDatabaseOpen.GetProtocol())
		place.PassedOn = d.ServiceDatabaseOpen.GetPassedOn()
		e.Detail = &apiv1.Event_Service{Service: place}
	case *eventsv1.Event_ServiceCertChanged:
		was, is := d.ServiceCertChanged.GetOld(), d.ServiceCertChanged.GetNew()
		e.Detail = &apiv1.Event_CertChanged_{CertChanged: &apiv1.Event_CertChanged{
			Service: l.service(d.ServiceCertChanged, ""), OldName: was.GetName(), NewName: is.GetName(),
			OldFingerprint: hex.EncodeToString(was.GetSha256()), NewFingerprint: hex.EncodeToString(is.GetSha256()), ExpiresAt: is.GetNotAfter(),
		}}
	case *eventsv1.Event_ServiceCertExpiring:
		c := d.ServiceCertExpiring.GetCertificate()
		e.Detail = &apiv1.Event_CertExpiring_{CertExpiring: &apiv1.Event_CertExpiring{
			Service: l.service(d.ServiceCertExpiring, ""), Name: c.GetName(), ExpiresAt: c.GetNotAfter(),
		}}
	case *eventsv1.Event_ServiceHostkeyChanged:
		k := d.ServiceHostkeyChanged
		e.Detail = &apiv1.Event_HostkeyChanged_{HostkeyChanged: &apiv1.Event_HostkeyChanged{
			Service: l.service(k, "ssh"), OldFingerprint: k.GetOldFingerprint(), NewFingerprint: k.GetNewFingerprint(),
		}}
	case *eventsv1.Event_VulnNew:
		e.Detail = l.vulnerabilities(d.VulnNew.GetVulnerabilities(), d.VulnNew.GetTotal())
	case *eventsv1.Event_VulnKev:
		e.Detail = l.vulnerabilities(d.VulnKev.GetVulnerabilities(), d.VulnKev.GetTotal())
	case *eventsv1.Event_VulnNamed:
		e.Detail = l.vulnerabilities(d.VulnNamed.GetVulnerabilities(), d.VulnNamed.GetTotal())
	case *eventsv1.Event_VulnEpss:
		e.Detail = l.vulnerabilities(d.VulnEpss.GetVulnerabilities(), d.VulnEpss.GetTotal())
	case *eventsv1.Event_RuleMatched:
		r := d.RuleMatched
		m := &apiv1.Event_RuleMatched{AlertRule: &apiv1.Named{Id: r.GetRuleId(), Name: r.GetRuleName()}, Total: r.GetTotal()}
		for _, one := range r.GetMatches() {
			match := &apiv1.RuleMatch{Device: refTo(l.names, one.GetDeviceId()), Ip: text(one.GetIp()), Port: one.GetPort(), Protocol: one.GetProtocol(),
				ReadingLabel: one.GetReadingLabel(), ReadingValue: one.GetReadingValue(),
				ObservedAt: one.GetObservedAt(), RestoredAt: one.GetRestoredAt()}
			if one.GetPort() != 0 {
				match.Transport = transportOf(one.GetTransport())
			}
			m.Matches = append(m.Matches, match)
		}
		e.Detail = &apiv1.Event_RuleMatched_{RuleMatched: m}
		if r.SiteId != nil && e.GetSite() == nil {
			l.placed = append(l.placed, placed{e, r.GetSiteId()})
		}
	case *eventsv1.Event_RuleFailing:
		e.Detail = ruleTrouble(d.RuleFailing.GetRules())
	case *eventsv1.Event_RuleWorksAgain:
		e.Detail = ruleTrouble(d.RuleWorksAgain.GetRules())
	case *eventsv1.Event_EyeOffline:
		l.addEyes(e, d.EyeOffline.GetSiteId(), d.EyeOffline.GetEyes()).WholeSite = d.EyeOffline.GetWholeSite()
	case *eventsv1.Event_EyeOnline:
		about := l.addEyes(e, d.EyeOnline.GetSiteId(), d.EyeOnline.GetEyes())
		for _, id := range d.EyeOnline.GetStillOfflineEyeIds() {
			about.StillOffline = append(about.StillOffline, &apiv1.Named{Id: id})
		}
	case *eventsv1.Event_EyeOverrun:
		o := d.EyeOverrun
		about := &apiv1.Event_Overrun{Eye: &apiv1.Named{Id: o.GetEyeId(), Name: o.GetEyeName()}, Interface: o.GetInterface(), Refused: o.GetRefused(),
			Kind: overrunKind(o.GetKind()), Early: o.GetEarly(), LoudestPercent: o.GetLoudestPercent(), AllInterfaces: o.GetAllInterfaces(),
			Changes: o.GetChanges(), Hosts: o.GetHosts()}
		if mac := o.GetLoudestMac(); len(mac) == 6 {
			about.LoudestMac = net.HardwareAddr(mac).String()
		}
		if id := o.GetInfrastructureDeviceId(); id != "" {
			about.Switch = &apiv1.Named{Id: id, Name: id}
		}
		e.Detail = &apiv1.Event_Overrun_{Overrun: about}
		l.placed = append(l.placed, placed{e, o.GetSiteId()})
	case *eventsv1.Event_BusFilling:
		b := &apiv1.Event_Bus{Stream: d.BusFilling.GetStream()}
		if most := d.BusFilling.GetMaxBytes(); most > 0 {
			b.Percent = uint32(min(100, 100*float64(d.BusFilling.GetBytes())/float64(most)))
		}
		e.Detail = &apiv1.Event_Bus_{Bus: b}
	case *eventsv1.Event_BusSetAside:
		b := d.BusSetAside
		e.Detail = &apiv1.Event_Bus_{Bus: &apiv1.Event_Bus{Stream: b.GetStream(), Subject: b.GetSubject(), Attempts: b.GetAttempts()}}
	case *eventsv1.Event_DiskFilling:
		f := d.DiskFilling
		about := &apiv1.Event_Disk{Holds: f.GetHolds(), Percent: percentFull(f), Urgent: f.GetUrgent(), DaysLeft: f.DaysLeft, Fastest: f.GetFastest()}
		for _, eye := range f.GetLoudEyes() {
			about.LoudEyes = append(about.LoudEyes, &apiv1.Named{Id: eye.GetEyeId(), Name: eye.GetName()})
		}
		e.Detail = &apiv1.Event_Disk_{Disk: about}
	case *eventsv1.Event_DiskFreed:
		e.Detail = &apiv1.Event_Disk_{Disk: &apiv1.Event_Disk{Holds: d.DiskFreed.GetHolds(), Percent: percentFull(d.DiskFreed)}}
	case *eventsv1.Event_DeletionAnnounced:
		e.Detail = &apiv1.Event_OldDevices_{OldDevices: &apiv1.Event_OldDevices{Devices: d.DeletionAnnounced.GetDevices(), At: d.DeletionAnnounced.GetFrom()}}
	case *eventsv1.Event_DeletionDone:
		e.Detail = &apiv1.Event_OldDevices_{OldDevices: &apiv1.Event_OldDevices{Devices: d.DeletionDone.GetDevices(), At: d.DeletionDone.GetDay()}}
	case *eventsv1.Event_SearchUnreliable:
		s := d.SearchUnreliable
		e.Detail = &apiv1.Event_SearchTrouble_{SearchTrouble: &apiv1.Event_SearchTrouble{
			Problem: s.GetProblem(), Since: s.GetSince(), Devices: s.GetDevices(), Missing: s.GetMissing(), Old: s.GetOld(), Extra: s.GetExtra(), Again: s.GetAgain(),
		}}
	case *eventsv1.Event_SearchReliable: // the type says it all
	case *eventsv1.Event_BusUnguarded:
		e.Detail = &apiv1.Event_Guard_{Guard: &apiv1.Event_Guard{LastLookedAt: d.BusUnguarded.GetLastLookedAt()}}
	case *eventsv1.Event_BusGuarded: // the type says it all
	case *eventsv1.Event_WorkerUnguarded:
		w := d.WorkerUnguarded
		e.Detail = &apiv1.Event_WorkerGuard_{WorkerGuard: &apiv1.Event_WorkerGuard{Worker: &apiv1.Named{Id: w.GetWorkerId(), Name: w.GetName()}, Problem: w.GetProblem(), Since: w.GetSince()}}
	case *eventsv1.Event_WorkerGuarded:
		e.Detail = &apiv1.Event_WorkerGuard_{WorkerGuard: &apiv1.Event_WorkerGuard{Worker: &apiv1.Named{Id: d.WorkerGuarded.GetWorkerId(), Name: d.WorkerGuarded.GetName()}}}
	case *eventsv1.Event_WorkerShutOut:
		w := d.WorkerShutOut
		e.Detail = &apiv1.Event_ShutOut_{ShutOut: &apiv1.Event_ShutOut{Worker: &apiv1.Named{Id: w.GetWorkerId(), Name: w.GetName()}, Devices: w.GetDevices(), Since: w.GetSince()}}
	case *eventsv1.Event_RangeRoundsStopped:
		r := d.RangeRoundsStopped
		about := &apiv1.Event_RoundsStopped{Cidr: r.GetCidr(), Worker: &apiv1.Named{Id: r.GetWorkerId(), Name: r.GetWorkerName()}, Devices: r.GetDevices(), Until: r.GetUntil()}
		e.Detail = &apiv1.Event_RoundsStopped_{RoundsStopped: about}
		if id := r.GetSiteId(); id != "" {
			l.placed = append(l.placed, placed{e, id})
		}
	case *eventsv1.Event_DhcpNetworkFull:
		l.addDHCPNetwork(e, d.DhcpNetworkFull)
	case *eventsv1.Event_DhcpNetworkFreed:
		l.addDHCPNetwork(e, d.DhcpNetworkFreed)
	case *eventsv1.Event_DeviceRoundsOff:
		e.Detail = &apiv1.Event_RoundsOff_{RoundsOff: &apiv1.Event_RoundsOff{UsualScans: d.DeviceRoundsOff.GetReason() == eventsv1.DeviceRoundsOff_REASON_SCANS, Times: d.DeviceRoundsOff.GetTimes(), Until: d.DeviceRoundsOff.GetUntil()}}
	case *eventsv1.Event_SwitchUnread:
		u := d.SwitchUnread
		e.Detail = &apiv1.Event_Unread_{Unread: &apiv1.Event_Unread{Switch: &apiv1.Named{Id: u.GetInfrastructureDeviceId(), Name: u.GetName()}, Why: u.GetWhy(), Help: u.GetHelp(), Since: u.GetSince()}}
	case *eventsv1.Event_SwitchReadAgain:
		e.Detail = &apiv1.Event_Unread_{Unread: &apiv1.Event_Unread{Switch: &apiv1.Named{Id: d.SwitchReadAgain.GetInfrastructureDeviceId(), Name: d.SwitchReadAgain.GetName()}}}
	case *eventsv1.Event_DeviceSingleUnread:
		u := d.DeviceSingleUnread
		e.Detail = &apiv1.Event_Unread_{Unread: &apiv1.Event_Unread{Why: u.GetWhy(), Since: u.GetSince()}}
	case *eventsv1.Event_DeviceSingleReadAgain: // e.Device names the device and the type says it all
	case *eventsv1.Event_GearQuestion:
		q := d.GearQuestion
		if q.GetSiteId() != "" {
			l.placed = append(l.placed, placed{e, q.GetSiteId()})
		}
		about := &apiv1.Event_GearQuestion{ManagementNetworkId: q.GetManagementNetworkId(), Network: q.GetNetwork(), Cause: q.GetCause(), Total: q.GetTotal(), Why: q.GetWhy(), Help: q.GetHelp()}
		for _, g := range q.GetGear() {
			about.Gear = append(about.Gear, &apiv1.Event_GearQuestion_Gear{Address: g.GetAddress(), Name: g.GetName(), Why: g.GetWhy()})
		}
		e.Detail = &apiv1.Event_GearQuestion_{GearQuestion: about}
	case *eventsv1.Event_SigninGuessing:
		g := d.SigninGuessing
		mac := net.HardwareAddr(g.GetMac()).String()
		if !slices.ContainsFunc(g.GetMac(), func(b byte) bool { return b != 0 }) {
			mac = "" // the device was deleted
		}
		e.Detail = &apiv1.Event_SigninGuessing_{SigninGuessing: &apiv1.Event_SigninGuessing{Mac: mac, Names: g.GetNames(), Account: g.GetAccount(), Devices: g.GetDevices(), Nas: cmp.Or(g.GetNas(), g.GetNasAddress()), Wifi: g.GetWifi()}}
	case *eventsv1.Event_SwitchPortErrors:
		s := d.SwitchPortErrors
		about := &apiv1.Event_PortErrors{Switch: &apiv1.Named{Id: s.GetInfrastructureDeviceId(), Name: s.GetName()}, Total: s.GetTotal()}
		for _, p := range s.GetPorts() {
			about.Ports = append(about.Ports, &apiv1.Event_PortErrors_Port{Port: p.GetPort(), Errors: p.GetErrors(), Damaged: p.GetDamaged(), Since: p.GetSince()})
		}
		e.Detail = &apiv1.Event_PortErrors_{PortErrors: about}
	case *eventsv1.Event_SwitchPowerShort:
		s := d.SwitchPowerShort
		about := &apiv1.Event_PortPower{Switch: &apiv1.Named{Id: s.GetInfrastructureDeviceId(), Name: s.GetName()}}
		for _, u := range s.GetUnits() {
			about.Units = append(about.Units, &apiv1.Event_PortPower_Unit{Unit: u.GetUnit(), UsedWatts: u.GetUsedWatts(), CapacityWatts: u.GetCapacityWatts()})
		}
		e.Detail = &apiv1.Event_PortPower_{PortPower: about}
	case *eventsv1.Event_SwitchPowerRefused:
		s := d.SwitchPowerRefused
		e.Detail = &apiv1.Event_PortPower_{PortPower: &apiv1.Event_PortPower{Switch: &apiv1.Named{Id: s.GetInfrastructureDeviceId(), Name: s.GetName()}, Ports: s.GetPorts(), Total: s.GetTotal()}}
	case *eventsv1.Event_BusSuspended:
		u := d.BusSuspended
		about := &apiv1.Event_Suspended{Until: u.GetUntil(), MessagesPerSecond: u.GetMessagesPerSecond(), BytesPerSecond: u.GetBytesPerSecond(), Heartbeats: u.GetHeartbeats(), OtherName: u.GetOtherName()}
		if id := u.GetEyeId(); id != "" {
			about.Eye = &apiv1.Named{Id: id, Name: u.GetName()}
			l.placed = append(l.placed, placed{e, u.GetSiteId()})
		} else {
			about.Worker = &apiv1.Named{Id: u.GetWorkerId(), Name: u.GetName()}
		}
		e.Detail = &apiv1.Event_Suspended_{Suspended: about}
	case *eventsv1.Event_EyeUnapproved:
		u := d.EyeUnapproved
		l.addEyes(e, u.GetSiteId(), []*eventsv1.SilentEye{{EyeId: u.GetEyeId(), Name: u.GetName()}})
	case *eventsv1.Event_EyeElsewhere, *eventsv1.Event_EyeBack:
		u := ev.GetEyeElsewhere()
		if u == nil {
			u = ev.GetEyeBack()
		}
		l.addEyes(e, u.GetSiteId(), []*eventsv1.SilentEye{{EyeId: u.GetEyeId(), Name: u.GetName()}})
	case *eventsv1.Event_EyeCopied:
		u := d.EyeCopied
		l.addEyes(e, u.GetSiteId(), []*eventsv1.SilentEye{{EyeId: u.GetEyeId(), Name: u.GetName()}})
	default:
		// The timeline has the rest in the same form.
		switch w := l.event(e.GetDevice().GetId(), ev).GetWhat().(type) {
		case *apiv1.TimelineEntry_Returned_:
			e.Detail = &apiv1.Event_Returned{Returned: w.Returned}
		case *apiv1.TimelineEntry_AddressContested_:
			e.Detail = &apiv1.Event_IpConflict{IpConflict: w.AddressContested}
		case *apiv1.TimelineEntry_HostnameChanged_:
			e.Detail = &apiv1.Event_HostnameChanged{HostnameChanged: w.HostnameChanged}
		case *apiv1.TimelineEntry_Classified_:
			e.Detail = &apiv1.Event_Classified{Classified: w.Classified}
		case *apiv1.TimelineEntry_WhoseChanged_:
			e.Detail = &apiv1.Event_WhoseChanged{WhoseChanged: w.WhoseChanged}
		case *apiv1.TimelineEntry_Merged_:
			e.Detail = &apiv1.Event_Merged{Merged: w.Merged}
		case *apiv1.TimelineEntry_Moved_:
			e.Detail = &apiv1.Event_Moved{Moved: w.Moved}
		case *apiv1.TimelineEntry_VlanChanged:
			e.Detail = &apiv1.Event_VlanChanged{VlanChanged: w.VlanChanged}
		case *apiv1.TimelineEntry_NewOnPort:
			e.Detail = &apiv1.Event_NewOnPort{NewOnPort: w.NewOnPort}
		case *apiv1.TimelineEntry_PageChanged_:
			e.Detail = &apiv1.Event_PageChanged{PageChanged: w.PageChanged}
		case *apiv1.TimelineEntry_SiteChanged_:
			e.Detail = &apiv1.Event_SiteChanged{SiteChanged: w.SiteChanged}
		case *apiv1.TimelineEntry_SwitchOnPort_:
			e.Detail = &apiv1.Event_SwitchOnPort{SwitchOnPort: w.SwitchOnPort}
		}
	}
}

func (l *eventLog) addDHCPNetwork(e *apiv1.Event, n *eventsv1.DhcpNetwork) {
	e.Detail = &apiv1.Event_DhcpNetwork{DhcpNetwork: &apiv1.Event_DhcpNetworkUse{Network: n.GetNetwork(), InUse: n.GetInUse(), Free: n.GetFree(), RangeId: n.GetRangeId()}}
	if id := n.GetSiteId(); id != "" {
		l.placed = append(l.placed, placed{e, id})
	}
}

func percentFull(disk interface {
	GetTotalBytes() uint64
	GetFreeBytes() uint64
}) uint32 {
	total := disk.GetTotalBytes()
	if total == 0 {
		return 0
	}
	return 100 - uint32(100*float64(min(disk.GetFreeBytes(), total))/float64(total))
}

// service describes the place that an event about a service names.
func (l *eventLog) service(at interface {
	GetAddressSpaceId() string
	GetIp() []byte
	GetTransport() eventsv1.Transport
	GetPort() uint32
}, protocol string) *apiv1.Event_ServicePlace {
	ip, _ := netip.AddrFromSlice(at.GetIp())
	return &apiv1.Event_ServicePlace{
		Ip: ip.Unmap().String(), AddressSpace: refTo(l.spaces, at.GetAddressSpaceId()), Port: at.GetPort(), Transport: transportOf(at.GetTransport()), Protocol: protocol,
	}
}

// vulnerabilities describes the worst ones, which come first in the event.
func (l *eventLog) vulnerabilities(list []*eventsv1.Vulnerability, total uint32) *apiv1.Event_Vulnerabilities_ {
	all := &apiv1.Event_Vulnerabilities{Total: total}
	for _, v := range list[:min(len(list), maxEventVulns)] {
		one := &apiv1.Event_Vulnerability{CveId: v.GetCveId(), Severity: v.GetSeverity(), Cvss: v.Cvss, Epss: v.Epss, Kev: v.GetKev(), PassedOn: v.GetPassedOn(), Software: v.GetSoftware()} //nolint:protogetter // unset isn't zero
		for _, s := range v.GetServices() {
			place := l.service(s, "")
			place.Product, place.Version = s.GetProduct(), s.GetVersion()
			one.Services = append(one.Services, place)
		}
		all.Vulnerabilities = append(all.Vulnerabilities, one)
	}
	return &apiv1.Event_Vulnerabilities_{Vulnerabilities: all}
}

func transportOf(t eventsv1.Transport) string {
	if t == eventsv1.Transport_TRANSPORT_UDP {
		return "udp"
	}
	return "tcp"
}

func (l *eventLog) addEyes(e *apiv1.Event, siteID string, list []*eventsv1.SilentEye) *apiv1.Event_Eyes {
	about := &apiv1.Event_Eyes{}
	for _, eye := range list {
		about.Eyes = append(about.Eyes, &apiv1.Named{Id: eye.GetEyeId(), Name: eye.GetName()})
		if t := eye.GetLastHeardAt(); about.GetLastHeardAt() == nil || t.AsTime().Before(about.GetLastHeardAt().AsTime()) {
			about.LastHeardAt = t
		}
	}
	e.Detail = &apiv1.Event_Eyes_{Eyes: about}
	l.placed = append(l.placed, placed{e, siteID})
	return about
}

// fillEyes looks up who heard the DHCP servers and saw the gateways, and where, and the places of events that aren't about
// one device. It also looks up the names of switches.
func (l *eventLog) fillEyes(ctx context.Context, q db.Querier, orgID string) error {
	if len(l.rogues)+len(l.placed)+len(l.gateways) == 0 {
		return nil
	}
	type eye struct{ ID, Name, SiteID, Site string }
	rows, err := q.Query(ctx, `SELECT e.eye_id, e.name, s.site_id, s.name FROM eyes e JOIN sites s USING (org_id, site_id) WHERE e.org_id = $1`, orgID)
	if err != nil {
		return fmt.Errorf("looking up eyes: %w", err)
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[eye])
	if err != nil {
		return fmt.Errorf("looking up eyes: %w", err)
	}
	known, sites, networks := map[string]eye{}, map[string]string{}, map[string]string{}
	for _, e := range list {
		known[e.ID] = e
	}
	var id, name string
	rows, err = q.Query(ctx, `SELECT site_id, name FROM sites WHERE org_id = $1`, orgID)
	if err != nil {
		return fmt.Errorf("looking up sites: %w", err)
	}
	if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error { sites[id] = name; return nil }); err != nil {
		return fmt.Errorf("looking up sites: %w", err)
	}
	switches := map[string]string{}
	if slices.ContainsFunc(l.placed, func(p placed) bool { return p.event.GetOverrun().GetSwitch() != nil }) {
		rows, err = q.Query(ctx, `SELECT infrastructure_device_id, name FROM infrastructure_devices WHERE org_id = $1`, orgID)
		if err != nil {
			return fmt.Errorf("looking up switches: %w", err)
		}
		if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error { switches[id] = name; return nil }); err != nil {
			return fmt.Errorf("looking up switches: %w", err)
		}
	}
	for _, about := range l.placed {
		if s := about.event.GetOverrun().GetSwitch(); s != nil && switches[s.GetId()] != "" {
			s.Name = switches[s.GetId()]
		}
		if name, ok := sites[about.siteID]; ok {
			about.event.Site = &apiv1.Named{Id: about.siteID, Name: name}
		}
		for _, still := range about.event.GetEyes().GetStillOffline() {
			still.Name = known[still.GetId()].Name
		}
	}
	rows, err = q.Query(ctx, `SELECT range_id, cidr FROM ranges WHERE org_id = $1`, orgID)
	if err != nil {
		return fmt.Errorf("looking up ranges: %w", err)
	}
	var cidr netip.Prefix
	if _, err := pgx.ForEachRow(rows, []any{&id, &cidr}, func() error { networks[id] = cidr.String(); return nil }); err != nil {
		return fmt.Errorf("looking up ranges: %w", err)
	}
	for _, g := range l.gateways {
		if e, ok := known[g.GetGateway().GetEye().GetId()]; ok {
			g.GetGateway().Eye.Name = e.Name
			if g.GetDevice() == nil {
				g.Site = &apiv1.Named{Id: e.SiteID, Name: e.Site}
			}
		}
	}
	for _, r := range l.rogues {
		d := r.event.GetRogueDhcp()
		d.Cidr = networks[r.rangeID]
		if e, ok := known[d.GetEye().GetId()]; ok {
			d.Eye.Name, r.event.Site = e.Name, &apiv1.Named{Id: e.SiteID, Name: e.Site}
		}
	}
	return l.fillAllowed(ctx, q, orgID)
}

// fillAllowed finds out which of the unknown DHCP servers aren't unknown any more.
func (l *eventLog) fillAllowed(ctx context.Context, q db.Querier, orgID string) error {
	if len(l.rogues) == 0 {
		return nil
	}
	type at struct{ eye, iface, server string }
	var eyes, ifaces, servers []string
	for _, r := range l.rogues {
		d := r.event.GetRogueDhcp()
		eyes, ifaces, servers = append(eyes, d.GetEye().GetId()), append(ifaces, d.GetInterface()), append(servers, d.GetServer())
	}
	allowed, k := map[at]bool{}, at{}
	rows, _ := q.Query(ctx, `SELECT d.eye_id, d.interface, d.server FROM dhcp_servers d
		WHERE d.org_id = $1 AND d.allowed AND (d.eye_id, d.interface, d.server) IN (SELECT * FROM unnest($2::text[], $3::text[], $4::text[]))`, orgID, eyes, ifaces, servers)
	if _, err := pgx.ForEachRow(rows, []any{&k.eye, &k.iface, &k.server}, func() error { allowed[k] = true; return nil }); err != nil {
		return fmt.Errorf("looking up DHCP servers: %w", err)
	}
	for _, r := range l.rogues {
		d := r.event.GetRogueDhcp()
		d.Allowed = allowed[at{d.GetEye().GetId(), d.GetInterface(), d.GetServer()}]
	}
	return nil
}

// overrunKind is the API's name for what there's too much of. Older events only knew of new devices.
func overrunKind(k eventsv1.EyeOverrunKind) string {
	switch k {
	case eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_OVERHEARD:
		return "overheard"
	case eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_SENT:
		return "sent"
	case eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_NEW_ADDRESSES:
		return "new_addresses"
	case eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_CHANGES:
		return "changes"
	}
	return "new_devices"
}

func ruleTrouble(rules []*eventsv1.TroubledRule) *apiv1.Event_RuleTrouble_ {
	about := &apiv1.Event_RuleTrouble{}
	for _, r := range rules {
		about.Rules = append(about.Rules, &apiv1.Event_RuleTrouble_Rule{
			AlertRule: &apiv1.Named{Id: r.GetRuleId(), Name: r.GetRuleName()}, Problem: r.GetProblem(), Help: r.GetHelp(), Since: r.GetSince(), LastWorked: r.GetLastWorked(),
		})
	}
	return &apiv1.Event_RuleTrouble_{RuleTrouble: about}
}
