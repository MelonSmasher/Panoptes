package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/keepaway"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
)

// The log of changes says who changed what. Every call that the table marks as a change writes one row, in
// the transaction of the change, and it isn't made without. See Server.write.
//
// A row only has what's listed for its kind of object, in the functions at the end of this file. So
// whatever is added to an object, such as a password, isn't in the log unless somebody decides so.

const (
	// maxLogged is how long a name or a value in the log can be.
	maxLogged = 200
	// maxDetails is how many there can be in one row. Nothing has that many.
	maxDetails = 40
	// maxDetailBytes is how long they can be together. The table takes 8,000, with a space here and there.
	maxDetailBytes = 7000
)

// facts are what the log says about an object, by name. A string is there as it is. Of anything longer, or
// of which there can be many, it only says that it changed.
type facts map[string]any

type (
	// long is text that people write, or a search. It can be anything.
	long string
	// listOf has things of which it's enough to know how many came and went.
	listOf []string
	// link is an address on the web. There can be a secret in anything after the host.
	link string
)

// A detail in the log is one of these, as JSON:
//
//	"x"                          what it is, for something that was added or removed, or asked for
//	["a", "b"]                   it was a, and now it's b
//	true                         it changed, and that's all that the log says
//	{"added": 2, "removed": 1}   of a list
type counted struct {
	Added   int `json:"added"`
	Removed int `json:"removed"`
}

// compare says what's different between two states of an object. Either can be nil: then the object was
// added, or removed, and it says what it is, or was.
func compare(before, after facts) map[string]any {
	out := map[string]any{}
	for _, name := range slices.Sorted(maps.Keys(merged(before, after))) {
		if len(out) == maxDetails {
			break
		}
		if d := compareOne(before[name], after[name], before == nil || after == nil); d != nil {
			out[name] = d
		}
	}
	return out
}

func merged(a, b facts) facts {
	all := maps.Clone(b)
	if all == nil {
		all = facts{}
	}
	maps.Copy(all, a)
	return all
}

func compareOne(was, is any, alone bool) any {
	one := is
	if one == nil {
		one = was
	}
	switch one.(type) {
	case string:
		a, _ := was.(string)
		b, _ := is.(string)
		switch {
		case a == b:
			return nil
		case alone:
			return cutTo(a+b, maxLogged)
		case cutTo(a, maxLogged) == cutTo(b, maxLogged):
			return true
		}
		return []string{cutTo(a, maxLogged), cutTo(b, maxLogged)}
	case long:
		if alone || was == is {
			return nil
		}
		return true
	case listOf:
		a, _ := was.(listOf)
		b, _ := is.(listOf)
		missing := func(from, in listOf) (n int) {
			for _, x := range from {
				if !slices.Contains(in, x) {
					n++
				}
			}
			return n
		}
		if c := (counted{missing(b, a), missing(a, b)}); c != (counted{}) {
			return c
		}
		return nil
	case link:
		a, _ := was.(link)
		b, _ := is.(link)
		switch {
		case a == b:
			return nil
		case alone:
			return (a + b).host()
		case a.host() == b.host():
			return true
		}
		return []string{a.host(), b.host()}
	}
	return nil
}

// host is all that the log says of an address on the web.
func (l link) host() string {
	if isDirectory(string(l)) {
		return cutTo(string(l), maxLogged) // only its ID
	}
	u, err := url.Parse(string(l))
	if err != nil || u.Host == "" {
		return "?"
	}
	return cutTo(u.Scheme+"://"+u.Host, maxLogged)
}

// cutTo makes text fit into the log.
func cutTo(s string, most int) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "")
	if utf8.RuneCountInString(s) <= most {
		return s
	}
	return string([]rune(s)[:most-1]) + "…"
}

// fitting writes the details of a row. If they're too long together, as names in some scripts can be, the
// longest only say that something changed. A row that doesn't fit would keep the change from being made.
func fitting(details map[string]any) ([]byte, error) {
	details = maps.Clone(details)
	for {
		raw, err := json.Marshal(details)
		if err != nil || len(raw) <= maxDetailBytes {
			return raw, err //nolint:wrapcheck // the caller says what this is about
		}
		longest, most := "", 0
		for _, name := range slices.Sorted(maps.Keys(details)) {
			one, err := json.Marshal(details[name])
			if err != nil {
				return nil, err //nolint:wrapcheck // the same
			}
			if len(one) > most {
				longest, most = name, len(one)
			}
		}
		details[longest] = true
	}
}

// logged is a row of the log.
type logged struct {
	// action is what was done, such as site.created. All of them are in auditActions.
	action string
	// id and name are the object's. Its kind is the first part of the action.
	id, name string
	details  map[string]any
}

// auditActions are all actions there are, in the order to show them.
var auditActions = []string{
	"user.signed_in", "user.sign_in_failed", "user.confirmation_failed", "user.set_up", "user.created", "user.role_changed", "user.password_reset", "user.password_changed", "user.signed_out_everywhere", "user.let_in", "user.turned_away", "user.linked", "user.link_removed", "user.disabled", "user.enabled", "user.removed", "user.made_owner", "user.shut_out", "user.keys_resumed",
	"export.made",
	"lookup_key.created", "lookup_key.revoked",
	"device.changed", "device.scan_requested", "device.scan_all_ports_requested", "device.all_ports_allowed", "device.scan_cancelled", "device.scans_changed", "device.port_own", "device.port_not_own", "device.vnc_pictures_on", "device.vnc_pictures_off", "device.camera_pictures_on", "device.camera_pictures_off", "camera_pictures.on", "camera_pictures.off", "device.vulnerability_suppressed", "device.vulnerability_unsuppressed",
	"device.whose_set", "devices.whose_set", "devices.names_dismissed", "signin_policy.marked", "signin_account.marked", "domain_computers.answered",
	"devices.tagged", "devices.untagged", "devices.known", "devices.not_known", "devices.change_undone",
	"device.merged", "device.split", "device.kept_apart", "device.decision_undone", "device.deleted", "old_devices.on", "old_devices.off", "device_deletion.on", "device_deletion.off",
	"search.shared", "search.changed", "search.unshared", "search.deleted", "search.tracked", "search.untracked",
	"device.tag_declined", "device.tag_allowed", "tag_rule.created", "tag_rule.changed", "tag_rule.deleted",
	"alert_rule.created", "alert_rule.changed", "alert_rule.deleted",
	"directory.turned_on", "directory.changed", "directory.turned_off", "directory.removed",
	"directory_computers.created", "directory_computers.changed", "directory_computers.deleted", "directory_computers.turned_on", "directory_computers.turned_off", "directory_computers.read",
	"sign_in_draft.created", "sign_in_draft.changed", "sign_in_draft.deleted", "sign_in_draft.tested",
	"channel.created", "channel.changed", "channel.deleted", "channel.tested", "channel.retried", "trigger.changed",
	"site.created", "site.changed", "site.deleted", "site.common_ports_changed", "address_space.created", "address_space.changed", "address_space.deleted",
	"range.created", "range.changed", "range.deleted", "range.every_port_off", "range.every_port_on", "range_offer.dismissed", "range_offer.restored", "exclusion.created", "exclusion.changed", "exclusion.deleted", "owned_network.added", "owned_network.removed",
	"mac_convention.added", "mac_convention.removed",
	"wifi_name.added", "wifi_name.removed",
	"visitor_network.marked", "visitor_network.changed", "visitor_network.unmarked",
	"dhcp_server.allowed", "dhcp_server.removed",
	"clock.confirmed",
	"address.reserved", "address.reservation_canceled", "address.dhcp_part_set", "address.let_go", "address.all_reachable_said", "address.all_reachable_taken_back",
	"eye.changed", "eye.revoked", "eye.asked_to_collect", "enrollment_token.created", "enrollment_token.revoked",
	"switch.added", "switch.changed", "switch.deleted", "switch.out_of_service", "switch.brought_back", "switch.mac_approved", "switch.replaced", "switch.read_by_press", "switch.mac_removed", "switch.tested", "switch.polled", "switch.read_by_itself", "switch.moved_by_itself", "switch.displaced", "suggestion.dismissed", "suggestion.restored",
	"snmp_login.created", "snmp_login.changed", "snmp_login.deleted", "snmp_login.put_together",
	"single_snmp_login.created", "single_snmp_login.changed", "single_snmp_login.deleted",
	"single_snmp.tested", "single_snmp.saved", "single_snmp.stopped",
	"management_network.added", "management_network.added_by_itself", "management_network.left_alone", "management_network.looked_at_again", "management_network.asked", "management_network.changed", "management_network.gear_chosen", "management_network.deleted",
	"script_key.created", "script_key.revoked", "script_key.woken",
	"signin_server.created", "signin_server.revoked", "signin_server.deleted",
	"lease_server.created", "lease_server.deleted",
	"worker.created", "worker.changed", "worker.site_by_itself", "worker.token_created", "worker.token_revoked", "worker.revoked",
	"installation.whole_blocks_changed",
	"gear.goes_out_by_itself",
}

// maxChanges is how many changes one user can make at once. After that it's one a second. Nobody gets there by
// hand, but every change is a row that stays for two years, and a program with a session could fill the disk.
const maxChanges = 2000

// record writes a row about what a call changes, in the transaction of the change.
func (s *Server) record(ctx context.Context, tx pgx.Tx, r logged) error {
	return s.recordMany(ctx, tx, r, 1)
}

// recordMany is record for a change to many devices at once.
func (s *Server) recordMany(ctx context.Context, tx pgx.Tx, r logged, devices int) error {
	if err := s.mayChange(ctx, devices); err != nil {
		return err
	}
	c := ctx.Value(progressKey{}).(*inProgress)
	if err := s.writeLogged(ctx, tx, c.who.orgID, "user", c.who.id, c.client, r); err != nil {
		return err
	}
	c.recorded = true
	if why, ok := keepaway.Actions[r.action]; ok && why == "" {
		c.keepsAway = true
	}
	return nil
}

// mayChange counts a change towards what a user can do at once. Each device of a large one leaves rows as well, so
// that counts for more.
func (s *Server) mayChange(ctx context.Context, devices int) error {
	c := ctx.Value(progressKey{}).(*inProgress)
	if c.again && c.counted {
		return nil
	}
	count := c.who.id
	if c.rule.wayOut {
		count = "way out " + count // a thief can't use that up: it takes the password, or ends their session too
	}
	if wait, ok := s.changed.take(count, (devices+devicesPerChange-1)/devicesPerChange); !ok {
		return refuse(connect.CodeResourceExhausted, "you've changed too much at once; wait %s", wait.Round(time.Second)+time.Second)
	}
	c.counted = true
	return nil
}

// recordChange is record for an object that was there before. If nothing about it is different, there's
// nothing to write.
func (s *Server) recordChange(ctx context.Context, tx pgx.Tx, action, id, name string, before, after facts) error {
	details := compare(before, after)
	if len(details) == 0 {
		leaveOut(ctx)
		return nil
	}
	return s.record(ctx, tx, logged{action, id, name, details})
}

// leaveOut says that a call changes nothing that belongs in the log: nothing at all, or what's nobody
// else's business, such as somebody's private search.
func leaveOut(ctx context.Context) { ctx.Value(progressKey{}).(*inProgress).recorded = true }

// writeLogged writes a row. actor is user, host or nobody.
func (s *Server) writeLogged(ctx context.Context, q db.Querier, orgID, actor, actorID, client string, r logged) error {
	if !slices.Contains(auditActions, r.action) {
		return fmt.Errorf("the log of changes doesn't know the action %s; see auditActions", r.action)
	}
	kind, _, _ := strings.Cut(r.action, ".")
	details := r.details
	if details == nil {
		details = map[string]any{}
	}
	raw, err := fitting(details)
	if err != nil {
		return fmt.Errorf("writing the log of changes: %w", err)
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO audit_log (org_id, entry_id, at, actor_kind, actor_id, client, action, object_kind, object_id, object_name, details)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		orgID, db.NewID(), s.now(), actor, actorID, cutTo(client, 100), r.action, kind, cutTo(r.id, maxLogged), cutTo(r.name, maxLogged), raw); err != nil {
		return fmt.Errorf("%w: %w", errNoLog, err)
	}
	return nil
}

// errNoLog means that the log of changes can't be written. Then nothing is changed in the web UI.
var errNoLog = errors.New("the log of changes can't be written")

// writeIfPossible is writeLogged for what has to work without the log too, because it takes that to find
// out what's wrong with it: signing in, and giving the owner another password on the server. Whoever can
// break the log, and nothing else, could change anything in the database anyway. It returns why there's no
// row. The rest of the transaction isn't affected.
func (s *Server) writeIfPossible(ctx context.Context, tx pgx.Tx, orgID, actor, actorID, client string, r logged) error {
	err := pgx.BeginFunc(ctx, tx, func(tx pgx.Tx) error { return s.writeLogged(ctx, tx, orgID, actor, actorID, client, r) })
	if err != nil {
		s.log.ErrorContext(ctx, "this isn't in the log of changes", "action", r.action, "object", r.id, "from", client, "error", err)
	}
	return err
}

var errNotLogged = errors.New("a call wanted to change something without a row in the log of changes; see Server.record")

// ---------------------------------------------------------------- what the log says about each object

func number[T ~int | ~int32 | ~int64 | ~uint32](n T) string { return strconv.FormatInt(int64(n), 10) }

func yesOrNo(b bool) string { return map[bool]string{true: "yes", false: "no"}[b] }

func namesIn(all []*apiv1.Named) (out listOf) {
	for _, n := range all {
		out = append(out, n.GetId())
	}
	return out
}

func numbersIn(all []uint32) (out listOf) {
	for _, n := range all {
		out = append(out, number(n))
	}
	return out
}

func siteFacts(s *apiv1.Site) facts {
	return facts{"name": s.GetName(), "address_space": s.GetAddressSpace().GetName()}
}

func rangeFacts(r *apiv1.Range) facts {
	set := r.GetSettings()
	f := facts{
		"network": set.GetCidr(), "eye": r.GetEye().GetName(), "site": r.GetSite().GetName(), "address_space": r.GetAddressSpace().GetName(),
		"reverse_dns": yesOrNo(set.GetReverseDns()), "resolvers": listOf(set.GetResolvers()), "packets_per_second": number(set.GetPacketsPerSecond()),
		"port_scan": yesOrNo(!set.GetSkipPortScan()),
	}
	if a := set.GetAttached(); a != nil {
		maps.Copy(f, facts{
			"interface": a.GetInterface(), "sweep_minutes": number(a.GetSweepMinutes()), "refresh_minutes": number(a.GetRefreshMinutes()), "ipv6_probe_minutes": number(a.GetIpv6ProbeMinutes()),
			"neighbor_table_minutes": number(a.GetNeighborTableMinutes()), "listens_for": listOf(a.GetListen()), "ask_minutes": number(a.GetAskMinutes()),
		})
	}
	if a := set.GetRouted(); a != nil {
		maps.Copy(f, facts{"anchor": a.GetAnchor(), "sweep_minutes": number(a.GetSweepMinutes()), "ports": numbersIn(a.GetTcpPorts())})
	}
	return f
}

func exclusionFacts(x *apiv1.Exclusion) facts {
	return facts{"network": x.GetCidr(), "address_space": x.GetAddressSpace().GetName(), "reason": long(x.GetReason())}
}

func eyeFacts(e *apiv1.Eye) facts {
	return facts{
		"name": e.GetName(), "site": e.GetSite().GetName(), "address_space": e.GetRoutedAddressSpace().GetName(), "packets_per_second": number(e.GetRoutedPacketsPerSecond()),
	}
}

func switchFacts(d *apiv1.InfrastructureDevice) facts {
	set := d.GetSettings()
	f := facts{
		"name": set.GetName(), "address": set.GetAddress(), "port": number(set.GetPort()), "site": d.GetSite().GetName(), "address_space": d.GetAddressSpace().GetName(),
		"eye": d.GetPoller().GetName(), "profile": set.GetProfile(), "snmp": d.GetAccess().GetVersion(), "login": d.GetAccess().GetLogin().GetName(),
		"topology_minutes": number(set.GetTopologyMinutes()), "forwarding_minutes": number(set.GetFdbMinutes()), "neighbors_minutes": number(set.GetNeighborsMinutes()),
		"careful_neighbors": set.GetCarefulNeighbors(),
	}
	var vrfs, ports listOf
	for _, v := range set.GetVrfs() {
		vrfs = append(vrfs, v.GetName()+" "+v.GetAddressSpaceId())
	}
	for _, p := range set.GetPorts() {
		ports = append(ports, p.GetName()+" "+p.GetTreatAs())
	}
	f["vrfs"], f["ports_treated_as"] = vrfs, ports
	return f
}

func channelFacts(c *channel.Channel) facts {
	f := facts{"name": c.Name, "kind": string(c.Kind), "enabled": yesOrNo(c.Enabled)}
	switch {
	case c.Webhook != nil:
		f["url"] = link(c.Webhook.URL)
	case c.Email != nil:
		f["server"], f["port"], f["recipients"] = c.Email.Host, number(c.Email.Port), listOf(c.Email.Recipients)
	case c.Matrix != nil:
		f["rooms"], f["allowed_users"] = listOf(c.Matrix.Rooms), listOf(c.Matrix.AllowedUsers)
	}
	return f
}

func ruleFacts(r *apiv1.AlertRule) facts {
	set := r.GetSettings()
	var ignored listOf
	for _, i := range set.GetIgnored() {
		ignored = append(ignored, i.GetIp()+" "+number(i.GetPort())+" "+i.GetAddressSpace().GetId())
	}
	return facts{
		"name": set.GetName(), "search": r.GetSavedSearch().GetName(), "mode": strings.ToLower(strings.TrimPrefix(set.GetMode().String(), "ALERT_RULE_MODE_")),
		"repeat_hours": number(set.GetRepeatHours()), "enabled": yesOrNo(set.GetEnabled()), "ignored": ignored,
	}
}

func searchFacts(s *apiv1.SavedSearch) facts {
	set := s.GetSettings()
	return facts{"name": set.GetName(), "description": long(set.GetDescription()), "query": long(set.GetQuery()), "on_home_page": yesOrNo(set.GetTile())}
}

func keyFacts(k *apiv1.LookupKey) facts {
	var groups listOf
	for _, g := range k.GetGroups() {
		groups = append(groups, g.String())
	}
	return facts{"address_spaces": namesIn(k.GetAddressSpaces()), "per_minute": number(k.GetPerMinute()), "also_sees": groups}
}

func scanFacts(s *apiv1.ScanSettings) facts {
	return facts{"off": yesOrNo(s.GetOff()), "every_hours": number(s.GetEveryHours()), "all_ports": yesOrNo(s.GetAllPorts())}
}

func workerFacts(w *apiv1.Worker) facts {
	return facts{"name": w.GetName(), "address_spaces": namesIn(w.GetAddressSpaces()), "sites": namesIn(w.GetSites())}
}

func suppressionFacts(x *apiv1.Suppression) facts {
	f := facts{"vulnerability": x.GetCveId(), "reason": strings.ToLower(strings.TrimPrefix(x.GetReason().String(), "SUPPRESSION_REASON_"))}
	if x.GetPort() != 0 {
		f["port"] = number(x.GetPort())
	}
	if x.GetExpiresAt() != nil {
		f["until"] = x.GetExpiresAt().AsTime().Format(time.DateOnly)
	}
	return f
}

// deviceNamed returns what a device is called, for a row about it.
func deviceNamed(ctx context.Context, q db.Querier, orgID, id string) (name string, err error) {
	if err := q.QueryRow(ctx, `SELECT coalesce(`+calledName+`, '') FROM devices d WHERE d.org_id = $1 AND d.device_id = $2`, orgID, id).Scan(&name); err != nil {
		return "", fmt.Errorf("looking up what a device is called: %w", err)
	}
	return name, nil
}
