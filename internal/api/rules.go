package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/rules"
	"github.com/melonsmasher/panoptes/internal/query"
)

const (
	// maxRules is how many an organization can have. Each one's search runs every few minutes.
	maxRules = 100
	// maxIgnored is how many services one rule can leave alone.
	maxIgnored = 1000
	// defaultRepeat and maxRepeat are in hours.
	defaultRepeat, maxRepeat = 24, 720
	// maxExamples is how many matches a preview has.
	maxExamples = 50
)

type alertRuleService struct{ *Server }

var errNoRule = refuse(connect.CodeNotFound, "there's no such alert rule")

var ruleModes = map[apiv1.AlertRuleMode]rules.Mode{
	apiv1.AlertRuleMode_ALERT_RULE_MODE_NEW:        rules.New,
	apiv1.AlertRuleMode_ALERT_RULE_MODE_EVERY_TIME: rules.EveryTime,
}

// ignored is an address and a port that a rule leaves alone, as the database has them.
type ignored struct {
	IP   netip.Addr `json:"ip"`
	Port uint32     `json:"port"`
	Note string     `json:"note"`
	// SpaceID and Space are empty for the address in every address space.
	SpaceID string `json:"space_id"`
	Space   string `json:"space"`
}

// listRules returns one rule, or all of them if id is empty.
func listRules(ctx context.Context, q db.Querier, orgID, id string) ([]*apiv1.AlertRule, error) {
	rows, err := q.Query(ctx, `
		SELECT r.rule_id, r.name, r.search_id, s.name, r.mode, extract(epoch FROM r.repeat_every)::bigint / 3600, r.enabled, r.created_at,
			r.checked_at, r.matches, r.last_matched_at, r.problem, r.incomplete,
			coalesce((SELECT jsonb_agg(jsonb_build_object('ip', host(i.ip), 'port', i.port, 'note', i.note, 'space_id', coalesce(a.address_space_id, ''), 'space', coalesce(a.name, ''))
					ORDER BY i.ip, i.port, a.name NULLS FIRST, a.address_space_id)
				FROM alert_rule_ignored i LEFT JOIN address_spaces a USING (org_id, address_space_id) WHERE i.org_id = r.org_id AND i.rule_id = r.rule_id), '[]')
		FROM alert_rules r JOIN saved_searches s USING (org_id, search_id)
		WHERE r.org_id = $1 AND ($2 = '' OR r.rule_id = $2) ORDER BY lower(r.name), r.rule_id`, orgID, id)
	if err != nil {
		return nil, fmt.Errorf("listing alert rules: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.AlertRule, error) {
		set, search := &apiv1.AlertRuleSettings{}, &apiv1.Named{}
		r := &apiv1.AlertRule{Settings: set, SavedSearch: search}
		var mode rules.Mode
		var created time.Time
		var checked, matched *time.Time
		var raw []byte
		if err := row.Scan(&r.AlertRuleId, &set.Name, &search.Id, &search.Name, &mode, &set.RepeatHours, &set.Enabled, &created,
			&checked, &r.Matches, &matched, &r.Problem, &r.IncompleteDevices, &raw); err != nil {
			return nil, err
		}
		var alone []ignored
		if err := json.Unmarshal(raw, &alone); err != nil {
			return nil, err
		}
		for _, i := range alone {
			one := &apiv1.IgnoredService{Ip: i.IP.String(), Port: i.Port, Note: i.Note}
			if i.SpaceID != "" {
				one.AddressSpace = &apiv1.Named{Id: i.SpaceID, Name: i.Space}
			}
			set.Ignored = append(set.Ignored, one)
		}
		for number, name := range ruleModes {
			if name == mode {
				set.Mode = number
			}
		}
		set.SavedSearchId, r.Trigger = search.GetId(), string(alert.ForRule(r.GetAlertRuleId()))
		r.Revision = ruleRevision(set)
		r.CreatedAt, r.CheckedAt, r.LastMatchedAt = timestamp(&created), timestamp(checked), timestamp(matched)
		return r, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing alert rules: %w", err)
	}
	return list, nil
}

// ruleRevision is the revision of a rule. What it leaves alone is listed by the names of address spaces, so another name for one can
// change the order. Here it's by their IDs.
func ruleRevision(set *apiv1.AlertRuleSettings) string {
	set = proto.CloneOf(set)
	slices.SortFunc(set.GetIgnored(), func(a, b *apiv1.IgnoredService) int {
		return cmp.Or(cmp.Compare(a.GetIp(), b.GetIp()), cmp.Compare(a.GetPort(), b.GetPort()), cmp.Compare(a.GetAddressSpace().GetId(), b.GetAddressSpace().GetId()))
	})
	return revisionOf(set)
}

func getRule(ctx context.Context, q db.Querier, orgID, id string) (*apiv1.AlertRule, error) {
	return only(id, errNoRule, func() ([]*apiv1.AlertRule, error) { return listRules(ctx, q, orgID, id) })
}

// checkRule checks what a user wants a rule to be, apart from its search.
func checkRule(set *apiv1.AlertRuleSettings) (name string, mode rules.Mode, repeat time.Duration, alone []ignored, err error) {
	fail := func(err error) (string, rules.Mode, time.Duration, []ignored, error) { return "", "", 0, nil, err }
	if name, err = checkSettingName(set.GetName()); err != nil {
		return fail(err)
	}
	mode, ok := ruleModes[set.GetMode()]
	if !ok {
		return fail(refuse(connect.CodeInvalidArgument, "a rule alerts either about new matches or every time"))
	}
	hours := cmp.Or(set.GetRepeatHours(), defaultRepeat)
	if hours > maxRepeat {
		return fail(refuse(connect.CodeInvalidArgument, "a rule can wait up to %d hours before it repeats an alert", maxRepeat))
	}
	if alone, err = checkIgnored(set.GetIgnored()); err != nil {
		return fail(err)
	}
	return name, mode, time.Duration(hours) * time.Hour, alone, nil
}

// checkIgnored reads what a rule should leave alone.
func checkIgnored(list []*apiv1.IgnoredService) ([]ignored, error) {
	if len(list) > maxIgnored {
		return nil, refuse(connect.CodeInvalidArgument, "a rule can leave up to %d services alone; narrow its search instead", maxIgnored)
	}
	var out []ignored
	seen := map[rules.Ignored]bool{}
	for _, one := range list {
		ip, err := netip.ParseAddr(one.GetIp())
		if err != nil || ip.Zone() != "" {
			return nil, refuse(connect.CodeInvalidArgument, "%q isn't an IP address", one.GetIp())
		}
		ip = ip.Unmap()
		if one.GetPort() > math.MaxUint16 {
			return nil, refuse(connect.CodeInvalidArgument, "%d isn't a port; they go up to 65535", one.GetPort())
		}
		note, err := checkNote(one.GetNote())
		if err != nil {
			return nil, err
		}
		space := one.GetAddressSpace().GetId()
		if one.GetAddressSpace() != nil && space == "" {
			return nil, refuse(connect.CodeInvalidArgument, "%s has an address space without an ID", ip) // and not everywhere by mistake
		}
		at := rules.Ignored{IP: ip, Port: int(one.GetPort()), SpaceID: space}
		if seen[at] {
			return nil, refuse(connect.CodeInvalidArgument, "%s is there twice with the same port and address space", ip)
		}
		seen[at] = true
		out = append(out, ignored{IP: ip, Port: one.GetPort(), Note: note, SpaceID: space})
	}
	return out, nil
}

// sharedSearch returns the query of a search that a rule can use, and what it's called. The search
// can't be deleted, or taken back by its owner, until the transaction ends.
func sharedSearch(ctx context.Context, tx pgx.Tx, orgID, id string) (normalized, name string, err error) {
	var shared bool
	err = tx.QueryRow(ctx, `SELECT shared, normalized, name FROM saved_searches WHERE org_id = $1 AND search_id = $2 FOR SHARE`, orgID, id).Scan(&shared, &normalized, &name)
	switch {
	case errors.Is(err, pgx.ErrNoRows), err == nil && !shared:
		// Whether somebody else has a private one with this ID is nobody's business.
		return "", "", refuse(connect.CodeNotFound, "there's no such shared search")
	case err != nil:
		return "", "", fmt.Errorf("reading a rule's search: %w", err)
	}
	return normalized, name, nil
}

// checkLeftOut makes sure that a rule's search is shared, and that it doesn't leave out a tag that devices get by
// themselves. While the rule is off, nobody counts on it.
func checkLeftOut(ctx context.Context, tx pgx.Tx, orgID string, set *apiv1.AlertRuleSettings) error {
	normalized, _, err := sharedSearch(ctx, tx, orgID, set.GetSavedSearchId())
	if err != nil || !set.GetEnabled() {
		return err
	}
	if _, mixed := parseSaved(normalized).ReadingRule(); mixed {
		return refuse(connect.CodeInvalidArgument, "use one reading filter by itself for an alert")
	}
	return leavesOutAutomatic(ctx, tx, orgID, normalized)
}

func storeIgnored(ctx context.Context, tx pgx.Tx, orgID, id string, alone []ignored) error {
	if _, err := tx.Exec(ctx, `DELETE FROM alert_rule_ignored WHERE org_id = $1 AND rule_id = $2`, orgID, id); err != nil {
		return fmt.Errorf("storing what a rule ignores: %w", err)
	}
	var ips []netip.Addr
	var ports []int32
	var notes, spaces []string
	for _, i := range alone {
		ips, ports, notes, spaces = append(ips, i.IP), append(ports, int32(i.Port)), append(notes, i.Note), append(spaces, i.SpaceID) //nolint:gosec // checkIgnored has checked it
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO alert_rule_ignored (org_id, rule_id, ip, port, note, address_space_id)
		SELECT $1, $2, i.* FROM unnest($3::inet[], $4::integer[], $5::text[], $6::text[]) i`,
		orgID, id, ips, ports, notes, spaces)
	if refersToNothing(err) {
		return refuse(connect.CodeNotFound, "there's no such address space to ignore an address in")
	}
	if err != nil {
		return fmt.Errorf("storing what a rule ignores: %w", err)
	}
	return nil
}

// ListAlertRules implements the service.
func (s alertRuleService) ListAlertRules(ctx context.Context, _ *connect.Request[apiv1.ListAlertRulesRequest]) (*connect.Response[apiv1.ListAlertRulesResponse], error) {
	list, err := listRules(ctx, s.pool, caller(ctx).orgID, "")
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.ListAlertRulesResponse{Rules: list}), nil
}

// CreateAlertRule implements the service.
func (s alertRuleService) CreateAlertRule(ctx context.Context, req *connect.Request[apiv1.CreateAlertRuleRequest]) (*connect.Response[apiv1.CreateAlertRuleResponse], error) {
	who, set := caller(ctx), req.Msg.GetSettings()
	name, mode, repeat, alone, err := checkRule(set)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.CreateAlertRuleResponse{}
	err = s.write(ctx, func(tx pgx.Tx) error {
		// Two that come at once take turns, so that both count.
		if err := takeTurns(ctx, tx, who.orgID); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM alert_rules WHERE org_id = $1`, who.orgID).Scan(&count); err != nil {
			return fmt.Errorf("adding an alert rule: %w", err)
		}
		if count >= maxRules {
			return refuse(connect.CodeResourceExhausted, "there can't be more than %d alert rules", maxRules)
		}
		if err := checkLeftOut(ctx, tx, who.orgID, set); err != nil {
			return err
		}
		id := db.NewID()
		_, err := tx.Exec(ctx, `
			INSERT INTO alert_rules (org_id, rule_id, name, search_id, mode, repeat_every, enabled, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)`,
			who.orgID, id, name, set.GetSavedSearchId(), mode, repeat, set.GetEnabled(), s.now())
		if isDuplicate(err) {
			return nameTaken("an alert rule", name)
		}
		if err != nil {
			return fmt.Errorf("adding an alert rule: %w", err)
		}
		if err := storeIgnored(ctx, tx, who.orgID, id, alone); err != nil {
			return err
		}
		if resp.Rule, err = getRule(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"alert_rule.created", id, name, compare(nil, ruleFacts(resp.GetRule()))})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "added an alert rule", "rule", resp.GetRule().GetAlertRuleId(), "by", who.id)
	return connect.NewResponse(resp), nil
}

// UpdateAlertRule implements the service.
func (s alertRuleService) UpdateAlertRule(ctx context.Context, req *connect.Request[apiv1.UpdateAlertRuleRequest]) (*connect.Response[apiv1.UpdateAlertRuleResponse], error) {
	who, id, set := caller(ctx), req.Msg.GetAlertRuleId(), req.Msg.GetSettings()
	name, mode, repeat, alone, err := checkRule(set)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.UpdateAlertRuleResponse{}
	err = s.write(ctx, func(tx pgx.Tx) error {
		if err := takeTurns(ctx, tx, who.orgID); err != nil {
			return err
		}
		if err := checkLeftOut(ctx, tx, who.orgID, set); err != nil {
			return err
		}
		var search string
		var enabled bool
		err := tx.QueryRow(ctx, `SELECT search_id, enabled FROM alert_rules WHERE org_id = $1 AND rule_id = $2 FOR UPDATE`, who.orgID, id).Scan(&search, &enabled)
		var old *apiv1.AlertRule
		if err == nil {
			old, err = getRule(ctx, tx, who.orgID, id)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return errNoRule
		}
		if err != nil {
			return fmt.Errorf("changing an alert rule: %w", err)
		}
		if err := unchanged(req.Msg.GetRevision(), old.GetRevision()); err != nil {
			return err
		}
		if search != set.GetSavedSearchId() || set.GetEnabled() && !enabled {
			// It's about something else, or nobody has looked for a while: what matches now is where it
			// starts.
			if _, err := tx.Exec(ctx, `UPDATE alert_rules SET checked_query = NULL, checked_at = NULL, matches = 0 WHERE org_id = $1 AND rule_id = $2`, who.orgID, id); err != nil {
				return fmt.Errorf("changing an alert rule: %w", err)
			}
		}
		// A look that's going on is about the rule as it was. It notices by updated_at, so that always
		// changes.
		_, err = tx.Exec(ctx, `
			UPDATE alert_rules SET name = $3, search_id = $4, mode = $5, repeat_every = $6, enabled = $7, tried_at = NULL, problem = '',
				updated_at = greatest($8, updated_at + interval '1 microsecond')
			WHERE org_id = $1 AND rule_id = $2`,
			who.orgID, id, name, set.GetSavedSearchId(), mode, repeat, set.GetEnabled(), s.now())
		if isDuplicate(err) {
			return nameTaken("an alert rule", name)
		}
		if err != nil {
			return fmt.Errorf("changing an alert rule: %w", err)
		}
		if err := storeIgnored(ctx, tx, who.orgID, id, alone); err != nil {
			return err
		}
		if resp.Rule, err = getRule(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.recordChange(ctx, tx, "alert_rule.changed", id, old.GetSettings().GetName(), ruleFacts(old), ruleFacts(resp.GetRule()))
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed an alert rule", "rule", id, "by", who.id)
	return connect.NewResponse(resp), nil
}

// DeleteAlertRule implements the service.
func (s alertRuleService) DeleteAlertRule(ctx context.Context, req *connect.Request[apiv1.DeleteAlertRuleRequest]) (*connect.Response[apiv1.DeleteAlertRuleResponse], error) {
	who, id := caller(ctx), req.Msg.GetAlertRuleId()
	err := s.write(ctx, func(tx pgx.Tx) error {
		old, err := getRule(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if err := s.record(ctx, tx, logged{"alert_rule.deleted", id, old.GetSettings().GetName(), compare(ruleFacts(old), nil)}); err != nil {
			return err
		}
		// This waits for whoever is subscribing to it. After that, nobody can.
		done, err := tx.Exec(ctx, `DELETE FROM alert_rules WHERE org_id = $1 AND rule_id = $2`, who.orgID, id)
		if err != nil {
			return fmt.Errorf("deleting an alert rule: %w", err)
		}
		if done.RowsAffected() == 0 {
			return errNoRule
		}
		if _, err := tx.Exec(ctx, `DELETE FROM notification_subscriptions WHERE org_id = $1 AND trigger = $2`, who.orgID, string(alert.ForRule(id))); err != nil {
			return fmt.Errorf("deleting an alert rule's subscriptions: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "deleted an alert rule", "rule", id, "by", who.id)
	return connect.NewResponse(&apiv1.DeleteAlertRuleResponse{}), nil
}

// PreviewAlertRule implements the service.
func (s alertRuleService) PreviewAlertRule(ctx context.Context, req *connect.Request[apiv1.PreviewAlertRuleRequest]) (*connect.Response[apiv1.PreviewAlertRuleResponse], error) {
	orgID := caller(ctx).orgID
	alone, err := checkIgnored(req.Msg.GetIgnored())
	if err != nil {
		return nil, err
	}
	var normalized string
	if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) (err error) {
		normalized, _, err = sharedSearch(ctx, tx, orgID, req.Msg.GetSavedSearchId())
		return err
	}); err != nil {
		return nil, err
	}
	q := parseSaved(normalized)
	if q.Err() != nil {
		return nil, refuse(connect.CodeFailedPrecondition, "the search doesn't work any more: %s", q.Errors[0].Message)
	}
	found, err := s.wouldMatch(ctx, orgID, q)
	if err != nil {
		return nil, err
	}
	var list []rules.Ignored
	for _, i := range alone {
		list = append(list, rules.Ignored{IP: i.IP, Port: int(i.Port), SpaceID: i.SpaceID})
	}
	counted, left := rules.Split(found, list)
	resp := &apiv1.PreviewAlertRuleResponse{Services: rules.AboutServices(q), Matches: count(counted), Ignored: count(left), IncompleteDevices: uint32(rules.Incomplete(found))} //nolint:gosec // at most rules.MaxDevices
	slices.SortStableFunc(counted, func(a, b rules.Match) int { return b.LastSeen.Compare(a.LastSeen) })
	names := newTimeline()
	for _, m := range counted[:min(len(counted), maxExamples)] {
		one := &apiv1.RuleMatch{Device: refTo(names.names, m.DeviceID), Port: uint32(m.Port), Transport: m.Transport, Protocol: m.Protocol} //nolint:gosec // a port
		if m.IP.IsValid() {
			one.Ip = m.IP.String()
			if m.Space.ID != "" {
				one.AddressSpace = named(&m.Space)
			}
		}
		resp.Examples = append(resp.Examples, one)
	}
	if err := names.fill(ctx, s.pool, orgID); err != nil {
		return nil, err
	}
	for i, one := range resp.GetExamples() {
		if one.Device.Name == "" { // the index is a moment behind
			one.Device.Name = counted[i].Name
		}
	}
	return connect.NewResponse(resp), nil
}

// wouldMatch finds what a rule would, in the same way.
func (s *Server) wouldMatch(ctx context.Context, orgID string, q *query.Query) ([]rules.Match, error) {
	if s.cfg.Search == nil {
		return nil, errNoSearch
	}
	select {
	case s.searches <- struct{}{}:
		defer func() { <-s.searches }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	found, err := rules.Index{Client: s.cfg.Search, Name: s.cfg.Index}.Find(ctx, orgID, q, s.now().UTC())
	switch {
	case errors.Is(err, rules.ErrTooMany), errors.Is(err, rules.ErrLate):
		return nil, refuse(connect.CodeFailedPrecondition, "%s", err)
	case errors.Is(err, rules.ErrNoIndex):
		s.log.WarnContext(ctx, "the search index doesn't answer", "error", err)
		return nil, refuse(connect.CodeUnavailable, "%s", rules.ErrNoIndex)
	}
	return found, err
}
