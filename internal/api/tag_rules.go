package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/durationpb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/notifier/autotags"
	"github.com/melonsmasher/panoptes/internal/notifier/rules"
	"github.com/melonsmasher/panoptes/internal/query"
)

// taggedPage is how many devices come at a time.
const taggedPage = 50

type tagRuleService struct{ *Server }

var errNoTagRule = refuse(connect.CodeNotFound, "there's no such automatic tag")

func listTagRules(ctx context.Context, q db.Querier, orgID, id string) ([]*apiv1.TagRule, error) {
	rows, _ := q.Query(ctx, `
		SELECT r.rule_id, r.tag, r.query, r.enabled, r.created_at, r.checked_at, r.problem, r.problem = '' AND (NOT r.settled OR r.tried_at IS NULL),
			(SELECT count(*) FROM tag_rule_matches m WHERE m.org_id = r.org_id AND m.rule_id = r.rule_id),
			(SELECT count(*) FROM tag_rule_exceptions e WHERE e.org_id = r.org_id AND e.rule_id = r.rule_id)
		FROM tag_rules r WHERE r.org_id = $1 AND ($2 = '' OR r.rule_id = $2) AND r.deleted_at IS NULL ORDER BY lower(r.tag), r.created_at, r.rule_id`, orgID, id)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.TagRule, error) {
		set := &apiv1.TagRuleSettings{}
		r := &apiv1.TagRule{Settings: set}
		var created time.Time
		var checked *time.Time
		err := row.Scan(&r.TagRuleId, &set.Tag, &set.Query, &set.Enabled, &created, &checked, &r.Problem, &r.Underway, &r.Devices, &r.Exceptions)
		r.CreatedAt, r.CheckedAt = timestamp(&created), timestamp(checked)
		r.Revision = revisionOf(set)
		return r, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing automatic tags: %w", err)
	}
	return list, nil
}

func getTagRule(ctx context.Context, q db.Querier, orgID, id string) (*apiv1.TagRule, error) {
	return only(id, errNoTagRule, func() ([]*apiv1.TagRule, error) { return listTagRules(ctx, q, orgID, id) })
}

// editTagRule finds a rule that somebody wants to change, or its exceptions, and keeps everybody else from that until the
// transaction ends. The loop waits for this, or this for the loop, so it can't give a tag back a moment later. And no
// exception gets lost while the rule gets another name.
func editTagRule(ctx context.Context, tx pgx.Tx, orgID, id string) (*apiv1.TagRule, error) {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM tag_rules WHERE org_id = $1 AND rule_id = $2 FOR UPDATE`, orgID, id); err != nil {
		return nil, fmt.Errorf("looking up an automatic tag: %w", err)
	}
	return getTagRule(ctx, tx, orgID, id)
}

// tagRuleFacts are what the log of changes says about one. A search can be anything, so it isn't in there.
func tagRuleFacts(r *apiv1.TagRule) facts {
	return facts{"tag": r.GetSettings().GetTag(), "query": long(r.GetSettings().GetQuery()), "enabled": yesOrNo(r.GetSettings().GetEnabled())}
}

// checkTagRule checks what a user wants a rule to be.
func (s *Server) checkTagRule(set *apiv1.TagRuleSettings) (tag string, q *query.Query, err error) {
	tag = strings.TrimSpace(set.GetTag())
	if !printable(tag, maxTag) {
		return "", nil, refuse(connect.CodeInvalidArgument, "a tag has from 1 to %d characters", maxTag)
	}
	if autotags.Reserved(tag) {
		return "", nil, refuse(connect.CodeInvalidArgument, "Panoptes gives the tag %s itself, so nobody could tell where it's from; choose another one", tag)
	}
	q = s.parse(set.GetQuery())
	if err := q.Err(); err != nil {
		return "", nil, refuse(connect.CodeInvalidArgument, "there's a mistake in the search: %v", err)
	}
	if err := forEverybody(q, "everybody sees which devices have an automatic tag"); err != nil {
		return "", nil, err
	}
	if strings.TrimSpace(set.GetQuery()) == "" {
		return "", nil, refuse(connect.CodeInvalidArgument, "it takes a search, or every device would have the tag")
	}
	if t, ok := autotags.ByTags(q); ok {
		if t.Field.Type == query.Plain {
			t.Negated = false
			return "", nil, refuse(connect.CodeInvalidArgument, "write name:%[1]s for what a device is called, or service.text:%[1]s for what a service says. A plain word also finds notes, and the tags that people give", t)
		}
		return "", nil, refuse(connect.CodeInvalidArgument, "the search of an automatic tag can't use %s:, because then one could bring about another", t.Field.Name)
	}
	return tag, q, nil
}

// takeTurns has everybody who changes an automatic tag, or what an alert rule leaves out, do that one after the other.
// Each looks at what the others have.
func takeTurns(ctx context.Context, tx pgx.Tx, orgID string) error {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM organizations WHERE org_id = $1 FOR NO KEY UPDATE`, orgID); err != nil {
		return fmt.Errorf("waiting for others who change a rule: %w", err)
	}
	return nil
}

// whoLeavesOut refuses a tag that an alert rule leaves out. A device could get it by opening a port, and nobody would hear
// of it any more.
func whoLeavesOut(ctx context.Context, tx pgx.Tx, orgID, tag string) error {
	rows, _ := tx.Query(ctx, `SELECT r.name, s.normalized FROM alert_rules r JOIN saved_searches s USING (org_id, search_id) WHERE r.org_id = $1 AND r.enabled ORDER BY lower(r.name)`, orgID)
	var name, normalized string
	var by string
	if _, err := pgx.ForEachRow(rows, []any{&name, &normalized}, func() error {
		if by == "" && autotags.LeavesOut(parseSaved(normalized), tag) {
			by = name
		}
		return nil
	}); err != nil {
		return fmt.Errorf("looking at what alert rules leave out: %w", err)
	}
	if by != "" {
		return refuse(connect.CodeFailedPrecondition, "the alert rule %s leaves out devices with the tag %s, so they mustn't get it by themselves: one could open a port, and nobody would hear of it any more", by, tag)
	}
	return nil
}

// leavesOutAutomatic refuses the search of an alert rule that leaves out a tag that devices get by themselves.
func leavesOutAutomatic(ctx context.Context, tx pgx.Tx, orgID, normalized string) error {
	q := parseSaved(normalized)
	rows, _ := tx.Query(ctx, `SELECT tag FROM tag_rules WHERE org_id = $1 AND enabled AND deleted_at IS NULL ORDER BY lower(tag)`, orgID)
	tags, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("looking at the automatic tags: %w", err)
	}
	if i := slices.IndexFunc(tags, func(t string) bool { return autotags.LeavesOut(q, t) }); i >= 0 {
		return refuse(connect.CodeFailedPrecondition, "devices get the tag %s by themselves, so an alert rule can't leave it out: one could open a port, and nobody would hear of it any more", tags[i])
	}
	return nil
}

// rulesForKey returns the rules whose tags a key gets to see, and the tags that it can't ask for. A tag says what its rule's search
// found, so whoever can't search by something doesn't learn it from a tag either. If somebody has just changed a rule, its
// tags are still from what it was before, so nobody can tell yet.
func (s *Server) rulesForKey(ctx context.Context, orgID string, reg *query.Registry) (known []string, hidden []hiddenTag, err error) {
	// One that's off gives nobody its tag, once it has taken it off everybody.
	rows, _ := s.pool.Query(ctx, `SELECT rule_id, tag, normalized, settled, EXISTS (SELECT 1 FROM tag_rule_matches m WHERE m.org_id = r.org_id AND m.rule_id = r.rule_id AND m.missed >= $2)
		FROM tag_rules r WHERE org_id = $1 AND (enabled OR NOT settled OR deleted_at IS NOT NULL)`, orgID, int(autotags.KeepFor.Seconds()))
	var id, tag, normalized string
	var settled, open bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &tag, &normalized, &settled, &open}, func() error {
		switch q := rules.Parse(normalized); {
		case !autotags.Within(q, reg):
			hidden = append(hidden, hiddenTag{tag, "devices get it by a search for " + beyond(q)})
		case !settled:
			hidden = append(hidden, hiddenTag{tag, "somebody changed what gets it a moment ago; try again in a few minutes"})
		default:
			known = append(known, id)
			if open {
				// Some have the tag from what the search was before, because nobody can tell yet. Whoever asks for it would find them.
				hidden = append(hidden, hiddenTag{tag, "somebody changed what gets it, and it isn't clear yet for every device whether it still does"})
			}
		}
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("looking up whose tags a key gets to see: %w", err)
	}
	return known, hidden, nil
}

// hiddenTag is a tag that a key doesn't get to see, and why.
type hiddenTag struct{ tag, why string }

// beyond says what some keys may not see of what a search is for.
func beyond(q *query.Query) string {
	switch vulns, notes, every := autotags.ShutOut(q); {
	case every:
		return "something that no key may see"
	case vulns && notes:
		return "vulnerabilities and notes, and this key may not see both"
	case notes:
		return "notes, which this key may not see"
	default:
		return "vulnerabilities, which this key may not see"
	}
}

// shutOut returns which keys for scripts can't search for a tag any more once this search gives it. If there are none, it only
// matters if people give the tag as well: whoever makes a key later would miss theirs.
func (s *Server) shutOut(ctx context.Context, orgID, tag string, q *query.Query) (out []apiv1.ShutOut, err error) {
	vulns, notes, every := autotags.ShutOut(q)
	if !vulns && !notes && !every {
		return nil, nil
	}
	var keys, noVulns, noNotes, byHand bool
	if err := s.pool.QueryRow(ctx, `SELECT count(*) > 0, coalesce(bool_or(NOT 'vulns' = ANY (k.groups)), false), coalesce(bool_or(NOT 'notes' = ANY (k.groups)), false),
			EXISTS (SELECT 1 FROM device_tags t WHERE t.org_id = $1 AND lower(t.tag) = $2)
		FROM lookup_keys k WHERE k.org_id = $1 AND k.kind = 'script' AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > $3)`,
		orgID, strings.ToLower(tag), s.now()).Scan(&keys, &noVulns, &noNotes, &byHand); err != nil {
		return nil, fmt.Errorf("looking for keys that can't search for a tag: %w", err)
	}
	// Those that another rule has shut out already, or this one before, can't do so now either.
	rows, _ := s.pool.Query(ctx, `SELECT tag, normalized FROM tag_rules WHERE org_id = $1 AND enabled AND deleted_at IS NULL`, orgID)
	var other, normalized string
	if _, err := pgx.ForEachRow(rows, []any{&other, &normalized}, func() error {
		if autotags.Same(other, tag) {
			v, n, e := autotags.ShutOut(rules.Parse(normalized))
			vulns, notes, every = vulns && !v && !e, notes && !n && !e, every && !e
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("looking for keys that can't search for a tag: %w", err)
	}
	for _, one := range []struct {
		is, there bool
		which     apiv1.ShutOut
	}{
		{every, keys, apiv1.ShutOut_SHUT_OUT_EVERY_KEY},
		{vulns, noVulns, apiv1.ShutOut_SHUT_OUT_WITHOUT_VULNERABILITIES},
		{notes, noNotes, apiv1.ShutOut_SHUT_OUT_WITHOUT_NOTES},
	} {
		if one.is && (one.there || byHand) {
			out = append(out, one.which)
		}
	}
	return out, nil
}

// hideTags takes the tags out of documents that a key doesn't get to see. What stays is what Panoptes works out from services,
// and what the database says is from a rule that the key may know. So a tag that nobody can account for is left out.
func (s *Server) hideTags(ctx context.Context, orgID string, reg *query.Registry, docs ...*indexer.Document) error {
	var ids []string
	for _, d := range docs {
		if slices.ContainsFunc(d.RuleTags, func(t string) bool { return !autotags.Reserved(t) }) {
			ids = append(ids, d.DeviceID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	known, _, err := s.rulesForKey(ctx, orgID, reg)
	if err != nil {
		return err
	}
	// A device that's only waiting for a look that can tell has the tag from what the search was before.
	rows, _ := s.pool.Query(ctx, `SELECT m.device_id, r.tag FROM tag_rule_matches m JOIN tag_rules r USING (org_id, rule_id)
		WHERE m.org_id = $1 AND m.device_id = ANY($2) AND m.rule_id = ANY($3) AND m.missed < $4`, orgID, ids, known, int(autotags.KeepFor.Seconds()))
	type given struct{ device, tag string }
	from := map[given]bool{}
	var g given
	if _, err := pgx.ForEachRow(rows, []any{&g.device, &g.tag}, func() error {
		from[given{g.device, strings.ToLower(g.tag)}] = true
		return nil
	}); err != nil {
		return fmt.Errorf("looking up which tags a key gets to see: %w", err)
	}
	for _, d := range docs {
		d.RuleTags = slices.DeleteFunc(slices.Clone(d.RuleTags), func(t string) bool { return !autotags.Reserved(t) && !from[given{d.DeviceID, strings.ToLower(t)}] })
	}
	return nil
}

// ListTagRules implements the service.
func (s tagRuleService) ListTagRules(ctx context.Context, _ *connect.Request[apiv1.ListTagRulesRequest]) (*connect.Response[apiv1.ListTagRulesResponse], error) {
	list, err := listTagRules(ctx, s.pool, caller(ctx).orgID, "")
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.ListTagRulesResponse{Rules: list}), nil
}

// ListTagRuleDevices implements the service.
func (s tagRuleService) ListTagRuleDevices(ctx context.Context, req *connect.Request[apiv1.ListTagRuleDevicesRequest]) (*connect.Response[apiv1.ListTagRuleDevicesResponse], error) {
	orgID := caller(ctx).orgID
	rule, err := getTagRule(ctx, s.pool, orgID, req.Msg.GetTagRuleId())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListTagRuleDevicesResponse{Total: rule.GetDevices()}
	sql := `SELECT device_id, since FROM tag_rule_matches WHERE org_id = $1 AND rule_id = $2 ORDER BY since DESC, device_id COLLATE "C" LIMIT $3 OFFSET $4`
	if req.Msg.GetExceptions() {
		resp.Total = rule.GetExceptions()
		sql = `SELECT device_id, excepted_at FROM tag_rule_exceptions WHERE org_id = $1 AND rule_id = $2 ORDER BY excepted_at DESC, device_id COLLATE "C" LIMIT $3 OFFSET $4`
	}
	rows, _ := s.pool.Query(ctx, sql, orgID, rule.GetTagRuleId(), taggedPage, int64(max(req.Msg.GetPage(), 1)-1)*taggedPage)
	names := newTimeline()
	var id string
	var since time.Time
	if _, err := pgx.ForEachRow(rows, []any{&id, &since}, func() error {
		resp.Devices = append(resp.Devices, &apiv1.TaggedDevice{Device: refTo(names.names, id), Since: timestamp(&since)})
		return nil
	}); err != nil {
		return nil, fmt.Errorf("listing devices with an automatic tag: %w", err)
	}
	return connect.NewResponse(resp), names.fill(ctx, s.pool, orgID)
}

// PreviewTagRule implements the service.
func (s tagRuleService) PreviewTagRule(ctx context.Context, req *connect.Request[apiv1.PreviewTagRuleRequest]) (*connect.Response[apiv1.PreviewTagRuleResponse], error) {
	orgID, id, set := caller(ctx).orgID, req.Msg.GetTagRuleId(), req.Msg.GetSettings()
	var old *apiv1.TagRule
	var err error
	if id != "" {
		if old, err = getTagRule(ctx, s.pool, orgID, id); err != nil {
			return nil, err
		}
	}
	resp := &apiv1.PreviewTagRuleResponse{}
	var tag string
	var found []string
	if set != nil {
		var q *query.Query
		if tag, q, err = s.checkTagRule(set); err != nil {
			return nil, err
		}
		if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return whoLeavesOut(ctx, tx, orgID, tag) }); err != nil && set.GetEnabled() {
			return nil, err
		}
		if set.GetEnabled() {
			if found, err = s.wouldHave(ctx, orgID, q); err != nil {
				return nil, err
			}
			if resp.ShutOut, err = s.shutOut(ctx, orgID, tag, q); err != nil {
				return nil, err
			}
		}
	}
	var gain, lose []string
	// What the rule itself gives now doesn't count for what it takes away, and other rules do, unless they're on their way out.
	rows, _ := s.pool.Query(ctx, `
		WITH now AS (SELECT m.device_id, m.rule_id, r.tag FROM tag_rule_matches m JOIN tag_rules r USING (org_id, rule_id) WHERE m.org_id = $1 AND r.enabled AND r.deleted_at IS NULL),
			never AS (SELECT device_id FROM tag_rule_exceptions WHERE org_id = $1 AND rule_id = $2),
			found AS (SELECT id AS device_id FROM unnest($3::text[]) id WHERE id NOT IN (SELECT device_id FROM never)),
			about AS (SELECT device_id FROM found UNION SELECT device_id FROM now WHERE rule_id = $2)
		SELECT a.device_id, a.device_id IN (SELECT device_id FROM found), a.device_id IN (SELECT device_id FROM now WHERE rule_id = $2),
			ARRAY(SELECT n.tag FROM now n WHERE n.device_id = a.device_id AND n.rule_id <> $2)
		FROM about a ORDER BY a.device_id COLLATE "C"`, orgID, id, found)
	was := old.GetSettings().GetTag()
	var device string
	var finds, has bool
	var others []string
	if _, err := pgx.ForEachRow(rows, []any{&device, &finds, &has, &others}, func() error {
		given := func(tag string) bool {
			return slices.ContainsFunc(others, func(o string) bool { return autotags.Same(o, tag) })
		}
		if finds {
			resp.Finds++
			if !given(tag) && (!has || !autotags.Same(was, tag)) {
				gain = append(gain, device)
			}
		}
		if has && !given(was) && (!finds || !autotags.Same(was, tag)) {
			lose = append(lose, device)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("working out what an automatic tag would change: %w", err)
	}
	names := newTimeline()
	few := func(ids []string) *apiv1.PreviewTagRuleResponse_Devices {
		out := &apiv1.PreviewTagRuleResponse_Devices{Total: uint32(len(ids))} //nolint:gosec // at most rules.MaxDevices
		for _, id := range ids[:min(len(ids), taggedPage)] {
			out.Devices = append(out.Devices, refTo(names.names, id))
		}
		return out
	}
	resp.Gain, resp.Lose = few(gain), few(lose)
	return connect.NewResponse(resp), names.fill(ctx, s.pool, orgID)
}

// wouldHave finds the devices that a rule would, in the same way.
func (s *Server) wouldHave(ctx context.Context, orgID string, q *query.Query) ([]string, error) {
	if s.cfg.Search == nil {
		return nil, errNoSearch
	}
	select {
	case s.searches <- struct{}{}:
		defer func() { <-s.searches }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	found, err := rules.Index{Client: s.cfg.Search, Name: s.cfg.Index}.FindDevices(ctx, orgID, q, s.now().UTC(), nil)
	switch {
	case errors.Is(err, rules.ErrTooMany), errors.Is(err, rules.ErrLate):
		return nil, refuse(connect.CodeFailedPrecondition, "%s", err)
	case errors.Is(err, rules.ErrNoIndex):
		s.log.WarnContext(ctx, "the search index doesn't answer", "error", err)
		return nil, refuse(connect.CodeUnavailable, "%s", rules.ErrNoIndex)
	}
	return found, err
}

// CreateTagRule implements the service.
func (s tagRuleService) CreateTagRule(ctx context.Context, req *connect.Request[apiv1.CreateTagRuleRequest]) (*connect.Response[apiv1.CreateTagRuleResponse], error) {
	who, set := caller(ctx), req.Msg.GetSettings()
	tag, q, err := s.checkTagRule(set)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.CreateTagRuleResponse{}
	err = s.write(ctx, func(tx pgx.Tx) error {
		if err := takeTurns(ctx, tx, who.orgID); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tag_rules WHERE org_id = $1 AND deleted_at IS NULL`, who.orgID).Scan(&count); err != nil {
			return fmt.Errorf("adding an automatic tag: %w", err)
		}
		if count >= autotags.Most {
			return refuse(connect.CodeFailedPrecondition, "there can't be more than %d automatic tags", autotags.Most)
		}
		if set.GetEnabled() {
			if err := whoLeavesOut(ctx, tx, who.orgID, tag); err != nil {
				return err
			}
		}
		id := db.NewID()
		if _, err := tx.Exec(ctx, `INSERT INTO tag_rules (org_id, rule_id, tag, query, normalized, enabled, created_at, updated_at, meaning) VALUES ($1, $2, $3, $4, $5, $6, $7, $7, $8)`,
			who.orgID, id, tag, strings.TrimSpace(set.GetQuery()), q.Normalized, set.GetEnabled(), s.now(), query.Meaning); err != nil {
			return fmt.Errorf("adding an automatic tag: %w", err)
		}
		if resp.Rule, err = getTagRule(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"tag_rule.created", id, tag, compare(nil, tagRuleFacts(resp.GetRule()))})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "added an automatic tag", "rule", resp.GetRule().GetTagRuleId(), "by", who.id)
	return connect.NewResponse(resp), nil
}

// UpdateTagRule implements the service.
func (s tagRuleService) UpdateTagRule(ctx context.Context, req *connect.Request[apiv1.UpdateTagRuleRequest]) (*connect.Response[apiv1.UpdateTagRuleResponse], error) {
	who, id, set := caller(ctx), req.Msg.GetTagRuleId(), req.Msg.GetSettings()
	tag, q, err := s.checkTagRule(set)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.UpdateTagRuleResponse{}
	err = s.write(ctx, func(tx pgx.Tx) error {
		if err := takeTurns(ctx, tx, who.orgID); err != nil {
			return err
		}
		old, err := editTagRule(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if err := unchanged(req.Msg.GetRevision(), old.GetRevision()); err != nil {
			return err
		}
		if set.GetEnabled() {
			if err := whoLeavesOut(ctx, tx, who.orgID, tag); err != nil {
				return err
			}
		}
		if was := old.GetSettings(); was.GetTag() == tag && was.GetQuery() == strings.TrimSpace(set.GetQuery()) && was.GetEnabled() == set.GetEnabled() {
			// Nothing is different. If it began anew, whoever wasn't found for a day would lose the tag now.
			resp.Rule = old
			leaveOut(ctx)
			return nil
		}
		if old.GetSettings().GetTag() != tag {
			// Up to 10,000 devices have the old one, and the index has to hear of each. So another rule takes its place, and
			// the loop gives its tag to some at a time, and takes the old one off them.
			next := db.NewID()
			if _, err := tx.Exec(ctx, `INSERT INTO tag_rules (org_id, rule_id, tag, query, normalized, enabled, created_at, updated_at, meaning)
				SELECT org_id, $3, $4, $5, $6, $7, created_at, $8, $9 FROM tag_rules WHERE org_id = $1 AND rule_id = $2`,
				who.orgID, id, next, tag, strings.TrimSpace(set.GetQuery()), q.Normalized, set.GetEnabled(), s.now(), query.Meaning); err != nil {
				return fmt.Errorf("giving an automatic tag another name: %w", err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO tag_rule_exceptions (org_id, rule_id, device_id, excepted_by, excepted_at)
				SELECT org_id, $3, device_id, excepted_by, excepted_at FROM tag_rule_exceptions WHERE org_id = $1 AND rule_id = $2`, who.orgID, id, next); err != nil {
				return fmt.Errorf("giving an automatic tag another name: %w", err)
			}
			if err := s.dropTagRule(ctx, tx, who.orgID, id); err != nil {
				return err
			}
			id = next
		} else if _, err := tx.Exec(ctx, `UPDATE tag_rules SET query = $3, normalized = $4, enabled = $5, meaning = $7, tried_at = NULL, settled = false, problem = '',
			updated_at = greatest($6, updated_at + interval '1 microsecond') WHERE org_id = $1 AND rule_id = $2`, // a look that's going on notices by updated_at
			who.orgID, id, strings.TrimSpace(set.GetQuery()), q.Normalized, set.GetEnabled(), s.now(), query.Meaning); err != nil {
			return fmt.Errorf("changing an automatic tag: %w", err)
		}
		if resp.Rule, err = getTagRule(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.recordChange(ctx, tx, "tag_rule.changed", id, old.GetSettings().GetTag(), tagRuleFacts(old), tagRuleFacts(resp.GetRule()))
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed an automatic tag", "rule", id, "by", who.id)
	return connect.NewResponse(resp), nil
}

// dropTagRule has a rule go. It can be about 10,000 devices, so the loop takes the tag off them, some at a time, and
// then removes the rule.
func (s *Server) dropTagRule(ctx context.Context, tx pgx.Tx, orgID, id string) error {
	if _, err := tx.Exec(ctx, `UPDATE tag_rules SET deleted_at = $3, tried_at = NULL, settled = false, updated_at = greatest($3, updated_at + interval '1 microsecond') WHERE org_id = $1 AND rule_id = $2`,
		orgID, id, s.now()); err != nil {
		return fmt.Errorf("deleting an automatic tag: %w", err)
	}
	return nil
}

// DeleteTagRule implements the service.
func (s tagRuleService) DeleteTagRule(ctx context.Context, req *connect.Request[apiv1.DeleteTagRuleRequest]) (*connect.Response[apiv1.DeleteTagRuleResponse], error) {
	who, id := caller(ctx), req.Msg.GetTagRuleId()
	err := s.write(ctx, func(tx pgx.Tx) error {
		if err := takeTurns(ctx, tx, who.orgID); err != nil {
			return err
		}
		old, err := editTagRule(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if err := s.dropTagRule(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"tag_rule.deleted", id, old.GetSettings().GetTag(), compare(tagRuleFacts(old), nil)})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "deleted an automatic tag", "rule", id, "by", who.id)
	return connect.NewResponse(&apiv1.DeleteTagRuleResponse{}), nil
}

// SetTagRuleException implements the service.
func (s tagRuleService) SetTagRuleException(ctx context.Context, req *connect.Request[apiv1.SetTagRuleExceptionRequest]) (*connect.Response[apiv1.SetTagRuleExceptionResponse], error) {
	who, id := caller(ctx), req.Msg.GetTagRuleId()
	err := s.writeAgain(ctx, func(tx pgx.Tx) error {
		rule, err := editTagRule(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		list, left, err := lockMany(ctx, tx, who.orgID, []string{req.Msg.GetDeviceId()})
		if err != nil {
			return err
		}
		if len(left) > 0 {
			return noDevice(req.Msg.GetDeviceId())
		}
		device := list[0].id
		action, sql := "device.tag_declined", `INSERT INTO tag_rule_exceptions (org_id, rule_id, device_id, excepted_by, excepted_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`
		if !req.Msg.GetExcepted() {
			action, sql = "device.tag_allowed", `DELETE FROM tag_rule_exceptions WHERE org_id = $1 AND rule_id = $2 AND device_id = $3 AND $4 <> '' AND $5::timestamptz IS NOT NULL`
		}
		done, err := tx.Exec(ctx, sql, who.orgID, id, device, who.id, s.now())
		if err != nil {
			return fmt.Errorf("noting who gets an automatic tag: %w", err)
		}
		if done.RowsAffected() == 0 {
			leaveOut(ctx)
			return nil
		}
		if req.Msg.GetExcepted() {
			if err := autotags.Change(ctx, tx, who.orgID, []string{device}, func() ([]string, error) {
				rows, _ := tx.Query(ctx, `DELETE FROM tag_rule_matches WHERE org_id = $1 AND rule_id = $2 AND device_id = $3 RETURNING device_id`, who.orgID, id, device)
				return pgx.CollectRows(rows, pgx.RowTo[string])
			}); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, `UPDATE tag_rules SET tried_at = NULL WHERE org_id = $1 AND rule_id = $2`, who.orgID, id); err != nil {
			return fmt.Errorf("having an automatic tag looked at again: %w", err)
		}
		called, err := deviceNamed(ctx, tx, who.orgID, device)
		if err != nil {
			return err
		}
		return s.record(ctx, tx, logged{action, device, called, compare(nil, facts{"tag": rule.GetSettings().GetTag()})})
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.SetTagRuleExceptionResponse{}), nil
}

// automaticTags returns the tags that a device gets by itself, with the rules that they're from, and those that it
// would if nobody had said otherwise.
func automaticTags(ctx context.Context, q db.Querier, orgID, deviceID string) ([]*apiv1.AutomaticTag, error) {
	rows, _ := q.Query(ctx, `
		SELECT r.rule_id, r.tag, r.query, m.since, false, m.missed FROM tag_rule_matches m JOIN tag_rules r USING (org_id, rule_id) WHERE m.org_id = $1 AND m.device_id = $2
		UNION ALL SELECT r.rule_id, r.tag, r.query, e.excepted_at, true, 0 FROM tag_rule_exceptions e JOIN tag_rules r USING (org_id, rule_id) WHERE e.org_id = $1 AND e.device_id = $2 AND r.deleted_at IS NULL
		ORDER BY 5, 2, 1`, orgID, deviceID)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.AutomaticTag, error) {
		t := &apiv1.AutomaticTag{}
		var since time.Time
		var missed int
		err := row.Scan(&t.TagRuleId, &t.Tag, &t.Query, &since, &t.Declined, &missed)
		t.Since = timestamp(&since)
		if missed > 0 {
			t.Missed = durationpb.New(time.Duration(missed) * time.Second)
		}
		return t, err
	})
	if err != nil {
		return nil, fmt.Errorf("reading a device's automatic tags: %w", err)
	}
	return list, nil
}
