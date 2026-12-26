package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/query"
)

// maxSavedSearches is how many one user can own. It's only there to stop a program gone wrong.
const maxSavedSearches = 1000

type savedSearchService struct{ *Server }

var errNoSavedSearch = refuse(connect.CodeNotFound, "there's no such saved search")

// parseSaved reads a query that was saved, in the form that it was written out in. Whatever was the
// default then is in there, so nothing is added now.
func parseSaved(normalized string) *query.Query {
	return query.ParseStored(normalized, indexer.Phase)
}

// edits reports whether a user may change a saved search. Everybody may change what only they can see. A
// shared one takes its owner, as long as they're an editor, or an administrator.
func (u user) edits(ownerID *string, shared bool) bool {
	own := ownerID != nil && *ownerID == u.id
	return own && (!shared || u.may(editors)) || shared && u.may(admins)
}

var errMayNotShare = refuse(connect.CodePermissionDenied, "sharing a search takes an editor or an administrator")

// listSaved returns the searches that a user can see: one, or all of them if id is empty.
func listSaved(ctx context.Context, q db.Querier, who user, id string) ([]*apiv1.SavedSearch, error) {
	rows, err := q.Query(ctx, `
		SELECT s.search_id, s.name, s.description, s.query, s.normalized, s.shared, s.tile, s.owner_id, u.username, s.created_at, s.updated_at,
			(SELECT count(*) FROM alert_rules r WHERE r.org_id = s.org_id AND r.search_id = s.search_id)
		FROM saved_searches s LEFT JOIN users u ON u.org_id = s.org_id AND u.user_id = s.owner_id
		WHERE s.org_id = $1 AND (s.shared OR s.owner_id = $2) AND ($3 = '' OR s.search_id = $3)
		ORDER BY lower(s.name), s.shared DESC, s.search_id`, who.orgID, who.id, id)
	if err != nil {
		return nil, fmt.Errorf("listing saved searches: %w", err)
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.SavedSearch, error) {
		set := &apiv1.SavedSearchSettings{}
		s := &apiv1.SavedSearch{Settings: set}
		var ownerID, owner *string
		var created, updated time.Time
		if err := row.Scan(&s.SavedSearchId, &set.Name, &set.Description, &set.Query, &s.Normalized, &set.Shared, &set.Tile, &ownerID, &owner, &created, &updated, &s.AlertRules); err != nil {
			return nil, err
		}
		if ownerID != nil && owner != nil {
			s.Owner = &apiv1.Named{Id: *ownerID, Name: *owner}
		}
		s.Editable = who.edits(ownerID, set.GetShared())
		s.CreatedAt, s.UpdatedAt = timestamp(&created), timestamp(&updated)
		s.Revision = revisionOf(set)
		if err := parseSaved(s.GetNormalized()).Err(); err != nil {
			s.Problem = err.Error()
		}
		return s, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing saved searches: %w", err)
	}
	return list, nil
}

func getSaved(ctx context.Context, q db.Querier, who user, id string) (*apiv1.SavedSearch, error) {
	return only(id, errNoSavedSearch, func() ([]*apiv1.SavedSearch, error) { return listSaved(ctx, q, who, id) })
}

// checkSaved checks what a user wants to save, and returns the query written out in full.
func (s *Server) checkSaved(ctx context.Context, set *apiv1.SavedSearchSettings) (*apiv1.SavedSearchSettings, string, error) {
	name, err := checkSettingName(set.GetName())
	if err != nil {
		return nil, "", err
	}
	description, err := checkNote(set.GetDescription())
	if err != nil {
		return nil, "", err
	}
	text := strings.TrimSpace(set.GetQuery())
	q := s.parseFor(ctx, text)
	if q.Err() != nil {
		return nil, "", refuse(connect.CodeInvalidArgument, "the query has a mistake: %s", q.Errors[0].Message)
	}
	return &apiv1.SavedSearchSettings{Name: name, Description: description, Query: text, Shared: set.GetShared(), Tile: set.GetTile()}, q.Normalized, nil
}

// mayKeep reports whether a user may still save a query, with the role that they have by now, and whether others may see what it finds
// if they're going to. A search that's tracked is counted for as long as it's there, whoever its owner is and whatever becomes of them.
func (s *Server) mayKeep(ctx context.Context, set *apiv1.SavedSearchSettings, normalized string, tracked bool) error {
	if q := s.parseFor(ctx, set.GetQuery()); q.Err() != nil {
		return refuse(connect.CodeInvalidArgument, "the query has a mistake: %s", q.Errors[0].Message)
	}
	if set.GetShared() {
		return forEverybody(parseSaved(normalized), "everybody sees a shared search")
	}
	if tracked {
		return forEverybody(parseSaved(normalized), "this search is tracked, and counted for as long as it's there; stop tracking it first")
	}
	return nil
}

// ListSavedSearches implements the service.
func (s savedSearchService) ListSavedSearches(ctx context.Context, _ *connect.Request[apiv1.ListSavedSearchesRequest]) (*connect.Response[apiv1.ListSavedSearchesResponse], error) {
	list, err := listSaved(ctx, s.pool, caller(ctx), "")
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.ListSavedSearchesResponse{Searches: list}), nil
}

// CreateSavedSearch implements the service.
func (s savedSearchService) CreateSavedSearch(ctx context.Context, req *connect.Request[apiv1.CreateSavedSearchRequest]) (*connect.Response[apiv1.CreateSavedSearchResponse], error) {
	who := caller(ctx)
	set, normalized, err := s.checkSaved(ctx, req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.CreateSavedSearchResponse{}
	err = s.write(ctx, func(tx pgx.Tx) error {
		if set.GetShared() && !caller(ctx).may(editors) {
			return errMayNotShare
		}
		if err := s.mayKeep(ctx, set, normalized, false); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM saved_searches WHERE org_id = $1 AND owner_id = $2`, who.orgID, who.id).Scan(&count); err != nil {
			return fmt.Errorf("counting saved searches: %w", err)
		}
		if count >= maxSavedSearches {
			return refuse(connect.CodeResourceExhausted, "you have %d saved searches; delete some first", count)
		}
		id, now := db.NewID(), s.now()
		_, err := tx.Exec(ctx, `
			INSERT INTO saved_searches (org_id, search_id, owner_id, name, description, query, normalized, shared, tile, created_at, updated_at, meaning)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10, $11)`,
			who.orgID, id, who.id, set.GetName(), set.GetDescription(), set.GetQuery(), normalized, set.GetShared(), set.GetTile(), now, query.Meaning)
		if isDuplicate(err) {
			return nameTaken("a saved search", set.GetName())
		}
		if err != nil {
			return fmt.Errorf("saving a search: %w", err)
		}
		if resp.Search, err = getSaved(ctx, tx, who, id); err != nil {
			return err
		}
		return s.recordSearch(ctx, tx, nil, resp.GetSearch())
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "saved a search", "search", resp.GetSearch().GetSavedSearchId(), "shared", set.GetShared(), "by", who.id)
	return connect.NewResponse(resp), nil
}

// editSaved finds a search that the caller wants to change, and keeps it from changing until the
// transaction ends.
func editSaved(ctx context.Context, tx pgx.Tx, id string) (*apiv1.SavedSearch, error) {
	who := caller(ctx) // with the role that they have by now
	if _, err := tx.Exec(ctx, `SELECT FROM saved_searches WHERE org_id = $1 AND search_id = $2 FOR UPDATE`, who.orgID, id); err != nil {
		return nil, fmt.Errorf("locking a saved search: %w", err)
	}
	old, err := getSaved(ctx, tx, who, id)
	if err != nil {
		return nil, err
	}
	if !old.GetEditable() {
		return nil, refuse(connect.CodePermissionDenied, "only an administrator, or its owner if they're an editor, can change this search; save a copy instead")
	}
	return old, nil
}

// UpdateSavedSearch implements the service.
func (s savedSearchService) UpdateSavedSearch(ctx context.Context, req *connect.Request[apiv1.UpdateSavedSearchRequest]) (*connect.Response[apiv1.UpdateSavedSearchResponse], error) {
	who, id := caller(ctx), req.Msg.GetSavedSearchId()
	set, normalized, err := s.checkSaved(ctx, req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.UpdateSavedSearchResponse{}
	err = s.write(ctx, func(tx pgx.Tx) error {
		// Before the search itself, as those do who change an alert rule. They'd wait for each other otherwise.
		if err := takeTurns(ctx, tx, who.orgID); err != nil {
			return err
		}
		// Its rules come before it, as when they run.
		if _, err := tx.Exec(ctx, `SELECT FROM alert_rules WHERE org_id = $1 AND search_id = $2 ORDER BY rule_id FOR UPDATE`, who.orgID, id); err != nil {
			return fmt.Errorf("locking the alert rules of a search: %w", err)
		}
		old, err := editSaved(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := unchanged(req.Msg.GetRevision(), old.GetRevision()); err != nil {
			return err
		}
		who := caller(ctx)
		if set.GetShared() && !who.may(editors) {
			return errMayNotShare
		}
		if old.GetSettings().GetShared() && !set.GetShared() && old.GetOwner().GetId() != who.id {
			return refuse(connect.CodePermissionDenied, "only its owner can stop sharing a search; to take it away from everybody, delete it")
		}
		if old.GetAlertRules() > 0 && !set.GetShared() {
			return refuse(connect.CodeFailedPrecondition, "an alert rule still uses this search, so it has to stay shared")
		}
		if old.GetSettings().GetQuery() == set.GetQuery() {
			// Another name mustn't make it mean something else.
			normalized = old.GetNormalized()
		}
		var tracked bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM trend_searches WHERE org_id = $1 AND search_id = $2)`, who.orgID, id).Scan(&tracked); err != nil {
			return fmt.Errorf("looking whether a search is tracked: %w", err)
		}
		if err := s.mayKeep(ctx, set, normalized, tracked); err != nil {
			return err
		}
		if old.GetAlertRules() > 0 && normalized != old.GetNormalized() && !who.may(admins) {
			// Alert rules are for administrators. This would silence one for everybody, or have it warn
			// about something else.
			return refuse(connect.CodePermissionDenied, "an alert rule uses this search, so only an administrator can change its query; save a copy with the new query instead")
		}
		if old.GetAlertRules() > 0 && normalized != old.GetNormalized() {
			var on bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM alert_rules WHERE org_id = $1 AND search_id = $2 AND enabled)`, who.orgID, id).Scan(&on); err != nil {
				return fmt.Errorf("looking for alert rules that use a search: %w", err)
			}
			if on {
				if _, mixed := parseSaved(normalized).ReadingRule(); mixed {
					return refuse(connect.CodeInvalidArgument, "use one reading filter by itself for an alert")
				}
				if err := leavesOutAutomatic(ctx, tx, who.orgID, normalized); err != nil {
					return err
				}
			}
		}
		_, err = tx.Exec(ctx, `
			UPDATE saved_searches SET name = $3, description = $4, query = $5, normalized = $6, shared = $7, tile = $8, updated_at = $9, meaning = $10
			WHERE org_id = $1 AND search_id = $2`,
			who.orgID, id, set.GetName(), set.GetDescription(), set.GetQuery(), normalized, set.GetShared(), set.GetTile(), s.now(), query.Meaning)
		if isDuplicate(err) {
			return nameTaken("a saved search", set.GetName())
		}
		if err != nil {
			return fmt.Errorf("changing a saved search: %w", err)
		}
		if normalized != old.GetNormalized() {
			// What was wrong with the search before says nothing about it now.
			if _, err := tx.Exec(ctx, `UPDATE alert_rules SET tried_at = NULL, problem = '' WHERE org_id = $1 AND search_id = $2`, who.orgID, id); err != nil {
				return fmt.Errorf("having alert rules try a changed search: %w", err)
			}
		}
		if resp.Search, err = getSaved(ctx, tx, who, id); err != nil {
			return err
		}
		return s.recordSearch(ctx, tx, old, resp.GetSearch())
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed a saved search", "search", id, "by", who.id)
	return connect.NewResponse(resp), nil
}

// DeleteSavedSearch implements the service.
func (s savedSearchService) DeleteSavedSearch(ctx context.Context, req *connect.Request[apiv1.DeleteSavedSearchRequest]) (*connect.Response[apiv1.DeleteSavedSearchResponse], error) {
	who, id := caller(ctx), req.Msg.GetSavedSearchId()
	err := s.write(ctx, func(tx pgx.Tx) error {
		old, err := editSaved(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.recordSearch(ctx, tx, old, nil); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM saved_searches WHERE org_id = $1 AND search_id = $2`, who.orgID, id); err != nil {
			return inUse(err, "search")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "deleted a saved search", "search", id, "by", who.id)
	return connect.NewResponse(&apiv1.DeleteSavedSearchResponse{}), nil
}

// recordSearch writes down what became of a saved search, if anybody else can see it, or could. What
// somebody keeps to themselves isn't in the log.
func (s *Server) recordSearch(ctx context.Context, tx pgx.Tx, before, after *apiv1.SavedSearch) error {
	was, is := before.GetSettings().GetShared(), after.GetSettings().GetShared()
	switch {
	case !was && !is:
		leaveOut(ctx)
		return nil
	case !was:
		return s.record(ctx, tx, logged{"search.shared", after.GetSavedSearchId(), after.GetSettings().GetName(), nil})
	case after == nil:
		return s.record(ctx, tx, logged{"search.deleted", before.GetSavedSearchId(), before.GetSettings().GetName(), nil})
	case !is:
		return s.record(ctx, tx, logged{"search.unshared", before.GetSavedSearchId(), before.GetSettings().GetName(), nil})
	}
	return s.recordChange(ctx, tx, "search.changed", before.GetSavedSearchId(), before.GetSettings().GetName(), searchFacts(before), searchFacts(after))
}

// firstSearches are what an installation starts out with.
var firstSearches = []*apiv1.SavedSearchSettings{
	{Name: "New in 24 hours", Description: "Devices that turned up since yesterday. What was there when its network was first looked at isn't new", Query: "new:true", Tile: true},
	{Name: "Gone", Description: "Devices that haven't been seen for a while", Query: "status:stale", Tile: true},
	{Name: "Certificates that expire soon", Description: "Within 30 days, or already", Query: "ssl.cert.expires:<30d", Tile: true},
	{Name: "Randomized MAC addresses", Description: "Phones and laptops with a different MAC address in each network", Query: "randomized:true"},
	{Name: "Logins without encryption", Description: "Telnet and FTP", Query: "protocol:telnet,ftp"},
	{Name: "Databases", Description: "Databases that answer on the network", Query: "protocol:postgresql,mysql,mssql,mongodb,redis,memcached OR product:elastic,opensearch,couchdb,influxdb"},
}

// addFirstSearches gives an organization the searches that it starts out with, once.
func (s *Server) addFirstSearches(ctx context.Context, tx pgx.Tx, orgID string) error {
	now := s.now()
	done, err := tx.Exec(ctx, `UPDATE organizations SET searches_added_at = $2 WHERE org_id = $1 AND searches_added_at IS NULL`, orgID, now)
	if err != nil {
		return fmt.Errorf("adding the first searches: %w", err)
	}
	if done.RowsAffected() == 0 {
		return nil
	}
	for _, f := range firstSearches {
		q := s.parse(f.GetQuery())
		if q.Err() != nil {
			// The rest are still of use.
			s.log.WarnContext(ctx, "one of the first searches doesn't work here", "name", f.GetName(), "error", q.Err())
			continue
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO saved_searches (org_id, search_id, name, description, query, normalized, shared, tile, created_at, updated_at, meaning)
			VALUES ($1, $2, $3, $4, $5, $6, true, $7, $8, $8, $9) ON CONFLICT DO NOTHING`,
			orgID, db.NewID(), f.GetName(), f.GetDescription(), f.GetQuery(), q.Normalized, f.GetTile(), now, query.Meaning); err != nil {
			return fmt.Errorf("adding the first searches: %w", err)
		}
	}
	return nil
}

// addSearches does that for the organizations that were there before there were saved searches.
func (s *Server) addSearches(ctx context.Context) error {
	rows, err := s.pool.Query(ctx, `SELECT org_id FROM organizations WHERE searches_added_at IS NULL`)
	if err != nil {
		return fmt.Errorf("looking for organizations without searches: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("looking for organizations without searches: %w", err)
	}
	var problems []error
	for _, id := range ids {
		problems = append(problems, pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return s.addFirstSearches(ctx, tx, id) }))
	}
	return errors.Join(problems...)
}
