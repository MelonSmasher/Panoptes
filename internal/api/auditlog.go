package api

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

type auditService struct{ *Server }

const auditQuery = `
	SELECT l.entry_id, l.at, l.actor_kind, l.actor_id, coalesce(u.username, ''), l.client, l.action, l.object_id, l.object_name, l.details,
		l.object_kind = 'devices' AND EXISTS (SELECT 1 FROM device_batches b WHERE b.org_id = l.org_id AND b.batch_id = l.object_id AND b.undoes IS NULL AND b.made_at >= $11
			AND l.action <> 'devices.change_undone' AND NOT EXISTS (SELECT 1 FROM device_batches u WHERE u.org_id = b.org_id AND u.undoes = b.batch_id))
	FROM (SELECT * FROM audit_log l
		WHERE l.org_id = $1 AND ($2 = '' OR l.actor_id = $2) AND (cardinality($3::text[]) = 0 OR l.action = ANY ($3))
			AND ($4 = '' OR l.object_kind = $4)
			AND ($5 = '' OR l.object_id = $5 OR $4 = 'device' AND l.object_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $5))
			AND ($6::timestamptz IS NULL OR l.at >= $6) AND ($7::timestamptz IS NULL OR l.at < $7)
			AND ($8::timestamptz IS NULL OR l.at <= $8 AND (l.at, l.entry_id) < ($8, $9::text COLLATE "C"))
		ORDER BY l.at DESC, l.entry_id COLLATE "C" DESC LIMIT $10) l
	LEFT JOIN users u ON u.org_id = l.org_id AND u.user_id = l.actor_id
	ORDER BY l.at DESC, l.entry_id COLLATE "C" DESC`

var actors = map[string]apiv1.AuditEntry_By{"user": apiv1.AuditEntry_BY_USER, "host": apiv1.AuditEntry_BY_HOST, "nobody": apiv1.AuditEntry_BY_NOBODY}

// ListAuditEntries implements the service.
func (s auditService) ListAuditEntries(ctx context.Context, req *connect.Request[apiv1.ListAuditEntriesRequest]) (*connect.Response[apiv1.ListAuditEntriesResponse], error) {
	r, orgID := req.Msg, caller(ctx).orgID
	size := int(min(r.GetPageSize(), maxEvents))
	if size == 0 {
		size = defaultEvents
	}
	switch {
	case len(r.GetActions()) > maxEventIDs:
		return nil, refuse(connect.CodeInvalidArgument, "a filter takes up to %d values", maxEventIDs)
	case r.GetObjectId() != "" && r.GetKind() == "":
		return nil, refuse(connect.CodeInvalidArgument, "say what kind of thing the ID is of")
	}
	var before *time.Time
	var key string
	if c := r.GetCursor(); c != "" {
		p, err := parsePosition(c)
		if err != nil {
			return nil, err
		}
		before, key = &p.at, p.key
	}
	rows, _ := s.pool.Query(ctx, auditQuery, orgID, r.GetUserId(), append([]string{}, r.GetActions()...), r.GetKind(), r.GetObjectId(),
		timeOf(r.GetFrom()), timeOf(r.GetUntil()), before, key, size+1, s.now().Add(-undoFor))
	type entry struct {
		at time.Time
		*apiv1.AuditEntry
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (entry, error) {
		e := entry{AuditEntry: &apiv1.AuditEntry{}}
		var kind, id, name string
		var raw []byte
		if err := row.Scan(&e.EntryId, &e.at, &kind, &id, &name, &e.From, &e.Action, &e.ObjectId, &e.ObjectName, &raw, &e.CanUndo); err != nil {
			return e, err
		}
		if e.By = actors[kind]; id != "" {
			e.User = &apiv1.Named{Id: id, Name: name}
		}
		e.At = timestamp(&e.at)
		var err error
		e.Details, err = detailsFrom(raw)
		return e, err
	})
	if err != nil {
		return nil, fmt.Errorf("reading the log of changes: %w", err)
	}
	resp := &apiv1.ListAuditEntriesResponse{Actions: auditActions}
	if len(list) > size {
		list = list[:size]
		resp.NextCursor = position{list[size-1].at, list[size-1].GetEntryId()}.String()
	}
	for _, e := range list {
		resp.Entries = append(resp.Entries, e.AuditEntry)
	}
	return connect.NewResponse(resp), nil
}

// detailsFrom reads what compare has written.
func detailsFrom(raw []byte) ([]*apiv1.AuditEntry_Detail, error) {
	var all map[string]json.RawMessage
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil, fmt.Errorf("reading the details: %w", err)
	}
	var out []*apiv1.AuditEntry_Detail
	for _, name := range slices.Sorted(maps.Keys(all)) {
		d := &apiv1.AuditEntry_Detail{Name: name}
		var value string
		var change [2]string
		var count counted
		switch one := all[name]; {
		case json.Unmarshal(one, &value) == nil:
			d.What = &apiv1.AuditEntry_Detail_Value{Value: value}
		case json.Unmarshal(one, &change) == nil:
			d.What = &apiv1.AuditEntry_Detail_Change{Change: &apiv1.AuditEntry_Change{Before: change[0], After: change[1]}}
		case json.Unmarshal(one, &count) == nil:
			d.What = &apiv1.AuditEntry_Detail_Count{Count: &apiv1.AuditEntry_Count{Added: uint32(count.Added), Removed: uint32(count.Removed)}} //nolint:gosec // lengths of lists
		default:
			d.What = &apiv1.AuditEntry_Detail_Changed{Changed: true}
		}
		out = append(out, d)
	}
	return out, nil
}
