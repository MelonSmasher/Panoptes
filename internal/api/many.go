package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
)

// Changing many devices at once: a tag for all of them, or whether they belong here. Each device that's really
// different then has a row in device_batch_changes, and that's what undoing goes by.

const (
	// maxMany is how many devices can be changed at once.
	maxMany = 1000
	// undoFor is how long that can be undone. Ingest's timer deletes what it takes a day later.
	undoFor = 30 * 24 * time.Hour
	// manyTries is how often a change is tried. Ingest works on the same devices all the time, and takes locks in
	// more than one round, so the two can wait for each other. Then Postgres ends one of them.
	manyTries = 4
	// shownAlone is how many of the devices that were left alone are named.
	shownAlone = 20
	// devicesPerChange is how many devices of a large change count as one towards maxChanges.
	devicesPerChange = 10
)

// The kinds of changes, as in device_batches.what.
const (
	tagged   = "tagged"
	untagged = "untagged"
	known    = "known"
	notKnown = "not_known"
	// saidWhose is about who has them. Its undo gives back what was said before, and isn't one of these.
	saidWhose = "whose"
)

// opposite is what undoes a change.
var opposite = map[string]string{tagged: untagged, untagged: tagged, known: notKnown, notKnown: known, saidWhose: saidWhose}

// many is a change to many devices.
type many struct {
	what, tag string
	// said is what was said about whose they are, by fact. Undoing that has none.
	said map[string]string
	// facts are those that it was about, without what was said.
	facts []string
	// apply says it about one of them, or takes it back.
	apply func(ctx context.Context, tx pgx.Tx, o one, now time.Time) error
}

func checkMany(r *apiv1.UpdateDevicesRequest) (many, error) {
	if n := len(r.GetDeviceIds()); n == 0 || n > maxMany {
		return many{}, refuse(connect.CodeInvalidArgument, "from 1 to %d devices can be changed at once, not %d", maxMany, n)
	}
	m := many{}
	switch c := r.GetChange().(type) {
	case *apiv1.UpdateDevicesRequest_AddTag:
		m = many{what: tagged, tag: strings.TrimSpace(c.AddTag)}
	case *apiv1.UpdateDevicesRequest_RemoveTag:
		m = many{what: untagged, tag: strings.TrimSpace(c.RemoveTag)}
	case *apiv1.UpdateDevicesRequest_Known:
		if m.what = notKnown; c.Known {
			m.what = known
		}
		return m, nil
	default:
		return m, refuse(connect.CodeInvalidArgument, "it doesn't say what to change")
	}
	if !printable(m.tag, maxTag) {
		return m, refuse(connect.CodeInvalidArgument, "a tag has from 1 to %d characters", maxTag)
	}
	return m, nil
}

// one is a device in the middle of a change, with its row locked.
type one struct {
	org        string
	id, status string
	known      bool
	tags       []string
	parts      []string // the IDs of what was merged into it, sorted
	decisions  int      // how often people have said that it's one with another, or two, or took that back
	fields     []string // what changes, if that isn't the same for all of them
	before     []byte   // what people had said about whose it is, as JSON
}

func (o one) has(tag string) bool {
	return slices.ContainsFunc(o.tags, func(t string) bool { return sameTag(t, tag) })
}

// foldTag is what a tag is compared by, everywhere: in lower case, as the search index has it. Nothing else may compare
// tags. Other rules don't agree about every letter: to strings.EqualFold, σ and ς are the same, and here they aren't.
func foldTag(tag string) string { return strings.ToLower(tag) }

func sameTag(a, b string) bool { return foldTag(a) == foldTag(b) }

// alone collects the devices that something isn't done to.
type alone map[string]apiv1.LeftAlone_Why

// UpdateDevices implements the service.
func (s deviceService) UpdateDevices(ctx context.Context, req *connect.Request[apiv1.UpdateDevicesRequest]) (*connect.Response[apiv1.UpdateDevicesResponse], error) {
	m, err := checkMany(req.Msg)
	if err != nil {
		return nil, err
	}
	who := caller(ctx)
	var resp *apiv1.UpdateDevicesResponse
	err = s.writeAgain(ctx, func(tx pgx.Tx) error {
		resp = &apiv1.UpdateDevicesResponse{}
		list, left, err := lockMany(ctx, tx, who.orgID, req.Msg.GetDeviceIds())
		if err != nil {
			return err
		}
		var change, already []one
		for _, o := range list {
			switch {
			case o.status == "retired":
				left[o.id] = apiv1.LeftAlone_WHY_HIDDEN
			case m.what == tagged && o.has(m.tag), m.what == untagged && !o.has(m.tag), m.what == known && o.known, m.what == notKnown && !o.known:
				already = append(already, o)
			case m.what == tagged && len(o.tags) >= maxTags:
				name, err := deviceNamed(ctx, tx, who.orgID, o.id)
				if err != nil {
					return err
				}
				return refuse(connect.CodeFailedPrecondition, "nothing was changed: %s has %d tags already, and that's the most", cmp.Or(name, o.id), len(o.tags))
			default:
				change = append(change, o)
			}
		}
		resp.Changed, resp.Unchanged = uint32(len(change)), uint32(len(already)) //nolint:gosec // at most maxMany
		if resp.LeftAlone, err = nameAlone(ctx, tx, who.orgID, left); err != nil {
			return err
		}
		tags := map[string][]string{}
		for _, o := range change {
			switch m.what {
			case tagged:
				tags[o.id] = []string{m.tag}
			case untagged:
				tags[o.id] = slices.DeleteFunc(slices.Clone(o.tags), func(t string) bool { return !sameTag(t, m.tag) })
			}
		}
		resp.BatchId, err = s.changeMany(ctx, tx, who, m, change, already, tags, "")
		return err
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// UndoUpdateDevices implements the service.
func (s deviceService) UndoUpdateDevices(ctx context.Context, req *connect.Request[apiv1.UndoUpdateDevicesRequest]) (*connect.Response[apiv1.UndoUpdateDevicesResponse], error) {
	who, id := caller(ctx), req.Msg.GetBatchId()
	var resp *apiv1.UndoUpdateDevicesResponse
	var whoseIDs []string
	err := s.writeAgain(ctx, func(tx pgx.Tx) error {
		resp, whoseIDs = &apiv1.UndoUpdateDevicesResponse{}, nil
		var was many
		var at time.Time
		var isUndo, undone bool
		err := tx.QueryRow(ctx, `SELECT what, tag, facts, made_at, undoes IS NOT NULL FROM device_batches WHERE org_id = $1 AND batch_id = $2`, who.orgID, id).
			Scan(&was.what, &was.tag, &was.facts, &at, &isUndo)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return refuse(connect.CodeNotFound, "there's no such change")
		case err != nil:
			return fmt.Errorf("looking up a change to many devices: %w", err)
		case isUndo:
			return refuse(connect.CodeFailedPrecondition, "that took something back, and can't be taken back itself")
		case was.what == saidWhose && !who.may(admins):
			return refuse(connect.CodePermissionDenied, "whose devices are takes an administrator")
		case s.now().Sub(at) > undoFor:
			return refuse(connect.CodeFailedPrecondition, "that's more than %d days ago, so it can't be taken back any more", undoFor/(24*time.Hour))
		}
		type before struct {
			tags, parts []string
			decisions   int
			choices     []byte
		}
		then := map[string]before{}
		rows, _ := tx.Query(ctx, `SELECT device_id, tags, parts, decisions, before FROM device_batch_changes WHERE org_id = $1 AND batch_id = $2 AND NOT already`, who.orgID, id)
		var device string
		var b before
		if _, err := pgx.ForEachRow(rows, []any{&device, &b.tags, &b.parts, &b.decisions, &b.choices}, func() error {
			then[device] = b
			b = before{}
			return nil
		}); err != nil {
			return fmt.Errorf("reading what was changed: %w", err)
		}
		// Here it's about the devices that they were. What they've become part of is another one.
		list, err := lockDevices(ctx, tx, who.orgID, slices.Collect(maps.Keys(then)))
		if err != nil {
			return err
		}
		// Two people can press the same button, and by now the other one is done.
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_batches WHERE org_id = $1 AND undoes = $2)`, who.orgID, id).Scan(&undone); err != nil {
			return fmt.Errorf("looking whether a change was taken back: %w", err)
		}
		if undone {
			return refuse(connect.CodeFailedPrecondition, "somebody has taken that back already")
		}
		touched, again, err := touchedSince(ctx, tx, who.orgID, id, was)
		if err != nil {
			return err
		}
		m := many{what: opposite[was.what], tag: was.tag}
		if was.what == saidWhose {
			m.apply = sayAgain
		}
		left := alone{}
		for device := range then {
			left[device] = apiv1.LeftAlone_WHY_GONE
		}
		var change []one
		tags := map[string][]string{}
		for _, o := range list {
			b := then[o.id]
			delete(left, o.id)
			switch {
			case o.status == "merged" || !slices.Equal(o.parts, b.parts) || o.decisions != b.decisions:
				left[o.id] = apiv1.LeftAlone_WHY_MERGED_OR_SPLIT
			case touched[o.id] || m.what == tagged && o.has(m.tag) || m.what == untagged && !o.has(m.tag) || m.what == known && o.known || m.what == notKnown && !o.known:
				left[o.id] = apiv1.LeftAlone_WHY_CHANGED_SINCE
			case again[o.id]:
				left[o.id] = apiv1.LeftAlone_WHY_SAID_AGAIN
			case o.status == "retired":
				left[o.id] = apiv1.LeftAlone_WHY_HIDDEN
			case m.what == tagged && len(o.tags)+len(b.tags) > maxTags:
				left[o.id] = apiv1.LeftAlone_WHY_TOO_MANY_TAGS
			default:
				if o.org, o.before = who.orgID, b.choices; was.what == saidWhose {
					o.fields = was.facts
				}
				change = append(change, o)
				if len(b.tags) > 0 {
					tags[o.id] = b.tags
				}
			}
		}
		resp.Changed = uint32(len(change)) //nolint:gosec // at most maxMany
		if resp.LeftAlone, err = nameAlone(ctx, tx, who.orgID, left); err != nil {
			return err
		}
		if len(change) == 0 {
			return refuse(connect.CodeFailedPrecondition, "nothing was taken back: since then, all of these devices were changed, merged, split or hidden, or somebody has said the same of them again")
		}
		if was.what == saidWhose {
			for _, o := range change {
				whoseIDs = append(whoseIDs, o.id)
			}
		}
		_, err = s.changeMany(ctx, tx, who, m, change, nil, tags, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	s.whoseNow(ctx, who.orgID, whoseIDs)
	return connect.NewResponse(resp), nil
}

// touchedSince returns the devices of a change for which somebody has changed the same thing since, also if it came to
// the same in the end, and those of which somebody has only said the same again. If they had been the first to say it,
// it would be their word. If that was taken back, nobody has said it any more.
func touchedSince(ctx context.Context, tx pgx.Tx, orgID, batch string, was many) (touched, again map[string]bool, err error) {
	touched, again = map[string]bool{}, map[string]bool{}
	about, fields := []string{known, notKnown}, []string{"known"}
	switch {
	case was.tag != "":
		about, fields = []string{tagged, untagged}, []string{"tags"}
	case was.what == saidWhose:
		about, fields = []string{saidWhose}, was.facts
	}
	rows, _ := tx.Query(ctx, `
		SELECT e.device_id, false, '' FROM device_batch_changes c JOIN device_edits o USING (org_id, device_id) JOIN device_edits e USING (org_id, device_id)
		WHERE c.org_id = $1 AND c.batch_id = $2 AND NOT c.already AND o.batch_id = $2 AND e.seq > o.seq
			AND e.fields && $5 AND ($3 = '' OR coalesce($3 = ANY(e.tags), true))
		UNION ALL
		SELECT c.device_id, true, b.tag FROM device_batch_changes c JOIN device_batch_changes l USING (org_id, device_id) JOIN device_batches b ON b.org_id = l.org_id AND b.batch_id = l.batch_id
		WHERE c.org_id = $1 AND c.batch_id = $2 AND NOT c.already AND l.already AND l.seq > c.seq AND b.what = ANY($4) AND l.said IS NOT DISTINCT FROM c.said
			AND NOT EXISTS (SELECT 1 FROM device_batches u WHERE u.org_id = l.org_id AND u.undoes = l.batch_id)`,
		orgID, batch, foldTag(was.tag), about, fields)
	var id, tag string
	var already bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &already, &tag}, func() error {
		switch {
		case !already:
			touched[id] = true
		case sameTag(tag, was.tag):
			again[id] = true
		}
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("looking for later changes: %w", err)
	}
	return touched, again, nil
}

// lockMany finds out which devices some IDs are about now, and locks them. What isn't there is in left.
//
// While it waits for a lock, a device can become part of another one, or stop being that. So it looks again once it has
// the locks of all of them, until that says the same. Whoever merges or splits devices needs those locks too.
func lockMany(ctx context.Context, tx pgx.Tx, orgID string, ids []string) ([]one, alone, error) {
	now, err := leadTo(ctx, tx, orgID, ids)
	if err != nil {
		return nil, nil, err
	}
	for {
		list, err := lockDevices(ctx, tx, orgID, slices.DeleteFunc(slices.Collect(maps.Values(now)), func(id string) bool { return id == "" }))
		if err != nil {
			return nil, nil, err
		}
		later, err := leadTo(ctx, tx, orgID, ids)
		if err != nil {
			return nil, nil, err
		}
		if maps.Equal(now, later) {
			left := alone{}
			for asked, is := range now {
				if is == "" {
					left[asked] = apiv1.LeftAlone_WHY_GONE
				}
			}
			return list, left, nil
		}
		now = later
	}
}

// leadTo returns the device that each ID leads to now, or "" if there's none.
func leadTo(ctx context.Context, tx pgx.Tx, orgID string, ids []string) (map[string]string, error) {
	rows, _ := tx.Query(ctx, `SELECT DISTINCT x.id, coalesce(a.new_device_id, d.device_id, '') FROM unnest($2::text[]) AS x (id)
		LEFT JOIN devices d ON d.org_id = $1 AND d.device_id = x.id
		LEFT JOIN device_aliases a ON a.org_id = d.org_id AND a.old_device_id = d.device_id`, orgID, ids)
	to := map[string]string{}
	var asked, is string
	if _, err := pgx.ForEachRow(rows, []any{&asked, &is}, func() error { to[asked] = is; return nil }); err != nil {
		return nil, fmt.Errorf("looking up devices: %w", err)
	}
	return to, nil
}

// lockDevices locks devices in the order that ingest does, and only then reads them.
func lockDevices(ctx context.Context, tx pgx.Tx, orgID string, ids []string) ([]one, error) {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM devices WHERE org_id = $1 AND device_id = ANY($2) ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE`, orgID, ids); err != nil {
		return nil, fmt.Errorf("locking devices: %w", err)
	}
	rows, _ := tx.Query(ctx, `SELECT d.device_id, d.status, d.known, ARRAY(SELECT tag FROM device_tags t WHERE t.org_id = d.org_id AND t.device_id = d.device_id ORDER BY tag),
			ARRAY(SELECT old_device_id FROM device_aliases a WHERE a.org_id = d.org_id AND a.new_device_id = d.device_id ORDER BY old_device_id COLLATE "C"),
			(SELECT count(*) + count(undone_at) FROM device_decisions x WHERE x.org_id = d.org_id AND x.kind <> 'apart' AND d.device_id IN (x.device_id, x.other_device_id))
		FROM devices d WHERE d.org_id = $1 AND d.device_id = ANY($2) ORDER BY d.device_id COLLATE "C"`, orgID, ids)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (o one, err error) {
		err = row.Scan(&o.id, &o.status, &o.known, &o.tags, &o.parts, &o.decisions)
		return o, err
	})
	if err != nil {
		return nil, fmt.Errorf("reading devices: %w", err)
	}
	return list, nil
}

// changeMany makes a change to devices that are locked and need it, and notes all that it takes to undo it. already are
// those that were like that before. It's noted that somebody has said it of them too, so that nobody who takes back
// an earlier change takes that back as well. tags are those that come or go, by device. undoes is the change that this
// one takes back, if it does. It returns the change's ID, or "" if there's nothing to change.
func (s *Server) changeMany(ctx context.Context, tx pgx.Tx, who user, m many, list, already []one, tags map[string][]string, undoes string) (string, error) {
	if len(list)+len(already) == 0 {
		leaveOut(ctx)
		return "", nil
	}
	now, batch := s.now().UTC().Truncate(time.Microsecond), db.NewID() // that's as exact as the database is
	var out outbox.Batch
	var ids, events, tagOf, tag []string
	var partOf, part, fields []string
	var before []*string
	var decisions []int
	field := map[string]string{known: "known", notKnown: "known", tagged: "tags", untagged: "tags"}[m.what]
	for _, o := range list {
		fields = append(fields, cmp.Or(strings.Join(o.fields, " "), field))
		var was *string
		if o.before != nil {
			was = new(string(o.before))
		}
		before = append(before, was)
		ids, events = append(ids, o.id), append(events, db.NewID())
		decisions = append(decisions, o.decisions)
		for _, p := range o.parts {
			partOf, part = append(partOf, o.id), append(part, p)
		}
		for _, t := range tags[o.id] {
			tagOf, tag = append(tagOf, o.id), append(tag, t)
		}
		out.IndexDevice(who.orgID, o.id)
	}
	var about []string
	if m.said != nil {
		about = slices.Sorted(maps.Keys(m.said))
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_batches (org_id, batch_id, user_id, made_at, what, tag, devices, undoes, facts) VALUES ($1, $2, $3, $4, $5, $6, $7, nullif($8, ''), $9)`,
		who.orgID, batch, who.id, now, m.what, m.tag, len(ids), undoes, about); err != nil {
		return "", fmt.Errorf("noting a change to many devices: %w", err)
	}
	if len(already) > 0 {
		var same []string
		for _, o := range already {
			same = append(same, o.id)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_batch_changes (org_id, batch_id, device_id, parts, decisions, already, said) SELECT $1, $2, id, '{}', 0, true, $4 FROM unnest($3::text[]) id`, who.orgID, batch, same, m.said); err != nil {
			return "", fmt.Errorf("noting what was like that already: %w", err)
		}
	}
	if len(list) == 0 {
		leaveOut(ctx) // nothing is different
		return "", s.mayChange(ctx, len(already))
	}
	change := ""
	switch m.what {
	case tagged:
		change = `INSERT INTO device_tags (org_id, device_id, tag, created_at) SELECT $1, device_id, tag, $4 FROM unnest($2::text[], $3::text[]) AS x (device_id, tag)`
	case untagged:
		change = `DELETE FROM device_tags t USING unnest($2::text[], $3::text[]) AS x (device_id, tag)
			WHERE t.org_id = $1 AND t.device_id = x.device_id AND t.tag = x.tag AND $4::timestamptz IS NOT NULL`
	}
	if change != "" {
		if _, err := tx.Exec(ctx, change, who.orgID, tagOf, tag, now); err != nil {
			return "", fmt.Errorf("changing the tags of devices: %w", err)
		}
	}
	if m.apply != nil {
		for _, o := range list {
			if err := m.apply(ctx, tx, o, now); err != nil {
				return "", err
			}
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE devices SET version = version + 1, known = CASE $3 WHEN 'known' THEN true WHEN 'not_known' THEN false ELSE known END
		WHERE org_id = $1 AND device_id = ANY($2)`, who.orgID, ids, m.what); err != nil {
		return "", fmt.Errorf("changing devices: %w", err)
	}
	if undoes == "" {
		if _, err := tx.Exec(ctx, `INSERT INTO device_batch_changes (org_id, batch_id, device_id, tags, parts, decisions, before, said)
			SELECT $1, $2, x.device_id, ARRAY(SELECT t.tag FROM unnest($5::text[], $6::text[]) AS t (device_id, tag) WHERE t.device_id = x.device_id),
				ARRAY(SELECT p.part FROM unnest($7::text[], $8::text[]) AS p (device_id, part) WHERE p.device_id = x.device_id ORDER BY p.part COLLATE "C"), x.decisions, x.before, $10
			FROM unnest($3::text[], $4::integer[], $9::jsonb[]) AS x (device_id, decisions, before)`, who.orgID, batch, ids, decisions, tagOf, tag, partOf, part, before, m.said); err != nil {
			return "", fmt.Errorf("noting what was changed: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_edits (org_id, event_id, device_id, user_id, edited_at, fields, batch_id, tags)
		SELECT $1, event_id, device_id, $4, $5, string_to_array(fields, ' '), $7, CASE WHEN $8 <> '' THEN ARRAY[$8] END FROM unnest($2::text[], $3::text[], $6::text[]) AS x (event_id, device_id, fields)`,
		who.orgID, events, ids, who.id, now, fields, batch, foldTag(m.tag)); err != nil {
		return "", fmt.Errorf("recording an edit: %w", err)
	}
	action, object := "devices."+m.what, batch
	details := facts{"devices": number(len(ids))}
	if m.what == saidWhose {
		action = "devices.whose_set"
		for fact, value := range m.said {
			details[fact] = value
		}
	}
	if undoes != "" {
		action, object = "devices.change_undone", undoes
		details["was"] = opposite[m.what]
	}
	if err := s.recordMany(ctx, tx, logged{action, object, m.tag, compare(nil, details)}, len(list)+len(already)); err != nil {
		return "", err
	}
	return batch, out.Write(ctx, tx)
}

// nameAlone names the first few of the devices that something isn't done to.
func nameAlone(ctx context.Context, tx pgx.Tx, orgID string, left alone) (*apiv1.LeftAlone, error) {
	if len(left) == 0 {
		return nil, nil //nolint:nilnil // there are none
	}
	out := &apiv1.LeftAlone{Total: uint32(len(left))} //nolint:gosec // at most maxMany
	for _, id := range slices.Sorted(maps.Keys(left))[:min(len(left), shownAlone)] {
		x := &apiv1.LeftAlone_One{Device: &apiv1.Named{Id: id}, Why: left[id]}
		if left[id] != apiv1.LeftAlone_WHY_GONE {
			var err error
			if x.Device.Name, err = deviceNamed(ctx, tx, orgID, id); err != nil {
				return nil, err
			}
		}
		out.Devices = append(out.Devices, x)
	}
	return out, nil
}

// writeAgain is write for a change that takes many locks. If Postgres has ended it because it and another one waited
// for each other, it's tried again.
func (s *Server) writeAgain(ctx context.Context, fn func(tx pgx.Tx) error) error {
	return s.writeLockedAgain(ctx, lockCaller(ctx), fn)
}

func retryChange(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && (pe.Code == "40P01" || pe.Code == "40001")
}

func (s *Server) writeLockedAgain(ctx context.Context, lock, fn func(pgx.Tx) error) error {
	for try := 1; ; try++ {
		err := s.writeLocked(ctx, lock, fn)
		if try == manyTries || !retryChange(err) {
			return err
		}
		// Nothing of the last try is there any more, but that it has counted. Whether it takes the password is decided anew as well.
		c := ctx.Value(progressKey{}).(*inProgress)
		c.recorded, c.decided, c.again = false, false, true
	}
}

// ListFound implements the service.
func (s searchService) ListFound(ctx context.Context, req *connect.Request[apiv1.ListFoundRequest]) (*connect.Response[apiv1.ListFoundResponse], error) {
	q := s.parseFor(ctx, req.Msg.GetQuery())
	if err := q.Err(); err != nil {
		return nil, refuse(connect.CodeInvalidArgument, "there's a mistake in the query: %v", err)
	}
	if err := s.untilItKnows(ctx, q); err != nil {
		return nil, err
	}
	compiled, err := hostindex.Compile(q, hostindex.Options{Now: s.minute()})
	if err != nil {
		return nil, fmt.Errorf("compiling a query: %w", err)
	}
	found, err := s.ask(ctx, hostindex.Object{
		"query": mine(ctx, compiled.Query), "size": maxMany, "track_total_hits": true, "timeout": searchTime, "_source": []string{"device_id"},
		"sort": []hostindex.Object{{"last_seen": hostindex.Object{"order": "desc"}}, {"_id": hostindex.Object{"order": "asc"}}},
	})
	if err != nil {
		return nil, err
	}
	if n := found.Hits.Total.Value; n > maxMany {
		return nil, refuse(connect.CodeFailedPrecondition, "that finds %d devices, and up to %d can be changed at once", n, maxMany)
	}
	resp := &apiv1.ListFoundResponse{}
	for _, h := range found.Hits.Hits {
		resp.DeviceIds = append(resp.DeviceIds, h.Source.DeviceID)
	}
	return connect.NewResponse(resp), nil
}
