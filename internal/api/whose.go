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
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/whose"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

type whoseService struct{ *Server }

const (
	// everybodysAccount is on how many devices an account has to sign in within a week to be offered as nobody's own.
	everybodysAccount = 10
	// shownIntroduced is how many devices with a computer's name are listed.
	shownIntroduced = 200
	// shownPeople is how many accounts a search finds.
	shownPeople = 20
	// maxPerson is how long the name of a person can be.
	maxPerson = 200
)

var ownerships = map[apiv1.Ownership]whose.Ownership{
	apiv1.Ownership_OWNERSHIP_UNSPECIFIED: whose.Unknown, apiv1.Ownership_OWNERSHIP_COMPANY: whose.Company, apiv1.Ownership_OWNERSHIP_PERSONAL: whose.Personal,
}

var ownershipOf = map[string]apiv1.Ownership{string(whose.Company): apiv1.Ownership_OWNERSHIP_COMPANY, string(whose.Personal): apiv1.Ownership_OWNERSHIP_PERSONAL}

var uses = map[whose.Use]apiv1.GetDeviceWhoseResponse_Use{
	whose.Main: apiv1.GetDeviceWhoseResponse_USE_MAIN, whose.Shared: apiv1.GetDeviceWhoseResponse_USE_SHARED,
	whose.Early: apiv1.GetDeviceWhoseResponse_USE_TOO_EARLY, whose.Adapter: apiv1.GetDeviceWhoseResponse_USE_ADAPTER,
}

func stamp(t *time.Time) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(*t)
}

func whoseByHand(by *string, at *time.Time) *apiv1.ByHand {
	if at == nil {
		return nil
	}
	out := &apiv1.ByHand{At: timestamppb.New(*at)}
	if by != nil {
		out.By = *by
	}
	return out
}

// GetDeviceWhose implements the service.
func (s whoseService) GetDeviceWhose(ctx context.Context, req *connect.Request[apiv1.GetDeviceWhoseRequest]) (*connect.Response[apiv1.GetDeviceWhoseResponse], error) {
	org := caller(ctx).orgID
	id, err := resolve(ctx, s.pool, org, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.GetDeviceWhoseResponse{}
	var ownership, use, saidOwnership, saidPerson string
	var lastDay, computerDay, ownedAt, personAt *time.Time
	var ownedBy, personBy *string
	var points, days, computers int64
	var unsure bool
	err = s.pool.QueryRow(ctx, `
		SELECT n.ownership, n.account, coalesce(w.use, ''), coalesce(w.points, 0), coalesce(w.days, 0), w.last_at, coalesce(w.computer, ''), w.proved_at, coalesce(w.computers, 0), coalesce(w.maybe_anew, false),
			ou.username, o.chosen_at, pu.username, p.chosen_at, NOT EXISTS (SELECT 1 FROM whose_settings WHERE org_id = $1), coalesce(w.unsure, false), coalesce(dp.full_name, ''),
			coalesce(o.value, ''), coalesce(p.value, '')
		FROM device_whose_now n LEFT JOIN device_whose w USING (org_id, device_id) LEFT JOIN directory_people dp ON dp.org_id = n.org_id AND dp.identity_key = n.person AND n.person <> ''
		LEFT JOIN device_whose_choices_now o ON o.org_id = n.org_id AND o.device_id = n.device_id AND o.fact = 'ownership' LEFT JOIN users ou ON ou.org_id = o.org_id AND ou.user_id = o.chosen_by
		LEFT JOIN device_whose_choices_now p ON p.org_id = n.org_id AND p.device_id = n.device_id AND p.fact = 'person' LEFT JOIN users pu ON pu.org_id = p.org_id AND pu.user_id = p.chosen_by
		WHERE n.org_id = $1 AND n.device_id = $2`, org, id).
		Scan(&ownership, &resp.Person, &use, &points, &days, &lastDay, &resp.Computer, &computerDay, &computers, &resp.MaybeSetUpAgain, &ownedBy, &ownedAt, &personBy, &personAt, &resp.ComputersUnanswered, &unsure, &resp.PersonFullName, &saidOwnership, &saidPerson)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("reading whose a device is: %w", err)
	}
	resp.Revision = saidRevision(saidOwnership, saidPerson)
	resp.Ownership, resp.Use = ownershipOf[ownership], uses[whose.Use(use)]
	resp.OwnershipByHand, resp.PersonByHand = whoseByHand(ownedBy, ownedAt), whoseByHand(personBy, personAt)
	resp.PersonDays, resp.Days, resp.Computers = uint32(points), uint32(days), uint32(computers) //nolint:gosec // small counts
	resp.LastDay, resp.ComputerDay = stamp(lastDay), stamp(computerDay)
	resp.ComputersUnanswered = resp.GetComputersUnanswered() && resp.GetComputer() != ""
	var from, skipped *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM whose_runs WHERE org_id = $1 AND finished_at IS NOT NULL),
			max(t.taken_at), max(t.skipped_at) FILTER (WHERE $3)
		FROM signin_taken t JOIN device_macs m USING (org_id, mac) WHERE t.org_id = $1 AND m.device_id = $2
			AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.device_id <> m.device_id)`, org, id, unsure).Scan(&resp.WorkingOut, &from, &skipped); err != nil {
		return nil, fmt.Errorf("reading whether anything is missing: %w", err)
	}
	resp.CountsFrom, resp.NotStored = stamp(from), stamp(skipped)
	if unsure && whose.GapCanMatter(int(resp.GetDays())) {
		gap, err := whose.LastGap(ctx, s.pool, identity.OrgID(org), s.now())
		if err != nil {
			return nil, err
		}
		// Only the later of the two is sure to be within the days that count.
		if gap != nil && (skipped == nil || gap.After(*skipped)) {
			resp.NotStored, resp.GapUntil = nil, stamp(gap)
		}
	}
	rows, _ := s.pool.Query(ctx, `SELECT DISTINCT d.account FROM signin_seen d JOIN signin_accounts a USING (org_id, identity_key) JOIN device_macs m USING (org_id, mac)
		WHERE d.org_id = $1 AND m.device_id = $2 AND d.kind = 'person' AND NOT a.person
			AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.device_id <> m.device_id) ORDER BY 1`, org, id)
	if resp.LeftOut, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return nil, fmt.Errorf("listing accounts that don't count: %w", err)
	}
	if resp.GetComputer() == "" {
		if resp.Namesake, err = namesake(ctx, s.pool, org, id); err != nil {
			return nil, err
		}
	}
	return connect.NewResponse(resp), nil
}

// namesake returns the device on which the computer with this device's name has signed in with its own account, if it's just
// one: a laptop's cable and its Wi-Fi are two devices until somebody joins them. Anybody can choose a name, so it's only a
// question. A phone, a tablet and whatever makes up its address isn't asked about.
func namesake(ctx context.Context, q db.Querier, org, id string) (*apiv1.Named, error) {
	rows, _ := q.Query(ctx, `
		SELECT DISTINCT m.device_id FROM device_names n
		JOIN devices d ON d.org_id = n.org_id AND d.device_id = n.device_id AND NOT d.randomized
		JOIN signin_seen c ON n.source IN ('dhcp', 'mdns', 'netbios') AND c.kind = 'computer' AND c.org_id = n.org_id AND lower(rtrim(regexp_replace(c.account, '^.*[\\/]', ''), '$')) = lower(split_part(n.name, '.', 1))
		JOIN device_macs m ON m.org_id = c.org_id AND m.mac = c.mac AND m.device_id <> n.device_id
		WHERE n.org_id = $1 AND n.device_id = $2
			AND NOT EXISTS (SELECT 1 FROM device_types_now t WHERE t.org_id = n.org_id AND t.device_id = n.device_id AND t.type IN ('phone', 'PDA'))
		LIMIT 2`, org, id)
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("looking for the computer with a device's name: %w", err)
	}
	if len(found) != 1 {
		return nil, nil //nolint:nilnil // there's none, or nobody can tell
	}
	name, err := deviceNamed(ctx, q, org, found[0])
	if err != nil {
		return nil, err
	}
	return &apiv1.Named{Id: found[0], Name: name}, nil
}

// SetWhose implements the service.
func (s whoseService) SetWhose(ctx context.Context, req *connect.Request[apiv1.SetWhoseRequest]) (*connect.Response[apiv1.SetWhoseResponse], error) {
	r := req.Msg
	if n := len(r.GetDeviceIds()); n == 0 || n > maxMany {
		return nil, refuse(connect.CodeInvalidArgument, "from 1 to %d devices can be changed at once, not %d", maxMany, n)
	}
	if r.Ownership == nil && r.Person == nil {
		return nil, refuse(connect.CodeInvalidArgument, "it doesn't say what to change")
	}
	var c whose.Choice
	if r.Ownership != nil {
		o, ok := ownerships[r.GetOwnership()]
		if !ok {
			return nil, refuse(connect.CodeInvalidArgument, "a device is the company's or personal")
		}
		c.Ownership = &o
	}
	if r.Person != nil {
		person := strings.TrimSpace(r.GetPerson())
		if person != "" && !printable(person, maxPerson) {
			return nil, refuse(connect.CodeInvalidArgument, "a person's name has up to %d characters", maxPerson)
		}
		c.Person = &person
	}
	who := caller(ctx)
	if c.Person != nil && *c.Person != "" {
		// The account of whoever signs in under that name. Two servers can't have it for different people: it has its domain. It's looked
		// up before the devices are locked.
		if err := s.pool.QueryRow(ctx, `SELECT coalesce((SELECT identity_key FROM signin_seen WHERE org_id = $1 AND kind = 'person' AND lower(account) = lower($2) ORDER BY last_at DESC LIMIT 1), '')`,
			who.orgID, *c.Person).Scan(&c.Account); err != nil {
			return nil, fmt.Errorf("looking up an account: %w", err)
		}
	}
	var resp *apiv1.SetWhoseResponse
	var changed []string
	err := s.writeAgain(ctx, func(tx pgx.Tx) error {
		resp, changed = &apiv1.SetWhoseResponse{}, nil
		list, left, err := lockMany(ctx, tx, who.orgID, r.GetDeviceIds())
		if err != nil {
			return err
		}
		var ids []string
		for _, o := range list {
			if o.status == "retired" {
				left[o.id] = apiv1.LeftAlone_WHY_HIDDEN
				continue
			}
			ids = append(ids, o.id)
		}
		said, err := saidOf(ctx, tx, who.orgID, ids)
		if err != nil {
			return err
		}
		if len(r.GetDeviceIds()) == 1 && len(ids) == 1 {
			if err := unchanged(r.GetRevision(), saidRevision(said[ids[0]]["ownership"], said[ids[0]]["person"])); err != nil {
				return err
			}
		}
		now := s.now().UTC().Truncate(time.Microsecond)
		is := map[string]string{} // what's said now, by fact
		if c.Ownership != nil {
			if is["ownership"] = string(*c.Ownership); *c.Ownership == whose.Unknown {
				is["ownership"] = ""
			}
		}
		if c.Person != nil {
			is["person"] = *c.Person
		}
		was, err := choicesOf(ctx, tx, who.orgID, ids)
		if err != nil {
			return err
		}
		before, after := facts{}, facts{}
		var change, already []one
		for _, o := range list {
			if o.status == "retired" {
				continue
			}
			for _, fact := range slices.Sorted(maps.Keys(is)) {
				if said[o.id][fact] != is[fact] {
					o.fields = append(o.fields, fact)
					before[fact], after[fact] = said[o.id][fact], is[fact]
				}
			}
			if o.org, o.before = who.orgID, was[o.id]; len(o.fields) == 0 {
				already = append(already, o)
				continue
			}
			change, changed = append(change, o), append(changed, o.id)
		}
		resp.Changed, resp.Unchanged = uint32(len(change)), uint32(len(already)) //nolint:gosec // at most maxMany
		if resp.LeftAlone, err = nameAlone(ctx, tx, who.orgID, left); err != nil {
			return err
		}
		say := func(ctx context.Context, tx pgx.Tx, o one, now time.Time) error {
			this := c
			if !slices.Contains(o.fields, "ownership") {
				this.Ownership = nil
			}
			if !slices.Contains(o.fields, "person") {
				this.Person = nil
			}
			return whose.Choose(ctx, tx, identity.OrgID(who.orgID), identity.DeviceID(o.id), this, who.id, now)
		}
		if len(r.GetDeviceIds()) > 1 {
			resp.BatchId, err = s.changeMany(ctx, tx, who, many{what: saidWhose, said: is, apply: say}, change, already, nil, "")
			return err
		}
		if len(change) == 0 {
			leaveOut(ctx)
			return nil
		}
		o := change[0]
		if err := say(ctx, tx, o, now); err != nil {
			return err
		}
		if err := edited(ctx, tx, who, []string{db.NewID()}, changed, []string{strings.Join(o.fields, " ")}, now); err != nil {
			return err
		}
		name, err := deviceNamed(ctx, tx, who.orgID, o.id)
		if err != nil {
			return err
		}
		if err := s.record(ctx, tx, logged{"device.whose_set", o.id, name, compare(before, after)}); err != nil {
			return err
		}
		var out outbox.Batch
		out.IndexDevice(who.orgID, o.id)
		return out.Write(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	s.whoseNow(ctx, who.orgID, changed)
	return connect.NewResponse(resp), nil
}

// saidOf returns what people say about whose some devices are, by device and fact.
func saidOf(ctx context.Context, q db.Querier, orgID string, ids []string) (map[string]map[string]string, error) {
	said := map[string]map[string]string{}
	rows, _ := q.Query(ctx, `SELECT device_id, fact, value FROM device_whose_choices_now WHERE org_id = $1 AND device_id = ANY ($2)`, orgID, ids)
	var id, fact, value string
	if _, err := pgx.ForEachRow(rows, []any{&id, &fact, &value}, func() error {
		if said[id] == nil {
			said[id] = map[string]string{}
		}
		said[id][fact] = value
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading what people said about devices: %w", err)
	}
	return said, nil
}

// saidRevision is of what people have said, and not of what sign-ins say.
func saidRevision(ownership, person string) string { return revisionOf(ownership, person) }

// whoseNow works out some devices at once, after somebody has said something about them: who has one depends on whose it is.
func (s *Server) whoseNow(ctx context.Context, orgID string, ids []string) {
	if len(ids) == 0 {
		return
	}
	if err := whose.One(ctx, s.pool, identity.OrgID(orgID), s.now(), ids...); err != nil {
		s.log.WarnContext(ctx, "couldn't work out whose devices are after somebody said it; trying again", "devices", len(ids), "error", err)
		s.whoseSoon()
	}
}

// choicesOf reads what people have said about whose devices are and counts, as JSON by device: also what they said of a part of one.
func choicesOf(ctx context.Context, tx pgx.Tx, orgID string, ids []string) (map[string][]byte, error) {
	rows, _ := tx.Query(ctx, `SELECT x.id, coalesce((SELECT jsonb_agg(to_jsonb(c)) FROM device_whose_choices c WHERE c.org_id = $1 AND NOT c.set_aside
			AND (c.device_id = x.id OR c.device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = x.id))), '[]') FROM unnest($2::text[]) x (id)`, orgID, ids)
	out := map[string][]byte{}
	var id string
	var raw []byte
	if _, err := pgx.ForEachRow(rows, []any{&id, &raw}, func() error { out[id] = slices.Clone(raw); return nil }); err != nil {
		return nil, fmt.Errorf("reading what people had said: %w", err)
	}
	return out, nil
}

// sayAgain has count what people had said about a device before somebody said something else.
func sayAgain(ctx context.Context, tx pgx.Tx, o one, _ time.Time) error {
	for _, sql := range []string{
		`DELETE FROM device_whose_choices WHERE org_id = $1 AND device_id = $2 AND fact = ANY ($3) AND $4::jsonb IS NOT NULL`,
		`INSERT INTO device_whose_choices SELECT r.* FROM jsonb_populate_recordset(NULL::device_whose_choices, $4::jsonb) r WHERE r.org_id = $1 AND r.fact = ANY ($3)
			AND (r.device_id = $2 OR EXISTS (SELECT 1 FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = r.device_id AND a.new_device_id = $2))
			ON CONFLICT (org_id, device_id, fact) DO UPDATE SET value = EXCLUDED.value, person = EXCLUDED.person, chosen_by = EXCLUDED.chosen_by, chosen_at = EXCLUDED.chosen_at, set_aside = false, set_aside_at = NULL`,
	} {
		if _, err := tx.Exec(ctx, sql, o.org, o.id, o.fields, string(o.before)); err != nil {
			return fmt.Errorf("taking back what was said about a device: %w", err)
		}
	}
	return nil
}

// edited writes into the timelines of devices that somebody has said something about them.
func edited(ctx context.Context, tx pgx.Tx, who user, events, ids, fields []string, now time.Time) error {
	if _, err := tx.Exec(ctx, `UPDATE devices SET version = version + 1 WHERE org_id = $1 AND device_id = ANY ($2)`, who.orgID, ids); err != nil {
		return fmt.Errorf("changing devices: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_edits (org_id, event_id, device_id, user_id, edited_at, fields)
		SELECT $1, event_id, device_id, $4, $5, string_to_array(fields, ' ') FROM unnest($2::text[], $3::text[], $6::text[]) AS x (event_id, device_id, fields)`,
		who.orgID, events, ids, who.id, now, fields); err != nil {
		return fmt.Errorf("recording an edit: %w", err)
	}
	return nil
}

// PreviewPolicy implements the service.
func (s whoseService) PreviewPolicy(ctx context.Context, req *connect.Request[apiv1.PreviewPolicyRequest]) (*connect.Response[apiv1.PreviewPolicyResponse], error) {
	org, r := caller(ctx).orgID, req.Msg
	if r.GetPolicy() == whose.Other {
		return nil, errOtherPolicies
	}
	ids, err := whose.Preview(ctx, s.pool, identity.OrgID(org), whose.Policy{Server: r.GetServerId(), Name: r.GetPolicy()}, r.GetPersonal())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.PreviewPolicyResponse{Devices: uint32(len(ids))} //nolint:gosec // devices
	rows, _ := s.pool.Query(ctx, `SELECT coalesce(t.type, ''), count(*) FROM unnest($2::text[]) x (id) LEFT JOIN device_types_now t ON t.org_id = $1 AND t.device_id = x.id GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 3`, org, ids)
	if resp.Kinds, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.PreviewPolicyResponse_Kind, error) {
		k := &apiv1.PreviewPolicyResponse_Kind{}
		return k, row.Scan(&k.Type, &k.Devices)
	}); err != nil {
		return nil, fmt.Errorf("counting kinds of devices: %w", err)
	}
	return connect.NewResponse(resp), nil
}

// DismissNames implements the service.
func (s whoseService) DismissNames(ctx context.Context, req *connect.Request[apiv1.DismissNamesRequest]) (*connect.Response[apiv1.DismissNamesResponse], error) {
	who, ids := caller(ctx), req.Msg.GetDeviceIds()
	if len(ids) == 0 || len(ids) > maxMany {
		return nil, refuse(connect.CodeInvalidArgument, "from 1 to %d names can be dismissed at once, not %d", maxMany, len(ids))
	}
	resp := &apiv1.DismissNamesResponse{}
	err := s.write(ctx, func(tx pgx.Tx) error {
		// By MAC address, so that it stays with it when devices are merged or split.
		rows, _ := tx.Query(ctx, `WITH new AS (INSERT INTO signin_names_dismissed (org_id, mac, set_by, set_at)
				SELECT DISTINCT m.org_id, m.mac, $3, $4::timestamptz FROM device_macs m JOIN signin_seen d USING (org_id, mac) WHERE m.org_id = $1 AND m.device_id = ANY ($2) AND d.kind = 'hint'
				ORDER BY m.mac ON CONFLICT DO NOTHING RETURNING mac)
			SELECT DISTINCT m.device_id FROM device_macs m JOIN new USING (mac) WHERE m.org_id = $1 AND m.device_id = ANY ($2) ORDER BY 1`, who.orgID, ids, who.id, s.now())
		done, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("dismissing the names that devices gave: %w", err)
		}
		if len(done) == 0 {
			leaveOut(ctx)
			return nil
		}
		resp.Changed = uint32(len(done)) //nolint:gosec // at most maxMany
		return s.recordMany(ctx, tx, logged{"devices.names_dismissed", done[0], "", compare(nil, facts{"devices": number(len(done))})}, len(done))
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// FindAccounts implements the service.
func (s whoseService) FindAccounts(ctx context.Context, req *connect.Request[apiv1.FindAccountsRequest]) (*connect.Response[apiv1.FindAccountsResponse], error) {
	org, search := caller(ctx).orgID, strings.TrimSpace(req.Msg.GetSearch())
	if search == "" {
		return nil, refuse(connect.CodeInvalidArgument, "write a part of the account or of the full name")
	}
	accounts, err := s.accounts(ctx, org, `position(lower($5) IN lower(coalesce(o.account, a.account))) > 0 OR position(lower($5) IN lower(coalesce(dp.full_name, ''))) > 0`, `lower(coalesce(o.account, a.account)), 1`, shownPeople, search)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.FindAccountsResponse{Accounts: accounts}), nil
}

// accounts lists accounts that have signed in or that somebody has decided about, with the devices of the last week.
func (s whoseService) accounts(ctx context.Context, org, which, order string, most int, search string) ([]*apiv1.SignInAccount, error) {
	week := s.now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -6)
	rows, _ := s.pool.Query(ctx, `
		WITH o AS (SELECT identity_key, count(DISTINCT m.device_id) AS devices, (array_agg(d.account ORDER BY d.last_at DESC))[1] AS account,
				(array_agg(DISTINCT m.device_id) FILTER (WHERE m.device_id IS NOT NULL))[1:5] AS some
			FROM signin_seen d LEFT JOIN device_macs m ON m.org_id = d.org_id AND m.mac = d.mac AND d.last_at >= $2
			WHERE d.org_id = $1 AND d.kind = 'person' AND CASE WHEN $5 = '' THEN d.last_at >= $2 ELSE position(lower($5) IN lower(d.account)) > 0
				OR d.identity_key IN (SELECT p.identity_key FROM directory_people p WHERE p.org_id = $1 AND position(lower($5) IN lower(p.full_name)) > 0) END GROUP BY identity_key)
		SELECT coalesce(o.identity_key, a.identity_key), coalesce(o.account, a.account), coalesce(o.devices, 0), coalesce(o.some, '{}'), a.person, u.username, a.set_at, coalesce(dp.full_name, '')
		FROM o FULL JOIN (SELECT * FROM signin_accounts WHERE org_id = $1) a USING (identity_key) LEFT JOIN directory_people dp ON dp.org_id = $1 AND dp.identity_key = coalesce(o.identity_key, a.identity_key) LEFT JOIN users u ON u.org_id = a.org_id AND u.user_id = a.set_by
		WHERE $3::integer > 0 AND (`+which+`) ORDER BY `+order+` LIMIT $4`, org, week, everybodysAccount, most, search)
	some := map[*apiv1.SignInAccount][]string{}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.SignInAccount, error) {
		a := &apiv1.SignInAccount{}
		var by *string
		var at *time.Time
		var ids []string
		err := row.Scan(&a.AccountId, &a.Account, &a.Devices, &ids, &a.Person, &by, &at, &a.FullName)
		a.Decided, some[a] = whoseByHand(by, at), ids
		return a, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing accounts: %w", err)
	}
	var named []*apiv1.Named
	for _, a := range list {
		for _, id := range some[a] {
			a.Some = append(a.Some, &apiv1.Named{Id: id})
		}
		named = append(named, a.GetSome()...)
	}
	return list, nameAll(ctx, s.pool, org, named)
}

// nameAll looks up what devices are called, all at once.
func nameAll(ctx context.Context, q db.Querier, orgID string, list []*apiv1.Named) error {
	if len(list) == 0 {
		return nil
	}
	by := map[string][]*apiv1.Named{}
	for _, n := range list {
		by[n.GetId()] = append(by[n.GetId()], n)
	}
	rows, _ := q.Query(ctx, `SELECT d.device_id, coalesce(`+calledName+`, '') FROM devices d WHERE d.org_id = $1 AND d.device_id = ANY ($2)`, orgID, slices.Collect(maps.Keys(by)))
	var id, name string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error {
		for _, n := range by[id] {
			n.Name = name
		}
		return nil
	}); err != nil {
		return fmt.Errorf("looking up what devices are called: %w", err)
	}
	return nil
}

// shownDevices is how many of a person's devices are on a page, and how many of those on which they've only signed in.
const shownDevices = 200

// GetPerson implements the service.
func (s whoseService) GetPerson(ctx context.Context, req *connect.Request[apiv1.GetPersonRequest]) (*connect.Response[apiv1.GetPersonResponse], error) {
	org, name := caller(ctx).orgID, strings.TrimSpace(req.Msg.GetName())
	if !printable(name, maxPerson) {
		return nil, refuse(connect.CodeInvalidArgument, "a person's name has up to %d characters", maxPerson)
	}
	resp := &apiv1.GetPersonResponse{Name: name}
	var by *string
	var at *time.Time
	// An account can get another name, and somebody else its old one. So it's whoever signed in under that name last, by what they're
	// called now. Of an old name, signin_seen still knows the devices on which nobody has signed in since. signin_days would know more, but
	// has millions of rows, and this is asked again each minute, also about names that somebody has only typed.
	err := s.pool.QueryRow(ctx, `
		WITH a AS (SELECT identity_key FROM (
				SELECT identity_key, 0 AS n, last_at AS at FROM signin_seen WHERE org_id = $1 AND kind = 'person' AND lower(account) = lower($2)
				UNION ALL SELECT person, 1, chosen_at FROM device_whose_choices WHERE org_id = $1 AND person <> '' AND lower(value) = lower($2)
				UNION ALL SELECT identity_key, 2, set_at FROM signin_accounts WHERE org_id = $1 AND lower(account) = lower($2)
				-- Somebody who was never let in has a page as well: it says why.
				UNION ALL SELECT identity_key, 3, last_at FROM signin_refusals WHERE org_id = $1 AND kind = 'person' AND lower(account) = lower($2)) x ORDER BY n, at DESC LIMIT 1)
		SELECT a.identity_key, coalesce((SELECT d.account FROM signin_seen d WHERE d.org_id = $1 AND d.kind = 'person' AND d.identity_key = a.identity_key ORDER BY d.last_at DESC LIMIT 1), c.account,
				(SELECT f.account FROM signin_refusals f WHERE f.org_id = $1 AND f.kind = 'person' AND f.identity_key = a.identity_key ORDER BY f.last_at DESC LIMIT 1), $2), c.person, u.username, c.set_at,
			EXISTS (SELECT 1 FROM signin_seen o WHERE o.org_id = $1 AND o.kind = 'person' AND lower(o.account) = lower($2) AND o.identity_key <> a.identity_key)
				OR EXISTS (SELECT 1 FROM device_whose_choices o WHERE o.org_id = $1 AND o.fact = 'person' AND NOT o.set_aside AND lower(o.value) = lower($2) AND o.person NOT IN ('', a.identity_key))
		FROM a LEFT JOIN signin_accounts c ON c.org_id = $1 AND c.identity_key = a.identity_key LEFT JOIN users u ON u.org_id = c.org_id AND u.user_id = c.set_by`, org, name).
		Scan(&resp.AccountId, &resp.Name, &resp.Counts, &by, &at, &resp.OthersHadIt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("looking up a person: %w", err)
	}
	resp.Decided = whoseByHand(by, at)
	var gone *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT full_name, department, gone_at FROM directory_people WHERE org_id = $1 AND identity_key = $2 AND found_at IS NOT NULL`, org, resp.GetAccountId()).
		Scan(&resp.FullName, &resp.Department, &gone); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("looking up what a directory says about a person: %w", err)
	}
	resp.GoneAt = stamp(gone)
	// Which devices it could be comes first, and only then what's known about them now: the views work that out for each device.
	rows, _ := s.pool.Query(ctx, `
		WITH maybe AS (`+chosenFor(`c.person <> '' AND c.person = $2 OR c.person = '' AND lower(c.value) = lower($3)`)+`
				UNION SELECT device_id FROM device_whose WHERE org_id = $1 AND person <> '' AND person = $2),
			theirs AS (SELECT n.device_id, n.person_chosen, CASE WHEN n.person_chosen THEN c.chosen_at ELSE w.since::timestamp AT TIME ZONE 'UTC' END AS since, NOT n.person_chosen AND coalesce(w.at_least, false) AS at_least, u.username
				FROM maybe m JOIN device_whose_now n ON n.org_id = $1 AND n.device_id = m.device_id LEFT JOIN device_whose w ON w.org_id = n.org_id AND w.device_id = n.device_id
				LEFT JOIN LATERAL (SELECT * FROM device_whose_choices_now c WHERE c.org_id = n.org_id AND c.device_id = n.device_id AND c.fact = 'person' OFFSET 0) c ON true LEFT JOIN users u ON u.org_id = c.org_id AND u.user_id = c.chosen_by
				WHERE n.person <> '' AND n.person = $2 OR n.person = '' AND lower(n.account) = lower($3)),
			signed AS (SELECT m.device_id, min(d.first_at) AS first_at, max(d.last_at) AS last_at, array_agg(DISTINCT d.mac) AS macs
				FROM signin_seen d JOIN device_macs m USING (org_id, mac)
				WHERE d.org_id = $1 AND d.kind = 'person' AND $2 <> '' AND d.identity_key = $2 AND NOT is_visitor(m.org_id, m.device_id)
					AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.device_id <> m.device_id) GROUP BY m.device_id),
			listed AS (SELECT v.device_id, v.site_id, v.status, t.device_id IS NOT NULL AS theirs, t.since, t.at_least, t.person_chosen, t.username, x.first_at, x.last_at, x.macs,
					row_number() OVER (PARTITION BY t.device_id IS NULL ORDER BY x.last_at DESC NULLS LAST, v.device_id) AS n,
					x.last_at IS NOT NULL AND row_number() OVER (ORDER BY x.last_at DESC NULLS LAST, v.device_id) = 1 AS newest
				FROM theirs t FULL JOIN signed x USING (device_id) JOIN devices v ON v.org_id = $1 AND v.device_id = coalesce(t.device_id, x.device_id) AND v.status <> 'merged')
		SELECT v.device_id, coalesce(k.type, ''), l.site_id, l.name, v.status = 'retired', coalesce(n.ownership, ''), v.theirs, v.since, coalesce(v.at_least, false), coalesce(v.person_chosen, false), v.username, v.first_at, v.last_at,
			(SELECT count(DISTINCT d.day) FROM signin_days d WHERE d.org_id = $1 AND d.mac = ANY (v.macs) AND d.kind = 'person' AND d.identity_key = $2 AND d.last_at >= $5),
			v.newest, v.n > $4 AND v.n <= $4 + $6, (SELECT count(*) FROM listed WHERE theirs), (SELECT count(*) FROM listed WHERE NOT theirs)
		FROM listed v
		LEFT JOIN device_whose_now n ON n.org_id = $1 AND n.device_id = v.device_id LEFT JOIN device_types_now k ON k.org_id = $1 AND k.device_id = v.device_id LEFT JOIN sites l ON l.org_id = $1 AND l.site_id = v.site_id
		WHERE v.newest OR v.n > $4 AND v.n <= $4 + $6
		ORDER BY NOT v.theirs, v.n`, org, resp.GetAccountId(), resp.GetName(), int64(max(req.Msg.GetPage(), 1)-1)*shownDevices, s.now().Add(-90*24*time.Hour), shownDevices)
	var named []*apiv1.Named
	for rows.Next() {
		h := &apiv1.GetPersonResponse_Has{Device: &apiv1.Named{}}
		var siteID, site, by *string
		var since, first, last *time.Time
		var ownership string
		var said, newest, listed bool
		if err := rows.Scan(&h.Device.Id, &h.Type, &siteID, &site, &h.Hidden, &ownership, &h.Theirs, &since, &h.AtLeast, &said, &by, &first, &last, &h.Days, &newest, &listed, &resp.Total, &resp.TotalOthers); err != nil {
			return nil, fmt.Errorf("listing a person's devices: %w", err)
		}
		if siteID != nil && site != nil {
			h.Site = &apiv1.Named{Id: *siteID, Name: *site}
		}
		h.Ownership, h.Since, h.First, h.Last = ownershipOf[ownership], stamp(since), stamp(first), stamp(last)
		if said {
			h.ByHand = whoseByHand(by, since)
		}
		if newest {
			resp.Last = h
		}
		if listed {
			resp.Devices = append(resp.Devices, h)
		}
		named = append(named, h.GetDevice())
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing a person's devices: %w", err)
	}
	if resp.GetAccountId() == "" && len(named) == 0 {
		return nil, refuse(connect.CodeNotFound, "nobody called that has signed in, or has a device")
	}
	if err := nameAll(ctx, s.pool, org, named); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// chosenFor is a query for the devices for which somebody has said something that fits, or for a part of which. It may not count any
// more: device_whose_choices_now says that.
func chosenFor(fits string) string {
	return `SELECT coalesce(a.new_device_id, c.device_id) AS device_id FROM device_whose_choices c LEFT JOIN device_aliases a ON a.org_id = c.org_id AND a.old_device_id = c.device_id
		WHERE c.org_id = $1 AND c.fact = 'person' AND NOT c.set_aside AND (` + fits + `)`
}

// whoHas is a query for the permanent ID of whoever signed in last with an account, which is given in small letters. An account can be somebody
// else's than before.
func whoHas(account string) string {
	return `SELECT o.identity_key FROM signin_seen o WHERE o.org_id = $1 AND o.kind = 'person' AND lower(o.account) = ` + account + ` ORDER BY o.last_at DESC LIMIT 1`
}

// ListPeople implements the service.
func (s whoseService) ListPeople(ctx context.Context, req *connect.Request[apiv1.ListPeopleRequest]) (*connect.Response[apiv1.ListPeopleResponse], error) {
	const fits = `position(lower($2) IN lower(`
	rows, _ := s.pool.Query(ctx, `SELECT DISTINCT ON (lower(account)) account, coalesce((SELECT p.full_name FROM (`+whoHas("lower(x.account)")+`) s JOIN directory_people p ON p.org_id = $1 AND p.identity_key = s.identity_key), '')
		FROM (SELECT account, false AS typed FROM signin_seen WHERE org_id = $1 AND kind = 'person' AND `+fits+`account)) > 0
			UNION SELECT a.account, false FROM directory_people p
				CROSS JOIN LATERAL (SELECT s.account FROM signin_seen s WHERE s.org_id = p.org_id AND s.kind = 'person' AND s.identity_key = p.identity_key ORDER BY s.last_at DESC LIMIT 1) a
				WHERE p.org_id = $1 AND p.full_name <> '' AND `+fits+`p.full_name)) > 0 AND p.identity_key = (`+whoHas("lower(a.account)")+`)
			UNION ALL SELECT account, false FROM signin_refusals WHERE org_id = $1 AND kind = 'person' AND `+fits+`account)) > 0
			-- Somebody can write an account in other letters than it signs in with. It's still one person.
			UNION SELECT n.value, true FROM (`+chosenFor(fits+`c.value)) > 0`)+`) m CROSS JOIN LATERAL (SELECT value FROM device_whose_choices_now n WHERE n.org_id = $1 AND n.device_id = m.device_id AND n.fact = 'person' AND `+fits+`n.value)) > 0 OFFSET 0) n) x
		ORDER BY lower(account), typed, account LIMIT $3`,
		caller(ctx).orgID, strings.TrimSpace(req.Msg.GetSearch()), shownPeople)
	resp := &apiv1.ListPeopleResponse{}
	var account, full string
	if _, err := pgx.ForEachRow(rows, []any{&account, &full}, func() error {
		resp.Accounts, resp.FullNames = append(resp.Accounts, account), append(resp.FullNames, full)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("looking for people: %w", err)
	}
	return connect.NewResponse(resp), nil
}

// GetWhoseSettings implements the service.
func (s whoseService) GetWhoseSettings(ctx context.Context, _ *connect.Request[apiv1.GetWhoseSettingsRequest]) (*connect.Response[apiv1.GetWhoseSettingsResponse], error) {
	org, resp := caller(ctx).orgID, &apiv1.GetWhoseSettingsResponse{}
	var by *string
	var at *time.Time
	if err := s.pool.QueryRow(ctx, `SELECT (SELECT count(DISTINCT identity_key) FROM signin_seen WHERE org_id = $1 AND kind = 'computer'), s.only_company_computers, u.username, s.set_at
		FROM (SELECT 1) x LEFT JOIN whose_settings s ON s.org_id = $1 LEFT JOIN users u ON u.org_id = s.org_id AND u.user_id = s.set_by`, org).
		Scan(&resp.Computers, &resp.OnlyCompanyComputers, &by, &at); err != nil {
		return nil, fmt.Errorf("reading whose computers are: %w", err)
	}
	resp.ComputersAnswered = whoseByHand(by, at)

	rows, _ := s.pool.Query(ctx, `
		WITH seen AS (SELECT s.server_id, p.policy, max(p.day::date) AS last, count(DISTINCT s.mac) FILTER (WHERE p.day::date > $2) AS devices, count(DISTINCT s.identity_key) FILTER (WHERE p.day::date > $2) AS people
			FROM signin_seen s CROSS JOIN LATERAL jsonb_each_text(s.policies) p (policy, day) WHERE s.org_id = $1 AND s.kind = 'person' GROUP BY 1, 2)
		SELECT s.server_id, s.name, coalesce(d.policy, p.policy) AS name, coalesce(p.personal, false), u.username, p.set_at, d.last, coalesce(d.devices, 0), coalesce(d.people, 0)
		-- One that's marked is there as well if nobody is left who has used it: it still counts for whoever does next.
		FROM seen d FULL JOIN (SELECT * FROM signin_policies WHERE org_id = $1) p ON p.server_id = d.server_id AND p.policy = d.policy JOIN signin_servers s ON s.org_id = $1 AND s.server_id = coalesce(d.server_id, p.server_id)
		LEFT JOIN users u ON u.org_id = p.org_id AND u.user_id = p.set_by
		WHERE d.last IS NOT NULL OR p.personal ORDER BY lower(coalesce(d.policy, p.policy)), 3, lower(s.name), 1`, org, s.now().UTC().AddDate(0, 0, -90).Format(time.DateOnly))
	policies, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.SignInPolicy, error) {
		p := &apiv1.SignInPolicy{}
		var by *string
		var at *time.Time
		var last *time.Time
		err := row.Scan(&p.ServerId, &p.ServerName, &p.Policy, &p.Personal, &by, &at, &last, &p.Devices, &p.People)
		p.Marked, p.LastDay = whoseByHand(by, at), stamp(last)
		return p, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing policies: %w", err)
	}
	resp.Policies = policies

	if resp.Accounts, err = s.accounts(ctx, org, `o.devices > $3 OR a.identity_key IS NOT NULL`, `a.person IS NULL DESC, 3 DESC, 2`, 200, ""); err != nil {
		return nil, err
	}

	rows, _ = s.pool.Query(ctx, `
		SELECT m.device_id, (array_agg(d.account ORDER BY d.last_at DESC))[1], max(d.last_at), count(*) OVER ()
		FROM signin_seen d JOIN device_macs m USING (org_id, mac)
		WHERE d.org_id = $1 AND d.kind = 'hint' AND d.last_at > $3::timestamptz - interval '90 days' AND NOT is_visitor(m.org_id, m.device_id)
			AND EXISTS (SELECT 1 FROM devices v WHERE v.org_id = $1 AND v.device_id = m.device_id AND v.status NOT IN ('retired', 'merged'))
			AND NOT EXISTS (SELECT 1 FROM device_whose_now c WHERE c.org_id = $1 AND c.device_id = m.device_id AND (c.ownership_chosen OR c.ownership = 'company'))
			AND NOT EXISTS (SELECT 1 FROM signin_names_dismissed x WHERE x.org_id = $1 AND x.mac = m.mac)
			AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.device_id <> m.device_id)
		GROUP BY m.device_id ORDER BY 2, 1 LIMIT $2`, org, shownIntroduced, s.now())
	var id, computer string
	var last time.Time
	var total int64
	if _, err := pgx.ForEachRow(rows, []any{&id, &computer, &last, &total}, func() error {
		resp.Introduced = append(resp.Introduced, &apiv1.Introduced{Device: &apiv1.Named{Id: id}, Computer: computer, Last: timestamppb.New(last)})
		return nil
	}); err != nil {
		return nil, fmt.Errorf("listing devices with a computer's name: %w", err)
	}
	resp.IntroducedTotal = uint32(total) //nolint:gosec // devices
	var named []*apiv1.Named
	for _, i := range resp.GetIntroduced() {
		named = append(named, i.GetDevice())
	}
	return connect.NewResponse(resp), nameAll(ctx, s.pool, org, named)
}

var errOtherPolicies = refuse(connect.CodeInvalidArgument, "that stands for several policies, and nobody knows which")

// MarkPolicy implements the service.
func (s whoseService) MarkPolicy(ctx context.Context, req *connect.Request[apiv1.MarkPolicyRequest]) (*connect.Response[apiv1.MarkPolicyResponse], error) {
	who, r := caller(ctx), req.Msg
	if r.GetPolicy() == whose.Other {
		return nil, errOtherPolicies
	}
	err := s.write(ctx, func(tx pgx.Tx) error {
		var was bool
		var server string
		// Looking for it can take a while, so nothing is locked yet: the import has to wait for the server's row.
		var there bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM signin_policies WHERE org_id = $1 AND server_id = $2 AND policy = $3)
			OR EXISTS (SELECT 1 FROM signin_seen WHERE org_id = $1 AND server_id = $2 AND kind = 'person' AND policies ? $3)`, who.orgID, r.GetServerId(), r.GetPolicy()).Scan(&there); err != nil {
			return fmt.Errorf("looking for a policy: %w", err)
		}
		if !there {
			return refuse(connect.CodeNotFound, "nobody has signed in through that policy")
		}
		err := tx.QueryRow(ctx, `SELECT coalesce((SELECT p.personal FROM signin_policies p WHERE p.org_id = $1 AND p.server_id = $2 AND p.policy = $3), false), s.name FROM signin_servers s
			WHERE s.org_id = $1 AND s.server_id = $2 FOR UPDATE`, who.orgID, r.GetServerId(), r.GetPolicy()).Scan(&was, &server)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return refuse(connect.CodeNotFound, "nobody has signed in through that policy")
		case err != nil:
			return fmt.Errorf("looking up a policy: %w", err)
		case was == r.GetPersonal():
			leaveOut(ctx)
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO signin_policies (org_id, server_id, policy, personal, set_by, set_at) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (org_id, server_id, policy) DO UPDATE SET personal = EXCLUDED.personal, set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at`,
			who.orgID, r.GetServerId(), r.GetPolicy(), r.GetPersonal(), who.id, s.now()); err != nil {
			return fmt.Errorf("marking a policy: %w", err)
		}
		return s.record(ctx, tx, logged{"signin_policy.marked", r.GetServerId(), cmp.Or(r.GetPolicy(), "no name"), compare(facts{"personal": yesOrNo(was), "server": ""}, facts{"personal": yesOrNo(r.GetPersonal()), "server": server})})
	})
	if err != nil {
		return nil, err
	}
	s.whoseSoon()
	return connect.NewResponse(&apiv1.MarkPolicyResponse{}), nil
}

// AnswerComputers implements the service.
func (s whoseService) AnswerComputers(ctx context.Context, req *connect.Request[apiv1.AnswerComputersRequest]) (*connect.Response[apiv1.AnswerComputersResponse], error) {
	who, only := caller(ctx), req.Msg.OnlyCompany
	words := func(b *bool) string {
		if b == nil {
			return ""
		}
		return yesOrNo(*b)
	}
	err := s.write(ctx, func(tx pgx.Tx) error {
		var was *bool
		if err := tx.QueryRow(ctx, `SELECT only_company_computers FROM whose_settings WHERE org_id = $1 FOR UPDATE`, who.orgID).Scan(&was); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("reading whose computers are: %w", err)
		}
		if words(was) == words(only) {
			leaveOut(ctx)
			return nil
		}
		var err error
		if only == nil {
			_, err = tx.Exec(ctx, `DELETE FROM whose_settings WHERE org_id = $1`, who.orgID)
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO whose_settings (org_id, only_company_computers, set_by, set_at) VALUES ($1, $2, $3, $4)
				ON CONFLICT (org_id) DO UPDATE SET only_company_computers = EXCLUDED.only_company_computers, set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at`, who.orgID, *only, who.id, s.now())
		}
		if err != nil {
			return fmt.Errorf("writing whose computers are: %w", err)
		}
		return s.record(ctx, tx, logged{"domain_computers.answered", who.orgID, "Computers of the domain", compare(facts{"only_company": words(was)}, facts{"only_company": words(only)})})
	})
	if err != nil {
		return nil, err
	}
	s.whoseSoon()
	return connect.NewResponse(&apiv1.AnswerComputersResponse{}), nil
}

// MarkAccount implements the service.
func (s whoseService) MarkAccount(ctx context.Context, req *connect.Request[apiv1.MarkAccountRequest]) (*connect.Response[apiv1.MarkAccountResponse], error) {
	who, id, person := caller(ctx), req.Msg.GetAccountId(), req.Msg.Person
	err := s.write(ctx, func(tx pgx.Tx) error {
		var account string
		var was *bool
		err := tx.QueryRow(ctx, `SELECT x.account, x.person FROM (
				SELECT account, person, 0 AS n, set_at AS at FROM signin_accounts WHERE org_id = $1 AND identity_key = $2
				UNION ALL SELECT account, NULL, 1, last_at FROM signin_seen WHERE org_id = $1 AND identity_key = $2 AND kind = 'person') x ORDER BY n, at DESC LIMIT 1`, who.orgID, id).Scan(&account, &was)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return refuse(connect.CodeNotFound, "nobody has signed in with that account")
		case err != nil:
			return fmt.Errorf("looking up an account: %w", err)
		case was == nil && person == nil || was != nil && person != nil && *was == *person:
			leaveOut(ctx)
			return nil
		}
		is := ""
		if person == nil {
			_, err = tx.Exec(ctx, `DELETE FROM signin_accounts WHERE org_id = $1 AND identity_key = $2`, who.orgID, id)
		} else {
			is = yesOrNo(*person)
			_, err = tx.Exec(ctx, `INSERT INTO signin_accounts (org_id, identity_key, account, person, set_by, set_at) VALUES ($1, $2, $3, $4, $5, $6)
				ON CONFLICT (org_id, identity_key) DO UPDATE SET account = EXCLUDED.account, person = EXCLUDED.person, set_by = EXCLUDED.set_by, set_at = EXCLUDED.set_at`, who.orgID, id, account, *person, who.id, s.now())
		}
		if err != nil {
			return fmt.Errorf("marking an account: %w", err)
		}
		before := ""
		if was != nil {
			before = yesOrNo(*was)
		}
		return s.record(ctx, tx, logged{"signin_account.marked", id, account, compare(facts{"person": before}, facts{"person": is})})
	})
	if err != nil {
		return nil, err
	}
	s.whoseSoon()
	return connect.NewResponse(&apiv1.MarkAccountResponse{}), nil
}

// whoseSoon has the answers worked out right away instead of within the hour.
func (s *Server) whoseSoon() {
	select {
	case s.whose <- struct{}{}:
	default: // it's about to happen already
	}
}

// workOutWhose works out whose devices are, once an hour and whenever an administrator has changed what that depends on.
func (s *Server) workOutWhose(ctx context.Context) {
	for {
		rows, _ := s.pool.Query(ctx, `SELECT org_id FROM organizations ORDER BY org_id`)
		orgs, err := pgx.CollectRows(rows, pgx.RowTo[identity.OrgID])
		for _, org := range orgs {
			start := time.Now()
			var c whose.Count
			if c, err = whose.Run(ctx, s.pool, org, s.now()); err != nil {
				break
			}
			if c.Changed > 0 {
				s.log.InfoContext(ctx, "worked out whose devices are", "org", org, "devices", c.Devices, "changed", c.Changed, "took", time.Since(start).Round(time.Millisecond))
			}
		}
		if err != nil && ctx.Err() == nil {
			s.log.WarnContext(ctx, "couldn't work out whose devices are", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-s.whose:
		case <-time.After(time.Hour):
		}
	}
}
