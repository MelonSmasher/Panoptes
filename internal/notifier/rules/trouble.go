package rules

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

const (
	// tellAfter is how long a rule has to fail before people are told. A search can take too long just once.
	tellAfter = time.Hour
	// together is how much later than the first one a rule may have begun to fail to be told of along with it.
	together = 10 * time.Minute
	// untried is how long nobody may have seen a rule fail before the hour starts again: the index was away, or this program.
	untried = 15 * time.Minute
)

// What can be wrong without it being the rule's fault: this, and ErrNoIndex. Nobody is told of a rule because of them. The doctor
// says if there's no index. Nothing else tells of that yet.
const waitsForReadings = "Waiting for readings to catch up"

const (
	// somethingWrong is what's said of a mistake that isn't in the search.
	somethingWrong = "something went wrong with this rule; the server's log says what"
	// noAnswer is for a search that the index fails on, while it answers others.
	noAnswer = "the search index can't answer this search"
	// unreadable is how the problem of a search starts that can't be read any more, and mixedReadings another one's.
	unreadable    = "the search doesn't work any more: "
	mixedReadings = "use one reading filter by itself for an alert"
)

// helpWith says what somebody can do about a problem. several says that other rules have trouble with the index as well.
func helpWith(problem string, several bool) string {
	switch {
	case several && slowIndex(problem):
		return "look at the search index first, because several rules have trouble with it: ask whoever runs Panoptes to run the doctor"
	case problem == somethingWrong:
		return "ask whoever runs Panoptes to look at the notifier's log"
	case problem == noAnswer:
		return "make the search simpler, or ask whoever runs Panoptes to look at the notifier's log"
	case strings.Contains(problem, "make it narrower"):
		return "narrow the search, such as to a site, a network or a kind of device"
	}
	return "open the rule and correct its search"
}

// slowIndex reports whether a problem can be the index's as well as the search's.
func slowIndex(problem string) bool { return problem == ErrLate.Error() || problem == noAnswer }

// trouble is a rule that doesn't work, or didn't.
type trouble struct {
	OrgID, ID, Name, Problem string
	Enabled                  bool
	// Checked is the last success, Tried the latest attempt and Changed the last edit of the rule or search.
	Checked, Tried *time.Time
	Changed        time.Time
	// Since is when it began to fail, and Seen when it was last seen to. Told says whether people know.
	Since, Seen *time.Time
	Told        bool
}

// itsOwn reports whether the problem is the rule's.
func (t *trouble) itsOwn() bool {
	return t.Problem != "" && t.Problem != ErrNoIndex.Error() && t.Problem != waitsForReadings
}

// judge brings the rules of one organization up to date, and returns those that people have to hear of now. began is when this
// pass did, and patience how long those that work again wait for the others, so that there's one message for all.
func judge(all []*trouble, began, now time.Time, patience time.Duration) (failing, working []*trouble) {
	due, others := false, false
	var fresh, back []*trouble
	for _, t := range all {
		works := t.Since != nil && t.Checked != nil && !t.Checked.Before(*t.Since) && !t.itsOwn() && t.Problem != ErrNoIndex.Error()
		switch {
		case !t.Enabled || works && !t.Told:
			t.Since, t.Seen, t.Told = nil, nil, false // whoever turned it off knows
		case works:
			back = append(back, t)
		case t.itsOwn():
			// One good look while waiting for the other rules is still part of the same failure.
			workedMeanwhile := t.Since != nil && t.Checked != nil && t.Checked.After(*t.Since) &&
				(t.Seen == nil || began.Sub(*t.Seen) > max(untried, patience)) // while an older version ran
			gap := !t.Told && (t.Seen == nil || began.Sub(*t.Seen) > untried)
			if t.Since == nil || t.Since.After(now) || workedMeanwhile || gap {
				t.Since, t.Told = &now, t.Told && !workedMeanwhile
			}
			t.Seen = &now
			if t.Told {
				others = true
			} else if t.Tried != nil && t.Tried.After(*t.Since) && !t.Tried.After(now) {
				// Seeing the same failure on every pass doesn't count as trying the rule again.
				fresh = append(fresh, t)
				due = due || now.Sub(*t.Since) >= tellAfter
			}
		case t.Told: // nobody could try it
			t.Seen, others = &now, true
		}
	}
	for _, t := range fresh {
		if due && now.Sub(*t.Since) >= tellAfter-together {
			t.Told = true
			failing = append(failing, t)
		}
	}
	if !others || slices.ContainsFunc(back, func(t *trouble) bool { return t.Seen == nil || now.Sub(*t.Seen).Abs() >= patience }) {
		working = back
	}
	return failing, working
}

// tellTrouble has people told once about rules that have failed for a while, and once when they work again. It comes after all
// rules that are due have had their turn, and tells of all of them in one event. One that somebody has just changed, or that can't
// be tried because there's no index, stays what it was until it has been tried.
func (r *Runner) tellTrouble(ctx context.Context, began time.Time) error {
	now := r.now().UTC().Truncate(time.Microsecond)
	err := pgx.BeginFunc(ctx, r.Pool, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `
			SELECT r.org_id, r.rule_id, r.name, r.problem, r.enabled, r.checked_at, r.tried_at, greatest(r.updated_at, s.updated_at), r.failing_since, r.failing_seen, r.failing_told
			FROM alert_rules r JOIN saved_searches s USING (org_id, search_id)
			WHERE r.failing_since IS NOT NULL OR r.enabled AND r.problem NOT IN ('', $1, $2) ORDER BY r.org_id, r.rule_id FOR UPDATE OF r`,
			ErrNoIndex.Error(), waitsForReadings)
		all, err := pgx.CollectRows(rows, pgx.RowToAddrOfStructByPos[trouble])
		if err != nil {
			return err
		}
		before := make([]trouble, len(all))
		for i, t := range all {
			before[i] = *t
		}
		var out outbox.Batch
		for rest := all; len(rest) > 0; {
			end := slices.IndexFunc(rest, func(t *trouble) bool { return t.OrgID != rest[0].OrgID })
			if end < 0 {
				end = len(rest)
			}
			if err := r.tellOrg(ctx, tx, &out, rest[:end], began, now); err != nil {
				return err
			}
			rest = rest[end:]
		}
		if err := store(ctx, tx, all, before); err != nil {
			return err
		}
		return out.Write(ctx, tx)
	})
	if err != nil {
		return fmt.Errorf("rules: telling of rules that don't work: %w", err)
	}
	return nil
}

// tellOrg does what tellTrouble does, for one organization.
func (r *Runner) tellOrg(ctx context.Context, tx pgx.Tx, out *outbox.Batch, all []*trouble, began, now time.Time) error {
	failing, working := judge(all, began, now, 2*r.every()+time.Minute)
	slow := 0
	for _, t := range all {
		if t.Since != nil && slowIndex(t.Problem) {
			slow++
		}
	}
	say := func(list []*trouble) (rules []*eventsv1.TroubledRule) {
		for _, t := range list {
			one := &eventsv1.TroubledRule{RuleId: t.ID, RuleName: t.Name, Since: timestamppb.New(*t.Since)}
			if t.Told && t.itsOwn() {
				one.Problem, one.Help = t.Problem, helpWith(t.Problem, slow > 1)
				if t.Checked != nil {
					one.LastWorked = timestamppb.New(*t.Checked)
				}
			}
			one.Changed = t.Changed.After(*t.Since)
			rules = append(rules, one)
		}
		return rules
	}
	if len(failing) > 0 {
		if err := r.log(ctx, tx, out, now, &eventsv1.Event{OrgId: all[0].OrgID, Detail: &eventsv1.Event_RuleFailing{RuleFailing: &eventsv1.RuleFailing{Rules: say(failing)}}}); err != nil {
			return err
		}
	}
	if len(working) > 0 {
		if err := r.log(ctx, tx, out, now, &eventsv1.Event{OrgId: all[0].OrgID, Detail: &eventsv1.Event_RuleWorksAgain{RuleWorksAgain: &eventsv1.RuleWorksAgain{Rules: say(working)}}}); err != nil {
			return err
		}
		for _, t := range working {
			t.Since, t.Seen, t.Told = nil, nil, false
		}
	}
	return nil
}

// store writes down what has changed of these rules, all at once.
func store(ctx context.Context, tx pgx.Tx, all []*trouble, before []trouble) error {
	var orgs, ids []string
	var since, seen []*time.Time
	var told []bool
	for i, t := range all {
		was := before[i]
		// The rules run every few seconds, and nobody needs to know to the second when one was last seen to fail.
		if same(t.Since, was.Since) && t.Told == was.Told && (same(t.Seen, was.Seen) || t.Seen != nil && was.Seen != nil && t.Seen.Sub(*was.Seen).Abs() < time.Minute) {
			continue
		}
		orgs, ids, since, seen, told = append(orgs, t.OrgID), append(ids, t.ID), append(since, t.Since), append(seen, t.Seen), append(told, t.Told)
	}
	if len(ids) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `
		UPDATE alert_rules r SET failing_since = n.since, failing_seen = n.seen, failing_told = n.told
		FROM unnest($1::text[], $2::text[], $3::timestamptz[], $4::timestamptz[], $5::boolean[]) n (org_id, rule_id, since, seen, told)
		WHERE r.org_id = n.org_id AND r.rule_id = n.rule_id`, orgs, ids, since, seen, told)
	return err
}

func same(a, b *time.Time) bool { return a == b || a != nil && b != nil && a.Equal(*b) }

// log writes an event that isn't about a device into the log, and publishes it.
func (r *Runner) log(ctx context.Context, tx pgx.Tx, out *outbox.Batch, now time.Time, ev *eventsv1.Event) error {
	ev.OccurredAt = timestamppb.New(now)
	out.Event(ev) // this gives it its ID
	raw, err := proto.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO events (org_id, event_id, occurred_at, type, event) VALUES ($1, $2, $3, $4, $5)`,
		ev.GetOrgId(), ev.GetEventId(), now, wire.EventType(ev), raw)
	return err
}
