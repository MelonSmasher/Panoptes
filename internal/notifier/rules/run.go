package rules

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/query"
)

const (
	// DefaultEvery is how often each rule's search runs.
	DefaultEvery = 2 * time.Minute
	// MinEvery is the least that's allowed.
	MinEvery = 10 * time.Second
	// tick is how often to look for rules that are due. A new one doesn't wait for longer.
	tick = 10 * time.Second
	// checkTime is how long one rule may take.
	checkTime = time.Minute
	// maxTold is how many matches one event lists. It counts the others.
	maxTold = 20

	// runLock is the advisory lock that lets one process at a time run the rules.
	runLock int64 = 0x70616e6f_00000501
)

// Runner runs the rules.
type Runner struct {
	started time.Time
	start   sync.Once
	Pool    *pgxpool.Pool
	Index   Index
	Log     *slog.Logger
	// Every is how often each rule's search runs. Default DefaultEvery.
	Every time.Duration
	// Now is the clock. Default time.Now.
	Now func() time.Time
}

func (r *Runner) every() time.Duration { return cmp.Or(r.Every, DefaultEvery) }

func (r *Runner) now() time.Time {
	if r.Now == nil {
		return time.Now()
	}
	return r.Now()
}

// Run runs the rules when they're due, until ctx is cancelled. It rides out failures of Postgres
// and of the index. Only one process at a time does anything.
func (r *Runner) Run(ctx context.Context) error {
	last := ""
	for {
		err := db.Alone(ctx, r.Pool, runLock, r.Check)
		switch {
		case ctx.Err() != nil:
			return nil //nolint:nilerr // told to stop
		case err == nil:
			last = ""
		case err.Error() != last:
			last = err.Error()
			r.Log.WarnContext(ctx, "couldn't check every alert rule; trying again", "error", err)
		}
		t := time.NewTimer(min(tick, r.every()))
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

// rule is one as it's stored.
type rule struct {
	OrgID, ID, Name string
	Mode            Mode
	Repeat          time.Duration
	// Query is what its search is now, and Checked what it was when it last ran, or nil.
	Query   string
	Checked *string
	At      *time.Time
	Updated time.Time
	Problem string
}

const selectRules = `
	SELECT r.org_id, r.rule_id, r.name, r.mode, r.repeat_every, s.normalized, r.checked_query, r.checked_at, r.updated_at, r.problem
	FROM alert_rules r JOIN saved_searches s USING (org_id, search_id) WHERE r.enabled `

// Check runs every rule that's due.
func (r *Runner) Check(ctx context.Context) error {
	r.start.Do(func() { r.started = r.now() })
	began := r.now()
	// If a rule ran while the clock was ahead, it's due as well.
	rows, err := r.Pool.Query(ctx, selectRules+`
		AND (r.tried_at IS NULL OR r.tried_at <= $1 OR r.tried_at > $2 OR r.problem = $3) ORDER BY r.tried_at NULLS FIRST, r.org_id, r.rule_id`,
		r.now().Add(-r.every()), r.now().Add(r.every()), somethingWrong)
	if err != nil {
		return fmt.Errorf("rules: looking for rules: %w", err)
	}
	due, err := pgx.CollectRows(rows, pgx.RowToStructByPos[rule])
	if err != nil {
		return fmt.Errorf("rules: looking for rules: %w", err)
	}
	var problems []error
	missingIndex := false
	for _, one := range due {
		if missingIndex {
			if term, _ := Parse(one.Query).ReadingRule(); term.Field == nil {
				continue
			}
		}
		err := r.check(ctx, one, checkTime)
		if err != nil {
			problems = append(problems, fmt.Errorf("rule %s: %w", one.ID, err))
		}
		if errors.Is(err, ErrNoIndex) {
			missingIndex = true
		}
		if ctx.Err() != nil {
			break
		}
	}
	err = errors.Join(problems...)
	if errors.Is(err, ErrNoIndex) && ctx.Err() == nil {
		// Per-row rules can deliver from Postgres while the index is unavailable.
		// What was wrong with the others before isn't known any more, unless it's the search's text.
		if _, e := r.Pool.Exec(ctx, `UPDATE alert_rules r SET problem = $1 FROM saved_searches s
 WHERE r.org_id=s.org_id AND r.search_id=s.search_id AND r.enabled AND r.problem <> $1 AND r.problem <> $2 AND NOT starts_with(r.problem, $3)
 AND s.normalized !~ '^(power|runtime|toner|ink|volume|snmp):'`, ErrNoIndex.Error(), mixedReadings, unreadable); e != nil {
			return errors.Join(err, fmt.Errorf("rules: noting a problem: %w", e))
		}
	}
	if ctx.Err() != nil {
		return err
	}
	return errors.Join(err, r.tellTrouble(ctx, began))
}

// check runs one rule. What's wrong with the rule itself is stored with it, and isn't an error.
func (r *Runner) check(ctx context.Context, one rule, limit time.Duration) error {
	all := ctx
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	now := r.now().UTC().Truncate(time.Microsecond) // which is as fine as it's stored
	q := Parse(one.Query)
	if len(q.Errors) > 0 {
		return r.broken(ctx, one, now, unreadable+q.Errors[0].Message)
	}
	var found []Match
	var err error
	if term, mixed := q.ReadingRule(); mixed {
		return r.broken(ctx, one, now, mixedReadings)
	} else if term.Field == nil {
		found, err = r.Index.Find(ctx, one.OrgID, q, now)
	}
	if errors.Is(err, ErrTooMany) || errors.Is(err, ErrLate) {
		// A later page may have used up the search deadline. The pass can still record the failure.
		return r.broken(all, one, now, err.Error())
	}
	if errors.Is(err, ErrNoIndex) {
		if !r.Index.answers(all) {
			return err
		}
		// It's only this search, and the other rules can go on.
		r.Log.WarnContext(all, "the search index can't answer the search of an alert rule", "rule", one.ID, "error", err)
		return r.broken(all, one, now, noAnswer)
	}
	if err == nil {
		if err = pgx.BeginFunc(ctx, r.Pool, func(tx pgx.Tx) error { return r.apply(ctx, tx, one, found, now) }); err != nil {
			err = fmt.Errorf("rules: storing what matched: %w", err)
		}
	}
	if err != nil && all.Err() == nil {
		// Whoever counts on the rule has to see that nothing comes of it. It's tried again right away.
		if e := r.broken(all, one, now, somethingWrong); e != nil {
			return errors.Join(err, e)
		}
	}
	return err
}

// asItWas is the condition that nobody has changed a rule or its search since it was read.
const asItWas = `r.org_id = $1 AND r.rule_id = $2 AND r.updated_at = $4
	AND EXISTS (SELECT 1 FROM saved_searches s WHERE s.org_id = r.org_id AND s.search_id = r.search_id AND s.normalized = $5)`

// broken notes why a rule doesn't work. It's tried again when it's due the next time. What it knows
// stays, and then it goes on from there.
func (r *Runner) broken(ctx context.Context, one rule, now time.Time, problem string) error {
	if _, err := r.Pool.Exec(ctx, `
		UPDATE alert_rules r SET problem = $3, tried_at = $6 WHERE `+asItWas, one.OrgID, one.ID, problem, one.Updated, one.Query, now); err != nil {
		return fmt.Errorf("rules: noting a problem: %w", err)
	}
	return nil
}

// apply compares what a rule's search found with what it had found before, and tells about the
// difference.
func (r *Runner) apply(ctx context.Context, tx pgx.Tx, one rule, found []Match, now time.Time) error {
	// It may have been changed or deleted while the search ran. Then this is about another rule.
	rows, err := tx.Query(ctx, selectRules+`AND r.org_id = $1 AND r.rule_id = $2 FOR UPDATE OF r FOR SHARE OF s`, one.OrgID, one.ID)
	if err != nil {
		return err
	}
	current, err := pgx.CollectRows(rows, pgx.RowToStructByPos[rule])
	if err != nil {
		return err
	}
	if len(current) != 1 || current[0].Query != one.Query || !current[0].Updated.Equal(one.Updated) {
		return nil // the next look is about what it is now
	}
	l := look{mode: one.Mode, repeat: one.Repeat, now: now}
	if one.Checked != nil && *one.Checked == one.Query && one.At != nil {
		l.before = *one.At
	}
	if l.ignored, err = LoadIgnored(ctx, tx, one.OrgID, one.ID); err != nil {
		return err
	}
	if term, _ := Parse(one.Query).ReadingRule(); term.Field != nil {
		if term.Field.Name == "snmp" {
			return r.silence(ctx, tx, one, now, l.ignored)
		}
		return r.deliver(ctx, tx, one, now, l.ignored, term.Field.Name)
	}
	// The search index can be behind, and still have a device that somebody has just deleted.
	ids := make([]string, len(found))
	for i, m := range found {
		ids[i] = m.DeviceID
	}
	gone, err := deletion.Held(ctx, tx, one.OrgID, ids)
	if err != nil {
		return err
	}
	found = slices.DeleteFunc(slices.Clone(found), func(m Match) bool { return gone[m.DeviceID] })
	if found, err = followMerges(ctx, tx, one.OrgID, found); err != nil {
		return err
	}
	have, err := loadKnown(ctx, tx, one)
	if err != nil {
		return err
	}
	if found, err = seen(ctx, tx, one.OrgID, found, have, l.before); err != nil {
		return err
	}
	tell, next := l.decide(have, found)
	if err := storeKnown(ctx, tx, one, have, next); err != nil {
		return err
	}
	if err := r.tell(ctx, tx, one, tell, now); err != nil {
		return err
	}
	counted, _ := Split(found, l.ignored)
	var matched *time.Time
	if len(tell) > 0 {
		matched = &now
	}
	_, err = tx.Exec(ctx, `
		UPDATE alert_rules SET checked_query = $3, checked_at = $4, tried_at = $4, matches = $5, last_matched_at = coalesce($6, last_matched_at), problem = '', incomplete = $7, checked_meaning = $8
		WHERE org_id = $1 AND rule_id = $2`, one.OrgID, one.ID, one.Query, now, len(counted), matched, Incomplete(found), query.Meaning)
	return err
}

// Incomplete counts the devices that a search may not have found every service of.
func Incomplete(found []Match) int {
	devices := map[string]bool{}
	for _, m := range found {
		if m.Incomplete {
			devices[m.DeviceID] = true
		}
	}
	return len(devices)
}

// LoadIgnored returns what a rule leaves alone.
func LoadIgnored(ctx context.Context, tx pgx.Tx, orgID, ruleID string) ([]Ignored, error) {
	rows, err := tx.Query(ctx, `SELECT ip, port, address_space_id FROM alert_rule_ignored WHERE org_id = $1 AND rule_id = $2 ORDER BY ip, port, address_space_id`, orgID, ruleID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (i Ignored, err error) {
		return i, row.Scan(&i.IP, &i.Port, &i.SpaceID)
	})
}

// followMerges says what was found on a device of the one that it's a part of now. The index hears of a merge later than
// loadKnown does, and until then, what was known would be news. What both have is only there once.
func followMerges(ctx context.Context, tx pgx.Tx, orgID string, found []Match) ([]Match, error) {
	ids := make([]string, len(found))
	for i, m := range found {
		ids[i] = m.DeviceID
	}
	into := map[string]string{}
	rows, _ := tx.Query(ctx, `SELECT old_device_id, new_device_id FROM device_aliases WHERE org_id = $1 AND old_device_id = ANY ($2)`, orgID, ids)
	var from, to string
	if _, err := pgx.ForEachRow(rows, []any{&from, &to}, func() error { into[from] = to; return nil }); err != nil {
		return nil, fmt.Errorf("following merges: %w", err)
	}
	if len(into) == 0 {
		return found, nil
	}
	there := map[key]bool{}
	for _, m := range found {
		there[m.key()] = true
	}
	var out []Match
	for _, m := range found {
		if to, ok := into[m.DeviceID]; ok {
			m.DeviceID = to
			if there[m.key()] {
				continue
			}
			there[m.key()] = true
		}
		out = append(out, m)
	}
	return out, nil
}

func loadKnown(ctx context.Context, tx pgx.Tx, one rule) (map[key]known, error) {
	// What a device had is the other one's, once they turned out to be the same.
	if _, err := tx.Exec(ctx, `
		WITH moved AS (
			DELETE FROM alert_rule_matches m USING device_aliases a
			WHERE m.org_id = $1 AND m.rule_id = $2 AND a.org_id = m.org_id AND a.old_device_id = m.device_id
			RETURNING a.new_device_id, m.place, m.told_at, m.gone_at)
		INSERT INTO alert_rule_matches (org_id, rule_id, device_id, place, told_at, gone_at)
		SELECT $1, $2, new_device_id, place, max(told_at), CASE WHEN bool_and(gone_at IS NOT NULL) THEN max(gone_at) END
		FROM moved GROUP BY new_device_id, place ON CONFLICT DO NOTHING`, one.OrgID, one.ID); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT device_id, place, told_at, gone_at FROM alert_rule_matches WHERE org_id = $1 AND rule_id = $2`, one.OrgID, one.ID)
	if err != nil {
		return nil, err
	}
	have := map[key]known{}
	var k key
	var told time.Time
	var gone *time.Time
	_, err = pgx.ForEachRow(rows, []any{&k.device, &k.place, &told, &gone}, func() error {
		m := known{Told: told}
		if gone != nil {
			m.Gone = *gone
		}
		have[k] = m
		return nil
	})
	return have, err
}

// storeKnown writes down what has changed.
func storeKnown(ctx context.Context, tx pgx.Tx, one rule, have, next map[key]known) error {
	var devices, places, goneDevices, gonePlaces []string
	var told []time.Time
	var gone []*time.Time
	for k, m := range next {
		if was, ok := have[k]; ok && was.Told.Equal(m.Told) && was.Gone.Equal(m.Gone) {
			continue
		}
		devices, places, told = append(devices, k.device), append(places, k.place), append(told, m.Told)
		if m.Gone.IsZero() {
			gone = append(gone, nil)
		} else {
			gone = append(gone, &m.Gone)
		}
	}
	for k := range have {
		if _, ok := next[k]; !ok {
			goneDevices, gonePlaces = append(goneDevices, k.device), append(gonePlaces, k.place)
		}
	}
	if len(goneDevices) > 0 {
		if _, err := tx.Exec(ctx, `
			DELETE FROM alert_rule_matches m USING unnest($3::text[], $4::text[]) AS g (device_id, place)
			WHERE m.org_id = $1 AND m.rule_id = $2 AND m.device_id = g.device_id AND m.place = g.place`, one.OrgID, one.ID, goneDevices, gonePlaces); err != nil {
			return err
		}
	}
	if len(devices) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO alert_rule_matches (org_id, rule_id, device_id, place, told_at, gone_at)
		SELECT $1, $2, m.* FROM unnest($3::text[], $4::text[], $5::timestamptz[], $6::timestamptz[]) m
		ON CONFLICT (org_id, rule_id, device_id, place) DO UPDATE SET told_at = EXCLUDED.told_at, gone_at = EXCLUDED.gone_at`,
		one.OrgID, one.ID, devices, places, told, gone)
	return err
}

// tell sends an event for each site that has something to tell about.
func (r *Runner) tell(ctx context.Context, tx pgx.Tx, one rule, matches []Match, now time.Time) error {
	bySite := map[string][]Match{}
	for _, m := range matches {
		site := ""
		if m.Site != nil {
			site = m.Site.ID
		}
		bySite[site] = append(bySite[site], m)
	}
	var out outbox.Batch
	for _, site := range slices.Sorted(maps.Keys(bySite)) {
		list := bySite[site]
		slices.SortFunc(list, func(a, b Match) int {
			return cmp.Or(a.IP.Compare(b.IP), cmp.Compare(a.Port, b.Port), strings.Compare(a.DeviceID, b.DeviceID), strings.Compare(a.Place, b.Place))
		})
		d := &eventsv1.RuleMatched{RuleId: one.ID, RuleName: one.Name, Total: uint32(len(list))} //nolint:gosec // at most maxMatches
		if site != "" {
			d.SiteId = &site
		}
		for _, m := range list[:min(len(list), maxTold)] {
			detail := &eventsv1.RuleMatched_Match{
				DeviceId: m.DeviceID, Ip: m.place(), Transport: transports[m.Transport], Port: uint32(m.Port), Protocol: m.Protocol, //nolint:gosec // a port
			}
			if !m.readAt.IsZero() {
				detail.ReadingLabel = m.label
				detail.ReadingValue = m.value
				detail.ObservedAt = timestamppb.New(m.readAt)
				if !m.restored.IsZero() {
					detail.RestoredAt = timestamppb.New(m.restored)
				}
			}
			d.Matches = append(d.Matches, detail)
		}
		ev := &eventsv1.Event{OrgId: one.OrgID, OccurredAt: timestamppb.New(now), Detail: &eventsv1.Event_RuleMatched{RuleMatched: d}}
		if id := list[0].DeviceID; !slices.ContainsFunc(list, func(m Match) bool { return m.DeviceID != id }) {
			ev.DeviceId = &id
		}
		out.Event(ev) // this gives it its ID
		raw, err := proto.Marshal(ev)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO events (org_id, event_id, occurred_at, type, device_id, event) VALUES ($1, $2, $3, $4, $5, $6)`,
			one.OrgID, ev.GetEventId(), now, wire.EventType(ev), ev.DeviceId, raw); err != nil {
			return err
		}
	}
	return out.Write(ctx, tx)
}

var transports = map[string]eventsv1.Transport{"tcp": eventsv1.Transport_TRANSPORT_TCP, "udp": eventsv1.Transport_TRANSPORT_UDP}

// place returns the address of a service, or nil if it's only one of the device's.
func (m Match) place() []byte {
	if !m.IP.IsValid() || len(m.anywhere) > 0 {
		return nil
	}
	return m.IP.Unmap().AsSlice()
}
