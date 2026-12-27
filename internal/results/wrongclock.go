package results

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// If the clock is ahead for some days, such as after a start without a battery, whatever is written then has a time that's still to
// come once it's right again. New results would count as older than that, and nobody would be due until the date comes. The database
// counts how often its clock has gone back: see clock_state. Each time, such times are put right here, once.
//
// Nobody knows when it really was. But it was before the clock was right again, so that's what they become, in the same order. Events
// stay as they are, and so does whatever people have been told.

const (
	// steadyFor is how long the clock has to be right before that: a host that has just started may still get its time.
	steadyFor = time.Hour
	// steadyWithin is how far the clocks of the database and of this host may be apart then, and may go wrong in that time.
	steadyWithin = time.Minute
	// steadySeen is how often somebody has to look at them in that time.
	steadySeen = 5 * time.Minute
	// wrongBatch is how many rows one statement puts right.
	wrongBatch = 500
)

// steady watches the clocks. Its zero value has seen nothing yet.
type steady struct {
	back        int           // how often the database's clock had gone back
	first, last time.Duration // when it began to watch and looked last, by a clock that nobody sets
	since       time.Time     // when it began, by this host's
}

// look notes what the clocks say, and reports whether they've been right for long enough. elapsed is from a clock that nobody sets.
func (s *steady) look(back int, elapsed time.Duration, here, database time.Time) bool {
	here = here.Round(0) // or else Go compares it by a clock of its own, which nobody sets, and never notices anything
	if here.Sub(database).Abs() > steadyWithin {
		*s = steady{}
		return false
	}
	if s.since.IsZero() || s.back != back || elapsed-s.last > steadySeen || (here.Sub(s.since)-(elapsed-s.first)).Abs() > steadyWithin {
		*s = steady{back: back, first: elapsed, since: here}
	}
	s.last = elapsed
	return elapsed-s.first >= steadyFor
}

// begins reports whether it has only looked once.
func (s *steady) begins() bool { return !s.since.IsZero() && s.first == s.last }

// In the statements below, $1 is the last time that can be right, $2 when the clock was right again, and $3 now.

// was is what a time becomes when something was seen or done. What was later still is, also among several tables, as long as ten
// seconds are between the two. It takes a minute at most, for 19 years.
func was(column string) string {
	return `CASE WHEN ` + column + ` > $1 THEN $2::timestamptz + least((` + column + ` - $1::timestamptz) / 10000000, interval '1 minute') ELSE ` + column + ` END`
}

// timed is a column with a time. wrong is an SQL condition that it's from a wrong clock, and right what it becomes.
type timed struct{ wrong, right string }

// done are columns that say when something was seen or done. "last_seen>first_seen" is one that's never before another.
func done(names string) map[string]timed {
	out := map[string]timed{}
	for _, n := range strings.Fields(names) {
		n, after, _ := strings.Cut(n, ">")
		t := timed{n + ` > $1`, was(n)}
		if after != "" {
			t.right = `greatest(` + t.right + `, ` + was(after) + `)`
		}
		out[n] = t
	}
	return out
}

// with adds one column.
func with(columns map[string]timed, name, wrong, right string) map[string]timed {
	columns[name] = timed{wrong, right}
	return columns
}

// wrongTimes are the tables with times that a wrong clock can have written, in the order in which they're put right. The jobs from then
// are gone before that, and the schedule comes last: see putRight. A test makes sure that no column is forgotten.
var wrongTimes = []struct {
	table   string
	columns map[string]timed
}{
	{"enrichment_jobs", done("finished_at cancelled_at")},
	{"enrichment_runs", done("ended_at")},
	{"enrichment_uploads", with(done("uploaded_at taken_at"), "expires_at", `expires_at > $1::timestamptz + interval '1 day'`, `CASE WHEN expires_at > $1::timestamptz + interval '1 day' THEN $2::timestamptz ELSE expires_at END`)},
	{"enriched_addresses", done("job_issued_at first_looked_at looked_at responded_at silent_since")},
	{"active_services", done("first_seen since>first_seen last_seen>first_seen own_at picture_issued_at")},
	{"active_service_history", map[string]timed{
		"since": {endedThen, was("since")}, "last_seen": {endedThen, was("last_seen")},
		// Two of one port can't have ended at the same moment.
		"ended_at": {endedThen, `greatest(` + was("ended_at") + `, (SELECT max(o.ended_at) FROM active_service_history o WHERE ` + samePort + ` AND o.ended_at <= $1) + interval '1 microsecond')`},
	}},
	{"device_last_scans", done("scanned_at")},
	{"device_last_services", done("first_seen since>first_seen last_seen>first_seen")},
	{"doubted_closings", done("first_at at refused_since")},
	{"web_pages", done("since last_seen other_at before_until changed_at")},
	{"web_sites", done("first_seen last_seen>first_seen asked_at other_at gone_at")},
	{"tried_ports", done("tried_at")},
	{"stand_ins", done("first_at last_at>first_at")},
	{"questions_asked", done("asked_at login_at")},
	{"port_questions", done("asked_at")},
	{"screen_looks", done("looked_at")},
	{"camera_looks", done("looked_at")},
	{"own_ports", done("said_at")},
	{"picture_choices", done("said_at waiting_prior_at")},
	{"picture_settings", done("said_at")},
	{"first_scan_allowances", done("at told_at")},
	{"round_finds", done("found_at ended_at")},
	{"block_coverage", done("covered_at began_at full_at waiting_at full_began_at fruitless_at")},
	{"block_harm_events", done("occurred_at")},
	// Whatever is left alone for a while still is, for as long as it was meant, from now.
	{"block_stops", with(done("created_at"), "until_at", `created_at > $1`, `CASE WHEN created_at > $1 THEN $3::timestamptz + (until_at - created_at) ELSE until_at END`)},
	{"device_block_state", with(with(done("last_stopped_at last_block_at round_ended_at manual_started_at takes_everything_at scanned_at last_harm_at round_since round_at off_seen_at told_harm_at first_scan_at off_at looked_at forgiven_until"),
		"paused_until", `paused_until > `+longestPause, `CASE WHEN last_stopped_at > $1 AND paused_until > last_stopped_at THEN $3::timestamptz + least(paused_until - last_stopped_at, `+blockPause+`)
			WHEN paused_until > `+longestPause+` THEN $3::timestamptz + `+blockPause+` ELSE paused_until END`),
		"ordinary_due_at", `ordinary_due_at > $1::timestamptz + interval '27 hours'`, `CASE WHEN ordinary_due_at > $1::timestamptz + interval '27 hours' THEN $3::timestamptz + random() * interval '24 hours' ELSE ordinary_due_at END`)},
	// It's classify's, which this role runs too. A noisy device may be classified again now, and whoever has just heard of a type hears of
	// another one a day later at most. What may be too old to count is looked at within a day: that's never more than a week ahead.
	{"device_types", map[string]timed{
		"decided_at": {`decided_at > $1`, was("decided_at")},
		"told_at":    {`told_at > $1`, was("told_at")},
		"tell_at": {`tell_at > ` + inADay, `CASE WHEN told_at > $1 AND tell_at > told_at THEN $3::timestamptz + least(tell_at - told_at, interval '1 day')
			WHEN tell_at > ` + inADay + ` THEN $3::timestamptz ELSE tell_at END`},
		"pace_until": {`pace_until > $1`, `CASE WHEN pace_until > $1 THEN $3::timestamptz ELSE pace_until END`},
		"wait_at":    {`wait_at > $1`, `CASE WHEN wait_at > $1 THEN $3::timestamptz ELSE wait_at END`},
		"recheck_at": {`recheck_at > $1::timestamptz + interval '8 days'`, `CASE WHEN recheck_at > $1::timestamptz + interval '8 days' THEN $3::timestamptz + random() * interval '1 day' ELSE recheck_at END`},
	}},
}

const (
	// samePort is whether two rows of the history are about one port, and endedThen whether t is the first of a port that ended by a wrong
	// clock. The others of that port come after it, one by one.
	samePort  = `(o.org_id, o.address_space_id, o.ip, o.transport, o.port) = (t.org_id, t.address_space_id, t.ip, t.transport, t.port)`
	endedThen = `t.ended_at > $1 AND NOT EXISTS (SELECT 1 FROM active_service_history o WHERE ` + samePort + ` AND o.ended_at > $1 AND o.ended_at < t.ended_at)`

	// blockPause is blockHarmSecond, the longest pause that there is.
	blockPause   = `interval '7 days'`
	longestPause = `($1::timestamptz + ` + blockPause + `)`
	inADay       = `($1::timestamptz + interval '1 day')`
)

// notWrong are the other columns with a time in those tables, and why they stay.
var notWrong = map[string]string{
	"active_services.cert_not_after":  "the certificate says so",
	"web_sites.cert_not_after":        "the certificate says so",
	"active_services.cert_warned_for": "it's what the certificate said",
	"enrichment_jobs.issued_at":       "jobs from then are gone",
	"enrichment_jobs.start_before":    "it goes by issued_at",
	"enrichment_jobs.lost_at":         "it goes by issued_at",
	"enrichment_jobs.waited_since":    "it goes by issued_at",
}

// notOurs are the other tables that this package writes, and why their times aren't put right here.
var notOurs = map[string]string{
	"events":              "people have been told",
	"organizations":       "it's from the api and from ingest",
	"ranges":              "it's from the api",
	"workers":             "a worker is heard of every few seconds",
	"vuln_news":           "it's from vulns",
	"vuln_queue":          "it's from vulns",
	"enrichment_settings": "it has no times",
	"shared_host_keys":    "it has no times",
	"results_clock":       "it has no times",
}

// inVain is whether a device has been scanned since the clock is right, but what that found was dropped, because its address had been
// looked at by the wrong clock. It's due again.
const inVain = `(t.due_at > $3 AND t.due_at <> 'infinity' AND EXISTS (SELECT 1 FROM enrichment_jobs j WHERE j.org_id = t.org_id AND j.job_id = t.job_id AND j.finished_at IS NOT NULL)
	AND EXISTS (SELECT 1 FROM bindings b JOIN enriched_addresses e USING (org_id, address_space_id, ip)
		WHERE b.org_id = t.org_id AND b.device_id = t.device_id AND b.address_space_id = t.address_space_id AND b.closed_at IS NULL AND e.job_issued_at > $1))`

// newSchedule puts the schedule right. Whoever has a job from then gets another one now, and so does whoever is new, or was asked for.
// A line can also have a wrong time with a job that's right: after a finished_at that's ahead, issued_at is set to be even later.
// Everybody else is due at some time within the usual interval, so that they don't all come at once. What's never due stays that.
// $4 is how often devices are looked at if nobody has chosen anything else.
var newSchedule = struct{ wrong, set string }{
	wrong: `(greatest(t.issued_at, t.finished_at, t.asked_at, t.stopped_at, t.first_complete_at, t.too_far_at) > $1 OR t.due_at <> 'infinity' AND t.due_at > $1
		AND (t.issued_at IS NULL AND t.finished_at IS NULL OR t.due_at > $1::timestamptz + 1.1 * ` + everyOf + `))`,
	set: `due_at = CASE WHEN t.due_at = 'infinity' OR t.due_at <= $3 THEN t.due_at
			WHEN t.asked_at > coalesce(t.issued_at, '-infinity') OR t.finished_at > $1 AND t.outcome = 'cut_short'
				OR t.issued_at > $1 AND (t.finished_at >= t.issued_at) IS NOT TRUE AND NOT ` + hasJob + ` OR t.issued_at IS NULL AND t.finished_at IS NULL THEN $3::timestamptz
			WHEN t.due_at <= $1 THEN t.due_at
			WHEN t.issued_at > $1 AND (t.finished_at >= t.issued_at) IS NOT TRUE THEN (SELECT coalesce(j.lost_at, j.start_before) FROM enrichment_jobs j WHERE j.org_id = t.org_id AND j.job_id = t.job_id)
			ELSE $3::timestamptz + random() * least(` + everyOf + `, $4::interval) END,
		issued_at = CASE WHEN t.issued_at > $1 THEN (SELECT j.issued_at FROM enrichment_jobs j WHERE j.org_id = t.org_id AND j.job_id = t.job_id) ELSE t.issued_at END,
		job_id = CASE WHEN t.issued_at > $1 AND NOT ` + hasJob + ` THEN NULL ELSE t.job_id END,
		finished_at = ` + was("t.finished_at") + `, asked_at = ` + was("t.asked_at") + `, stopped_at = ` + was("t.stopped_at") + `,
		first_complete_at = ` + was("t.first_complete_at") + `, too_far_at = ` + was("t.too_far_at"),
}

// hasJob is whether the last job is one that the right clock issued. The others are gone by then.
const hasJob = `EXISTS (SELECT 1 FROM enrichment_jobs j WHERE j.org_id = t.org_id AND j.job_id = t.job_id)`

const everyOf = `coalesce((SELECT e.every FROM enrichment_choices e WHERE e.org_id = t.org_id AND e.device_id = t.device_id), $4::interval)`

// afterAWrongClock puts times right if the clock was ahead and has been right again for an hour. If it never was, it reads two rows.
func (r *Results) afterAWrongClock(ctx context.Context) error {
	fail := func(err error) error { return fmt.Errorf("results: looking whether the clock was ahead: %w", err) }
	var back, corrected int
	var person bool
	var trusted *time.Time
	var database time.Time
	if err := r.pool.QueryRow(ctx, `SELECT c.went_back, r.corrected, c.person, c.trusted::timestamp AT TIME ZONE 'UTC', clock_timestamp() FROM clock_state c, results_clock r`).
		Scan(&back, &corrected, &person, &trusted, &database); err != nil {
		return fail(err)
	}
	now := r.cfg.Now().Round(0)
	if r.cfg.database != nil {
		database = r.cfg.database()
	}
	// While nobody knows whether the date is right, a time that seems too late may be the right one.
	if back == corrected || person || trusted == nil {
		r.steady = steady{}
		return nil
	}
	// If the clock is a day behind, nobody has a doubt, and what's from the last trusted day is still right.
	last := now
	if end := trusted.Add(24 * time.Hour); end.After(last) {
		last = end
	}
	last = last.Add(time.Hour)
	if !r.steady.look(back, r.cfg.elapsed(), now, database) {
		if !r.steady.begins() {
			return nil
		}
		err := r.recallAhead(ctx, last, now)
		if err != nil {
			r.steady = steady{} // the hour begins once they're taken back
		}
		return err
	}
	rows, err := r.putRight(ctx, last, r.steady.since, now)
	if err != nil {
		return err
	}
	if _, err := r.pool.Exec(ctx, `UPDATE results_clock SET corrected = $1 WHERE corrected < $1`, back); err != nil {
		return fail(err)
	}
	r.log.WarnContext(ctx, "the clock was ahead; the times of the scans from then have been put right, and those devices are scanned again", "rows", rows)
	r.steady = steady{}
	return nil
}

// recallAhead takes back the jobs that a wrong clock issued and that haven't ended. Their workers hear of it within about a minute, and what
// they have found by then still counts. In an hour the jobs are gone, and their devices get new ones: nobody is at them any more by then.
func (r *Results) recallAhead(ctx context.Context, last, now time.Time) error {
	_, err := r.inBatches(ctx, "enrichment_jobs", `(t.issued_at > $1 AND t.cancelled_at IS NULL AND (t.finished_at IS NULL OR t.has_block AND NOT t.block_done))`,
		`cancelled_at = $3, recalled = true, lost_at = $3::timestamptz + $4::interval`, []any{last, now, now, live})
	return err
}

// putRight puts right every time that's after last. If it's interrupted, it can begin anew: what's right already stays as it is.
func (r *Results) putRight(ctx context.Context, last, since, now time.Time) (rows int64, err error) {
	do := func(table, wrong, change string, args ...any) error {
		n, err := r.inBatches(ctx, table, wrong, change, append([]any{last, since, now}, args...))
		rows += n
		return err
	}
	if since.After(now) {
		since = now
	}
	// Without its job, a result is refused, however late it comes. So nothing writes such times any more.
	if err := do("enrichment_jobs", `t.issued_at > $1`, ""); err != nil {
		return rows, err
	}
	if err := do("enrichment_schedule", inVain, `due_at = $3`); err != nil {
		return rows, err
	}
	for _, t := range wrongTimes {
		var set, wrong []string
		for _, c := range slices.Sorted(maps.Keys(t.columns)) {
			set, wrong = append(set, c+` = `+t.columns[c].right), append(wrong, t.columns[c].wrong)
		}
		if err := do(t.table, `(`+strings.Join(slices.Compact(wrong), " OR ")+`)`, strings.Join(set, ", ")); err != nil {
			return rows, err
		}
	}
	return rows, do("enrichment_schedule", newSchedule.wrong, newSchedule.set, r.cfg.Every)
}

// inBatches changes the rows of a table t for which wrong holds, or deletes them if there's no change. It takes a few at a time, in the
// order of their key, so that nobody waits for long. Whoever takes them in another order can still be in its way: then it tries again.
func (r *Results) inBatches(ctx context.Context, table, wrong, change string, args []any) (rows int64, err error) {
	fail := func(err error) (int64, error) {
		return rows, fmt.Errorf("results: putting the times in %s right: %w", table, err)
	}
	var key string
	if err := r.pool.QueryRow(ctx, `SELECT string_agg('t.' || quote_ident(a.attname) || CASE WHEN a.attcollation <> 0 THEN ' COLLATE "C"' ELSE '' END, ', ' ORDER BY k.n)
		FROM pg_index i CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k (attnum, n) JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
		WHERE i.indrelid = $1::regclass AND i.indisprimary`, table).Scan(&key); err != nil {
		return fail(err)
	}
	do, still := `UPDATE `+table+` t SET `+change, wrong // of a row as it is afterwards
	if change == "" {
		do, still = `DELETE FROM `+table+` t`, `false`
	}
	// Every statement has all of the parameters, and Postgres wants to know their types.
	types := []string{"timestamptz", "timestamptz", "timestamptz", "interval"}
	var used []string
	for i := range args {
		used = append(used, fmt.Sprintf("$%d::%s IS NOT NULL", i+1, types[i]))
	}
	sql := fmt.Sprintf(`WITH picked AS MATERIALIZED (SELECT t.ctid AS at FROM %[1]s t WHERE %[2]s AND %[5]s LIMIT %[4]d),
		held AS MATERIALIZED (SELECT t.ctid AS at FROM %[1]s t WHERE t.ctid = ANY (ARRAY(SELECT at FROM picked)) AND %[2]s ORDER BY %[3]s FOR UPDATE),
		changed AS (%[6]s WHERE t.ctid = ANY (ARRAY(SELECT at FROM held)) AND %[2]s RETURNING %[7]s AS still)
		SELECT (SELECT count(*) FROM picked), count(*), count(*) FILTER (WHERE still) FROM changed`, table, wrong, key, wrongBatch, strings.Join(used, " AND "), do, still)
	for vain := 0; ; {
		var found, changed, same int64
		err := r.pool.QueryRow(ctx, sql, args...).Scan(&found, &changed, &same)
		var pe *pgconn.PgError
		switch {
		case errors.As(err, &pe) && pe.Code == "40P01" && vain < 5:
			vain++
			continue
		case err != nil:
			return fail(err)
		case found == 0:
			return rows, nil
		case same > 0: // it would go on for ever
			return fail(fmt.Errorf("%d rows are still wrong after that", same))
		case changed == 0: // somebody else has changed all of them meanwhile
			if vain++; vain > 5 {
				return fail(errors.New("the rows keep changing"))
			}
		default:
			vain = 0
		}
		rows += changed
	}
}
