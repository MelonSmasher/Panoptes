//go:build integration

package results

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// clocked is a world whose clock can be wrong. It begins with the right time, on the day that's trusted.
type clocked struct {
	*world
	elapsed time.Duration
}

func newClocked(t *testing.T) *clocked {
	t.Helper()
	c := &clocked{}
	// The times are put right for all organizations at once, and so is what clean does. Whoever was scanned is matched anew.
	common := []string{"enrichment_schedule", "-classify_queue", "outbox", "vuln_queue"}
	for _, table := range wrongTimes {
		common = append(common, table.table)
	}
	c.world = newWorldOn(t, dbtest.NewBeside(t, dbtest.Usual, common...), Config{elapsed: func() time.Duration { return c.elapsed }, database: func() time.Time { return c.now }})
	c.state(`trusted = $1::date, last = $1::date, watched = NULL, person = false`, c.now)
	return c
}

// state is what the database knows of its clock.
func (c *clocked) state(set string, args ...any) {
	c.t.Helper()
	c.as(`UPDATE clock_state SET `+set, args...)
}

// as does something that only the owner of the tables may.
func (c *clocked) as(sql string, args ...any) {
	c.t.Helper()
	conn, err := pgx.Connect(c.t.Context(), c.ownerURL)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = conn.Close(c.t.Context()) }()
	if _, err := conn.Exec(c.t.Context(), sql, args...); err != nil {
		c.t.Fatalf("%s: %v", sql, err)
	}
}

// rightAgain sets the clock to the right time, and the database notices that it went back.
func (c *clocked) rightAgain(now time.Time) {
	c.t.Helper()
	c.now = now
	c.state(`went_back = went_back + 1`)
}

// passes lets some time go by. The role looks at the clock all the while.
func (c *clocked) passes(d time.Duration) {
	c.t.Helper()
	const every = 4 * time.Minute
	for ; d > 0; d -= every {
		c.step(min(d, every))
		c.elapsed += min(d, every)
		c.clean()
	}
}

// ahead returns the columns with a time that's still to come at this moment, and shouldn't be.
func (c *clocked) ahead(now time.Time) (list []string) {
	c.t.Helper()
	list = []string{}
	look := func(table, column, wrong string) {
		var n int
		sql := `SELECT count(*) FROM ` + table + ` t WHERE ` + strings.ReplaceAll(wrong, "$1", "$1::timestamptz")
		if err := c.pool.QueryRow(c.t.Context(), sql, now.Add(time.Hour)).Scan(&n); err != nil {
			c.t.Fatalf("%s: %v", sql, err)
		}
		if n > 0 {
			list = append(list, table+"."+column)
		}
	}
	for _, t := range wrongTimes {
		for _, name := range slices.Sorted(maps.Keys(t.columns)) {
			look(t.table, name, t.columns[name].wrong)
		}
	}
	look("enrichment_jobs", "issued_at", `issued_at > $1`)
	look("enrichment_schedule", "any", `greatest(issued_at, finished_at, asked_at, stopped_at, first_complete_at, too_far_at) > $1 OR due_at <> 'infinity' AND due_at > $1::timestamptz + interval '27 hours'`)
	return list
}

func (c *clocked) corrected() (n int) {
	c.t.Helper()
	if err := c.pool.QueryRow(c.t.Context(), `SELECT corrected FROM results_clock`).Scan(&n); err != nil {
		c.t.Fatal(err)
	}
	return n
}

// Whoever adds a column with a time, or a table that has some, has to say what becomes of it after a wrong clock.
func TestIntegrationEveryTimeHasAnAnswer(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	comment, writes := regexp.MustCompile(`(?m)//.*$`), regexp.MustCompile(`\b(?:INSERT INTO|UPDATE|DELETE FROM)\s+([a-z_]{4,})\b`)
	tables := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		source, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range writes.FindAllStringSubmatch(comment.ReplaceAllString(string(source), ""), -1) {
			tables[m[1]] = true
		}
	}
	answered := map[string]bool{}
	for name := range notWrong {
		answered[name] = true
	}
	ours := map[string]bool{"enrichment_schedule": true}
	for _, column := range []string{"due_at", "asked_at", "issued_at", "finished_at", "stopped_at", "first_complete_at", "too_far_at"} {
		answered["enrichment_schedule."+column] = true
	}
	for _, table := range wrongTimes {
		ours[table.table] = true
		for column := range table.columns {
			answered[table.table+"."+column] = true
		}
	}
	for table := range tables {
		if ours[table] == (notOurs[table] != "") {
			t.Errorf("the table %s has to be either in wrongTimes or in notOurs", table)
		}
	}
	rows, _ := w.pool.Query(t.Context(), `SELECT table_name || '.' || column_name FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = ANY ($1) AND data_type IN ('timestamp with time zone', 'timestamp without time zone', 'date')`, slices.Collect(maps.Keys(ours)))
	there, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for _, column := range there {
		if !answered[column] {
			t.Errorf("nothing says what becomes of %s after a wrong clock: see wrongTimes and notWrong", column)
		}
		delete(answered, column)
	}
	for column := range answered {
		t.Errorf("there's no column %s with a time", column)
	}
}

// A temporary refusal keeps the previous decision until the device is identified.
func TestIntegrationSavedPictureChoiceAfterAWrongClock(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.device("waiting")
	right := c.now
	c.step(400 * day)
	c.exec(`INSERT INTO picture_choices (org_id, device_id, kind, allowed, said_by, said_at, revision, waiting_revision, waiting_prior_by, waiting_prior_at)
		SELECT 'acme', 'waiting', 'camera', false, 'other', $1, id, id, 'owner', $2 FROM (SELECT gen_random_uuid() AS id) r`, c.now, c.now.Add(-time.Hour))

	c.rightAgain(right)
	c.passes(steadyFor + 4*time.Minute)
	var prior, refusal time.Time
	err := c.pool.QueryRow(t.Context(), `SELECT waiting_prior_at, said_at FROM picture_choices
		WHERE org_id = 'acme' AND device_id = 'waiting' AND kind = 'camera' AND NOT allowed
			AND waiting_revision = revision AND waiting_prior_by = 'owner'`).Scan(&prior, &refusal)
	if err != nil {
		t.Fatal(err)
	}
	if prior.Before(right) || !prior.Before(refusal) || refusal.After(c.now) {
		t.Errorf("saved decision %v, temporary refusal %v, expected both between %v and %v in order", prior, refusal, right, c.now)
	}
}

// The clock was ahead by more than a year, and is right again.
func TestIntegrationScansAfterAWrongClock(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	open := ports{22: ssh("9.6"), 80: {Protocol: "http"}}
	for i, id := range []string{"scanned", "waits", "fine", "never"} {
		c.device(id)
		c.bind(id, "lan", fmt.Sprintf("192.0.2.%d", 10+i))
		c.apply(c.found(c.ask(id, "lan"), 0, complete, open, nil, nil))
	}
	c.exec(`UPDATE enrichment_schedule SET due_at = 'infinity' WHERE device_id = 'never'`)
	c.unbind("lan", "192.0.2.13")
	right := c.now
	c.now = right.Add(400 * day)
	c.apply(c.found(c.ask("scanned", "lan"), 0, complete, ports{22: ssh("9.7")}, []uint16{80}, nil))
	lost := c.ask("waits", "lan") // its result comes once the clock is right
	c.device("new")
	c.bind("new", "lan", "192.0.2.20")
	c.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', 'new', 'lan', $1, 'scheduled')`, c.now)
	if len(c.ahead(right)) == 0 {
		t.Fatal("nothing is ahead")
	}
	told := func() []string {
		t.Helper()
		rows, _ := c.pool.Query(t.Context(), `SELECT concat_ws(' ', event_id, type, occurred_at) FROM events`)
		list, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	before := told()

	c.rightAgain(right.Add(10 * time.Minute))
	again := c.now
	c.passes(56 * time.Minute)
	if len(c.ahead(c.now)) == 0 || c.corrected() != 0 {
		t.Error("it doesn't wait for an hour")
	}
	c.passes(8 * time.Minute)
	if got := c.ahead(c.now); len(got) > 0 {
		t.Errorf("still ahead: %v", got)
	}
	if got := c.corrected(); got != 1 {
		t.Errorf("corrected %d times", got)
	}
	c.want("what's known of the ports", `SELECT device_id, port, version FROM active_services WHERE device_id IN ('scanned', 'waits') ORDER BY 1, 2`, "scanned 22 9.7", "waits 22 9.6", "waits 80 ")
	c.want("when it was", fmt.Sprintf(`SELECT device_id FROM active_services WHERE last_seen BETWEEN '%[1]s' AND '%[1]s'::timestamptz + interval '6 minutes' ORDER BY 1`, again.Format(time.RFC3339)), "scanned")
	after := told()
	for _, ev := range before {
		if !slices.Contains(after, ev) {
			t.Errorf("what people have been told has changed: %s", ev)
		}
	}

	if err := c.r.check(t.Context(), c.found(lost, 0, complete, ports{22: ssh("1.0")}, nil, nil)); err == nil || !strings.Contains(err.Error(), "there's no job") {
		t.Errorf("a result from then: %v", err)
	}
	var now []string
	for _, j := range c.issue() {
		now = append(now, j.GetDeviceId())
		c.apply(c.found(j, 0, complete, ports{22: ssh("10.0")}, []uint16{80}, nil))
	}
	if !slices.Contains(now, "waits") || !slices.Contains(now, "new") || slices.Contains(now, "never") {
		t.Errorf("right away, %v are scanned", now)
	}
	c.want("the rest", `SELECT device_id, due_at < '`+c.now.Add(27*time.Hour).Format(time.RFC3339)+`' FROM enrichment_schedule WHERE device_id IN ('fine', 'never', 'scanned') ORDER BY 1`, "fine true", "never false", "scanned true")
	for range 28 {
		c.step(time.Hour)
		c.elapsed += time.Hour
		for _, j := range c.issue() {
			c.apply(c.found(j, 0, complete, ports{22: ssh("10.0")}, []uint16{80}, nil))
		}
	}
	c.want("a day later", `SELECT device_id, port, version FROM active_services WHERE device_id <> 'never' ORDER BY 1, 2`, "fine 22 10.0", "new 22 10.0", "scanned 22 10.0", "waits 22 10.0")
}

// They don't all come at once.
func TestIntegrationManyAfterAWrongClock(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'm' || i, 1, 'mac', 'active', $1, false, $1, $1, $1 FROM generate_series(1000, 2199) i`, c.now)
	then := c.now.Add(30 * day)
	c.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, issued_at, finished_at, reason, outcome)
		SELECT 'acme', device_id, 'lan', $1::timestamptz + interval '1 day', $1::timestamptz - interval '1 minute', $1, 'scheduled', 'complete' FROM devices
		ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET due_at = EXCLUDED.due_at, issued_at = EXCLUDED.issued_at, finished_at = EXCLUDED.finished_at`, then)
	c.exec(`INSERT INTO enrichment_settings (org_id, device_id, every) SELECT 'acme', min(device_id), '3 hours' FROM devices`)
	c.rightAgain(c.now)
	c.passes(64 * time.Minute)
	from := c.now.Format(time.RFC3339)
	c.want("how many are due in each quarter of a day", `SELECT count(*) BETWEEN 200 AND 400 FROM enrichment_schedule WHERE due_at > '`+from+`'::timestamptz - interval '10 minutes'
		GROUP BY width_bucket(extract(epoch FROM due_at - '`+from+`'), 0, 86400, 4) HAVING count(*) > 20 ORDER BY min(due_at)`, "true", "true", "true", "true")
	c.want("whoever wants one more often", `SELECT due_at < '`+from+`'::timestamptz + interval '3 hours' FROM enrichment_schedule WHERE device_id = (SELECT min(device_id) FROM devices)`, "true")
}

// While somebody has to say that the date is right, it may be the times that are right, and not the clock.
func TestIntegrationWhoSaysThatTheClockIsRight(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.device("d1")
	c.bind("d1", "lan", home)
	c.apply(c.found(c.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6")}, nil, nil))
	seen := `SELECT last_seen FROM active_services`
	is := func() (at time.Time) {
		if err := c.pool.QueryRow(t.Context(), seen).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	right := is()

	c.rightAgain(right.Add(-20 * time.Hour)) // a day behind, and nobody has a doubt
	c.passes(68 * time.Minute)
	if got := is(); !got.Equal(right) || c.corrected() != 1 {
		t.Errorf("it changed the right time to %s, corrected %d", got, c.corrected())
	}
	c.rightAgain(right.Add(-90 * day))
	c.state(`person = true`)
	c.passes(68 * time.Minute)
	if got := is(); !got.Equal(right) || c.corrected() != 1 {
		t.Errorf("while there's a doubt, it's %s, corrected %d", got, c.corrected())
	}
	c.state(`person = false, trusted = $1::date`, c.now)
	c.passes(68 * time.Minute)
	if got := is(); got.After(c.now) || c.corrected() != 2 {
		t.Errorf("once somebody has said so, it's %s, corrected %d", got, c.corrected())
	}
	c.state(`trusted = NULL`)
	c.rightAgain(c.now.Add(-9 * day))
	c.passes(68 * time.Minute)
	if c.corrected() != 2 {
		t.Error("no day has been trusted yet")
	}
}

// What's right stays as it is, to the last row. That also goes for a second time.
func TestIntegrationNothingWasWrong(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	for i, id := range []string{"d1", "d2"} {
		c.device(id)
		c.bind(id, "lan", fmt.Sprintf("192.0.2.%d", 10+i))
		c.apply(c.found(c.ask(id, "lan"), 0, complete, ports{22: ssh("9.6"), 80: {Protocol: "http"}}, nil, nil))
		c.apply(c.found(c.ask(id, "lan"), 0, complete, ports{22: ssh("9.7")}, []uint16{80}, nil))
	}
	c.exec(`INSERT INTO block_stops (org_id, stop_id, address_space_id, reason, created_at, until_at) VALUES ('acme', 's', 'lan', 'a test', $1, $1::timestamptz + interval '1 day')`, c.now)
	c.exec(`INSERT INTO device_block_state (org_id, device_id, address_space_id, last_stopped_at, paused_until, ordinary_due_at, round_at) VALUES ('acme', 'd1', 'lan', $1, $1::timestamptz + interval '7 days', $1::timestamptz + interval '1 day', $1)`, c.now)
	last := c.now.Add(time.Hour)
	if rows, err := c.r.putRight(t.Context(), last, c.now, c.now); err != nil || rows != 0 {
		t.Errorf("it changed %d rows, %v", rows, err)
	}
	c.passes(2 * time.Hour)
	if c.r.steady != (steady{}) {
		t.Error("it watches the clock although it never went back")
	}
}

// Pauses and stops last as long as they were meant, from now. Everything else about blocks is over.
func TestIntegrationPausesAfterAWrongClock(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	then := c.now.Add(5 * day)
	for id, pause := range map[string]string{"day": "1 day", "week": "7 days"} {
		c.device(id)
		c.exec(`INSERT INTO device_block_state (org_id, device_id, address_space_id, last_stopped_at, last_harm_at, paused_until, round_since, round_at, manual_next_block, ordinary_due_at)
			VALUES ('acme', $1, 'lan', $2, $2, $2::timestamptz + $3::interval, $2::timestamptz - interval '7 days', $2, 0, $2::timestamptz + interval '1 day')`, id, then, pause)
	}
	c.exec(`INSERT INTO block_stops (org_id, stop_id, address_space_id, reason, created_at, until_at) VALUES ('acme', 's', 'lan', 'a test', $1, $1::timestamptz + interval '1 day')`, then)
	c.rightAgain(c.now)
	c.passes(64 * time.Minute)
	from := c.now.Format(time.RFC3339)
	c.want("the pauses", `SELECT device_id, round(extract(epoch FROM paused_until - '`+from+`') / 3600)::integer, round_at <= '`+from+`', round_since <= '`+from+`', last_harm_at <= '`+from+`', ordinary_due_at < '`+from+`'::timestamptz + interval '25 hours'
		FROM device_block_state ORDER BY 1`, "day 24 true true true true", "week 168 true true true true")
	c.want("the stop", `SELECT round(extract(epoch FROM until_at - '`+from+`') / 3600)::integer, created_at <= '`+from+`' FROM block_stops`, "24 true")
}

// The history keeps its order, also if a port ended several times within a moment, and a closing in doubt still finds what it's about.
func TestIntegrationTheHistoryAfterAWrongClock(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.device("d1")
	then := c.now.Add(100 * day)
	const many = 700 // more than are changed at once
	add := func(port, i int, at time.Time) {
		c.exec(`INSERT INTO active_service_history (org_id, address_space_id, ip, transport, port, device_id, protocol, product, version, data, service, worker_id, since, last_seen, ended_at, end_reason)
			VALUES ('acme', 'lan', '192.0.2.10', 'tcp', $1, 'd1', 'ssh', '', $2, '', '', 'w1', $3::timestamptz - interval '1 hour', $3::timestamptz - interval '1 second', $3, 'closed')`, port, fmt.Sprint(i), at)
	}
	add(22, 0, c.now)
	for i := range 4 {
		add(22, i+1, then.Add(time.Duration(i)*time.Second))
	}
	for port := range many {
		add(1000+port, 0, then)
	}
	c.exec(`INSERT INTO doubted_closings (org_id, address_space_id, ip, transport, port, first_at, at, job_id, device_id, worker_id, held, told) SELECT org_id, address_space_id, ip, transport, port, ended_at, ended_at, 'j', device_id, 'w1', false, true
		FROM active_service_history WHERE port = 1000`)
	since := c.now
	if _, err := c.r.putRight(t.Context(), c.now.Add(time.Hour), since, since.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.want("how many there are", `SELECT count(*) FROM active_service_history`, fmt.Sprint(many+5))
	c.want("the order", `SELECT version FROM active_service_history WHERE port = 22 ORDER BY ended_at`, "0", "1", "2", "3", "4")
	c.want("in itself", `SELECT count(*) FROM active_service_history WHERE since > last_seen OR last_seen > ended_at OR ended_at > '`+since.Add(time.Hour).Format(time.RFC3339)+`'`, "0")
	c.want("the closing in doubt", `SELECT count(*) FROM doubted_closings d JOIN active_service_history h USING (org_id, address_space_id, ip, transport, port) WHERE d.at = h.ended_at`, "1")
}

// If it's interrupted, it begins anew.
func TestIntegrationInterruptedAfterAWrongClock(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.device("d1")
	c.bind("d1", "lan", home)
	right := c.now
	c.now = right.Add(400 * day)
	c.apply(c.found(c.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6")}, nil, nil))
	c.exec(`INSERT INTO tried_ports (org_id, address_space_id, ip, device_id, tried_at) VALUES ('acme', 'lan', $1, 'd1', $2) ON CONFLICT (org_id, address_space_id, ip, device_id) DO UPDATE SET tried_at = $2`, home, c.now)
	c.as(`CREATE FUNCTION broken() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE 'a test'; END $$`)
	c.as(`CREATE TRIGGER broken BEFORE UPDATE ON tried_ports FOR EACH ROW EXECUTE FUNCTION broken()`)
	c.rightAgain(right)
	c.passes(60 * time.Minute)
	c.step(4 * time.Minute)
	c.elapsed += 4 * time.Minute
	c.device("d2")
	c.bind("d2", "lan", "192.0.2.11")
	c.clean() // whatever else there is to do goes on
	c.want("the schedule", `SELECT device_id FROM enrichment_schedule ORDER BY 1`, "d1", "d2")
	if err := c.r.afterAWrongClock(t.Context()); err == nil || !strings.Contains(err.Error(), "a test") {
		t.Errorf("nobody hears that something failed: %v", err)
	}
	if c.corrected() != 0 || !slices.Contains(c.ahead(c.now), "tried_ports.tried_at") || slices.Contains(c.ahead(c.now), "active_services.last_seen") {
		t.Errorf("halfway: corrected %d, ahead %v", c.corrected(), c.ahead(c.now))
	}
	c.as(`DROP TRIGGER broken ON tried_ports`)
	c.passes(4 * time.Minute)
	if got := c.ahead(c.now); len(got) > 0 || c.corrected() != 1 {
		t.Errorf("in the end: corrected %d, ahead %v", c.corrected(), got)
	}

	// It happens once more.
	c.now = right.Add(30 * day)
	c.apply(c.found(c.ask("d1", "lan"), 0, complete, ports{22: ssh("9.7")}, nil, nil))
	c.rightAgain(right.Add(2 * time.Hour))
	c.passes(68 * time.Minute)
	if got := c.ahead(c.now); len(got) > 0 || c.corrected() != 2 {
		t.Errorf("the second time: corrected %d, ahead %v", c.corrected(), got)
	}
}

// While the clock has to prove that it's right, the workers end what they began by the wrong one, so that nobody is at a device twice. What
// comes in meanwhile is used if it can be, and otherwise the device is scanned once more.
func TestIntegrationTheHourAfterAWrongClock(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	open := ports{22: ssh("9.6")}
	for i, id := range []string{"asked", "stops", "goes_on", "fine"} {
		c.device(id)
		c.bind(id, "lan", fmt.Sprintf("192.0.2.%d", 10+i))
		c.apply(c.found(c.ask(id, "lan"), 0, complete, open, nil, nil))
	}
	right := c.now
	c.now = right.Add(400 * day)
	c.exec(`UPDATE enrichment_schedule SET due_at = $1`, c.now.Add(day)) // only those that somebody asks for
	c.apply(c.found(c.ask("asked", "lan"), 0, complete, open, nil, nil))
	stops, goesOn := c.ask("stops", "lan"), c.ask("goes_on", "lan")

	c.rightAgain(right.Add(10 * time.Minute))
	c.passes(4 * time.Minute)
	c.want("which jobs are taken back", `SELECT device_id, lost_at <= '`+c.now.Add(live).Format(time.RFC3339)+`' FROM enrichment_jobs WHERE recalled AND cancelled_at IS NOT NULL ORDER BY 1`, "goes_on true", "stops true")
	c.apply(c.found(stops, 0, cutShort, ports{22: ssh("9.8")}, nil, nil))
	c.want("what it had found by then", `SELECT version FROM active_services WHERE device_id = 'stops'`, "9.8")
	c.apply(c.found(c.ask("asked", "lan"), 0, complete, ports{22: ssh("10.0")}, nil, nil))
	c.want("what a new scan finds", `SELECT version FROM active_services WHERE device_id = 'asked'`, "9.6") // which is dropped
	c.passes(52 * time.Minute)
	if got := c.issue(); len(got) > 0 {
		t.Errorf("within the hour, there are %d jobs", len(got))
	}
	c.passes(8 * time.Minute)
	if got := c.ahead(c.now); len(got) > 0 || c.corrected() != 1 {
		t.Fatalf("still ahead: %v, corrected %d", got, c.corrected())
	}
	if err := c.r.check(t.Context(), c.found(goesOn, 0, complete, open, nil, nil)); err == nil || !strings.Contains(err.Error(), "there's no job") {
		t.Errorf("a result from then: %v", err)
	}
	var again []string
	for _, j := range c.issue() {
		again = append(again, j.GetDeviceId())
		c.apply(c.found(j, 0, complete, ports{22: ssh("10.0")}, nil, nil))
	}
	slices.Sort(again)
	if want := []string{"asked", "goes_on", "stops"}; !slices.Equal(again, want) {
		t.Errorf("%q are scanned again, want %q", again, want)
	}
	c.want("in the end", `SELECT device_id, version FROM active_services ORDER BY 1`, "asked 10.0", "fine 9.6", "goes_on 10.0", "stops 10.0")
}

// A job that the right clock issued stays, although its line in the schedule can say that it's from later.
func TestIntegrationAJobFromTheHourAfterAWrongClock(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.device("d1")
	c.bind("d1", "lan", home)
	job := c.ask("d1", "lan")
	then := c.now.Add(400 * day)
	c.exec(`UPDATE enrichment_schedule SET finished_at = $1, issued_at = $1::timestamptz + interval '1 microsecond', due_at = $2`, then, c.now.Add(2*time.Hour))
	since := c.now.Add(-time.Hour)
	if _, err := c.r.putRight(t.Context(), c.now.Add(time.Hour), since, c.now); err != nil {
		t.Fatal(err)
	}
	c.want("the schedule", `SELECT s.job_id = '`+job.GetJobId()+`', s.issued_at = j.issued_at, s.finished_at < s.issued_at, s.due_at = coalesce(j.lost_at, j.start_before) FROM enrichment_schedule s JOIN enrichment_jobs j USING (org_id, job_id)`, "true true true true")
	if got := c.issue(); len(got) > 0 {
		t.Errorf("%d more jobs beside it", len(got))
	}
}

// Whatever is still wrong after it was put right would be put right for ever.
func TestIntegrationPuttingRightEnds(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.device("d1")
	c.bind("d1", "lan", home)
	c.apply(c.found(c.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6")}, nil, nil))
	if _, err := c.r.inBatches(t.Context(), "active_services", `t.last_seen < $3`, `last_seen = last_seen`, []any{c.now, c.now, c.now.Add(time.Hour)}); err == nil || !strings.Contains(err.Error(), "still wrong") {
		t.Errorf("it says %v", err)
	}
	// Even if whoever calls it says that the clock is right only since some time later.
	c.exec(`UPDATE active_services SET first_seen = $1, since = $1, last_seen = $1`, c.now.Add(400*day))
	if _, err := c.r.putRight(t.Context(), c.now.Add(time.Hour), c.now.Add(5*time.Hour), c.now); err != nil {
		t.Error(err)
	}
	if got := c.ahead(c.now); len(got) > 0 {
		t.Errorf("still ahead: %v", got)
	}
}

// What was put off for minutes or a day isn't put off for a year.
func TestIntegrationTypesAfterAWrongClock(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	then := c.now.Add(400 * day)
	add := func(id string, at time.Time) {
		c.device(id)
		c.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at, told, told_at, tell_at, pace_until, wait_at, recheck_at)
			VALUES ('acme', $1, 'printer', 0.9, '', '[]', 1, $2, 'printer', $2, $2::timestamptz + interval '1 day', $2::timestamptz + interval '20 minutes', $2::timestamptz + interval '5 minutes', $2::timestamptz + interval '7 days')`, id, at)
	}
	add("fine", c.now)
	add("wrong", then)
	since := c.now.Add(-time.Hour)
	if _, err := c.r.putRight(t.Context(), c.now.Add(time.Hour), since, c.now); err != nil {
		t.Fatal(err)
	}
	now := `'` + c.now.Format(time.RFC3339) + `'::timestamptz`
	c.want("what was right", `SELECT decided_at = `+now+`, told_at = `+now+`, tell_at = `+now+` + interval '1 day', pace_until = `+now+` + interval '20 minutes', wait_at = `+now+` + interval '5 minutes', recheck_at = `+now+` + interval '7 days'
		FROM device_types WHERE device_id = 'fine'`, "true true true true true true")
	c.want("what was wrong", `SELECT decided_at < `+now+`, told_at < `+now+`, tell_at = `+now+` + interval '1 day', pace_until = `+now+`, wait_at = `+now+`, recheck_at BETWEEN `+now+` AND `+now+` + interval '1 day'
		FROM device_types WHERE device_id = 'wrong'`, "true true true true true true")
	if got := c.ahead(c.now); len(got) > 0 {
		t.Errorf("still ahead: %v", got)
	}
}
