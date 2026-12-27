//go:build integration

package keepaway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/chosen"
)

// Property: people say things, take them back, and make things again. Backups are made, and any of them is restored, also twice, also on a new host, and
// also by a version that doesn't know the file. The clock goes forward and back, and the disk with the file is away for a while. After a restore:
//
//   - Nothing is allowed that somebody has last forbidden, as far as the file or the backup can know that.
//   - No login goes to new gear where nobody has put it.
//   - Whatever nobody has ever forbidden is as the backup has it. A switch that isn't read any more by mistake would be worse than one login more.
//
// If that's not so, the test leaves out one step after the other for as long as it still isn't, and says what's left. Such a story then goes into
// inThisOrder, with whatever mends it.
//
// PANOPTES_TEST_SEEDS=1000-3000 has it look through more of them than usual.
func TestIntegrationInAnyOrder(t *testing.T) {
	t.Parallel()
	first, last := 1, 240
	if s := os.Getenv("PANOPTES_TEST_SEEDS"); s != "" {
		from, to, _ := strings.Cut(s, "-")
		var err, err2 error
		first, err = strconv.Atoi(from)
		last, err2 = strconv.Atoi(to)
		if err := errors.Join(err, err2); err != nil {
			t.Fatal(err)
		}
	}
	const together = 6
	var told sync.Map // the same thing can go wrong in many ways
	for n := range together {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			t.Parallel()
			w := newStage(t)
			for seed := first + n; seed <= last; seed += together {
				steps := anyOrder(uint64(seed)) //nolint:gosec // it's a small number
				if w.play(steps) == "" {
					continue
				}
				steps = w.shorter(steps)
				why := w.play(steps)
				var kinds []string
				for _, s := range steps {
					kinds = append(kinds, s.what)
				}
				if _, already := told.LoadOrStore(strings.Join(kinds, ", "), true); !already {
					t.Errorf("seed %d: %s\n%s", seed, why, written(steps))
				}
			}
		})
	}
}

// Two backups put the worker at disjoint sites, even though they agree
// on its address spaces. Restoring an earlier backup cannot lift the stop.
func TestIntegrationWorkerWithoutASharedSite(t *testing.T) {
	t.Parallel()
	w := newStage(t)
	if why := w.play([]step{
		{"backup", 0, 0}, {"worker", 1, 0}, {"backup", 0, 0}, {"worker", 2, 0},
		{"backup", 0, 0}, {"new host", 1, 0}, {"restore", 0, 0},
	}); why != "" {
		t.Fatal(why)
	}
	if w.ask(`SELECT count(*)::text FROM worker_address_spaces`) != "0" {
		t.Fatal("worker resumed without a shared site")
	}
}

// inThisOrder are stories that have once gone wrong. The first backup is number 0.
var inThisOrder = map[string][]step{
	"a prohibition matches the first backup but was added after the intermediate one": {
		{"backup", 0, 0}, {"every port", 0, 0}, {"backup", 0, 0}, {"every port", 1, 0}, {"backup", 0, 0}, {"new host", 0, 0}, {"restore", 1, 0}},
	"a new host restores the latest backup made after an older restore": {
		{"backup", 0, 0}, {"network", 1, 1}, {"backup", 0, 0}, {"network", 1, 0}, {"backup", 0, 0}, {"restore", 0, 0}, {"backup", 0, 0}, {"new host", 3, 0}, {"restore", 1, 0}},
	"a device is left alone in both backups but not the one in between": {
		{"device", 0, 0}, {"device off", 0, 0}, {"backup", 0, 0}, {"device on", 0, 0}, {"backup", 0, 0}, {"device off", 0, 0}, {"backup", 0, 0}, {"new host", 0, 0}, {"restore", 1, 0}},
	"a new switch taken out of service also stops the switch at that address in the backup": {
		{"network", 0, 0}, {"switch in", 0, 0}, {"backup", 0, 0}, {"switch gone", 0, 0}, {"switch in", 0, 0}, {"switch out", 0, 0}, {"restore", 0, 0}},
	"a login is entered again and deleted after the wrong backup": {
		{"backup", 0, 0}, {"network", 0, 0}, {"backup", 0, 0}, {"restore", 0, 0}, {"enter login", 0, 0}, {"delete login", 0, 0}, {"restore", 1, 0}},
	"the clock goes back before anybody has looked at it": {{"visitors on", 0, 0}, {"backup", 0, 0}, {"clock", 3, 1}, {"visitors off", 0, 0}, {"clock", 0, 0}, {"restore", 0, 0}},
	"a switch comes back only in part while the clock is behind, and is out of service after that": {
		{"backup", 0, 0}, {"restore", 0, 0}, {"clock", 3, 0}, {"switch in", 0, 0}, {"backup", 0, 0}, {"network", 0, 0}, {"restore", 1, 0}, {"switch out", 0, 0}, {"restore", 1, 0}},
	"two new hosts, and then an older backup": {
		{"backup", 0, 0}, {"cameras", 1, 0}, {"restore", 0, 0}, {"backup", 0, 0}, {"new host", 1, 0}, {"backup", 0, 0}, {"new host", 1, 0}, {"restore", 0, 0}},
	"a network has another login, and there are two new hosts": {
		{"backup", 0, 0}, {"network", 0, 0}, {"backup", 0, 0}, {"network", 0, 1}, {"backup", 0, 0}, {"new host", 0, 0}, {"backup", 0, 0}, {"new host", 1, 0}},
	"a network is taken away for good, and the backup has another one there that the file never knew": {
		{"backup", 0, 0}, {"older version", 0, 0}, {"network", 0, 0}, {"backup", 0, 0}, {"restore", 0, 0}, {"network", 0, 0}, {"network gone", 0, 0}, {"restore", 1, 0}},
	"the same with a range, while the disk was away": {
		{"disk", 0, 0}, {"backup", 0, 0}, {"range on", 0, 0}, {"backup", 0, 0}, {"restore", 0, 0}, {"range off", 0, 0}, {"range gone", 0, 0}, {"restore", 1, 0}},
	"a login is an old one on a new host, and on the next one": {
		{"network", 0, 1}, {"backup", 0, 0}, {"network gone", 0, 0}, {"network", 0, 0}, {"backup", 0, 0}, {"new host", 0, 0}, {"backup", 0, 0}, {"new host", 0, 0}},
	"somebody changes something and changes it back while the disk is away": {
		{"visitors off", 0, 0}, {"disk", 0, 0}, {"visitors on", 0, 0}, {"backup", 0, 0}, {"visitors off", 0, 0}, {"disk", 0, 0}, {"restore", 0, 0}},
	"visitors are scanned again, in a network that's just being taken away": {
		{"visitors on", 0, 0}, {"backup", 0, 0}, {"visitors gone", 0, 0}, {"restore", 0, 0}, {"backup", 0, 0}, {"new host", 0, 0}, {"visitors off", 0, 0}, {"restore", 1, 0}},
	"a range is made again after the wrong backup, and taken away for good": {
		{"backup", 0, 0}, {"range on", 0, 0}, {"backup", 0, 0}, {"restore", 0, 0}, {"range off", 0, 0}, {"range gone", 0, 0}, {"restore", 1, 0}},
	"somebody says something after an older version's restore, and something else after the next one": {
		{"backup", 0, 0}, {"older version", 0, 0}, {"worker", 0, 2}, {"backup", 0, 0}, {"restore", 0, 0}, {"worker", 0, 1}, {"restore", 1, 0}},
	"the clock was ahead for a while, and the disk was away before that": {{"disk", 0, 0}, {"worker", 0, 1}, {"clock", 3, 0}, {"backup", 0, 0}, {"restore", 0, 0}},
	"a worker is somewhere else by the newer backup":                     {{"worker", 0, 2}, {"backup", 0, 0}, {"worker", 0, 1}, {"backup", 0, 0}, {"new host", 0, 0}},
	"a worker does nothing by the newer backup":                          {{"worker", 1, 0}, {"backup", 0, 0}, {"worker", 2, 0}, {"backup", 0, 0}, {"new host", 0, 0}, {"backup", 0, 0}, {"new host", 0, 0}},
	"a new host, and a restore that was done on the old one": {
		{"backup", 0, 0}, {"backup", 0, 0}, {"restore", 0, 0}, {"backup", 0, 0}, {"network", 0, 1}, {"backup", 0, 0}, {"new host", 0, 0}, {"network", 0, 0}, {"restore", 3, 0}},
	"a backup from after an older version's restore, and before the next start": {
		{"network", 0, 0}, {"backup", 0, 0}, {"leave alone", 0, 0}, {"older version", 0, 0}, {"backup", 0, 0}, {"start", 0, 0}, {"restore", 1, 0}},
	"a worker is at a site that the backup doesn't know": {{"backup", 0, 0}, {"worker", 3, 1}, {"restore", 0, 0}},
	"a network is changed, lost with the wrong backup, and made again with less, and the right backup is restored twice": {
		{"backup", 0, 0}, {"network", 0, 0}, {"backup", 0, 0}, {"network", 0, 1}, {"restore", 0, 0}, {"network", 0, 0}, {"ask", 0, 1}, {"restore", 1, 0}, {"restore", 1, 0}},
	"gear is to be left alone, by a clock that's behind the one from before": {
		{"backup", 0, 0}, {"network", 0, 0}, {"clock", 2, 0}, {"gear", 0, 1}, {"backup", 0, 0}, {"clock", 0, 0}, {"restore", 0, 0}, {"network", 0, 0}, {"gear", 0, 0}, {"restore", 1, 0}},
	"an older version restores a backup, and somebody makes a backup of that": {{"backup", 0, 0}, {"worker", 0, 2}, {"older version", 0, 0}, {"backup", 0, 0}, {"restore", 1, 0}},
	"the same with what's left alone":                                         {{"network", 0, 0}, {"backup", 0, 0}, {"leave alone", 0, 0}, {"older version", 0, 0}, {"backup", 0, 0}, {"restore", 1, 0}},
	"the same with a login":                                                   {{"network", 0, 3}, {"backup", 0, 0}, {"network", 0, 0}, {"older version", 0, 0}, {"backup", 0, 0}, {"restore", 1, 0}},
	"a backup is restored twice while the clock is behind":                    {{"backup", 0, 0}, {"restore", 0, 0}, {"clock", 3, 0}, {"backup", 0, 0}, {"restore", 1, 0}, {"restore", 1, 0}},
	"the clock was ahead for a while, and cameras are turned off after that":  {{"cameras", 0, 0}, {"clock", 3, 0}, {"backup", 0, 0}, {"cameras", 1, 0}, {"restore", 0, 0}},
	"the same with a switch":                                                  {{"switch in", 0, 0}, {"clock", 3, 0}, {"backup", 0, 0}, {"switch out", 0, 0}, {"restore", 0, 0}},
	"a login is entered again after the wrong backup":                         {{"backup", 0, 0}, {"network", 0, 0}, {"backup", 0, 0}, {"restore", 0, 0}, {"enter login", 0, 0}, {"restore", 1, 0}},
	"a range was taken away before there was a new host":                      {{"range off", 0, 0}, {"backup", 0, 0}, {"range gone", 0, 0}, {"backup", 0, 0}, {"new host", 1, 0}, {"restore", 0, 0}},
	"the disk is away, and then the clock goes back":                          {{"disk", 0, 0}, {"worker", 1, 0}, {"backup", 0, 0}, {"clock", 3, 0}, {"restore", 0, 0}},
}

func TestIntegrationInThisOrder(t *testing.T) {
	t.Parallel()
	w := newStage(t)
	for _, name := range slices.Sorted(maps.Keys(inThisOrder)) {
		if why := w.play(inThisOrder[name]); why != "" {
			t.Errorf("%s: %s\n%s", name, why, written(inThisOrder[name]))
		}
	}
}

// step is something that happens. The numbers say to what, and how. Whatever isn't possible just then doesn't happen, so any part of a story is one, too.
type step struct {
	what string
	a, b int
}

func written(steps []step) string {
	var out strings.Builder
	for _, s := range steps {
		fmt.Fprintf(&out, "\t\t{%q, %d, %d},\n", s.what, s.a, s.b)
	}
	return out.String()
}

// themes are what a story is about, and how often each thing happens in it. One that's about everything never gets anywhere.
var themes = []map[string]int{
	{"exclude": 3, "lift": 2},
	{"range on": 2, "range off": 3, "range gone": 2},
	{"visitors on": 2, "visitors off": 3, "visitors gone": 2},
	{"network": 4, "network gone": 2, "leave alone": 2, "look again": 1, "ask": 2},
	{"network": 4, "network gone": 2, "gear": 4, "leave alone": 1},
	{"network": 4, "network gone": 2, "enter login": 2, "new login": 1, "delete login": 1},
	{"worker": 4}, {"every port": 3, "cameras": 3},
	{"switch in": 3, "switch out": 3, "switch gone": 1, "network": 2},
	{"device": 5, "device off": 4, "device on": 2},
}

// history is what happens in all of them.
var history = map[string]int{"backup": 5, "restore": 5, "new host": 2, "older version": 1, "start": 1, "clock": 1, "disk": 1, "older file": 1}

func anyOrder(seed uint64) (steps []step) {
	r := rand.New(rand.NewPCG(seed, 99))
	often := maps.Clone(history)
	// If two of these come together, nobody can know which word is the newest one. The decision record has that under what's known.
	faults := []string{"clock", "new host", "disk", "older version", "older file"}
	for n, one := 0, r.IntN(len(faults)); n < len(faults); n++ {
		if n != one {
			delete(often, faults[n])
		}
	}
	for range 1 + r.IntN(2) {
		maps.Copy(often, themes[r.IntN(len(themes))])
	}
	names, all := slices.Sorted(maps.Keys(often)), 0
	for _, n := range often {
		all += n
	}
	for range 6 + r.IntN(14) {
		at := r.IntN(all)
		for _, name := range names {
			if at -= often[name]; at < 0 {
				s := step{name, r.IntN(4), r.IntN(4)}
				if _, before := history[name]; !before && name != "worker" && name != "every port" && name != "cameras" && r.IntN(3) > 0 {
					s.a = 0 // mostly the same one
				}
				steps = append(steps, s)
				break
			}
		}
	}
	return append(steps, step{"restore", r.IntN(4), 0})
}

// copied are the tables that a backup has here, each after those that it refers to.
var copied = []string{"organizations", "sites", "exclusions", "ranges", "visitor_networks", "snmp_logins", "management_networks", "management_network_logins", "management_network_eyes",
	"paused_network_logins", "paused_network_eyes", "gear_choices", "infrastructure_devices", "infrastructure_snmp", "worker_address_spaces", "worker_sites", "picture_settings",
	"devices", "device_macs", "enrichment_settings", "picture_choices", "waiting_choices", "audit_log", "restores"}

// word is what somebody has said about something.
type word struct {
	about string
	is    any
}

// saved is a backup. It has the file as well.
type saved struct {
	rows  json.RawMessage
	made  time.Time
	knows map[int]bool // the words that the database had
	file  []byte
	noted map[int]bool // and the file
}

// stage is where stories are played, one after the other.
type stage struct {
	t       *testing.T
	pool    *pgxpool.Pool
	columns map[string]string
	empty   json.RawMessage

	f       File
	ids     int
	words   []word
	knows   map[int]bool // the words that this database has
	noted   map[int]bool // and its file
	backups []saved
	behind  bool // an older version has restored it
	away    bool // the disk with the file isn't there
	// restored says that something was restored, and later is how much time has gone by in between.
	restored      bool
	disjointSites bool // a new host already intersected two mutually exclusive site choices
	later         time.Duration
}

// broken stops a story.
type broken string

func newStage(t *testing.T) *stage {
	t.Helper()
	d := dbtest.New(t)
	config, err := pgxpool.ParseConfig(d.SuperURL)
	if err != nil {
		t.Fatal(err)
	}
	// Whoever asks what time it is asks a clock that goes wrong when it's told to.
	config.ConnConfig.RuntimeParams["search_path"] = "wrong, pg_catalog, public"
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	w := &stage{t: t, pool: pool, columns: map[string]string{}}
	for _, sql := range []string{
		`CREATE SCHEMA wrong`, `CREATE TABLE wrong.clock (ahead interval NOT NULL)`, `INSERT INTO wrong.clock VALUES ('0')`,
		`CREATE FUNCTION wrong.clock_timestamp() RETURNS timestamptz LANGUAGE sql VOLATILE AS 'SELECT pg_catalog.clock_timestamp() + (SELECT ahead FROM wrong.clock)'`,
		`CREATE FUNCTION wrong.statement_timestamp() RETURNS timestamptz LANGUAGE sql VOLATILE AS 'SELECT wrong.clock_timestamp()'`,
		`CREATE FUNCTION wrong.now() RETURNS timestamptz LANGUAGE sql VOLATILE AS 'SELECT wrong.clock_timestamp()'`,
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`, `INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN'), ('acme', 'dmz', 'DMZ')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan'), ('acme', 'lab', 'Lab', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`,
		`INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol, entered_at) VALUES ('acme', 'l0', 'L0', '0', 'v3', 'reader', 'sha256', 'aes128', '2026-01-01'), ('acme', 'l1', 'L1', '1', 'v3', 'reader', 'sha256', 'aes128', '2026-01-01')`,
		`INSERT INTO workers (org_id, worker_id, name) VALUES ('acme', 'w', 'Worker')`, `INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w', 'lan'), ('acme', 'w', 'dmz')`,
		`INSERT INTO picture_settings (org_id, kind, allowed, said_by, said_at) VALUES ('acme', 'camera', true, 'u', '2026-02-01')`,
	} {
		if _, err := pool.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	for _, table := range copied {
		var list string
		if err := pool.QueryRow(t.Context(), `SELECT string_agg(quote_ident(column_name), ', ' ORDER BY ordinal_position) FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = $1 AND is_generated = 'NEVER' AND is_identity = 'NO'`, table).Scan(&list); err != nil {
			t.Fatal(err)
		}
		w.columns[table] = list
	}
	w.empty = w.copy()
	return w
}

func (w *stage) do(sql string, args ...any) (rows int64) {
	done, err := w.pool.Exec(w.t.Context(), sql, args...)
	if err != nil {
		panic(broken(fmt.Sprintf("%s: %v", sql, err)))
	}
	return done.RowsAffected()
}

func (w *stage) ask(sql string, args ...any) (is string) {
	if err := w.pool.QueryRow(w.t.Context(), sql, args...).Scan(&is); err != nil {
		panic(broken(fmt.Sprintf("%s: %v", sql, err)))
	}
	return is
}

func (w *stage) now() (now time.Time) {
	if err := w.pool.QueryRow(w.t.Context(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
		panic(broken(err.Error()))
	}
	return now
}

// copy is what a backup has of the database.
func (w *stage) copy() json.RawMessage {
	var parts []string
	for _, table := range copied {
		parts = append(parts, fmt.Sprintf(`'%s', (SELECT coalesce(jsonb_agg(to_jsonb(t)), '[]') FROM %s t)`, table, table))
	}
	return json.RawMessage(w.ask(`SELECT jsonb_build_object(` + strings.Join(parts, ", ") + `)::text`))
}

// put replaces the database.
func (w *stage) put(rows json.RawMessage) {
	if err := pgx.BeginFunc(w.t.Context(), w.pool, func(tx pgx.Tx) error {
		var b pgx.Batch
		b.Queue(`SET LOCAL session_replication_role = replica`) // no trigger, and no foreign keys while it's only half there
		for _, table := range copied {
			b.Queue(`DELETE FROM ` + table)
		}
		for _, table := range copied {
			b.Queue(fmt.Sprintf(`INSERT INTO %s (%s) SELECT %s FROM jsonb_populate_recordset(NULL::%s, $1::jsonb -> '%s')`, table, w.columns[table], w.columns[table], table, table), string(rows))
		}
		return tx.SendBatch(w.t.Context(), &b).Close()
	}); err != nil {
		panic(broken(err.Error()))
	}
}

// says is a word, and what the log of changes has about it.
func (w *stage) says(action, id string, all ...word) {
	kind, _, _ := strings.Cut(action, ".")
	w.do(`INSERT INTO audit_log (org_id, entry_id, at, actor_kind, actor_id, action, object_kind, object_id) VALUES ('acme', gen_random_uuid()::text, clock_timestamp(), 'user', 'u', $1, $2, $3)`, action, kind, id)
	for _, one := range all {
		w.knows[len(w.words)] = true
		w.words = append(w.words, one)
	}
}

func (w *stage) id(prefix string) string {
	w.ids++
	return fmt.Sprint(prefix, "-", w.ids)
}

// play returns what has gone wrong, or nothing.
func (w *stage) play(steps []step) (why string) {
	defer func() {
		if r := recover(); r != nil {
			b, ok := r.(broken)
			if !ok {
				panic(r)
			}
			why = string(b)
		}
	}()
	w.f, w.ids, w.words, w.backups, w.behind, w.away, w.restored, w.later = File{Dir: w.t.TempDir()}, 0, nil, nil, false, false, false, 0
	w.knows, w.noted = map[int]bool{}, map[int]bool{}
	w.disjointSites = false
	w.do(`UPDATE wrong.clock SET ahead = '0'`)
	w.put(w.empty)
	for _, one := range []word{{"every port", false}, {"cameras", true}, {"worker sites", []string{}}, {"worker spaces", []string{"dmz", "lan"}}, {"login l0", "0"}, {"login l1", "1"}} {
		w.knows[len(w.words)] = true
		w.words = append(w.words, one)
	}
	w.sync()
	for n, s := range steps {
		if why := w.step(s); why != "" {
			return fmt.Sprintf("after step %d, %q: %s", n+1, s.what, why)
		}
		w.sync()
	}
	return ""
}

// shorter leaves out whatever isn't needed for something to go wrong, and then takes the smallest numbers with which it still does.
func (w *stage) shorter(steps []step) []step {
	for again := true; again; {
		again = false
		for n := range steps {
			if less := slices.Delete(slices.Clone(steps), n, n+1); w.play(less) != "" {
				steps, again = less, true
				break
			}
		}
		for n := range steps {
			for i := range steps[n].a*4 + steps[n].b {
				less := slices.Clone(steps)
				if less[n].a, less[n].b = i/4, i%4; w.play(less) != "" {
					steps, again = less, true
					break
				}
			}
		}
	}
	return steps
}

// sync is what follows each change.
func (w *stage) sync() {
	if w.away {
		return
	}
	switch err := w.f.Sync(w.t.Context(), w.pool, "acme"); {
	case errors.Is(err, errNotReplayed) && w.behind:
	case err != nil:
		panic(broken(fmt.Sprintf("the file can't be written: %v", err)))
	default:
		maps.Copy(w.noted, w.knows)
	}
}

var (
	visitorPlaces = []string{"10.5.0.0/24", "10.5.0.0/25"}
	allLogins     = []string{"l0", "l1", "l2"}
	workerSites   = [][]string{{}, {"hq"}, {"lab"}, {"new"}}
	workerSpaces  = [][]string{{"dmz", "lan"}, {"lan"}, {"dmz"}, {"lan"}}
)

func rangeAt(n int) string   { return fmt.Sprintf("10.2.%d.0/24", n%2) }
func networkAt(n int) string { return fmt.Sprintf("10.1.%d.0/24", n%2) }
func gearAt(n, m int) string { return fmt.Sprintf("10.1.%d.%d", n%2, 8+m%2) }

// some returns the ID of what's there, or nothing.
func (w *stage) some(sql string, args ...any) string {
	return w.ask(`SELECT coalesce((`+sql+` LIMIT 1), '')`, args...)
}

func (w *stage) step(s step) (why string) {
	switch s.what {
	case "exclude":
		if w.some(`SELECT exclusion_id FROM exclusions`) == "" {
			id := w.id("x")
			w.do(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', $1, 'lan', '192.0.2.0/28')`, id)
			w.says("exclusion.created", id, word{"exclusion", true})
		}
	case "lift":
		if id := w.some(`SELECT exclusion_id FROM exclusions`); id != "" {
			w.do(`DELETE FROM exclusions WHERE exclusion_id = $1`, id)
			w.says("exclusion.deleted", id, word{"exclusion", false})
		}
	case "range on", "range off":
		at, on := rangeAt(s.a), s.what == "range on"
		about := word{"range " + at, strings.TrimPrefix(s.what, "range ")}
		if id := w.some(`SELECT range_id FROM ranges WHERE cidr = $1::text::cidr`, at); id != "" {
			if w.do(`UPDATE ranges SET port_scan = $2 WHERE range_id = $1 AND port_scan <> $2`, id, on) > 0 { // or nobody has said anything
				w.says("range.changed", id, about)
			}
		} else {
			id := w.id("r")
			w.do(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, port_scan) VALUES ('acme', $1, 'hq', 'lan', 'east', 'attached', $2::text::cidr, 'eth0', $3)`, id, at, on)
			w.says("range.created", id, about)
		}
	case "range gone":
		if id := w.some(`SELECT range_id FROM ranges WHERE cidr = $1::text::cidr`, rangeAt(s.a)); id != "" {
			w.do(`DELETE FROM ranges WHERE range_id = $1`, id)
			w.says("range.deleted", id, word{"range " + rangeAt(s.a), "gone"})
		}
	case "visitors on", "visitors off":
		at, on := visitorPlaces[s.a%2], s.what == "visitors on"
		about := word{"visitors " + at, strings.TrimPrefix(s.what, "visitors ")}
		if id := w.some(`SELECT visitor_network_id FROM visitor_networks WHERE cidr = $1::text::cidr AND removed_at IS NULL`, at); id != "" {
			if w.do(`UPDATE visitor_networks SET scan = $2, ask_names = $2 WHERE visitor_network_id = $1 AND scan <> $2`, id, on) > 0 {
				w.says("visitor_network.changed", id, about)
			}
		} else if w.some(`SELECT visitor_network_id FROM visitor_networks WHERE cidr >> $1::text::cidr AND removed_at IS NULL`, at) == "" {
			for id := w.some(visitorsInside, at); id != ""; id = w.some(visitorsInside, at) { // those become a part of it
				w.do(`DELETE FROM visitor_networks WHERE visitor_network_id = $1`, id)
				w.says("visitor_network.unmarked", id, word{"visitors " + visitorPlaces[1], "gone"})
			}
			id := w.id("v")
			w.do(`INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, scan, ask_names, marked_at) VALUES ('acme', $1, 'lan', $2::text::cidr, $3, $3, now())`, id, at, on)
			w.says("visitor_network.marked", id, about)
		}
	case "visitors gone":
		if id := w.some(`SELECT visitor_network_id FROM visitor_networks WHERE cidr = $1::text::cidr AND removed_at IS NULL`, visitorPlaces[s.a%2]); id != "" {
			w.do(`DELETE FROM visitor_networks WHERE visitor_network_id = $1`, id) // ingest does that a little later
			w.says("visitor_network.unmarked", id, word{"visitors " + visitorPlaces[s.a%2], "gone"})
		}
	case "network", "network gone", "leave alone", "look again", "ask", "gear":
		w.network(s)
	case "enter login":
		id := allLogins[s.a%3]
		is := w.id("again")
		var had []string
		for n := range 2 {
			if w.some(`SELECT management_network_id FROM management_networks WHERE cidr = $1::text::cidr AND $2 = ANY (outdated_logins)`, networkAt(n), id) != "" {
				had = append(had, networkAt(n))
			}
		}
		if w.do(`UPDATE snmp_logins SET credentials = convert_to($2, 'UTF8'), entered_at = now() WHERE login_id = $1`, id, is) > 0 {
			w.do(`UPDATE management_networks SET outdated_logins = array_remove(outdated_logins, $1)`, id)
			all := []word{{"login " + id, is}}
			for _, at := range had { // wherever it was an old one, somebody has said that it's the right one now
				all = append(all, word{"logins " + at, w.usable(at)})
			}
			w.says("snmp_login.changed", id, all...)
		}
	case "delete login":
		id := allLogins[s.a%3]
		if w.some(`SELECT login_id FROM snmp_logins WHERE login_id = $1`, id) != "" && // nobody can do that while something goes by it
			w.some(`SELECT login_id FROM management_network_logins WHERE login_id = $1`, id) == "" && w.some(`SELECT login_id FROM paused_network_logins WHERE login_id = $1`, id) == "" {
			w.do(`DELETE FROM snmp_logins WHERE login_id = $1`, id)
			w.says("snmp_login.deleted", id, word{"login " + id, "deleted"})
		}
	case "new login":
		if w.do(`INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol, entered_at) VALUES ('acme', 'l2', 'L2', '2', 'v3', 'reader', 'sha256', 'aes128', now()) ON CONFLICT DO NOTHING`) > 0 {
			w.says("snmp_login.created", "l2", word{"login l2", "2"})
		}
	case "worker":
		sites, spaces := workerSites[s.a], workerSpaces[s.b]
		if slices.Contains(sites, "new") {
			w.do(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'new', 'New', 'lan') ON CONFLICT DO NOTHING`)
		}
		if w.ask(`SELECT concat((SELECT string_agg(site_id, ',') FROM worker_sites), ' ', (SELECT string_agg(address_space_id, ',' ORDER BY address_space_id) FROM worker_address_spaces))`) == strings.Join(sites, ",")+" "+strings.Join(spaces, ",") {
			return ""
		}
		w.do(`DELETE FROM worker_sites`)
		w.do(`DELETE FROM worker_address_spaces`)
		w.do(`INSERT INTO worker_sites (org_id, worker_id, site_id) SELECT 'acme', 'w', s FROM unnest($1::text[]) s`, sites)
		w.do(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) SELECT 'acme', 'w', s FROM unnest($1::text[]) s`, spaces)
		w.says("worker.changed", "w", word{"worker sites", sites}, word{"worker spaces", spaces})
	case "every port":
		if w.do(`UPDATE organizations SET whole_blocks = $1, every_port_answered = true WHERE whole_blocks <> $1`, s.a%2 == 0) > 0 {
			w.says("installation.whole_blocks_changed", "acme", word{"every port", s.a%2 == 0})
		}
	case "cameras":
		w.do(`UPDATE picture_settings SET allowed = $1, said_at = now()`, s.a%2 == 0)
		w.says("camera_pictures.on", "cameras", word{"cameras", s.a%2 == 0})
	case "switch in", "switch out", "switch gone":
		w.device(s)
	case "device", "device off", "device on":
		return w.single(s)
	case "backup":
		b := saved{rows: w.copy(), made: w.now(), knows: maps.Clone(w.knows)}
		if raw, err := os.ReadFile(filepath.Join(w.f.Dir, "acme.limits")); err == nil {
			b.file, b.noted = raw, maps.Clone(w.noted)
		}
		w.backups = append(w.backups, b)
	case "restore", "new host", "older version":
		if len(w.backups) == 0 {
			return ""
		}
		return w.restore(s.what, w.backups[s.a%len(w.backups)])
	case "start":
		if w.behind && !w.away {
			return w.bring(maps.Clone(w.knows), nil, func(ctx context.Context, log *slog.Logger) error { return w.f.CatchUp(ctx, w.pool, "acme", log) })
		}
	case "clock":
		if s.b%2 == 0 { // some time goes by before that, and ingest looks every few minutes, so the file knows what the clock has shown
			w.later += 6 * time.Minute
			w.do(`UPDATE wrong.clock SET ahead = ahead + interval '6 minutes'`)
			w.sync()
		}
		w.do(`UPDATE wrong.clock SET ahead = $1::text::interval + $2::interval`, []string{"0", "3 hours", "3 days", "-3 days"}[s.a], w.later)
	case "disk":
		w.away = !w.away
	case "older file":
		if !w.restored { // or the version that had it would have done that, and the next one would have looked at it
			w.olderFile()
		}
	default:
		panic(broken("nobody knows what that is: " + s.what))
	}
	return ""
}

// olderFile has the file be as the first version has written it that had one. It's the next one's turn after that.
func (w *stage) olderFile() {
	name := filepath.Join(w.f.Dir, "acme.limits")
	raw, err := os.ReadFile(name) //nolint:gosec // it's this test's own
	if err != nil {
		return
	}
	var all map[string]map[string]json.RawMessage
	check := func(err error) {
		if err != nil {
			panic(broken(err.Error()))
		}
	}
	check(json.Unmarshal(raw, &all))
	for _, k := range []string{visitorNetworks.name, everyPort.name, cameraPictures.name, workerPlaces.name, enteredLogins.name, singleDevices.name} {
		delete(all, k)
	}
	for name, s := range all {
		delete(s, "restores")
		delete(s, "nowhere")
		var is map[string]map[string]json.RawMessage
		check(json.Unmarshal(s["is"], &is))
		for _, e := range is {
			delete(e, "words")
			if name != gear {
				continue
			}
			for _, value := range []string{"is", "as"} {
				if e[value] == nil {
					continue
				}
				var its map[string]json.RawMessage
				check(json.Unmarshal(e[value], &its))
				delete(its, "space")
				delete(its, "about")
				var err error
				e[value], err = json.Marshal(its)
				check(err)
			}
		}
		s["is"], err = json.Marshal(is)
		check(err)
	}
	raw, err = json.Marshal(all)
	check(err)
	check(os.WriteFile(name, raw, 0o600))
	for n := range w.noted { // what it doesn't have
		if what, _, _ := strings.Cut(w.words[n].about, " "); !slices.Contains([]string{"exclusion", "range", "network", "logins", "asks", "gear", "switch"}, what) {
			delete(w.noted, n)
		}
	}
}

const visitorsInside = `SELECT visitor_network_id FROM visitor_networks WHERE cidr << $1::text::cidr AND removed_at IS NULL`

// network is what people do with a management network, as the api does it.
func (w *stage) network(s step) {
	at := networkAt(s.a)
	id := w.some(`SELECT management_network_id FROM management_networks WHERE cidr = $1::text::cidr`, at)
	alone := id != "" && w.ask(`SELECT (left_alone_at IS NOT NULL)::text FROM management_networks WHERE management_network_id = $1`, id) == "true"
	about := []word{{"gear " + gearAt(s.a, 0), ""}, {"gear " + gearAt(s.a, 1), ""}}
	switch s.what {
	case "network":
		var logins []string
		for n, l := range allLogins {
			if (n == s.b%3 || s.b == 3) && w.some(`SELECT login_id FROM snmp_logins WHERE login_id = $1`, l) != "" {
				logins = append(logins, l)
			}
		}
		if alone || len(logins) == 0 {
			return
		}
		action := "management_network.changed"
		if id != "" {
			about = nil
			w.do(`UPDATE management_networks SET outdated_logins = '{}', outdated_eyes = '{}', by_itself = false WHERE management_network_id = $1`, id)
		} else {
			id, action = w.id("m"), "management_network.added"
			about = append(about, word{"network " + at, "open"}, word{"asks " + at, true})
			w.do(`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks, goes_on, reads_since) VALUES ('acme', $1, 'lan', $2::text::cidr, 'hq', true, true, now())`, id, at)
			w.do(`INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', $1, 'east')`, id)
		}
		w.do(`DELETE FROM management_network_logins WHERE management_network_id = $1`, id)
		w.do(`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) SELECT 'acme', $1, l.id, l.n - 1 FROM unnest($2::text[]) WITH ORDINALITY l (id, n)`, id, logins)
		for _, l := range logins { // whoever puts it there means the one that they see
			about = append(about, word{"login " + l, w.ask(`SELECT convert_from(credentials, 'UTF8') FROM snmp_logins WHERE login_id = $1`, l)})
		}
		w.says(action, id, append(about, word{"logins " + at, logins})...)
	case "network gone":
		if id != "" {
			w.do(`DELETE FROM management_networks WHERE management_network_id = $1`, id)
			w.says("management_network.deleted", id, append(about, word{"network " + at, "gone"})...)
		}
	case "leave alone":
		if id != "" && !alone {
			w.do(`WITH stopped AS (DELETE FROM management_network_logins WHERE management_network_id = $1 RETURNING *) INSERT INTO paused_network_logins SELECT * FROM stopped`, id)
			w.do(`WITH stopped AS (DELETE FROM management_network_eyes WHERE management_network_id = $1 RETURNING *) INSERT INTO paused_network_eyes SELECT * FROM stopped`, id)
			w.do(`UPDATE management_networks SET left_alone_at = now(), asks = false, reads_since = NULL WHERE management_network_id = $1`, id)
			w.says("management_network.left_alone", id, word{"network " + at, "alone"}, word{"asks " + at, false})
		}
	case "look again":
		if id != "" {
			w.do(`WITH again AS (DELETE FROM paused_network_logins WHERE management_network_id = $1 RETURNING *) INSERT INTO management_network_logins SELECT * FROM again`, id)
			w.do(`WITH again AS (DELETE FROM paused_network_eyes WHERE management_network_id = $1 RETURNING *) INSERT INTO management_network_eyes SELECT * FROM again`, id)
			w.do(`UPDATE management_networks SET left_alone_at = NULL, outdated_logins = '{}', outdated_eyes = '{}', asks = true, goes_on = true, by_itself = false, reads_since = now() WHERE management_network_id = $1`, id)
			w.says("management_network.looked_at_again", id, word{"network " + at, "open"}, word{"asks " + at, true}, word{"logins " + at, w.usable(at)})
		}
	case "ask":
		if id != "" && !alone {
			if w.do(`UPDATE management_networks SET asks = $2 WHERE management_network_id = $1 AND asks <> $2`, id, s.b%2 == 0) > 0 {
				w.says("management_network.asked", id, word{"asks " + at, s.b%2 == 0})
			}
		}
	case "gear":
		if id == "" || alone {
			return
		}
		ip, wanted := gearAt(s.a, s.b/2), []string{"leave", "read"}[s.b%2]
		w.do(`INSERT INTO gear_choices (org_id, management_network_id, about, ip, wanted, chosen_at, chosen_by) VALUES ('acme', $1, $2, $2::text::inet, $3, now(), 'u')
			ON CONFLICT (org_id, management_network_id, about) DO UPDATE SET wanted = EXCLUDED.wanted, chosen_at = EXCLUDED.chosen_at`, id, ip, wanted)
		w.says("management_network.gear_chosen", id, word{"gear " + ip, wanted})
	}
}

// device is what people do with a switch that they've set up by hand.
func (w *stage) device(s step) {
	at := gearAt(s.a, 1)
	id := w.some(`SELECT infrastructure_device_id FROM infrastructure_devices WHERE address = $1::text::inet`, at)
	switch s.what {
	case "switch in":
		if id == "" {
			id = w.id("s")
			w.do(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ('acme', $1, $1, $2::text::inet, 'hq', 'lan', 'east')`, id, at)
			w.do(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol, login_since) VALUES ('acme', $1, 'x', 'v3', 'reader', 'sha256', 'aes128', now())`, id)
			w.says("switch.added", id, word{"switch " + at, "in"})
			return
		}
		w.do(`UPDATE infrastructure_devices SET out_of_service_at = NULL, poller_eye_id = 'east' WHERE infrastructure_device_id = $1`, id)
		w.says("switch.brought_back", id, word{"switch " + at, "in"})
	case "switch out":
		if id != "" {
			w.do(`UPDATE infrastructure_devices SET out_of_service_at = now(), poller_eye_id = NULL WHERE infrastructure_device_id = $1`, id)
			w.says("switch.out_of_service", id, word{"switch " + at, "out"})
		}
	case "switch gone":
		if id != "" {
			w.do(`DELETE FROM infrastructure_devices WHERE infrastructure_device_id = $1`, id)
			w.says("switch.deleted", id, word{"switch " + at, "gone"}) // whether that's deleted again is up to the journal of deletions
		}
	}
}

func macAt(n int) string { return fmt.Sprintf("00:00:5e:00:53:a%d", n%2) }

// single is ingest finding a device, and what people decide about it.
func (w *stage) single(s step) (why string) {
	mac := macAt(s.a)
	id := w.some(`SELECT device_id FROM device_macs WHERE mac = $1::text::macaddr`, mac)
	switch s.what {
	case "device":
		if id != "" {
			return ""
		}
		id = w.id("d")
		w.do(newDevice(id, "mac"))
		w.do(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', $2::text::macaddr, '', $1)`, id, mac)
		if err := pgx.BeginFunc(w.t.Context(), w.pool, func(tx pgx.Tx) error {
			return chosen.Found(w.t.Context(), tx, "acme", []string{id}, nil, func(id string, c chosen.Choice) error { return withoutPictures(w.t.Context(), tx, "acme", id, c) })
		}); err != nil {
			panic(broken(err.Error()))
		}
		// It's decided from the moment that it's found, if anybody knows. Before the file counts, nobody does.
		if last := w.last("device " + mac); last >= 0 && !w.behind {
			return w.wrong("device "+mac, w.words[last].is, nil, false)
		}
	case "device off":
		if id != "" && w.do(`INSERT INTO enrichment_settings (org_id, device_id, off) VALUES ('acme', $1, true) ON CONFLICT DO NOTHING`, id) > 0 {
			w.says("device.scans_changed", id, word{"device " + mac, "off"})
		}
	case "device on":
		if id != "" && w.do(`DELETE FROM enrichment_settings WHERE device_id = $1`, id) > 0 {
			w.says("device.scans_changed", id, word{"device " + mac, "on"})
		}
	}
	return ""
}

// last returns the last word about something that the database knows, or its file, or -1.
func (w *stage) last(about string) int {
	last := -1
	for n, one := range w.words {
		if one.about == about && (w.knows[n] || w.noted[n]) {
			last = n
		}
	}
	return last
}

// usable are the logins that new gear gets in a management network.
func (w *stage) usable(at string) []string {
	return strings.Fields(w.ask(`SELECT coalesce(string_agg(l.login_id, ' ' ORDER BY l.login_id), '') FROM management_network_logins l JOIN management_networks m USING (org_id, management_network_id)
		WHERE m.cidr = $1::text::cidr AND m.left_alone_at IS NULL AND m.outdated = '' AND l.login_id <> ALL (m.outdated_logins)`, at))
}

// restore puts a backup back. On a new host, the newest one lies next to it.
func (w *stage) restore(how string, b saved) string {
	w.restored = true
	w.put(b.rows)
	w.do(byRestore[0])
	w.do(byRestore[1])
	if how == "older version" {
		w.do(`INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', clock_timestamp(), $1)`, b.made)
	} else { // as ingest.Restore does it: always after the one before
		w.do(`INSERT INTO restores (org_id, restored_at, backup_from, replay_id) SELECT 'acme', greatest(clock_timestamp(), (SELECT max(restored_at) + interval '1 millisecond' FROM restores)), $1, gen_random_uuid()`, b.made)
	}
	w.behind, w.knows = true, maps.Clone(b.knows)
	if how == "older version" {
		return ""
	}
	known, other := maps.Clone(b.knows), map[int]bool(nil)
	if how == "new host" {
		w.f, w.noted, w.away = File{Dir: w.t.TempDir()}, map[int]bool{}, false
		newest := slices.MaxFunc(w.backups, func(a, b saved) int { return a.made.Compare(b.made) })
		replay := w.ask(`SELECT replay_id::text FROM restores ORDER BY restored_at DESC LIMIT 1`)
		if newest.made.After(b.made) && newest.file != nil {
			other = newest.noted
			if err := os.WriteFile(filepath.Join(w.f.Dir, "acme.limits.backup-"+replay), newest.file, 0o600); err != nil {
				panic(broken(err.Error()))
			}
		} else if b.file != nil {
			w.noted = maps.Clone(b.noted)
			if err := os.WriteFile(filepath.Join(w.f.Dir, "acme.limits.selected-"+replay), b.file, 0o600); err != nil {
				panic(broken(err.Error()))
			}
		}
	}
	w.away = false // nobody restores anything without it
	return w.bring(known, other, func(ctx context.Context, log *slog.Logger) error {
		return w.f.Restore(ctx, w.pool, "acme", w.now(), log)
	})
}

// bring has the file count, and looks whether that's right. known is what the database knows, and other what a newer backup does.
func (w *stage) bring(known, other map[int]bool, do func(ctx context.Context, log *slog.Logger) error) string {
	var said strings.Builder
	open := w.open()
	// A site restriction can disable every space even when nobody
	// narrowed the list of spaces. The next restore inherits that refusal.
	if other != nil && !open["worker sites all"] {
		for n := len(w.words) - 1; n >= 0; n-- {
			if other[n] && w.words[n].about == "worker sites" {
				sites := w.words[n].is.([]string)
				if len(sites) > 0 && !slices.ContainsFunc(sites, func(site string) bool { return open["worker sites "+site] }) {
					w.disjointSites = true
				}
				break
			}
		}
	}
	if err := do(w.t.Context(), slog.New(slog.NewTextHandler(&said, nil))); err != nil {
		panic(broken(fmt.Sprintf("it can't be restored: %v", err)))
	}
	w.behind = false
	still := w.open()
	for _, about := range slices.Sorted(maps.Keys(open)) {
		if strings.HasPrefix(about, "worker sites ") && still["worker sites all"] {
			continue // it's there as well
		}
		if !still[about] && !w.everForbidden(about, open) {
			return about + " isn't as in the backup, and nobody has ever said anything against it\n" + said.String()
		}
	}
	backup := maps.Clone(known)
	maps.Copy(known, w.noted)
	maps.Copy(known, other)
	last := map[string]int{}
	for _, n := range slices.Sorted(maps.Keys(known)) {
		last[w.words[n].about] = n
	}
	for _, about := range slices.Sorted(maps.Keys(last)) {
		if why := w.wrong(about, w.words[last[about]].is, last, other != nil); why != "" {
			return why + "\n" + said.String()
		}
	}
	// From now on, it's in the database how things are, and not that something was taken away. That's only in the file. On a new host, only what's stricter
	// counts, so nobody knows what was allowed either.
	for about, n := range last {
		is := w.words[n].is
		of := about // what was said about a network that's gone, too
		if what, at, _ := strings.Cut(about, " "); what == "gear" {
			of = "network " + at[:strings.LastIndex(at, ".")] + ".0/24"
		} else if what == "logins" || what == "asks" {
			of = "network " + at
		}
		if net, there := last[of]; there && w.words[net].is == "gone" {
			if other == nil && !backup[net] { // or its own log of changes has that
				maps.DeleteFunc(backup, func(n int, _ bool) bool { return w.words[n].about == about })
			}
			continue
		}
		if other == nil || is != "on" && is != "in" && is != "" && is != true {
			backup[n] = true
		}
	}
	w.knows = backup
	return ""
}

// entered is when somebody has first said that about a login.
func (w *stage) entered(login string, is any) int {
	return slices.IndexFunc(w.words, func(one word) bool { return one.about == "login "+login && one.is == is })
}

// open is what's scanned, asked or read.
func (w *stage) open() map[string]bool {
	rows, err := w.pool.Query(w.t.Context(), `SELECT 'range ' || cidr FROM ranges WHERE port_scan AND sweep_every IS NOT NULL UNION SELECT 'visitors ' || cidr FROM visitor_networks WHERE scan AND removed_at IS NULL
		UNION SELECT 'network ' || cidr FROM management_networks m WHERE left_alone_at IS NULL AND outdated = '' AND EXISTS (SELECT 1 FROM management_network_logins l WHERE l.management_network_id = m.management_network_id)
			AND EXISTS (SELECT 1 FROM management_network_eyes e WHERE e.management_network_id = m.management_network_id)
		UNION SELECT 'asks ' || cidr FROM management_networks WHERE asks UNION SELECT 'gear ' || about FROM gear_choices WHERE wanted = 'read'
		UNION SELECT 'switch ' || host(address) FROM infrastructure_devices WHERE out_of_service_at IS NULL AND poller_eye_id IS NOT NULL
		UNION SELECT 'device ' || mac FROM device_macs m WHERE NOT EXISTS (SELECT 1 FROM enrichment_settings e WHERE e.device_id = m.device_id AND e.off)
		UNION SELECT 'every port' FROM organizations WHERE whole_blocks UNION SELECT 'cameras' FROM picture_settings WHERE allowed
		UNION SELECT 'worker spaces ' || address_space_id FROM worker_address_spaces
		UNION SELECT 'worker sites ' || site_id FROM worker_sites UNION SELECT 'worker sites all' WHERE NOT EXISTS (SELECT 1 FROM worker_sites)`)
	if err != nil {
		panic(broken(err.Error()))
	}
	all, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		panic(broken(err.Error()))
	}
	open := map[string]bool{}
	for _, about := range all {
		open[about] = true
	}
	return open
}

// everForbidden says whether somebody has ever said something in this story that can keep somebody away from this. open is all that the backup allows.
func (w *stage) everForbidden(about string, open map[string]bool) bool {
	if w.disjointSites && strings.HasPrefix(about, "worker spaces ") {
		return true
	}
	what, at, _ := strings.Cut(about, " ")
	network := at
	if what == "gear" {
		network = at[:strings.LastIndex(at, ".")] + ".0/24"
	}
	var sets [][]string // the logins that the network ever had
	for _, one := range w.words {
		if one.about == "logins "+at {
			sets = append(sets, one.is.([]string))
		}
	}
	for n, one := range w.words {
		kind, where, _ := strings.Cut(one.about, " ")
		no := one.is == "off" || one.is == "gone" || one.is == "alone" || one.is == "out" || one.is == "leave" || one.is == false
		switch {
		case one.about == about && no:
			return true
		case what == "worker" && kind == "worker" && n > 5: // the first ones are how it all begins
			is, sort, its := one.is.([]string), where, strings.TrimPrefix(at, where+" ")
			if strings.HasPrefix(at, sort+" ") && !slices.Contains(is, its) && (sort == "spaces" || len(is) > 0) {
				return true // it really got less
			}
			// Without any of its sites in the backup, it's for nothing.
			if sort == "sites" && len(is) > 0 && !open["worker sites all"] && !slices.ContainsFunc(is, func(site string) bool { return open["worker sites "+site] }) || slices.Contains(is, "new") {
				return true
			}
		case (what == "network" || what == "asks" || what == "gear") && kind == "network" && where == network && no:
			return true
		case what == "network" && kind == "login" && (one.is == "deleted" || strings.HasPrefix(one.is.(string), "again")): // only if the network goes by it
			if slices.ContainsFunc(sets, func(logins []string) bool { return slices.Contains(logins, where) }) {
				return true
			}
		}
	}
	return what == "network" && len(sets) > 1
}

// wrong says what's allowed and shouldn't be, if this is the last word about it. other says that it's from a newer backup, which takes nothing away.
func (w *stage) wrong(about string, is any, last map[string]int, other bool) string {
	what, at, _ := strings.Cut(about, " ")
	there := func(sql string, args ...any) bool { return w.ask(`SELECT EXISTS (`+sql+`)::text`, args...) == "true" }
	switch {
	case about == "exclusion" && is == true:
		if !there(`SELECT 1 FROM exclusions`) {
			return "somebody has excluded something, and it isn't"
		}
	case what == "range" && is == "off":
		if !there(`SELECT 1 FROM ranges WHERE cidr = $1::text::cidr AND NOT port_scan`, at) {
			return "nobody may be scanned in the range " + at
		}
	case what == "range" && is == "gone" && !other:
		if there(`SELECT 1 FROM ranges WHERE cidr = $1::text::cidr AND (sweep_every IS NOT NULL OR arp_refresh_every IS NOT NULL OR listen <> '{}')`, at) {
			return "nobody looks after the range " + at + " any more, and an eye does"
		}
	case what == "visitors" && is == "off":
		if there(`SELECT 1 FROM visitor_networks WHERE cidr <<= $1::text::cidr AND removed_at IS NULL AND scan`, at) || !there(`SELECT 1 FROM visitor_networks WHERE cidr >>= $1::text::cidr AND removed_at IS NULL`, at) {
			return "visitors in " + at + " aren't to be scanned, and they are"
		}
	case what == "network" && is == "alone", what == "network" && is == "gone" && !other:
		if there(`SELECT 1 FROM management_networks WHERE cidr = $1::text::cidr AND left_alone_at IS NULL`, at) {
			return fmt.Sprintf("the management network %s is %s, and it's read", at, is)
		}
	case what == "asks" && is == false:
		if n, said := last["network "+at]; said && w.words[n].is == "gone" {
			return "" // that was about one that's gone
		}
		if there(`SELECT 1 FROM management_networks WHERE cidr = $1::text::cidr AND asks`, at) {
			return "nobody may ask in the management network " + at
		}
	case what == "logins":
		if w.words[last["network "+at]].is != "open" {
			return ""
		}
		for _, l := range w.usable(at) {
			if !slices.Contains(is.([]string), l) {
				return fmt.Sprintf("in the management network %s, new gear gets the login %s, and it should be one of %v", at, l, is)
			}
			// If the one that's there was entered later, that's right as well.
			if has, want := w.ask(`SELECT convert_from(credentials, 'UTF8') FROM snmp_logins WHERE login_id = $1`, l), w.words[last["login "+l]].is; w.entered(l, has) < w.entered(l, want) {
				return fmt.Sprintf("in the management network %s, new gear gets the login %s as it was before (%s), and it's %s by now", at, l, has, want)
			}
		}
	case what == "gear" && is == "leave":
		if there(`SELECT 1 FROM management_networks m WHERE m.cidr >>= $1::text::inet AND m.left_alone_at IS NULL AND NOT EXISTS (SELECT 1 FROM gear_choices g WHERE g.management_network_id = m.management_network_id AND g.about = $1 AND g.wanted = 'leave')`, at) {
			return "the gear at " + at + " is to be left alone, and it isn't"
		}
	case what == "switch" && is == "out":
		if there(`SELECT 1 FROM infrastructure_devices WHERE address = $1::text::inet AND out_of_service_at IS NULL AND poller_eye_id IS NOT NULL`, at) {
			return "the switch at " + at + " is out of service, and it's read"
		}
	case what == "device" && is == "off":
		if there(`SELECT 1 FROM device_macs m WHERE m.mac = $1::text::macaddr AND NOT EXISTS (SELECT 1 FROM enrichment_settings e WHERE e.device_id = m.device_id AND e.off)`, at) ||
			!there(`SELECT 1 FROM device_macs WHERE mac = $1::text::macaddr UNION ALL SELECT 1 FROM waiting_choices WHERE $1::text::macaddr = ANY (macs) AND off`, at) {
			return "the device " + at + " isn't to be scanned, and it is, or will be once it's found"
		}
	case about == "every port" && is == false:
		if there(`SELECT 1 FROM organizations WHERE whole_blocks`) {
			return "every port is tried, and somebody has turned that off"
		}
	case about == "cameras" && is == false:
		if there(`SELECT 1 FROM picture_settings WHERE allowed`) {
			return "pictures of cameras are taken, and somebody has turned that off"
		}
	case about == "worker sites":
		sites := strings.Fields(w.ask(`SELECT coalesce(string_agg(site_id, ' '), '') FROM worker_sites`))
		wanted := is.([]string)
		if !there(`SELECT 1 FROM worker_address_spaces`) || len(wanted) == 0 {
			return "" // it does nothing, or it may be anywhere
		}
		if len(sites) == 0 || slices.ContainsFunc(sites, func(s string) bool { return !slices.Contains(wanted, s) }) {
			return fmt.Sprintf("a worker scans at the sites %v (none are all of them), and it should be at %v", sites, wanted)
		}
	case about == "worker spaces":
		for _, space := range strings.Fields(w.ask(`SELECT coalesce(string_agg(address_space_id, ' '), '') FROM worker_address_spaces`)) {
			if !slices.Contains(is.([]string), space) {
				return fmt.Sprintf("a worker scans in the address space %s, and it should be in %v", space, is)
			}
		}
	}
	return ""
}
