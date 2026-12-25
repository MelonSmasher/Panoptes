//go:build integration

package autotags

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/notifier/rules"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
)

var start = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// rig is the organization "acme", with an index of the test's own.
type rig struct {
	t    *testing.T
	pool *pgxpool.Pool
	r    *Runner
	now  time.Time
	// ports is what the index has of acme's devices, seq how far it has heard of changes, and deaf are those that it
	// doesn't hear of.
	ports map[string]int
	seq   int64
	deaf  map[string]bool
}

func newRig(t *testing.T) *rig {
	t.Helper()
	at := os.Getenv("PANOPTES_TEST_OS")
	if at == "" {
		t.Fatal("integration tests need PANOPTES_TEST_OS, the address of a test OpenSearch")
	}
	client, err := opensearch.New(opensearch.Config{URLs: []string{at}})
	if err != nil {
		t.Fatal(err)
	}
	name := strings.ToLower(cmp.Or(os.Getenv("PANOPTES_TEST_PREFIX"), "panoptes_test") + "_autotags_" + rand.Text())
	body := hostindex.Index(query.Default(), indexer.Phase)
	settings := body["settings"].(hostindex.Object)
	settings["index.number_of_shards"], settings["index.number_of_replicas"] = 1, 0
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_ = client.Do(ctx, http.MethodDelete, "/"+name, nil, nil)
	})
	if err := client.Do(t.Context(), http.MethodPut, "/"+name, body, nil); err != nil {
		t.Fatal(err)
	}
	g := &rig{t: t, pool: dbtest.New(t).App, now: start, ports: map[string]int{}, deaf: map[string]bool{}}
	g.r = &Runner{Pool: g.pool, Index: rules.Index{Client: client, Name: name}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return g.now }}
	g.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme'), ('other', 'Other')`)
	g.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'sam', 'sam', 'admin', '$argon2id$x')`)
	return g
}

func (g *rig) exec(sql string, args ...any) {
	g.t.Helper()
	if _, err := g.pool.Exec(g.t.Context(), sql, args...); err != nil {
		g.t.Fatalf("%s: %v", sql, err)
	}
}

func (g *rig) rule(id, tag, text string) {
	g.t.Helper()
	g.exec(`INSERT INTO tag_rules (org_id, rule_id, tag, query, normalized, enabled, updated_at, meaning) VALUES ('acme', $1, $2, $3, $4, true, $5, $6)
		ON CONFLICT (org_id, rule_id) DO UPDATE SET tag = $2, query = $3, normalized = $4, updated_at = $5, tried_at = NULL, settled = false`, id, tag, text, parse(g.t, text).Normalized, g.now, query.Meaning)
}

// known puts a device into the database, or says that something about it is new. The index doesn't hear of it.
func (g *rig) known(org string, ids ...string) {
	g.t.Helper()
	g.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT $1, id, 1, 'mac', 'active', $3, false, $3, $3, $3 FROM unnest($2::text[]) id ON CONFLICT (org_id, device_id) DO UPDATE SET version = devices.version + 1`, org, ids, start)
}

// index has the index know devices as they are now, with these ports open.
func (g *rig) index(org string, port int, ids ...string) {
	g.t.Helper()
	if org == "acme" {
		for _, id := range ids {
			g.ports[id] = port
		}
	}
	rows, _ := g.pool.Query(g.t.Context(), `SELECT device_id, version FROM devices WHERE org_id = $1 AND device_id = ANY($2)`, org, ids)
	var writes []opensearch.Write
	var id string
	var version int64
	if _, err := pgx.ForEachRow(rows, []any{&id, &version}, func() error {
		d := indexer.Device{State: indexer.State{Key: indexer.Key{OrgID: org, DeviceID: id}, Version: version}, FirstSeen: start, LastSeen: g.now}
		if port != 0 {
			d.Services = []indexer.Service{{Port: port, Transport: "tcp", Protocol: "x", Source: "active", FirstSeen: start, LastSeen: g.now}}
		}
		doc, err := json.Marshal(indexer.Project(d))
		writes = append(writes, opensearch.Write{Index: g.r.Index.Name, ID: org + "." + id, Version: version, Doc: doc})
		return err
	}); err != nil {
		g.t.Fatal(err)
	}
	g.write(writes...)
}

func (g *rig) write(writes ...opensearch.Write) {
	g.t.Helper()
	for i, err := range g.r.Index.Client.Bulk(g.t.Context(), writes) {
		if err != nil {
			g.t.Fatalf("%s: %v", writes[i].ID, err)
		}
	}
	if err := g.r.Index.Client.Do(g.t.Context(), http.MethodPost, "/"+g.r.Index.Name+"/_refresh", nil, nil); err != nil {
		g.t.Fatal(err)
	}
}

// has is a device with a port, in the database and in the index.
func (g *rig) has(port int, ids ...string) {
	g.t.Helper()
	g.known("acme", ids...)
	g.index("acme", port, ids...)
}

func (g *rig) check() {
	g.t.Helper()
	if err := g.r.Check(g.t.Context()); err != nil {
		g.t.Fatal(err)
	}
	g.hears()
}

// hears has the index hear of what's new, as the indexer does.
func (g *rig) hears() {
	g.t.Helper()
	rows, _ := g.pool.Query(g.t.Context(), `SELECT seq, split_part(subject, '.', 3) FROM outbox WHERE seq > $1 AND subject LIKE 'idx.acme.%' ORDER BY seq`, g.seq)
	byPort := map[int][]string{}
	var id string
	if _, err := pgx.ForEachRow(rows, []any{&g.seq, &id}, func() error {
		if !g.deaf[id] {
			byPort[g.ports[id]] = append(byPort[g.ports[id]], id)
		}
		return nil
	}); err != nil {
		g.t.Fatal(err)
	}
	for port, ids := range byPort {
		g.index("acme", port, ids...)
	}
}

// after looks again a while later.
func (g *rig) after(d time.Duration) {
	g.t.Helper()
	g.now = g.now.Add(d)
	g.check()
}

// want checks which devices have which tags, as the index will hear of it.
func (g *rig) want(what string, want ...string) {
	g.t.Helper()
	rows, _ := g.pool.Query(g.t.Context(), `SELECT DISTINCT org_id, device_id FROM tag_rule_matches`)
	keys, err := pgx.CollectRows(rows, pgx.RowToStructByPos[indexer.Key])
	if err != nil {
		g.t.Fatal(err)
	}
	devices, err := indexer.NewPostgres(g.pool).Devices(g.t.Context(), keys)
	if err != nil {
		g.t.Fatal(err)
	}
	var got []string
	for _, d := range devices {
		if tags := indexer.Project(d).RuleTags; len(tags) > 0 {
			got = append(got, d.DeviceID+" "+strings.Join(tags, ","))
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		g.t.Errorf("%s: %q, want %q", what, got, want)
	}
}

// waits returns once somebody waits for a lock.
func (g *rig) waits() {
	g.t.Helper()
	for begun := time.Now(); g.text(`SELECT count(*)::text FROM pg_stat_activity WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0`) == "0"; time.Sleep(5 * time.Millisecond) {
		if time.Since(begun) > 20*time.Second {
			g.t.Fatal("nobody waits for a lock")
		}
	}
}

func (g *rig) text(sql string, args ...any) (s string) {
	g.t.Helper()
	if err := g.pool.QueryRow(g.t.Context(), sql, args...).Scan(&s); err != nil {
		g.t.Fatalf("%s: %v", sql, err)
	}
	return s
}

func TestIntegrationTagsComeAndGo(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.has(502, "plc1", "plc2")
	g.has(80, "web")
	g.known("other", "plc1")
	g.index("other", 502, "plc1")
	g.r.Every = time.Hour
	g.rule("r1", "industrial", "port:502")
	version := g.text(`SELECT version::text FROM devices WHERE org_id = 'acme' AND device_id = 'plc1'`)
	g.check()
	g.want("at first", "plc1 industrial", "plc2 industrial")
	if v := g.text(`SELECT version::text FROM devices WHERE org_id = 'acme' AND device_id = 'plc1'`); v == version {
		t.Error("the index wouldn't take the new tag")
	}
	if s := g.text(`SELECT string_agg(subject, ' ' ORDER BY subject) FROM outbox`); s != "idx.acme.plc1 idx.acme.plc2" {
		t.Errorf("the index hears of %s", s)
	}
	// Whoever may only see some address spaces doesn't hear of it: what the search found can be in another one.
	some, err := indexer.NewPostgres(g.pool).DevicesWithin(t.Context(), []indexer.Key{{OrgID: "acme", DeviceID: "plc1"}}, []string{"lan"})
	if err != nil || len(some) != 1 || len(some[0].GivenTags) > 0 {
		t.Errorf("a lookup key for one address space hears of %+v, %v", some, err)
	}
	if n := g.text(`SELECT count(*)::text FROM device_tags`); n != "0" {
		t.Errorf("%s tags are among people's", n)
	}

	// Nothing is different, so nothing is written.
	g.exec(`DELETE FROM outbox`)
	g.after(g.r.Every)
	if n := g.text(`SELECT count(*)::text FROM outbox`); n != "0" {
		t.Errorf("%s messages about nothing", n)
	}

	// A port that's closed for less than a week keeps the tag, and then it counts from the start again.
	step := func(d time.Duration) {
		for ; d > 0; d -= g.r.Every {
			g.after(g.r.Every)
		}
	}
	g.has(80, "plc2")
	step(6 * 24 * time.Hour)
	g.want("six days later", "plc1 industrial", "plc2 industrial")
	g.has(502, "plc2")
	g.after(g.r.Every)
	g.has(80, "plc2")
	step(6 * 24 * time.Hour)
	g.want("and again", "plc1 industrial", "plc2 industrial")
	step(25 * time.Hour)
	g.want("after a week", "plc1 industrial")
}

// Several rules can give the same tag. It goes when none does any more, and the index only hears of what it can see.
func TestIntegrationTwoRulesWithATag(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.has(502, "plc")
	g.rule("r1", "Industrial", "port:502")
	g.rule("r2", "industrial", "port:>500")
	g.check()
	g.want("both", "plc Industrial")
	g.exec(`DELETE FROM outbox`)
	g.exec(`UPDATE tag_rules SET enabled = false, updated_at = $1, tried_at = NULL, settled = false WHERE rule_id = 'r2'`, g.now)
	g.check()
	g.want("without the second", "plc Industrial")
	if n := g.text(`SELECT count(*)::text FROM outbox`); n != "0" {
		t.Errorf("%s messages, and nobody sees a difference", n)
	}
	// If it's the first one that goes, it's written in another way from then on, and that can be seen.
	g.exec(`UPDATE tag_rules SET enabled = NOT enabled, updated_at = updated_at + interval '1 second', tried_at = NULL, settled = false`)
	g.exec(`UPDATE tag_rules SET tried_at = $1 WHERE rule_id = 'r1'`, g.now)
	g.check() // the second one is back
	g.exec(`DELETE FROM outbox`)
	g.exec(`UPDATE tag_rules SET tried_at = NULL WHERE rule_id = 'r1'`)
	g.check()
	g.want("without the first", "plc industrial")
	if n := g.text(`SELECT count(*)::text FROM outbox`); n != "1" {
		t.Errorf("%s messages, and it's written in another way", n)
	}
	g.exec(`UPDATE tag_rules SET deleted_at = $1, updated_at = $1, tried_at = NULL WHERE rule_id = 'r2'`, g.now)
	g.check()
	g.want("without either")
	if s := g.text(`SELECT string_agg(rule_id, ' ') FROM tag_rules`); s != "r1" {
		t.Errorf("the rules %s are left", s)
	}
}

// While the index is away, is being built again, or is behind, no time passes for a tag.
func TestIntegrationNoTimePassesWithoutAGoodLook(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.has(502, "behind", "missing", "away", "closed")
	g.r.Every = time.Hour
	g.rule("r1", "industrial", "port:502")
	g.check()
	all := []string{"away industrial", "behind industrial", "closed industrial", "missing industrial"}
	g.want("at first", all...)

	// The index doesn't answer for a month.
	client := g.r.Index.Client
	g.r.Index.Client = nil
	for range 5 {
		g.now = g.now.Add(6 * 24 * time.Hour)
		if err := g.r.Check(t.Context()); err == nil {
			t.Fatal("nobody hears that there's no index")
		}
	}
	if p := g.text(`SELECT problem FROM tag_rules`); p != rules.ErrNoIndex.Error() {
		t.Errorf("the problem is %q", p)
	}
	g.r.Index.Client = client

	// Then it has an old document of one, none of another, and has seen that the third one's port is closed.
	g.has(80, "closed")
	g.deaf["behind"] = true
	g.known("acme", "behind")
	g.write(opensearch.Write{Index: g.r.Index.Name, ID: "acme.missing", Version: 100})
	g.after(g.r.Every)
	g.want("after the first look", all...)
	if p := g.text(`SELECT problem FROM tag_rules`); p != "" {
		t.Errorf("the problem is still %q", p)
	}
	for range 8 * 24 {
		g.after(g.r.Every)
	}
	g.want("after a week of looks", "away industrial", "behind industrial", "missing industrial")
	// Looks that are far apart don't count for more than the time in which somebody would have looked.
	g.has(80, "away")
	for range 5 {
		g.after(3 * 24 * time.Hour)
	}
	g.want("after five looks in two weeks", "away industrial", "behind industrial", "missing industrial")
	// Once the index has caught up, they go as well.
	g.index("acme", 80, "behind")
	for range 8 * 24 {
		g.after(g.r.Every)
	}
	g.want("in the end", "missing industrial")
}

// Somebody who changes a search has seen who'd lose the tag. So those lose it at once, as soon as the index can tell.
func TestIntegrationAnotherSearch(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.has(502, "a", "b", "hidden")
	g.has(102, "c")
	g.rule("r1", "industrial", "port:502")
	g.check()
	g.deaf["b"] = true
	g.known("acme", "b") // the index is behind
	g.exec(`UPDATE devices SET status = 'retired' WHERE device_id = 'hidden'`)
	g.now = g.now.Add(time.Minute)
	g.rule("r1", "plc", "port:102")
	g.check()
	g.want("right away", "b plc", "c plc")
	g.deaf["b"] = false
	g.index("acme", 502, "b")
	g.after(DefaultEvery)
	g.want("a look later", "c plc")

	// What a search found before somebody changed it again doesn't count.
	g.now = g.now.Add(time.Minute)
	g.rule("r1", "plc", "port:502")
	g.r.between = func() {
		g.r.between = nil
		g.now = g.now.Add(time.Second)
		g.rule("r1", "web", "port:80")
	}
	g.check()
	g.want("in between", "c web")
	g.check()
	g.want("after that")
}

// If the index is behind with one device, that's no reason to take the 7 days from the others, which the changed search has
// found.
func TestIntegrationAnotherSearchForEachByItself(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.has(502, "a", "b")
	g.rule("r1", "industrial", "port:502")
	g.check()
	g.has(80, "a")
	g.deaf["a"] = true
	g.known("acme", "a") // the index is behind
	g.now = g.now.Add(time.Minute)
	g.rule("r1", "industrial", "port:502 OR port:102")
	g.check()
	g.want("right away", "a industrial", "b industrial")
	g.has(80, "b")
	g.after(DefaultEvery)
	g.want("once the port of the other one is closed", "a industrial", "b industrial")
	g.deaf["a"] = false
	g.index("acme", 80, "a")
	g.after(DefaultEvery)
	g.want("once the index has caught up", "b industrial")
}

// The index can hear of a device between the two searches. Then it's found, and its 7 days start over.
func TestIntegrationFoundTheSecondTime(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.has(502, "a")
	g.rule("r1", "industrial", "port:502")
	g.check()
	g.has(80, "a")
	g.after(DefaultEvery)
	missed := func() string { return g.text(`SELECT missed::text FROM tag_rule_matches`) }
	if got := missed(); got != "600" {
		t.Errorf("after a miss, it's %s", got)
	}
	g.exec(`UPDATE tag_rule_matches SET missed = $1`, int(KeepFor.Seconds())-60)
	g.r.once = func() {
		g.r.once = nil
		g.has(502, "a")
	}
	g.after(DefaultEvery)
	if got := missed(); got != "0" {
		t.Errorf("once it's found, it's %s", got)
	}
	g.has(80, "a")
	g.after(DefaultEvery)
	g.want("after another miss", "a industrial")
}

// If the index doesn't have everything about a device, a search that doesn't find it says nothing: OpenSearch may have
// refused its document, or it has more services than fit in.
func TestIntegrationWhatTheIndexLacks(t *testing.T) {
	t.Parallel()
	for _, lacks := range []string{"some", "details", "all"} {
		t.Run(lacks, func(t *testing.T) {
			t.Parallel()
			g := newRig(t)
			g.has(502, "a", "b", "c")
			g.rule("r1", "industrial", "port:502")
			g.check()
			g.has(0, "a", "b")
			g.exec(`INSERT INTO search_gaps (org_id, device_id, version, lacks, services, since) SELECT org_id, device_id, version, $1, 1, $2 FROM devices WHERE device_id = 'a'`, lacks, g.now)
			g.exec(`UPDATE tag_rule_matches SET missed = $1`, int(KeepFor.Seconds())-1)
			g.after(DefaultEvery)
			g.want("after a week", "a industrial", "c industrial")
			g.now = g.now.Add(time.Minute)
			g.rule("r1", "industrial", "port:502 OR port:102")
			g.check()
			g.want("with another search", "a industrial", "c industrial")
			g.exec(`DELETE FROM search_gaps`)
			g.after(DefaultEvery)
			g.want("once the index has everything", "c industrial")
		})
	}
}

func TestIntegrationNotThisOne(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.has(502, "a", "b", "c", "part")
	g.rule("r1", "industrial", "port:502")
	except := func(id string) {
		g.exec(`INSERT INTO tag_rule_exceptions (org_id, rule_id, device_id, excepted_by, excepted_at) VALUES ('acme', 'r1', $1, 'sam', $2)`, id, g.now)
	}
	except("a")
	g.check()
	g.want("without one", "b industrial", "c industrial", "part industrial")
	// Somebody says so after the search has run.
	g.has(502, "d")
	g.r.between = func() { except("d") }
	g.after(DefaultEvery)
	g.want("and another", "b industrial", "c industrial", "part industrial")
	g.r.between = nil

	// It goes along when devices are merged, and so does the tag.
	merge := func(from, into string) {
		g.exec(`UPDATE devices SET status = 'merged', merged_into = $2 WHERE device_id = $1`, from, into)
		g.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, $2, $3)`, from, into, g.now)
		g.write(opensearch.Write{Index: g.r.Index.Name, ID: "acme." + from, Version: 100})
	}
	merge("a", "b")
	g.has(80, "web")
	merge("part", "web")
	g.check()
	g.want("after two merges", "c industrial", "web industrial")
	g.after(DefaultEvery)
	g.want("and later", "c industrial", "web industrial")
}

// Somebody undoes a merge while the loop waits for the two devices. Then each keeps its own.
func TestIntegrationAMergeIsUndoneMeanwhile(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.has(502, "a")
	g.has(80, "b")
	g.rule("r1", "industrial", "port:502")
	g.check()
	g.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'a', 'b', $1)`, g.now)
	tx, err := g.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(t.Context(), `WITH pair AS (SELECT 1 FROM devices ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE) DELETE FROM device_aliases WHERE (SELECT count(*) FROM pair) = 2`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- g.r.Check(t.Context()) }()
	g.waits()
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	g.want("after that", "a industrial")
}

func TestIntegrationTooManyForATag(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.has(502, "a")
	g.rule("r1", "industrial", "port:502")
	g.check()
	g.rule("r1", "industrial", "tag:x")
	g.exec(`UPDATE tag_rules SET normalized = 'nosuchfilter:1'`)
	g.after(DefaultEvery)
	g.want("a search that doesn't work any more", "a industrial")
	if p := g.text(`SELECT problem FROM tag_rules`); !strings.Contains(p, "doesn't work any more") {
		t.Errorf("the problem is %q", p)
	}
}

// Ingest locks devices by ID, byte by byte. In another order, each of the two could have what the other one waits for.
func TestIntegrationDevicesAreLockedInOrder(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.has(502, "B", "a", "c")
	g.rule("r1", "industrial", "port:502")
	tx, err := g.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(t.Context(), `SELECT FROM devices WHERE device_id = 'a' FOR NO KEY UPDATE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- g.r.Check(t.Context()) }()
	g.waits()
	if free := g.text(`SELECT string_agg(device_id, ' ') FROM (SELECT device_id FROM devices FOR NO KEY UPDATE SKIP LOCKED) d`); free != "c" {
		t.Errorf("it waits for a, and nobody has locked %q; want c", free)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Ingest works on the same devices meanwhile, and takes its locks in the same order.
func TestIntegrationTagsDuringOtherWork(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	const count = 500
	ids := make([]string, count)
	for n := range ids {
		ids[n] = fmt.Sprintf("d%03d", n)
	}
	g.has(502, ids...)
	g.rule("r1", "industrial", "port:502")
	stop := make(chan struct{})
	var others sync.WaitGroup
	for range 3 {
		others.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := pgx.BeginFunc(t.Context(), g.pool, func(tx pgx.Tx) error {
					if _, err := tx.Exec(t.Context(), `SELECT 1 FROM devices WHERE org_id = 'acme' ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE`); err != nil {
						return err
					}
					_, err := tx.Exec(t.Context(), `UPDATE devices SET version = version + 1 WHERE org_id = 'acme'`)
					return err
				}); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	g.check()
	g.exec(`UPDATE tag_rules SET enabled = false, updated_at = $1, tried_at = NULL, settled = false`, g.now.Add(time.Second))
	n := g.text(`SELECT count(*)::text FROM tag_rule_matches`)
	g.check()
	close(stop)
	others.Wait()
	if n != fmt.Sprint(count) {
		t.Errorf("%s devices had the tag", n)
	}
	g.want("in the end")
}

// late returns a client for the test's OpenSearch that runs out of time with every search that has a text in it, as long as on is
// set. OpenSearch answers all the same then, with what it has found by that time.
func late(t *testing.T, text string, on *atomic.Bool) *opensearch.Client {
	t.Helper()
	target, err := url.Parse(os.Getenv("PANOPTES_TEST_OS"))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err == nil && on.Load() && strings.Contains(r.URL.Path, "_search") && strings.Contains(string(body), text) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"timed_out": true, "hits": {"total": {"value": 0}, "hits": []}}`)
			return
		}
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	client, err := opensearch.New(opensearch.Config{URLs: []string{server.URL}})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// The index ran out of time and has only looked at some devices. Nobody loses a tag for that, not even if the search is a new one.
func TestIntegrationCutOffSearch(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.has(502, "a", "b")
	g.rule("r1", "industrial", "port:502")
	g.check()
	var on atomic.Bool
	g.exec(`UPDATE tag_rule_matches SET missed = $1`, int(KeepFor.Seconds())-1)
	// Any search by the port, and then only what's asked about the one that the first search didn't find.
	for _, text := range []string{"502", "acme.b"} {
		g.r.Index.Client = late(t, text, &on)
		on.Store(true)
		g.after(DefaultEvery)
		g.want("cut off at "+text, "a industrial", "b industrial")
		if p := g.text(`SELECT problem FROM tag_rules`); p != rules.ErrLate.Error() {
			t.Errorf("cut off at %s, the problem is %q", text, p)
		}
		on.Store(false)
		g.has(80, "b")
	}
}
