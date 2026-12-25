//go:build integration

package vulns

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/vulns/bundle"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// The upgrade comes while the old process is at work on the first device that the organization has ever had.
func TestIntegrationUpgradeDuringTheFirstDevice(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"))
	before, after := NewEngine(w.pool, w.e.cfg, slog.New(slog.DiscardHandler)), NewEngine(w.pool, w.e.cfg, slog.New(slog.DiscardHandler))
	before.rules, after.rules = 7, 8
	if _, err := before.Renew(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.device("d1")
	w.bind("d1", "192.0.2.1")
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")

	// Somebody is writing the same match, so the old one stops there.
	block, err := w.pool.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = block.Rollback(context.WithoutCancel(w.ctx)) }()
	if _, err := block.Exec(w.ctx, `INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, first_matched_at)
		VALUES ('acme', 'lan', '192.0.2.1', 'tcp', 80, 'CVE-2024-0001', 'likely', '{}', '', '', '{}', $1)`, w.now); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := before.Step(w.ctx, 1)
		result <- err
	}()
	for deadline := time.Now().Add(20 * time.Second); len(w.lines(`SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING (pid) WHERE NOT l.granted AND a.datname = current_database()`)) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("it doesn't get to the match")
		}
	}
	if n, err := after.Renew(w.ctx); err != nil || n != 1 {
		t.Errorf("the new one has %d devices compared again: %v", n, err)
	}
	if err := block.Rollback(w.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	w.want("what's left for the new one", w.lines(`SELECT device_id FROM vuln_queue`), "d1")
}

// Processes with different rules work on one database, and each is stopped between any two of its statements,
// while devices and data change under them. Panoptes is upgraded meanwhile, and somebody returns to the version
// before. Once only one process is left, and it has nothing more to do, everything has to be what its rules make
// of what's there.
func TestIntegrationRandomUpgrades(t *testing.T) {
	t.Parallel()
	env := func(name string, def int) int {
		if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
			return n
		}
		return def
	}
	d := dbtest.New(t)
	w := worldOn(t, d)
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	h := &hall{t: t, w: w, owner: d.Owner(t), public: public}
	for i := range 3 { // bundles with different data, but never fewer CVEs than there are, because they're refused then
		w.step(24 * time.Hour)
		w.load(w.record("CVE-2024-0001", "server", []string{"2.0", "1.5", "3.0"}[i], "high"), w.record("CVE-2024-0002", []string{"server", "library", "tool"}[i], "2.0", "low"),
			w.record("CVE-2024-0003", "library", []string{"", "1.5", "2.0"}[i], "low"), w.record("CVE-2024-0004", "server", "2.0", "low"))
		w.kev("CVE-2024-9999", fmt.Sprintf("CVE-2024-000%d", i+1))
		w.epss(map[string]float32{"CVE-2024-0001": 0.1})
		file := filepath.Join(t.TempDir(), "bundle")
		if _, err := bundle.Write(w.ctx, w.pool, private, file, w.now); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(file) //nolint:gosec // the test's own
		if err != nil {
			t.Fatal(err)
		}
		h.bundles = append(h.bundles, b)
	}
	first := env("VULNS_SEED", 1)
	for seed := first; seed < first+env("VULNS_ROUNDS", 20); seed++ {
		h.round(rand.New(rand.NewPCG(uint64(seed), 1))) //nolint:gosec // it's to be the same each time
		if t.Failed() {
			t.Fatalf("failing seed: VULNS_SEED=%d VULNS_ROUNDS=1", seed)
		}
	}
}

// actor does something with the database, one statement at a time, whenever the test lets it. It's the tracer of
// its own connections.
type actor struct {
	name  string
	e     *Engine
	pool  *pgxpool.Pool
	stop  context.CancelFunc
	ready chan struct{} // it's before a statement
	allow chan struct{}
	done  chan error
	// stands says that it's before a statement, and that the test knows. next is the statement.
	stands bool
	next   string
}

type loose struct{} // in a context: don't stop for these

// TraceQueryStart waits until the test lets the statement go.
func (a *actor) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if ctx.Value(loose{}) != nil {
		return ctx
	}
	a.next = d.SQL // whoever reads it has heard that it's ready
	select {
	case a.ready <- struct{}{}:
	case <-ctx.Done():
		return ctx
	}
	select {
	case <-a.allow:
	case <-ctx.Done():
	}
	return ctx
}

// TraceQueryEnd implements pgx.QueryTracer.
func (a *actor) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// hall is where they all are.
type hall struct {
	t       *testing.T
	w       *world
	owner   *pgxpool.Pool
	public  ed25519.PublicKey
	bundles [][]byte

	rnd     *rand.Rand
	actors  []*actor
	newest  int // the highest number of rules that there's been
	devices int
	log     []string
}

func (h *hall) note(format string, args ...any) { h.log = append(h.log, fmt.Sprintf(format, args...)) }

// played are rules that find something else for each number: each leaves out some CVEs, and says so of the others.
func played(rules int) func(s match.Software, cve string, nvd, vendor []match.Configuration) (match.Match, bool) {
	return func(s match.Software, cve string, nvd, vendor []match.Configuration) (match.Match, bool) {
		m, ok := s.Weigh(nvd, vendor)
		m.CPE += fmt.Sprintf(" by rules %d", rules)
		return m, ok && int(cve[len(cve)-1])%3 != rules%3
	}
}

// start brings up a process with these rules.
func (h *hall) start(rules int) {
	h.t.Helper()
	h.newest = max(h.newest, rules)
	h.note("a process with rules %d starts", rules)
	a := &actor{name: fmt.Sprintf("rules %d (%d)", rules, len(h.log)), ready: make(chan struct{}), allow: make(chan struct{}), done: make(chan error, 1)}
	cfg := h.w.pool.Config()
	cfg.ConnConfig.Tracer, cfg.ConnConfig.RuntimeParams["application_name"] = a, a.name
	cfg.MaxConns = 2
	pool, err := pgxpool.NewWithConfig(h.w.ctx, cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	a.pool, a.e = pool, NewEngine(pool, h.w.e.cfg, slog.New(slog.DiscardHandler))
	a.e.rules, a.e.weigh, a.e.cfg.Turn = rules, played(rules), []int{1, 4, 10_000}[h.rnd.IntN(3)]
	ctx, cancel := context.WithCancel(h.w.ctx)
	a.stop = cancel
	often := 2 + h.rnd.IntN(6)
	go func() {
		a.done <- func() error {
			for n := 0; ; n++ {
				if n%often == 0 { // as run does every minute
					if _, err := a.e.Renew(ctx); err != nil {
						return err
					}
				}
				if _, err := a.e.Step(ctx, 1+n%3); err != nil {
					return err
				}
			}
		}()
	}()
	h.actors = append(h.actors, a)
}

// kill ends a process wherever it is.
func (h *hall) kill(a *actor) {
	h.t.Helper()
	h.note("%s is stopped", a.name)
	a.stop()
	if err := <-a.done; !errors.Is(err, context.Canceled) && !conflict(err) {
		h.t.Errorf("%s: %v", a.name, err)
	}
	a.pool.Close()
	h.actors = slices.DeleteFunc(h.actors, func(b *actor) bool { return a == b })
}

// conflict reports whether something only failed because of somebody else, and can be done again.
func conflict(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && (pe.Code == "40P01" || pe.Code == "40001")
}

// waits reports whether somebody waits for a lock that another one has.
func (h *hall) waits(name string) bool {
	return len(h.w.lines(`SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING (pid) WHERE NOT l.granted AND a.datname = current_database() AND a.application_name = $1`, name)) > 0
}

// advance lets a process do its next statement, and waits until that's over, unless it needs somebody else to go
// on first.
func (h *hall) advance(a *actor) {
	h.t.Helper()
	if !a.stands && !h.settle(a) {
		return
	}
	a.stands = false
	a.allow <- struct{}{}
	h.settle(a)
}

// settle waits until a process has come to its next statement, and reports whether it has. If not, it waits for a
// lock, or it's over.
func (h *hall) settle(a *actor) bool {
	h.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); ; {
		select {
		case <-a.ready:
			a.stands = true
			return true
		case err := <-a.done:
			h.fell(a, err)
			return false
		case <-time.After(5 * time.Millisecond):
			if h.waits(a.name) {
				return false
			}
			if time.Now().After(deadline) {
				h.t.Fatalf("%s hangs, after %s", a.name, strings.Join(h.log, "; "))
			}
		}
	}
}

// fell is for a process that has ended by itself. Only a conflict is a reason, and then it starts again.
func (h *hall) fell(a *actor, err error) {
	h.t.Helper()
	a.done <- context.Canceled
	h.kill(a)
	if !conflict(err) {
		h.t.Errorf("%s: %v, after %s", a.name, err, strings.Join(h.log, "; "))
		return
	}
	h.start(a.e.rules)
}

// do changes something, while the processes go on if it has to wait for them.
func (h *hall) do(what string, change func(ctx context.Context) error) {
	h.t.Helper()
	h.note("%s", what)
	done := make(chan error, 1)
	try := func() { done <- change(h.w.ctx) }
	go try()
	for deadline := time.Now().Add(60 * time.Second); ; {
		select {
		case err := <-done:
			if conflict(err) {
				go try()
				continue
			}
			if err != nil {
				h.t.Fatalf("%s: %v", what, err)
			}
			return
		case <-time.After(5 * time.Millisecond):
			for _, a := range slices.Clone(h.actors) {
				h.advance(a)
			}
			if time.Now().After(deadline) {
				h.t.Fatalf("%s hangs, after %s", what, strings.Join(h.log, "; "))
			}
		}
	}
}

// sql is a change by statements in one transaction, as everybody who changes devices does it.
func (h *hall) sql(what string, statements ...[]any) {
	h.t.Helper()
	h.do(what, func(ctx context.Context) error {
		return pgx.BeginFunc(ctx, h.w.pool, func(tx pgx.Tx) error {
			for _, s := range statements {
				if _, err := tx.Exec(ctx, s[0].(string), s[1:]...); err != nil {
					return err
				}
			}
			return nil
		})
	})
}

func (h *hall) device() string { return fmt.Sprintf("d%d", 1+h.rnd.IntN(max(h.devices, 1))) }

// address is one of a few that all devices share, and used is one that somebody has, if there's any.
func (h *hall) address() string { return fmt.Sprintf("192.0.2.%d", 1+h.rnd.IntN(4)) }
func (h *hall) used() string {
	return h.pick(append(h.w.lines(`SELECT host(ip) FROM bindings WHERE closed_at IS NULL ORDER BY ip`), h.address())...)
}

const (
	closeAddress = `UPDATE bindings SET closed_at = $2, relevant_until = $2, close_reason = 'absent', contested = false WHERE ip = $1::text::inet AND closed_at IS NULL`
	nextAddress  = `INSERT INTO addresses AS a (org_id, address_space_id, ip, generation) VALUES ('acme', 'lan', $1::text::inet, 1)
		ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET generation = a.generation + 1`
	openAddress = `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		SELECT 'acme', host(a.ip) || '-' || a.generation, 'lan', a.ip, coalesce((SELECT new_device_id FROM device_aliases WHERE old_device_id = $2), $2), a.generation, $3, $3, '30 minutes'
		FROM addresses a WHERE a.ip = $1::text::inet`
	comeBack = `UPDATE devices SET status = 'active' WHERE status = 'stale' AND device_id = coalesce((SELECT new_device_id FROM device_aliases WHERE old_device_id = $1), $1)`
	putThere = `INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, os, cpes, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', b.ip, 'tcp', $2, b.generation, b.device_id, $3, $4, '', 'w1', $5, $5, $5 FROM bindings b WHERE b.ip = $1::text::inet AND b.closed_at IS NULL AND b.device_id IS NOT NULL
		ON CONFLICT (org_id, address_space_id, ip, transport, port) DO UPDATE SET os = EXCLUDED.os, cpes = EXCLUDED.cpes, device_id = EXCLUDED.device_id, generation = EXCLUDED.generation`
)

// move gives an address to a device.
func (h *hall) move(ip, device string) [][]any {
	return [][]any{{comeBack, device}, {closeAddress, ip, h.w.now}, {nextAddress, ip}, {openAddress, ip, device, h.w.now}}
}

// scan finds some software at an address.
func (h *hall) scan(ip string) []any {
	cpes := []string{}
	for range 1 + h.rnd.IntN(2) {
		cpes = append(cpes, fmt.Sprintf("cpe:2.3:a:example:%s:%s:*:*:*:*:*:*:*", h.pick("server", "library", "tool"), h.pick("1.0", "1.0", "1.5", "2.0", "*")))
	}
	return []any{putThere, ip, 80 + h.rnd.IntN(2), h.pick("", "", "Debian", "Windows"), cpes, h.w.now}
}

func (h *hall) pick(from ...string) string { return from[h.rnd.IntN(len(from))] }

// arrive is a device that comes, with a service.
func (h *hall) arrive() {
	h.t.Helper()
	w := h.w
	h.devices++
	id, ip := fmt.Sprintf("d%d", h.devices), h.address()
	h.sql(id+" comes", append([][]any{{`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', $1, 1, 'mac', 'active', $2, false, $2, $2, $2)`, id, w.now}}, append(h.move(ip, id), h.scan(ip))...)...)
}

func (h *hall) change() {
	h.t.Helper()
	w := h.w
	w.step(time.Duration(1+h.rnd.IntN(60)) * time.Minute)
	switch op := h.rnd.IntN(24); {
	case op < 3 && h.devices < 4:
		h.arrive()
	case op < 8:
		h.sql("a scan", h.scan(h.used()))
	case op < 9:
		h.sql("a service goes", []any{`DELETE FROM active_services WHERE ip = $1::text::inet AND port = $2`, h.used(), 80 + h.rnd.IntN(2)})
	case op < 11 && h.devices > 0:
		ip := h.address()
		list := h.move(ip, h.device())
		if h.rnd.IntN(2) == 0 {
			list = append(list, h.scan(ip))
		}
		h.sql("an address moves", list...)
	case op < 12 && h.devices > 0:
		id := h.device()
		h.sql(id+" leaves", []any{`UPDATE bindings SET closed_at = $2, relevant_until = $2, close_reason = 'absent' WHERE device_id = $1 AND closed_at IS NULL`, id, w.now},
			[]any{`UPDATE devices SET status = 'stale' WHERE device_id = $1 AND status = 'active'`, id})
	case op < 13 && h.devices > 1:
		from, to := h.device(), h.device()
		// Neither of them may be a part of another one already.
		const free = ` AND $1 <> $2 AND NOT EXISTS (SELECT 1 FROM device_aliases WHERE old_device_id IN ($1, $2))`
		h.sql(from+" is a part of "+to, []any{`UPDATE bindings SET device_id = $2 WHERE device_id = $1` + free, from, to},
			[]any{`UPDATE device_aliases SET new_device_id = $2 WHERE new_device_id = $1` + free, from, to},
			[]any{`UPDATE devices SET status = 'active' WHERE device_id = $2 AND device_id <> $1` + free, from, to},
			[]any{`UPDATE devices SET status = 'merged', merged_into = $2 WHERE device_id = $1` + free, from, to},
			[]any{`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) SELECT 'acme', $1, $2, $3 WHERE true` + free, from, to, w.now})
	case op < 15:
		var list []feed.CVE
		for i := range 4 {
			if h.rnd.IntN(2) == 0 {
				list = append(list, w.record(fmt.Sprintf("CVE-2024-000%d", i+1), h.pick("server", "library", "tool"), h.pick("1.5", "2.0", ""), "high"))
			}
		}
		h.do(fmt.Sprintf("%d CVEs", len(list)), func(ctx context.Context) error {
			l, err := w.c.NextLoad(ctx)
			if err == nil {
				l, err = w.c.Add(ctx, l, &feed.Page{Total: len(list), CVEs: list})
			}
			if err == nil {
				_, err = w.c.Finish(ctx, l)
			}
			return err
		})
	case op < 16:
		b := h.bundles[h.rnd.IntN(len(h.bundles))]
		h.do("a bundle", func(ctx context.Context) error {
			if _, err := w.pool.Exec(ctx, `UPDATE vuln_sources SET records = 0`); err != nil { // these are too short for a tenth to be missing
				return err
			}
			_, err := bundle.Import(ctx, w.pool, w.c, bytes.NewReader(b), h.public, true, w.now)
			return err
		})
	case op < 21 && len(h.actors) < 3:
		h.upgrade()
	case op < 23 && len(h.actors) > 1:
		h.kill(slices.MinFunc(h.actors, func(a, b *actor) int { return a.e.rules - b.e.rules }))
	case op < 24 && len(h.actors) > 0:
		// Back to the version before: the newest ones stop, and then the rules are taken back.
		for _, a := range slices.Clone(h.actors) {
			if a.e.rules == h.newest {
				h.kill(a)
			}
		}
		h.sql("the rules are taken back", []any{`UPDATE vuln_rules SET rules = 0`})
		if h.newest = max(h.newest-1, 1); len(h.actors) == 0 {
			h.start(h.newest)
		}
	}
}

// upgrade starts a process, mostly with newer rules, while the others are somewhere in the middle of what a scan has
// given them to do.
func (h *hall) upgrade() {
	h.t.Helper()
	if h.rnd.IntN(3) > 0 {
		h.sql("a scan", h.scan(h.used()))
	}
	others := slices.Clone(h.actors)
	for _, a := range others {
		if h.rnd.IntN(3) == 0 {
			h.burst(a, h.rnd.IntN(25))
			continue
		}
		// Before one of the statements about what they share is where it matters most that somebody comes in between.
		for n, stops := 0, h.rnd.IntN(5); n < 40 && stops >= 0; n++ {
			if h.burst(a, 1); strings.Contains(a.next, "vuln_queue") || strings.Contains(a.next, "vuln_rules") {
				stops--
			}
		}
	}
	h.start(h.newest + min(h.rnd.IntN(4), 1)) // or one that has crashed comes back
	h.burst(h.actors[len(h.actors)-1], h.rnd.IntN(12))
	if h.rnd.IntN(2) == 0 {
		for _, a := range others {
			h.burst(a, 40) // they finish what they were at
		}
	}
}

// burst lets a process do some statements in a row, while the others stand where they are.
func (h *hall) burst(a *actor, n int) {
	h.t.Helper()
	for ; n > 0 && slices.Contains(h.actors, a); n-- {
		h.advance(a)
	}
}

func (h *hall) round(rnd *rand.Rand) {
	h.t.Helper()
	w := h.w
	h.rnd, h.actors, h.devices, h.log, h.newest = rnd, nil, 0, nil, 0
	for _, table := range []string{"vuln_matches", "vuln_device_cves", "vuln_device_products", "vuln_queue", "vuln_news", "vuln_rules", "vuln_nvd_incoming", "vuln_nvd_load", "vuln_bundle",
		"vuln_cve_products", "vuln_kev", "vuln_epss", "vuln_cves", "active_services", "bindings", "addresses", "device_aliases", "devices", "outbox", "events"} {
		if _, err := h.owner.Exec(w.ctx, `DELETE FROM `+table); err != nil {
			h.t.Fatal(err)
		}
	}
	w.exec(`UPDATE vuln_sources SET as_of = NULL, records = 0`)
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"), w.record("CVE-2024-0002", "library", "2.0", "high"), w.record("CVE-2024-0003", "server", "1.5", "high"), w.record("CVE-2024-0004", "tool", "2.0", "high"))
	h.start(4)
	defer func() {
		for _, a := range slices.Clone(h.actors) {
			h.kill(a)
		}
	}()
	if h.rnd.IntN(2) == 0 { // the first device that there's ever been
		h.arrive()
		h.upgrade()
	}
	// Some rounds are short, so that they end soon after something has happened. What comes later can hide it.
	for range []int{0, 3, 10, 40}[h.rnd.IntN(4)] {
		if h.devices == 0 && h.rnd.IntN(2) == 0 {
			h.arrive()
		} else if h.rnd.IntN(3) == 0 {
			h.change()
		}
		for range h.rnd.IntN(4) {
			if len(h.actors) == 0 {
				break
			}
			h.burst(h.actors[h.rnd.IntN(len(h.actors))], h.rnd.IntN(10))
		}
		if h.t.Failed() {
			return
		}
	}

	// Each goes on for a while, in some order, and nothing else happens.
	for _, i := range h.rnd.Perm(len(h.actors)) {
		if i < len(h.actors) {
			h.burst(h.actors[i], h.rnd.IntN(50))
		}
	}

	// Everybody with older rules is gone in the end, wherever they are.
	last := slices.MaxFunc(h.actors, func(a, b *actor) int { return a.e.rules - b.e.rules })
	rules := last.e.rules
	for _, a := range slices.Clone(h.actors) {
		h.kill(a)
	}
	e := NewEngine(w.pool, w.e.cfg, slog.New(slog.DiscardHandler))
	e.rules, e.weigh = rules, played(rules)
	// The one that's left may have been stopped before it could do this. If not, it does nothing.
	if _, err := e.Renew(w.ctx); err != nil {
		h.t.Fatal(err)
	}
	// Postgres can take a moment to notice that somebody has gone in the middle of something.
	for deadline := time.Now().Add(20 * time.Second); len(w.lines(`SELECT 1 FROM vuln_queue`)) > 0 && time.Now().Before(deadline); {
		if n, err := e.Step(w.ctx, 10); err != nil {
			h.t.Fatal(err)
		} else if n == 0 {
			time.Sleep(5 * time.Millisecond)
		}
	}
	h.check(e)
}

// check compares what's in the database with what these rules make of the services and CVEs that are there.
func (h *hall) check(e *Engine) {
	h.t.Helper()
	w := h.w
	fail := func(what string, got, want []string) {
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			h.t.Errorf("%s, by rules %d:\n got %s\nwant %s\nafter %s", what, e.rules, strings.Join(got, "\n     "), strings.Join(want, "\n     "), strings.Join(h.log, "; "))
		}
	}
	fail("the queue", w.lines(`SELECT device_id FROM vuln_queue`), nil)
	fail("the news", w.lines(`SELECT device_id, what FROM vuln_news`), nil)

	type service struct {
		Device, IP string
		Port       int
		OS         string
		CPEs       []string
	}
	rows, _ := w.pool.Query(w.ctx, `SELECT * FROM (SELECT vuln_owner(s) AS id, host(ip) AS ip, port, os, cpes FROM active_services s) s WHERE id IS NOT NULL ORDER BY 1, 2, 3`)
	services, err := pgx.CollectRows(rows, pgx.RowToStructByPos[service])
	if err != nil {
		h.t.Fatal(err)
	}
	rows, _ = w.pool.Query(w.ctx, `SELECT cve_id, configurations, vendor_configurations, EXISTS (SELECT 1 FROM vuln_kev k WHERE k.cve_id = c.cve_id) FROM vuln_cves c`)
	cves, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c candidate, err error) {
		var nvd, vendor []byte
		if err := row.Scan(&c.id, &nvd, &vendor, &c.exploited); err != nil {
			return c, err
		}
		return c, errors.Join(json.Unmarshal(nvd, &c.nvd), json.Unmarshal(vendor, &c.vendor))
	})
	if err != nil {
		h.t.Fatal(err)
	}
	var matches, products []string
	for i, s := range services {
		var others []match.Service
		for k, o := range services {
			if k != i && o.Device == s.Device {
				others = append(others, match.Service{CPEs: o.CPEs, OS: o.OS})
			}
		}
		software := match.New(match.Service{CPEs: s.CPEs, OS: s.OS}, others...)
		for _, p := range software.Products() {
			products = append(products, s.Device+" "+p.Name)
		}
		for _, c := range cves {
			if m, ok := e.weigh(software, c.id, c.nvd, c.vendor); ok {
				if c.exploited && m.WithoutRepair() {
					m.Confidence = match.Likely
				}
				matches = append(matches, fmt.Sprintf("%s %d %s %s %s", s.IP, s.Port, c.id, m.Confidence, m.CPE))
			}
		}
	}
	slices.Sort(products)
	fail("the matches", w.lines(`SELECT host(ip) || ' ' || port, cve_id, confidence, cpe FROM vuln_matches JOIN active_services s USING (org_id, address_space_id, ip, transport, port)
		WHERE vuln_owner(s) IS NOT NULL`), matches)
	fail("the software", w.lines(`SELECT device_id, product FROM vuln_device_products`), slices.Compact(products))
}
