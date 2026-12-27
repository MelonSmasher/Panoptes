package dbtest

import (
	"context"
	"fmt"
	"maps"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
)

// Normally check explicit row and advisory locks. Set
// PANOPTES_TEST_LOCKS=1 for the full order, including known debt. Comparing
// each transaction to the same order also catches inversions when the two
// sides run in different processes. See internal/db/lock_order.go.
//
// These are potential first acquisitions in client SQL, not a lock monitor.
// No row identities, upgrades, FK actions, triggers, function bodies, COPY,
// batches or order within a single statement. Empty results can overreport.
// The recognizer covers project SQL, not arbitrary quoting or dynamic SQL.
// Only pools opened here are covered. Never print SQL or parameter values.
func lockChecks(t testing.TB) pgx.QueryTracer {
	return &lockTracer{report: t.Errorf, strict: os.Getenv("PANOPTES_TEST_LOCKS") == "1"}
}

type lockTracer struct {
	report  func(string, ...any)
	strict  bool
	held    sync.Map // *pgx.Conn -> *transactionLocks, used by one goroutine at a time
	parsed  sync.Map // raw SQL -> parsedQuery (when not dependent on Args)
	sitesMu sync.Mutex
	sites   map[lockStack]string
}

type parsedQuery struct {
	names []string
	waits bool
	save  []string
}

type lockSet map[string]string

var order = []string{
	"pictures",
	"users", "people", "sessions",
	"settings", "catalog", "support", "deleting", "switches", "issuer", "organizations",
	// By server_id. A list of leases holds its server before it looks up devices.
	"lease_servers",
	// enroll.Configs.AskAtOnce locks settings then engine_looks (ordered by
	// management_network_id, eye_id, ip) before writing eye configs; ingest.apply
	// locks pictures, deleting, switches then engine_looks before sw.work and
	// correlate lock addresses and devices.
	"engine_looks",
	"enrichment_jobs", "addresses", "devices",
	"device_macs", "bindings", "infrastructure_devices", "gear_tries", "infrastructure_children",
	"web_sites", "enrichment_schedule", "web_pages",
	"dhcp_leases", "lease_names", "lease_parts",
	"single_approvals", "eyes",
	"clock_state",
}

var (
	writeTable = regexp.MustCompile(`\b(update|delete from|insert into) (?:public\.)?(\w+)`)
	fromTable  = regexp.MustCompile(`\b(?:from|join) (?:public\.)?(\w+)(?: (?:as )?(\w+))?`)
	rowLock    = regexp.MustCompile(`\bfor (?:no key |key )?(?:update|share)\b(?: of (\w+(?: *, *\w+)*))?`)
	gate       = regexp.MustCompile(`hashtextextended\(\s*'(settings|deleting|switches|pictures|enrichment_jobs) `)
	parens     = regexp.MustCompile(`\([^()]*\)`)
	save       = regexp.MustCompile(`^(savepoint|rollback (?:work |transaction )?to|release) (?:savepoint )?(\w+)`)
)

// Inspect each parenthesized scope separately. The outer FOR clause
// doesn't apply to tables read by a nested EXISTS or a CTE.
func tables(q string, writes bool, names []string) []string {
	if writes {
		for _, m := range writeTable.FindAllStringSubmatch(q, -1) {
			if m[1] != "insert into" || strings.Contains(q, "on conflict") {
				names = append(names, m[2])
			}
		}
	}
	for _, lock := range rowLock.FindAllStringSubmatch(q, -1) {
		aliases := strings.Fields(strings.ReplaceAll(lock[1], ",", " "))
		for _, m := range fromTable.FindAllStringSubmatch(q, -1) {
			if len(aliases) == 0 || slices.Contains(aliases, m[1]) || slices.Contains(aliases, m[2]) {
				names = append(names, m[1])
			}
		}
	}
	return names
}

func acquisitions(q string, args []any, writes bool) []string {
	var names []string
	if strings.Contains(q, "pg_advisory_xact_lock") {
		for _, m := range gate.FindAllStringSubmatch(q, -1) {
			if m[1] == "enrichment_jobs" {
				names = append(names, "issuer")
			} else {
				names = append(names, m[1])
			}
		}
		if len(args) == 1 {
			switch args[0] {
			case int64(0x70616e6f_00000202):
				names = append(names, "people")
			case int64(0x70616e6f_00000601):
				names = append(names, "catalog")
			case int64(0x70616e6f_00000603):
				names = append(names, "support")
			}
		}
	}
	for parens.MatchString(q) {
		q = parens.ReplaceAllStringFunc(q, func(inner string) string {
			names = tables(inner, writes, names)
			return "?"
		})
	}
	names = tables(q, writes, names)
	var found []string
	for _, name := range names {
		if strings.HasPrefix(name, "infrastructure_") && name != "infrastructure_devices" {
			name = "infrastructure_children"
		}
		if slices.Contains(order, name) && !slices.Contains(found, name) {
			found = append(found, name)
		}
	}
	// We can check the whole statement against earlier statements, but
	// the order of JOINs or CTEs in the text isn't an execution order.
	slices.SortFunc(found, func(a, b string) int { return slices.Index(order, a) - slices.Index(order, b) })
	return found
}

// Both ends matter. A new caller of the same inventory helpers must
// still fail. Strict mode also reports these known discovery paths.
func knownOrder(held, where, name, site string) bool {
	if held != "devices" || name != "addresses" {
		return false
	}
	// A later poll or correlate can still discover addresses after the first
	// poll has loaded its devices. Looking up owners at the start of a poll
	// must never take device locks.
	if strings.Contains(where, " <- identity.(*State).fetchDevices:") &&
		strings.Contains(where, " <- identity.(*Engine).LoadPoll:") &&
		(strings.Contains(site, " <- identity.(*Engine).LoadPoll:") ||
			strings.Contains(site, " <- identity.(*Engine).Load:") && strings.Contains(site, " <- ingest.(*Ingest).correlate:")) {
		return true
	}
	return false
}

func (s lockSet) take(name, site string, waits, strict bool, report func(string, ...any)) {
	if s[name] != "" {
		return
	}
	for held, where := range s {
		if waits && slices.Index(order, held) > slices.Index(order, name) && (strict || !knownOrder(held, where, name, site)) {
			report("lock order: %s at %s before %s at %s. Lock %s before %s in the caller (see internal/db/lock_order.go)", held, where, name, site, name, held)
		}
	}
	s[name] = site
}

type transactionLocks struct {
	locks lockSet
	saves []snapshot
}
type snapshot struct {
	name  string
	locks lockSet
}

func (t *transactionLocks) savepoint(cmd, name string) {
	if cmd == "savepoint" {
		t.saves = append(t.saves, snapshot{name, maps.Clone(t.locks)})
		return
	}
	for i := len(t.saves) - 1; i >= 0; i-- {
		if t.saves[i].name != name {
			continue
		}
		if cmd == "release" {
			t.saves = t.saves[:i]
		} else {
			t.locks = maps.Clone(t.saves[i].locks)
			t.saves = t.saves[:i+1]
		}
		return
	}
}

type pendingKey struct{}
type pendingLocks struct {
	names []string
	site  string
	waits bool
	save  []string
}

// The same statements can be called from different parts of the program.
// Reuse a location only for the entire stack we would have decoded.
type lockStack struct {
	pcs [32]uintptr
	n   int
}

const maxLockSites = 128

func (l *lockTracer) lockSite() string {
	var stack lockStack
	stack.n = runtime.Callers(3, stack.pcs[:])
	l.sitesMu.Lock()
	site, ok := l.sites[stack]
	l.sitesMu.Unlock()
	if ok {
		return site
	}
	site = stack.location()
	l.sitesMu.Lock()
	if len(l.sites) < maxLockSites {
		if l.sites == nil {
			l.sites = make(map[lockStack]string)
		}
		l.sites[stack] = site
	}
	l.sitesMu.Unlock()
	return site
}

func (stack lockStack) location() string {
	frames := runtime.CallersFrames(stack.pcs[:stack.n])
	var sites []string
	for {
		f, more := frames.Next()
		if _, path, ok := strings.Cut(f.Function, "panoptes/internal/"); ok {
			if strings.HasSuffix(f.File, "_test.go") {
				break
			}
			sites = append(sites, fmt.Sprintf("%s:%d", path, f.Line))
			if len(sites) == 7 {
				break
			}
		}
		if !more {
			break
		}
	}
	return strings.Join(sites, " <- ")
}

func hasForLock(q string) bool {
	return strings.Contains(q, "for ") || strings.Contains(q, "for\t") || strings.Contains(q, "for\n") || strings.Contains(q, "for\r")
}

func (l *lockTracer) parse(sql string, args []any) parsedQuery {
	if cached, ok := l.parsed.Load(sql); ok {
		return cached.(parsedQuery)
	}
	q := strings.ToLower(sql)
	if !l.strict && !strings.Contains(q, "pg_advisory_xact_lock") && !hasForLock(q) &&
		!strings.Contains(q, "savepoint") && !strings.Contains(q, "rollback") && !strings.Contains(q, "release") {
		l.parsed.Store(sql, parsedQuery{})
		return parsedQuery{}
	}
	q = strings.Join(strings.Fields(q), " ")
	var pq parsedQuery
	if pq.save = save.FindStringSubmatch(q); pq.save == nil {
		pq.names = acquisitions(q, args, l.strict)
		if len(pq.names) > 0 {
			pq.waits = !strings.Contains(q, "nowait") && !strings.Contains(q, "skip locked")
		}
	}
	// Cache everything except advisory locks whose lock name can depend on Args.
	if !strings.Contains(q, "pg_advisory_xact_lock") {
		l.parsed.Store(sql, pq)
	}
	return pq
}

func (l *lockTracer) TraceQueryStart(ctx context.Context, c *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	status := c.PgConn().TxStatus()
	if status != 'T' && status != 'E' {
		return ctx
	}
	pq := l.parse(d.SQL, d.Args)
	p := pendingLocks{names: pq.names, waits: pq.waits, save: pq.save}
	if p.save == nil {
		if len(p.names) == 0 || l.alreadyHeld(c, p.names) && ctx.Value(pendingKey{}) == nil {
			return ctx
		}
		p.site = l.lockSite()
		if p.site == "" {
			return ctx
		}
	}
	return context.WithValue(ctx, pendingKey{}, p)
}

func (l *lockTracer) TraceQueryEnd(ctx context.Context, c *pgx.Conn, d pgx.TraceQueryEndData) {
	if c.PgConn().TxStatus() == 'I' {
		if _, ok := l.held.Load(c); ok {
			l.held.Delete(c)
		}
		return
	}
	p, ok := ctx.Value(pendingKey{}).(pendingLocks)
	if d.Err != nil || !ok {
		return
	}
	state, ok := l.held.Load(c)
	if !ok {
		state = &transactionLocks{locks: lockSet{}}
		l.held.Store(c, state)
	}
	tx := state.(*transactionLocks)
	if p.save != nil {
		tx.savepoint(p.save[1], p.save[2])
		return
	}
	for _, name := range p.names {
		tx.locks.take(name, p.site, p.waits, l.strict, l.report)
	}
}

// alreadyHeld avoids walking the stack when every call to lockSet.take
// would return immediately. Savepoints can replace this transaction's lock
// set, so consult it anew for each statement.
func (l *lockTracer) alreadyHeld(c *pgx.Conn, names []string) bool {
	state, ok := l.held.Load(c)
	if !ok {
		return false
	}
	held := state.(*transactionLocks).locks
	for _, name := range names {
		if held[name] == "" {
			return false
		}
	}
	return true
}
