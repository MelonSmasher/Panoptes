//go:build integration

package ingest

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/relay"
	"github.com/melonsmasher/panoptes/internal/trends"
)

// TestIntegrationLoad has the role take in what the eyes of a whole company report in a week,
// through NATS and into Postgres, as fast as it can. It prints how much of the time that took,
// how large the tables got, and which queries took the longest. It only runs when it's asked
// for, and it's best to give it a Postgres of its own, with pg_stat_statements, and an
// autovacuum_naptime of a second, because time goes by so fast:
//
//	PANOPTES_LOAD_DEVICES=500 PANOPTES_LOAD_DAYS=7 PANOPTES_TEST_PG=postgres://… \
//	  go test -tags integration -run '^TestIntegrationLoad$' -timeout 24h -v ./internal/ingest/
//
// Time in it is made up: the week starts at midnight today, and goes by in steps of five
// minutes. On the third day, the eyes can't reach the bus from 10:00 to 16:00, and then send
// everything they've kept. On the fourth, the role is restarted while there's work, and on the
// fifth, the eyes are down for two hours. With PANOPTES_LOAD_LIVE=10, the last ten minutes, from
// ten in the morning, go by at the speed of life. That's to see how long messages wait when they
// come in one by one. PANOPTES_LOAD_PER_EYE is how many ranges of 250 hosts an eye has. With
// PANOPTES_LOAD_SAME=1, it also counts the rows that are written again just as they were, which
// slows Postgres down. PANOPTES_LOAD_LEASE is for how many minutes the phones get their addresses.
// It's 480 by default. With 10 to 30, as on networks for guests, an address goes to the next phone
// before two sweeps have missed the last one. With 0, everyone always has the same address.
func TestIntegrationLoad(t *testing.T) {
	devices, days := int(number(t, "PANOPTES_LOAD_DEVICES", 0)), int(number(t, "PANOPTES_LOAD_DAYS", 7)) //nolint:gosec // small
	if devices == 0 {
		t.Skip("it takes hours, so it only runs when it's asked for")
	}
	d := dbtest.New(t)
	pool, err := db.Open(t.Context(), db.Config{URL: d.AppURL, MaxConns: 8, AppName: "load"}) // as the role does
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	super, err := pgx.Connect(t.Context(), d.SuperURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = super.Close(context.Background()) }()
	if _, err := super.Exec(t.Context(), `CREATE EXTENSION IF NOT EXISTS pg_stat_statements`); err != nil {
		t.Logf("there won't be any queries in the report: %v", err)
	}

	same := number(t, "PANOPTES_LOAD_SAME", 0) > 0
	if same {
		countSame(t, super)
	}

	c := newCompany(devices, days+1, int(number(t, "PANOPTES_LOAD_PER_EYE", perEye)), time.Duration(number(t, "PANOPTES_LOAD_LEASE", 480))*time.Minute) // one more, for what goes by live
	w := &world{pool: pool, seen: d.Seen, start: c.start}
	c.settings(t, w)
	b := newBus(t)
	l := &load{company: c, w: w, b: b, super: super, same: same, clock: &atomic.Int64{}}
	l.clock.Store(c.start.UnixMicro())
	if err := super.QueryRow(t.Context(), `SELECT pg_current_wal_lsn()::text`).Scan(&l.wal); err != nil {
		t.Fatal(err)
	}
	l.run(t, days, int(number(t, "PANOPTES_LOAD_LIVE", 0))) //nolint:gosec // small
}

const loadStep = 5 * time.Minute

type load struct {
	*company
	w     *world
	b     *bus
	super *pgx.Conn
	same  bool // whether to count the rows that are written again as they were
	// clock is the time in the simulation, in microseconds.
	clock *atomic.Int64
	busy  []time.Duration // for each step
	sent  int
	bytes int64
	wal   string // where the log was at the start
}

// countSame has Postgres count the updates that leave a row as it was, with a sequence for each
// table: those can count in several transactions at once.
func countSame(t *testing.T, super *pgx.Conn) {
	t.Helper()
	if _, err := super.Exec(t.Context(), `CREATE SCHEMA same;
		CREATE FUNCTION same.count() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM nextval(format('same.%I', TG_ARGV[0])); RETURN NULL; END $$;
		DO $$ DECLARE t record; BEGIN
			FOR t IN SELECT relname FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') AND NOT relispartition LOOP
				EXECUTE format('CREATE SEQUENCE same.%I', t.relname);
				EXECUTE format('CREATE TRIGGER same AFTER UPDATE ON public.%1$I FOR EACH ROW WHEN (OLD.* *= NEW.*) EXECUTE FUNCTION same.count(%1$L)', t.relname);
			END LOOP;
		END $$`); err != nil {
		t.Fatal(err)
	}
}

func (l *load) now() time.Time { return time.UnixMicro(l.clock.Load()).UTC() }

const storyTime = "Story-Time"

func (l *load) role(t *testing.T) (*Ingest, func()) {
	return l.b.start(t, l.w.pool, Config{
		Tick: 1000 * time.Hour, // the simulation says when
		Now:  l.now,
		received: func(m jetstream.Msg) time.Time {
			at, _ := time.Parse(time.RFC3339Nano, m.Headers().Get(storyTime))
			return at
		},
	})
}

func (l *load) publish(t *testing.T, received time.Time, envs []*envelopev1.Envelope) {
	t.Helper()
	for _, env := range envs {
		raw, err := proto.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		at := received
		if at.IsZero() {
			at = env.GetCreatedAt().AsTime().Add(20 * time.Millisecond)
		}
		m := nats.NewMsg(subjectOf(env))
		m.Data = raw
		m.Header.Set(storyTime, at.Format(time.RFC3339Nano))
		if _, err := l.b.js.PublishMsgAsync(m, jetstream.WithMsgID(env.GetMessageId())); err != nil {
			t.Fatal(err)
		}
		l.sent++
		l.bytes += int64(len(raw))
	}
	select {
	case <-l.b.js.PublishAsyncComplete():
	case <-time.After(5 * time.Minute):
		t.Fatal("NATS doesn't take the messages")
	}
}

// drain waits until the role has dealt with everything.
func (l *load) drain(t *testing.T) {
	t.Helper()
	s, err := l.b.js.Stream(t.Context(), relay.StreamObservations)
	if err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(6 * time.Hour); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		info, err := s.Info(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if info.State.Msgs == 0 {
			return
		}
	}
	t.Fatal("the role doesn't get anywhere")
}

func (l *load) run(t *testing.T, days, live int) {
	i, stop := l.role(t)
	r, err := relay.New(l.w.pool, l.b.connect(t), relay.Config{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	relaying, done := context.WithCancel(t.Context())
	defer done()
	go func() { _ = r.Run(relaying) }()
	if _, err := l.super.Exec(t.Context(), `SELECT pg_stat_statements_reset()`); err != nil {
		t.Log(err)
	}

	steps := int(24 * time.Hour / loadStep)
	numbers := &tally{load: l, counter: &trends.Counter{Pool: l.w.pool, Log: slog.New(slog.DiscardHandler), Now: l.now}, seen: map[trends.Day]map[*machine]bool{}}
	var ticks, quiets, tidies []time.Duration
	var kept []*envelopev1.Envelope
	timed := func(list *[]time.Duration, steps ...step) {
		start := time.Now()
		if err := i.tick(t.Context(), l.now(), steps); err != nil {
			t.Errorf("%v: %v", l.now(), err)
		}
		*list = append(*list, time.Since(start))
	}
	until := days*steps + 3 // a day is only over when every eye has told of the next one
	if live > 0 {
		until = days*steps + int(10*time.Hour/loadStep)
	}
	for n := range until {
		at := l.start.Add(time.Duration(n) * loadStep)
		day, clock := n/steps, at.Sub(at.Truncate(24*time.Hour))
		envs := l.step(at)
		cut := day == 2 && clock >= 10*time.Hour && clock < 16*time.Hour
		down := day == 4 && clock >= 11*time.Hour && clock < 13*time.Hour
		end := at.Add(loadStep)
		numbers.step(t, at, down)
		start := time.Now()
		switch {
		case down:
			envs = nil
		case cut:
			kept, envs = append(kept, envs...), nil
		case len(kept) > 0:
			t.Logf("day %d, %v: the eyes send %d messages that they've kept (at most %s in memory until now)", day, clock, len(kept), memory())
			l.clock.Store(end.UnixMicro())
			l.publish(t, at, kept)
			l.drain(t)
			t.Logf("  the role has caught up after %v, with at most %s in memory", time.Since(start).Round(time.Millisecond), memory())
			kept = nil
			start = time.Now()
		}
		if day == 3 && clock == 12*time.Hour {
			stop()
			i, stop = l.role(t)
		}
		l.publish(t, time.Time{}, envs)
		l.clock.Store(end.UnixMicro())
		if day == 3 && clock == 13*time.Hour { // in the middle of its work
			stop()
			i, stop = l.role(t)
		}
		l.drain(t)
		l.busy = append(l.busy, time.Since(start))
		timed(&ticks, i.syncCoverage, i.passTime, i.expireServices, i.forgetCharges)
		timed(&quiets, i.noticeQuiet, i.reviewSwitches)
		if clock%time.Hour == 0 {
			timed(&tidies, i.expireDevices, i.tidy, i.tidySwitches)
		}
		if clock%time.Hour == 0 {
			numbers.count(t)
		}
		if n < 12 || n < steps && clock%time.Hour == 0 {
			// Postgres does this by itself within minutes, and hours go by in those here.
			if _, err := l.super.Exec(t.Context(), `ANALYZE`); err != nil {
				t.Fatal(err)
			}
		}
		if n%steps == steps-1 {
			today := l.busy[len(l.busy)-steps:]
			t.Logf("day %d: %d messages and %.1f MB so far; messages take %.2f%% of the time (a step: %s), ticks %.2f%% (%s), looking for silence %.2f%% (%s), tidying %s", day,
				l.sent, float64(l.bytes)/1e6, share(today, loadStep), spread(today), share(ticks[len(ticks)-steps:], 30*time.Second), spread(ticks[len(ticks)-steps:]),
				share(quiets[len(quiets)-steps:], quietEvery), spread(quiets[len(quiets)-steps:]), spread(tidies[len(tidies)-24:]))
			t.Logf("at most %s in memory", memory())
			l.report(t, day == days-1)
		}
	}
	if live > 0 {
		l.live(t, i, l.start.Add(time.Duration(until)*loadStep), time.Duration(live)*time.Minute)
	}
	t.Logf("what was ignored: %v", i.Counts())
	numbers.check(t)
	l.each(t, i)
}

// each takes in what the eyes report at the top of an hour, one message at a time, and then a sweep
// that finds everyone at once. It prints how long each kind takes.
func (l *load) each(t *testing.T, i *Ingest) {
	at := l.now().Truncate(time.Hour).Add(time.Hour)
	l.clock.Store(at.Add(loadStep).UnixMicro())
	took, rows, bytes := map[string][]time.Duration{}, map[string]int{}, map[string]int{}
	work := func(kind string, env *envelopev1.Envelope) {
		m, err := open(subjectOf(env), env.GetCreatedAt().AsTime(), encode(t, env))
		if err != nil {
			t.Fatal(err)
		}
		d := &delivery{message: m}
		start := time.Now()
		if err := i.apply(t.Context(), "acme", []*delivery{d}); err != nil || d.refused != nil {
			t.Errorf("%s: %v, %v", kind, err, d.refused)
			return
		}
		took[kind] = append(took[kind], time.Since(start))
		rows[kind], bytes[kind] = max(rows[kind], rowCount(env.GetSnapshot())), max(bytes[kind], proto.Size(env))
	}
	for _, env := range l.step(at) {
		kind := "passive event"
		if s := env.GetSnapshot(); s != nil {
			kind = methodName(s.GetHeader().GetMethod())
		}
		work(kind, env)
	}
	l.w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'everyone', 'hq', 'lan', $1, 'attached', '10.0.0.0/9', 'eth9')`, l.eyes[0].id)
	_ = memory()
	for n := range 5 {
		from := at.Add(time.Duration(n+1) * loadStep)
		l.clock.Store(from.Add(loadStep).UnixMicro())
		work("a sweep that finds everyone", l.snapshot(l.eyes[0], envelopev1.Method_METHOD_ARP_SWEEP, rangeOf("everyone", "eth9", netip.MustParsePrefix("10.0.0.0/9")), from, from.Add(loadStep), func(x *envelopev1.SnapshotChunk) {
			sweep := &envelopev1.ArpSweepRows{}
			for _, s := range l.eyes {
				for _, m := range s.hosts {
					if !m.ip.IsValid() || m.lease != nil && m.lease.holder != m {
						continue // somebody else has the address now
					}
					sweep.Rows = append(sweep.Rows, &envelopev1.ArpSweepRow{Ip: m.ip.AsSlice(), Mac: m.mac[:], RepliedAt: timestamppb.New(from.Add(time.Minute))})
				}
			}
			x.Rows = &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: sweep}
		}))
	}
	for _, kind := range slices.Sorted(maps.Keys(took)) {
		t.Logf("%s: %d of them, %d rows and %d bytes at most: %s", kind, len(took[kind]), rows[kind], bytes[kind], spread(took[kind]))
	}
	t.Logf("at most %s in memory for a sweep that finds everyone", memory())
}

// live has a few minutes go by as they do in reality, and watches how long messages wait.
func (l *load) live(t *testing.T, i *Ingest, at time.Time, length time.Duration) {
	var envs []*envelopev1.Envelope
	for s := at; s.Before(at.Add(length)); s = s.Add(loadStep) {
		envs = append(envs, l.step(s)...)
	}
	stats := func() (statements, commits int64, busy float64, wal int64) {
		if err := l.super.QueryRow(t.Context(), `SELECT (SELECT sum(calls) FROM pg_stat_statements), (SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()),
			(SELECT sum(total_exec_time) FROM pg_stat_statements), pg_wal_lsn_diff(pg_current_wal_lsn(), '0/0')::bigint`).Scan(&statements, &commits, &busy, &wal); err != nil {
			t.Fatal(err)
		}
		return
	}
	s, err := l.b.js.Stream(t.Context(), relay.StreamObservations)
	if err != nil {
		t.Fatal(err)
	}
	start, statements, commits, busy, wal := time.Now(), int64(0), int64(0), 0.0, int64(0)
	statements, commits, busy, wal = stats()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	waits := make(chan []time.Duration)
	go func() {
		var list []time.Duration
		for ctx.Err() == nil {
			wait := time.Duration(0)
			if info, err := s.Info(ctx); err == nil && info.State.Msgs > 0 {
				wait = max(0, time.Since(info.State.FirstTime))
			}
			list = append(list, wait)
			pause(ctx, 20*time.Millisecond)
		}
		waits <- list
	}()
	go func() {
		for ctx.Err() == nil {
			l.clock.Store(at.Add(time.Since(start)).UnixMicro())
			pause(ctx, 10*time.Millisecond)
		}
	}()
	go func() {
		for next := time.Duration(0); ctx.Err() == nil; next += 30 * time.Second {
			steps := []step{i.syncCoverage, i.passTime, i.expireServices}
			if next%quietEvery == 0 {
				steps = append(steps, i.noticeQuiet, i.reviewSwitches)
			}
			_ = i.tick(ctx, l.now(), steps)
			pause(ctx, 30*time.Second)
		}
	}()
	for _, env := range envs {
		pause(t.Context(), time.Until(start.Add(env.GetCreatedAt().AsTime().Sub(at))))
		l.publish(t, time.Time{}, []*envelopev1.Envelope{env})
	}
	l.drain(t)
	took := time.Since(start)
	stop()
	a, b, c, d := stats()
	t.Logf("live: %d messages in %v. The oldest one that's waiting is: %s. Postgres: %.0f statements and %.1f commits a second, busy %.1f%% of the time with them, %.1f kB of log a second",
		len(envs), took.Round(time.Second), spread(<-waits), float64(a-statements)/took.Seconds(), float64(b-commits)/took.Seconds(), (c-busy)/10/took.Seconds(), float64(d-wal)/1000/took.Seconds())
}

// memory returns the most that this process has had in memory since the last time it was asked.
// That's the role, the relay, NATS and the simulation together.
func memory() string {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return "unknown"
	}
	_ = os.WriteFile("/proc/self/clear_refs", []byte("5"), 0) // starts over
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(line, "VmHWM:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return "unknown"
}

func share(list []time.Duration, every time.Duration) float64 {
	var sum time.Duration
	for _, d := range list {
		sum += d
	}
	return 100 * float64(sum) / float64(every) / float64(len(list))
}

func spread(list []time.Duration) string {
	s := slices.Sorted(slices.Values(list))
	at := func(p float64) time.Duration { return s[int(p*float64(len(s)-1))].Round(time.Millisecond) }
	return fmt.Sprintf("median %v, p95 %v, most %v", at(0.5), at(0.95), at(1))
}

// report prints how large everything is, and at the end which queries took the longest.
func (l *load) report(t *testing.T, all bool) {
	t.Helper()
	print := func(title, sql string) {
		rows, err := l.super.Query(t.Context(), sql)
		if err != nil {
			t.Logf("%s: %v", title, err)
			return
		}
		list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
			v, err := row.Values()
			return fmt.Sprint(v...), err
		})
		if err != nil {
			t.Logf("%s: %v", title, err)
			return
		}
		t.Logf("%s:\n    %s", title, strings.Join(list, "\n    "))
	}
	print("tables", `SELECT rpad(coalesce(parent.relname, c.relname), 28), lpad(pg_size_pretty(sum(pg_total_relation_size(c.oid))), 9), ' (table ', pg_size_pretty(sum(pg_table_size(c.oid))),
			') rows ', sum(s.n_live_tup)::text, ' dead ', sum(s.n_dead_tup)::text, ' written ', sum(s.n_tup_ins + s.n_tup_upd + s.n_tup_del)::text, ' hot ',
			round(100.0 * sum(s.n_tup_hot_upd) / nullif(sum(s.n_tup_upd), 0))::text, '%'
		FROM pg_class c JOIN pg_stat_user_tables s ON s.relid = c.oid LEFT JOIN pg_inherits i ON i.inhrelid = c.oid LEFT JOIN pg_class parent ON parent.oid = i.inhparent
		WHERE c.relkind = 'r' GROUP BY 1, coalesce(parent.relname, c.relname) HAVING sum(pg_total_relation_size(c.oid)) > 200000 ORDER BY sum(pg_total_relation_size(c.oid)) DESC`)
	print("database", `SELECT pg_size_pretty(pg_database_size(current_database())), ', and its log so far ', pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_lsn(), '`+l.wal+`'))`)
	if l.same {
		print("rows written again as they were", `SELECT rpad(s.sequencename, 28), s.last_value::text, ' of ', sum(t.n_tup_upd)::text, ' updates'
			FROM pg_sequences s JOIN pg_stat_user_tables t ON t.schemaname = 'public' AND (t.relname = s.sequencename
				OR t.relid IN (SELECT inhrelid FROM pg_inherits WHERE inhparent = format('public.%I', s.sequencename)::regclass))
			WHERE s.schemaname = 'same' AND s.last_value IS NOT NULL GROUP BY s.sequencename, s.last_value ORDER BY s.last_value DESC`)
	}
	print("changes in the busiest hours, for an eye", `WITH eye AS (SELECT org_id, address_space_id, cidr, eye_id FROM ranges WHERE range_id <> 'everyone'),
			seen AS (SELECT e.eye_id, b.opened_at, b.closed_at, b.close_reason, b.generation FROM bindings b JOIN eye e ON e.org_id = b.org_id AND e.address_space_id = b.address_space_id AND b.ip << e.cidr),
			what AS (SELECT eye_id, date_trunc('hour', opened_at) AS hour, CASE WHEN generation > 1 THEN 'opened again' ELSE 'opened' END AS kind FROM seen
				UNION ALL SELECT eye_id, date_trunc('hour', closed_at), 'closed: ' || close_reason FROM seen WHERE closed_at IS NOT NULL),
			hourly AS (SELECT kind, eye_id, hour, count(*) AS n FROM what GROUP BY 1, 2, 3)
		SELECT rpad(kind, 20), sum(n)::text, ' in all, at most ', max(n)::text, ' in an hour for an eye' FROM hourly GROUP BY kind ORDER BY kind`)
	print("events", `SELECT rpad(type, 28), sum(n)::text, ' in all, at most ', max(n)::text, ' in an hour' FROM (SELECT type, date_trunc('hour', occurred_at), count(*) AS n FROM events GROUP BY 1, 2) e GROUP BY type ORDER BY sum(n) DESC`)
	if all {
		const queries = `SELECT lpad(round(total_exec_time)::text, 9), ' ms, ', lpad(calls::text, 8), ' calls, mean ', round(mean_exec_time::numeric, 2)::text, ', most ', round(max_exec_time)::text,
			', rows ', rows::text, ', read ', shared_blks_read::text, ', WAL ', pg_size_pretty(wal_bytes), ': ', left(regexp_replace(query, '\s+', ' ', 'g'), 170)
			FROM pg_stat_statements WHERE query !~ 'pg_stat|pg_class' ORDER BY `
		print("queries by total time", queries+`total_exec_time DESC LIMIT 30`)
		print("queries by their slowest run", queries+`max_exec_time DESC LIMIT 15`)
		print("queries by WAL", queries+`wal_bytes DESC LIMIT 12`)
	}
}

// ---------------------------------------------------------------- the company

const (
	perRange  = 250 // hosts in an attached range
	perSwitch = 40
	perEye    = 4 // ranges, unless PANOPTES_LOAD_PER_EYE says otherwise
)

// company is a made-up network with real habits: servers and gadgets that are always there,
// computers that come to work and phones that come and go. For every four ranges there's an
// eye, a core switch and an access switch for each 40 hosts. One host in eight is at a site
// that's only reached through a router, which is the core switch.
type company struct {
	start time.Time
	r     *rand.Rand
	ids   int
	eyes  []*site2
	// lease is for how long a phone gets an address. Zero: nobody ever gets another one.
	lease time.Duration
}

type site2 struct {
	id     string
	number int
	ranges []*segmentOf
	routed []*machine
	hosts  []*machine
}

type segmentOf struct {
	id, iface string
	vlan      int
	prefix    netip.Prefix
	hosts     []*machine
	// known are the hosts that the eye asks for by unicast.
	known []*acquaintance
	// pool are the addresses for the phones.
	pool []*lease
}

// acquaintance is an address, and who had it when the eye last heard of that.
type acquaintance struct {
	m    *machine
	ip   netip.Addr
	last time.Time
}

// meet has the eye know a host at the address that it has now, and nobody else there.
func (seg *segmentOf) meet(m *machine, at time.Time) {
	for _, a := range seg.known {
		if a.ip == m.ip {
			a.m, a.last = m, at
			return
		}
	}
	seg.known = append(seg.known, &acquaintance{m, m.ip, at})
}

// lease is an address that a DHCP server gives out.
type lease struct {
	ip     netip.Addr
	holder *machine      // the last one
	until  time.Duration // since the start
}

// assign does what the DHCP server and its clients do in five minutes. A phone that comes back
// gets the address that it had, unless somebody else has it. The others get the one that has been
// free for longest, and if there's none, they aren't on the network.
func (seg *segmentOf) assign(since, length time.Duration) {
	for _, m := range seg.hosts {
		if m.kind != "phone" || length == 0 || !m.present(since) {
			continue // nobody says goodbye
		}
		m.fresh = false
		if l := m.lease; l != nil && l.holder == m && l.until > since {
			if l.until-since <= length/2+loadStep {
				l.until = since + length // by unicast, so nobody overhears it
			}
			continue
		}
		var free *lease
		for _, l := range seg.pool {
			if l.holder == m {
				free = l
				break
			}
			if (l.holder == nil || l.until <= since) && (free == nil || l.until < free.until) {
				free = l
			}
		}
		if m.lease, m.ip = free, (netip.Addr{}); free != nil {
			free.holder, free.until, m.ip, m.fresh = m, since+length, free.ip, true
		}
	}
}

type machine struct {
	kind         string // server, gadget, computer or phone
	name         string
	mac          identity.MAC
	ip           netip.Addr
	ip6          netip.Addr
	seg          *segmentOf
	access, port int
	mdns         bool
	ssdp         bool
	netbios      bool
	// here are the times when it's on, since the start.
	here []stretch
	was  bool
	// asked is when it last renewed its lease.
	asked time.Time
	// lease is a phone's address, and fresh says that it got it just now.
	lease *lease
	fresh bool
}

type stretch struct{ from, until time.Duration }

// on reports whether it's on the network. Without an address, it's as if it weren't there.
func (m *machine) on(at time.Duration) bool { return m.ip.IsValid() && m.present(at) }

func (m *machine) present(at time.Duration) bool {
	return slices.ContainsFunc(m.here, func(s stretch) bool { return at >= s.from && at < s.until })
}

func newCompany(devices, days, perEye int, length time.Duration) *company {
	c := &company{lease: length, start: time.Now().UTC().Truncate(24 * time.Hour), r: rand.New(rand.NewPCG(1, 1))}
	routed := devices / 8
	attached := devices - routed
	for n := 0; n < attached; n++ {
		if n%(perRange*perEye) == 0 {
			c.eyes = append(c.eyes, &site2{id: fmt.Sprintf("eye%d", len(c.eyes)), number: len(c.eyes)})
		}
		s := c.eyes[len(c.eyes)-1]
		if n%perRange == 0 {
			k := len(s.ranges)
			s.ranges = append(s.ranges, &segmentOf{
				id: fmt.Sprintf("r%d-%d", s.number, k), iface: fmt.Sprintf("vlan%d", 10+k), vlan: 10 + k,
				prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(s.number), byte(4 * k), 0}), 22),
			})
		}
		seg := s.ranges[len(s.ranges)-1]
		m := c.machine(days)
		h := len(seg.hosts) + 10
		m.seg, m.access, m.port = seg, 1+len(s.hosts)/perSwitch, 1+len(s.hosts)%perSwitch
		m.ip = netip.AddrFrom4([4]byte{10, byte(s.number), byte(4*(len(s.ranges)-1) + h/256), byte(h % 256)})
		if m.kind != "gadget" {
			m.ip6 = netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 0, byte(s.number), 0, byte(seg.vlan), 12: m.mac[2], 13: m.mac[3], 14: m.mac[4], 15: m.mac[5]})
		}
		seg.hosts, s.hosts = append(seg.hosts, m), append(s.hosts, m)
	}
	for _, s := range c.eyes {
		for _, seg := range s.ranges {
			seg.fillPool(length)
		}
	}
	for n := range routed {
		s := c.eyes[n%len(c.eyes)]
		m := c.machine(days)
		k := len(s.routed)
		m.ip = netip.AddrFrom4([4]byte{10, byte(200 + s.number), byte(k / 250), byte(2 + k%250)}) // the first one is the router's
		s.routed = append(s.routed, m)
	}
	return c
}

// fillPool gives the DHCP server the phones' addresses. With short leases it needs fewer than there
// are phones, because they aren't all there at once. With long ones, those who have left count too.
func (seg *segmentOf) fillPool(length time.Duration) {
	if length == 0 {
		return
	}
	for _, m := range seg.hosts {
		if m.kind == "phone" {
			seg.pool = append(seg.pool, &lease{ip: m.ip})
			m.ip = netip.Addr{}
		}
	}
	share := min(1, 0.65+0.35*length.Hours()/8)
	seg.pool = seg.pool[:int(math.Ceil(share*float64(len(seg.pool))))]
}

func (c *company) machine(days int) *machine {
	c.ids++
	n := c.ids
	m := &machine{mac: identity.MAC{0x00, 0x16, 0x3e, byte(n >> 16), byte(n >> 8), byte(n)}}
	hours := func(from, until float64) stretch {
		return stretch{time.Duration(from * float64(time.Hour)), time.Duration(until * float64(time.Hour))}
	}
	switch p := c.r.Float64(); {
	case p < 0.25:
		m.kind = "server"
	case p < 0.55:
		m.kind, m.mdns, m.ssdp = "gadget", c.r.IntN(2) == 0, c.r.IntN(5) < 2
	case p < 0.80:
		m.kind, m.mdns, m.netbios = "computer", c.r.IntN(5) < 2, c.r.IntN(5) < 2
	default:
		m.kind, m.mdns = "phone", c.r.IntN(5) < 3
		m.mac[0] = 0xda // a made-up address
	}
	m.name = fmt.Sprintf("%s-%d", m.kind, n)
	for d := range days {
		day := float64(24 * d)
		switch {
		case m.kind == "server" || m.kind == "gadget":
			m.here = []stretch{hours(0, float64(24*days))}
		case d%7 >= 5 && c.r.IntN(10) > 0: // the weekend
		case m.kind == "computer":
			m.here = append(m.here, hours(day+7.5+2*c.r.Float64(), day+16+3*c.r.Float64()))
		default:
			for at := day + 7 + c.r.Float64(); at < day+22; at += 0.5 + 2*c.r.Float64() {
				until := at + 0.3 + 2.5*c.r.Float64()
				m.here = append(m.here, hours(at, until))
				at = until
			}
		}
	}
	return m
}

// settings adds what an administrator would.
func (c *company) settings(t *testing.T, w *world) {
	t.Helper()
	w.exec(t, `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	w.exec(t, `INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	w.exec(t, `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	for _, s := range c.eyes {
		w.exec(t, `INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', $1, 'hq', $1, 'lan')`, s.id)
		key := strings.Repeat("A", 54) + string(rune('A'+s.number))
		w.exec(t, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at) VALUES ('acme', $1, $2, $3, $4)`, s.id, "U"+key, "X"+key, c.start.Add(-time.Hour))
		for _, seg := range s.ranges {
			w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', $1, 'hq', 'lan', $2, 'attached', $3, $4)`,
				seg.id, s.id, seg.prefix, seg.iface)
		}
		w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES ('acme', $1, 'hq', 'lan', $2, 'routed', $3, $4)`,
			"far"+s.id, s.id, s.far(), s.far().Addr().Next())
		for n := range s.switches() {
			w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
				VALUES ('acme', $1, $1, $2, 'hq', 'lan', $3)`, s.sw(n), netip.AddrFrom4([4]byte{10, byte(s.number), 250, byte(1 + n)}), s.id)
		}
	}
}

func (s *site2) far() netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(200 + s.number), 0, 0}), 22)
}
func (s *site2) switches() int   { return 1 + (len(s.hosts)+perSwitch-1)/perSwitch }
func (s *site2) sw(n int) string { return fmt.Sprintf("sw%d-%d", s.number, n) }
func (s *site2) mac(n, port int) []byte {
	return []byte{0x00, 0x16, 0x3f, byte(s.number), byte(n), byte(port)}
}

func (c *company) envelope(s *site2, kind envelopev1.Kind, at time.Time) *envelopev1.Envelope {
	c.ids++
	return &envelopev1.Envelope{
		SchemaVersion: envelopev1.SchemaVersion_SCHEMA_VERSION_1, MessageId: fmt.Sprintf("m%09d", c.ids), Kind: kind,
		CreatedAt: timestamppb.New(at), ConfigVersion: proto.Uint64(1),
		Producer: &envelopev1.Producer{Type: envelopev1.ProducerType_PRODUCER_TYPE_EYE, OrgId: "acme", SiteId: proto.String("hq"), ProducerId: s.id},
	}
}

func (c *company) snapshot(s *site2, m envelopev1.Method, target *envelopev1.Target, from, until time.Time, fill func(*envelopev1.SnapshotChunk)) *envelopev1.Envelope {
	env := c.envelope(s, envelopev1.Kind_KIND_SNAPSHOT, until)
	chunk := &envelopev1.SnapshotChunk{ChunkCount: 1, Header: &envelopev1.SnapshotHeader{
		SnapshotId: "s" + env.GetMessageId(), Method: m, Target: target, StartedAt: timestamppb.New(from), CompletedAt: timestamppb.New(until), Complete: true,
	}}
	fill(chunk)
	env.Payload = &envelopev1.Envelope_Snapshot{Snapshot: chunk}
	return env
}

func rangeOf(id, iface string, p netip.Prefix) *envelopev1.Target {
	r := &envelopev1.RangeTarget{RangeId: id, AddressSpaceId: "lan", Prefix: &envelopev1.IpPrefix{NetworkIp: p.Addr().AsSlice(), Length: uint32(p.Bits())}} //nolint:gosec // at most 128
	if iface != "" {
		r.InterfaceName = &iface
	}
	return &envelopev1.Target{Target: &envelopev1.Target_Range{Range: r}}
}

// step returns what the eyes report in five minutes, in order.
func (c *company) step(at time.Time) []*envelopev1.Envelope {
	var out []*envelopev1.Envelope
	since := at.Sub(c.start)
	n := int(since / loadStep)
	some := func() time.Time { return at.Add(time.Duration(c.r.Int64N(int64(loadStep)))) }
	for _, s := range c.eyes {
		for k, seg := range s.ranges {
			var here []*machine
			seg.assign(since, c.lease)
			for _, m := range seg.hosts {
				on := m.on(since)
				if on {
					if !m.fresh { // it wasn't there yet when the step began
						here = append(here, m)
					}
					out = append(out, c.habits(s, m, at, !m.was, some)...)
				}
				m.was = on
			}
			sweep := (n+k)%6 == 0
			if sweep {
				out = append(out, c.snapshot(s, envelopev1.Method_METHOD_ARP_SWEEP, rangeOf(seg.id, seg.iface, seg.prefix), at, at.Add(40*time.Second), func(x *envelopev1.SnapshotChunk) {
					rows := &envelopev1.ArpSweepRows{}
					for i, m := range here {
						seg.meet(m, at)
						rows.Rows = append(rows.Rows, &envelopev1.ArpSweepRow{Ip: m.ip.AsSlice(), Mac: m.mac[:], RepliedAt: timestamppb.New(at.Add(time.Duration(i) * 100 * time.Millisecond))})
					}
					x.Rows = &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: rows}
				}))
			}
			from := at.Add(time.Minute)
			out = append(out, c.snapshot(s, envelopev1.Method_METHOD_ARP_REFRESH, rangeOf(seg.id, seg.iface, seg.prefix), from, from.Add(20*time.Second), func(x *envelopev1.SnapshotChunk) {
				rows := &envelopev1.ArpRefreshRows{}
				seg.known = slices.DeleteFunc(seg.known, func(a *acquaintance) bool { return at.Sub(a.last) > time.Hour && (!a.m.on(since) || a.m.ip != a.ip) })
				for _, a := range seg.known {
					row := &envelopev1.ArpRefreshRow{Ip: a.ip.AsSlice(), Mac: a.m.mac[:]}
					if a.m.on(since) && a.m.ip == a.ip {
						a.last = at
						row.RepliedAt = timestamppb.New(from.Add(time.Duration(c.r.IntN(15000)) * time.Millisecond))
					}
					rows.Rows = append(rows.Rows, row)
				}
				x.Rows = &envelopev1.SnapshotChunk_ArpRefresh{ArpRefresh: rows}
			}))
			iface := &envelopev1.Target{Target: &envelopev1.Target_Interface{Interface: &envelopev1.EyeInterface{Name: seg.iface, AddressSpaceId: proto.String("lan")}}}
			out = append(out, c.snapshot(s, envelopev1.Method_METHOD_NEIGHBOR_TABLE, iface, at.Add(2*time.Minute), at.Add(2*time.Minute), func(x *envelopev1.SnapshotChunk) {
				rows := &envelopev1.NeighborTableRows{}
				for i, m := range here {
					if i%10 == 0 { // the ones that the eye's host talks to
						rows.Rows = append(rows.Rows, &envelopev1.NeighborTableRow{Ip: m.ip.AsSlice(), Mac: m.mac[:], State: envelopev1.NeighborState_NEIGHBOR_STATE_REACHABLE, ConfirmedAt: timestamppb.New(at.Add(90 * time.Second))})
					}
				}
				x.Rows = &envelopev1.SnapshotChunk_NeighborTable{NeighborTable: rows}
			}))
			if (n+k)%6 == 3 {
				out = append(out, c.snapshot(s, envelopev1.Method_METHOD_IPV6_PROBE, iface, from, from.Add(10*time.Second), func(x *envelopev1.SnapshotChunk) {
					rows := &envelopev1.Ipv6ProbeRows{}
					for _, m := range here {
						if m.ip6.IsValid() {
							rows.Rows = append(rows.Rows, &envelopev1.Ipv6ProbeRow{Ip: m.ip6.AsSlice(), Mac: m.mac[:], RepliedAt: timestamppb.New(from.Add(5 * time.Second))})
						}
					}
					x.Rows = &envelopev1.SnapshotChunk_Ipv6Probe{Ipv6Probe: rows}
				}))
			}
			if (n+k)%288 == 1 {
				out = append(out, c.snapshot(s, envelopev1.Method_METHOD_REVERSE_DNS, rangeOf(seg.id, seg.iface, seg.prefix), from, from.Add(20*time.Second), func(x *envelopev1.SnapshotChunk) {
					rows := &envelopev1.ReverseDnsRows{}
					for i, m := range here {
						row := &envelopev1.ReverseDnsRow{Ip: m.ip.AsSlice(), LookedUpAt: timestamppb.New(from), Outcome: envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_NO_NAME}
						if i%3 > 0 {
							row.Outcome, row.Names = envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_NAMES, []string{m.name + ".example.org."}
						}
						rows.Rows = append(rows.Rows, row)
					}
					x.Rows = &envelopev1.SnapshotChunk_ReverseDns{ReverseDns: rows}
				}))
			}
		}
		if n%6 == 2 && len(s.routed) > 0 {
			target := rangeOf("far"+s.id, "", s.far())
			out = append(out, c.snapshot(s, envelopev1.Method_METHOD_IP_SWEEP, target, at, at.Add(2*time.Minute), func(x *envelopev1.SnapshotChunk) {
				anchor := s.far().Addr().Next().AsSlice()
				x.Header.IpSweepRun = &envelopev1.IpSweepRun{TcpPorts: []uint32{22, 80, 443}, PathCheck: &envelopev1.PathCheck{AnchorIp: anchor, AnsweredAtStart: true, AnsweredAtEnd: true}}
				rows := &envelopev1.IpSweepRows{}
				for _, m := range s.routed {
					if m.on(since) {
						rows.Rows = append(rows.Rows, &envelopev1.IpSweepRow{Ip: m.ip.AsSlice(), Answer: envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_ICMP_ECHO_REPLY, AnsweredAt: timestamppb.New(at.Add(time.Minute))})
					}
				}
				x.Rows = &envelopev1.SnapshotChunk_IpSweep{IpSweep: rows}
			}))
		}
		for sw := range s.switches() {
			out = append(out, c.poll(s, sw, n, at.Add(time.Duration(sw)*time.Second), since)...)
		}
	}
	slices.SortStableFunc(out, func(a, b *envelopev1.Envelope) int {
		return a.GetCreatedAt().AsTime().Compare(b.GetCreatedAt().AsTime())
	})
	return out
}

// habits is what an eye overhears of a machine in five minutes.
func (c *company) habits(s *site2, m *machine, at time.Time, arrived bool, some func() time.Time) (out []*envelopev1.Envelope) {
	hear := func(at time.Time, protocol envelopev1.PassiveProtocol, fill func(*envelopev1.PassiveEvent)) {
		env := c.envelope(s, envelopev1.Kind_KIND_PASSIVE, at)
		p := &envelopev1.PassiveEvent{
			Protocol: protocol, Interface: &envelopev1.EyeInterface{Name: m.seg.iface, AddressSpaceId: proto.String("lan")}, ObservedAt: timestamppb.New(at),
			Source: &envelopev1.PacketSource{Mac: m.mac[:], Ip: m.ip.AsSlice()},
		}
		fill(p)
		env.Payload = &envelopev1.Envelope_Passive{Passive: p}
		out = append(out, env)
	}
	gateway := m.seg.prefix.Addr().Next().AsSlice()
	from := some()
	if arrived || m.fresh { // nothing else comes before it has its address
		left := max(1, at.Add(loadStep).Sub(from))
		some = func() time.Time { return from.Add(50*time.Millisecond + time.Duration(c.r.Int64N(int64(left)))) }
	}
	dhcp := func(at time.Time, typ envelopev1.DhcpMessageType, change func(*envelopev1.PassiveEvent, *envelopev1.DhcpEvent)) {
		hear(at, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP, func(p *envelopev1.PassiveEvent) {
			d := &envelopev1.DhcpEvent{Type: typ, TransactionId: uint32(m.mac[4])<<8 | uint32(m.mac[5]), ClientMac: m.mac[:]}
			if typ != ack {
				d.Hostname, d.VendorClass, d.ParameterRequestList = proto.String(m.name), proto.String(m.kind+" 1.0"), []uint32{1, 3, 6, 15}
			}
			change(p, d)
			p.Event = &envelopev1.PassiveEvent_Dhcp{Dhcp: d}
		})
	}
	if arrived || m.fresh || at.Sub(m.asked) > 6*time.Hour {
		m.asked = at
		nobody := netip.IPv4Unspecified().AsSlice()
		if m.fresh {
			dhcp(from, discover, func(p *envelopev1.PassiveEvent, _ *envelopev1.DhcpEvent) { p.Source.Ip = nobody })
		}
		dhcp(from.Add(10*time.Millisecond), request, func(p *envelopev1.PassiveEvent, d *envelopev1.DhcpEvent) {
			switch {
			case m.fresh:
				p.Source.Ip, d.ServerIp, d.RequestedIp = nobody, gateway, m.ip.AsSlice()
			case arrived: // it asks whether it can go on using its address
				p.Source.Ip, d.RequestedIp = nobody, m.ip.AsSlice()
			default:
				d.ServerIp, d.ClientIp = gateway, m.ip.AsSlice()
			}
		})
		if c.lease > 0 && m.kind == "phone" {
			dhcp(from.Add(20*time.Millisecond), ack, func(p *envelopev1.PassiveEvent, d *envelopev1.DhcpEvent) {
				p.Source = &envelopev1.PacketSource{Mac: s.mac(0, 2+m.seg.vlan-10), Ip: gateway}
				d.ServerIp, d.YourIp, d.LeaseSeconds = gateway, m.ip.AsSlice(), proto.Uint32(uint32(c.lease.Seconds()))
			})
		}
	}
	if c.r.IntN(3) > 0 || arrived || m.fresh { // it asks for its gateway every few minutes
		when := some()
		if arrived || m.fresh {
			when = from.Add(30 * time.Millisecond)
		}
		hear(when, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP, func(p *envelopev1.PassiveEvent) {
			p.Event = &envelopev1.PassiveEvent_Arp{Arp: &envelopev1.ArpEvent{Operation: envelopev1.ArpOperation_ARP_OPERATION_REQUEST, SenderMac: m.mac[:], SenderIp: m.ip.AsSlice(), TargetMac: make([]byte, 6), TargetIp: gateway}}
		})
	}
	if m.ip6.IsValid() && c.r.IntN(2) == 0 {
		hear(some(), envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NDP, func(p *envelopev1.PassiveEvent) {
			p.Source.Ip = m.ip6.AsSlice()
			p.Event = &envelopev1.PassiveEvent_Ndp{Ndp: &envelopev1.NdpEvent{Message: &envelopev1.NdpEvent_NeighborSolicitation{NeighborSolicitation: &envelopev1.NdpNeighborSolicitation{TargetIp: m.ip6.AsSlice(), SourceLinkMac: m.mac[:]}}}}
		})
	}
	if m.mdns && (arrived || c.r.IntN(3) == 0) { // the eye asks four times an hour
		name := m.name + "._http._tcp.local."
		hear(some(), envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS, func(p *envelopev1.PassiveEvent) {
			p.Event = &envelopev1.PassiveEvent_Mdns{Mdns: &envelopev1.MdnsEvent{Report: &envelopev1.MdnsEvent_Message{Message: &envelopev1.MdnsMessage{Response: true, Records: []*envelopev1.MdnsRecord{
				{Name: name, Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_SRV, Section: answer, TtlSeconds: 4500, CacheFlush: true, Data: &envelopev1.MdnsRecord_Srv{Srv: &envelopev1.MdnsSrv{Port: 80, Target: m.name + ".local."}}},
				{Name: name, Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_TXT, Section: answer, TtlSeconds: 4500, CacheFlush: true, Data: &envelopev1.MdnsRecord_Txt{Txt: &envelopev1.MdnsTxt{Entries: []*envelopev1.MdnsTxtEntry{{Key: "model", Value: []byte(m.kind)}}}}},
				{Name: m.name + ".local.", Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_A, Section: answer, TtlSeconds: 4500, CacheFlush: true, Data: &envelopev1.MdnsRecord_Ip{Ip: m.ip.AsSlice()}},
			}}}}}
		})
	}
	if m.ssdp && c.r.IntN(3) == 0 {
		when := some()
		for i := range 5 {
			hear(when.Add(time.Duration(i)*time.Millisecond), envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_SSDP, func(p *envelopev1.PassiveEvent) {
				usn, alive := fmt.Sprintf("uuid:%s::%d", m.name, i), envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_ALIVE
				p.Event = &envelopev1.PassiveEvent_Ssdp{Ssdp: &envelopev1.SsdpEvent{
					Type: envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_NOTIFY, NotifySubtype: &alive, NotificationType: proto.String("upnp:rootdevice"), Usn: &usn,
					Location: proto.String("http://" + m.ip.String() + "/desc.xml"), MaxAgeSeconds: proto.Uint32(1800), Server: proto.String("Example/1.0"),
				}}
			})
		}
	}
	if m.netbios && (arrived || c.r.IntN(12) == 0) {
		hear(some(), envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NETBIOS, func(p *envelopev1.PassiveEvent) {
			group := false
			p.Event = &envelopev1.PassiveEvent_Netbios{Netbios: &envelopev1.NetbiosEvent{
				Type:  envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REGISTRATION,
				Names: []*envelopev1.NetbiosName{{Name: strings.ToUpper(m.name), Group: &group, Ip: m.ip.AsSlice()}},
			}}
		})
	}
	return out
}

// poll is what a switch says when it's read. Number 0 is the core, with an access switch on
// each port.
func (c *company) poll(s *site2, sw, n int, at time.Time, since time.Duration) (out []*envelopev1.Envelope) {
	target := &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: s.sw(sw)}}}
	read := func(m envelopev1.Method, fill func(*envelopev1.SnapshotChunk)) {
		out = append(out, c.snapshot(s, m, target, at, at.Add(time.Second), fill))
		at = at.Add(time.Second)
	}
	const uplink = 48
	if n%12 == 0 {
		read(envelopev1.Method_METHOD_SNMP_SYSTEM, func(x *envelopev1.SnapshotChunk) {
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{SysName: proto.String(s.sw(sw)), SysDescr: proto.String("Example Switch 48"), SysLocation: proto.String("rack 4")}}
		})
	}
	if n%3 == 0 {
		read(envelopev1.Method_METHOD_SNMP_INTERFACES, func(x *envelopev1.SnapshotChunk) {
			rows := &envelopev1.SnmpInterfacesRows{}
			for p := uint32(1); p <= uplink; p++ {
				rows.Interfaces = append(rows.Interfaces, &envelopev1.InterfaceRow{
					IfIndex: p, IfName: proto.String(fmt.Sprintf("0/%d", p)), IfDescr: proto.String(fmt.Sprintf("Port %d", p)), IfType: proto.Uint32(6), Mac: s.mac(sw, int(p)),
					AdminStatus: envelopev1.InterfaceAdminStatus_INTERFACE_ADMIN_STATUS_UP.Enum(), OperStatus: envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP.Enum(), SpeedBps: proto.Uint64(1e9), Mtu: proto.Uint32(1500),
				})
				rows.BridgePorts = append(rows.BridgePorts, &envelopev1.BridgePortRow{BridgePort: p, IfIndex: p, Pvid: proto.Uint32(10)})
			}
			for _, seg := range s.ranges {
				rows.Vlans = append(rows.Vlans, &envelopev1.VlanRow{VlanId: uint32(seg.vlan), Name: proto.String(seg.iface)}) //nolint:gosec // small
			}
			x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: rows}
		})
		read(envelopev1.Method_METHOD_SNMP_LLDP, func(x *envelopev1.SnapshotChunk) {
			rows := &envelopev1.SnmpLldpRows{}
			add := func(port, other, theirs int) {
				rows.Neighbors = append(rows.Neighbors, &envelopev1.LldpNeighborRow{LocalPortNum: uint32(port), RemoteIndex: 1, System: &envelopev1.LldpSystem{ //nolint:gosec // small
					ChassisId:  &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS, Value: s.mac(other, 1)},
					PortId:     &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_INTERFACE_NAME, Value: []byte(fmt.Sprintf("0/%d", theirs))},
					SystemName: proto.String(s.sw(other)),
				}})
			}
			if sw > 0 {
				add(uplink, 0, sw)
			} else {
				for o := 1; o < s.switches(); o++ {
					add(o, o, uplink)
				}
			}
			x.Rows = &envelopev1.SnapshotChunk_SnmpLldp{SnmpLldp: rows}
		})
	}
	if sw == 0 { // the core is the router as well
		if n%12 == 0 {
			read(envelopev1.Method_METHOD_SNMP_ADDRESSES, func(x *envelopev1.SnapshotChunk) {
				rows := &envelopev1.SnmpAddressesRows{}
				networks := []netip.Prefix{s.far()}
				for _, seg := range s.ranges {
					networks = append(networks, seg.prefix)
				}
				for i, p := range networks {
					rows.Addresses = append(rows.Addresses, &envelopev1.InterfaceAddressRow{Ip: p.Addr().Next().AsSlice(), IfIndex: uint32(i + 1), PrefixLength: proto.Uint32(uint32(p.Bits()))}) //nolint:gosec // small
				}
				x.Rows = &envelopev1.SnapshotChunk_SnmpAddresses{SnmpAddresses: rows}
			})
		}
		read(envelopev1.Method_METHOD_SNMP_NEIGHBORS, func(x *envelopev1.SnapshotChunk) {
			rows := &envelopev1.SnmpNeighborsRows{}
			for _, m := range slices.Concat(s.hosts, s.routed) {
				if m.on(since) {
					rows.Entries = append(rows.Entries, &envelopev1.RouterNeighborRow{
						Ip: m.ip.AsSlice(), Mac: m.mac[:], IfIndex: 1, Type: envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_DYNAMIC.Enum(), Table: envelopev1.RouterNeighborTable_ROUTER_NEIGHBOR_TABLE_IP_NET_TO_PHYSICAL,
					})
				}
			}
			x.Rows = &envelopev1.SnapshotChunk_SnmpNeighbors{SnmpNeighbors: rows}
		})
	}
	read(envelopev1.Method_METHOD_SNMP_FDB, func(x *envelopev1.SnapshotChunk) {
		rows := &envelopev1.SnmpFdbRows{Table: envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE, AgingTimeSeconds: proto.Uint32(300)}
		for i, m := range s.hosts {
			// Every switch sees what's broadcast in its VLANs. A quiet host is forgotten now and then.
			if !m.on(since) || c.r.IntN(12) == 0 || sw > 0 && m.access != sw && i%4 > 0 {
				continue
			}
			port := m.port
			if sw == 0 {
				port = m.access
			} else if m.access != sw {
				port = uplink
			}
			rows.Entries = append(rows.Entries, &envelopev1.FdbRow{
				Mac: m.mac[:], VlanId: proto.Uint32(uint32(m.seg.vlan)), BridgePort: proto.Uint32(uint32(port)), Status: envelopev1.FdbStatus_FDB_STATUS_LEARNED.Enum(), //nolint:gosec // small
			})
		}
		x.Rows = &envelopev1.SnapshotChunk_SnmpFdb{SnmpFdb: rows}
	})
	return out
}

// tally has the trends counted while the week goes by, and knows what they should say.
type tally struct {
	*load
	counter *trends.Counter
	// seen are the machines that an eye could see on each day.
	seen map[trends.Day]map[*machine]bool
	took []time.Duration
	// down is the day on which the eyes were, which the notifier would have noticed.
	down trends.Day
}

func (y *tally) step(t *testing.T, at time.Time, down bool) {
	t.Helper()
	if down {
		if y.down == 0 {
			y.down = trends.DayOf(at)
			y.w.exec(t, `INSERT INTO eye_outages (org_id, eye_id, last_heard_at, declared_at, ended_at) SELECT org_id, eye_id, $1::timestamptz, $1::timestamptz + interval '10 minutes', $1::timestamptz + interval '2 hours' FROM eyes`, at)
		}
		return
	}
	day, since := trends.DayOf(at), at.Sub(y.start)
	if y.seen[day] == nil {
		y.seen[day] = map[*machine]bool{}
	}
	for _, s := range y.eyes {
		for _, m := range s.hosts {
			if m.on(since) {
				y.seen[day][m] = true
			}
		}
		for _, m := range s.routed {
			if m.on(since) { // its router lists it, every time that it's read
				y.seen[day][m] = true
			}
		}
	}
}

func (y *tally) count(t *testing.T) {
	t.Helper()
	start := time.Now()
	if err := y.counter.Look(t.Context()); err != nil {
		t.Errorf("counting at %v: %v", y.now(), err)
	}
	y.took = append(y.took, time.Since(start))
}

// presence compares who is known to have been there on a day with who was.
func (y *tally) presence(t *testing.T, day trends.Day) {
	t.Helper()
	rows, _ := y.w.pool.Query(t.Context(), `SELECT DISTINCT m.mac::text FROM device_days s JOIN device_macs m USING (org_id, device_id) JOIN devices d USING (org_id, device_id)
		WHERE s.org_id = 'acme' AND s.day = $1::date AND d.kind <> 'infrastructure'`, day.Start())
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	there := map[string]bool{}
	for _, mac := range list {
		there[mac] = true
	}
	var missing []string
	for m := range y.seen[day] {
		if mac := m.mac.String(); there[mac] {
			delete(there, mac)
		} else {
			missing = append(missing, m.name)
		}
	}
	t.Logf("%v: %d machines were there", day, len(y.seen[day]))
	if len(missing) > 0 || len(there) > 0 {
		t.Errorf("%v: %d machines were there and nobody knows, such as %v; and %d weren't, such as %v", day, len(missing), missing[:min(5, len(missing))],
			len(there), slices.Collect(maps.Keys(there))[:min(5, len(there))])
	}
}

// check compares every day that's complete with what the machines did.
func (y *tally) check(t *testing.T) {
	t.Helper()
	y.clock.Add((10 * time.Minute).Microseconds()) // the last day has just ended
	y.count(t)
	first, last := trends.DayOf(y.start), trends.DayOf(y.now())
	read := func(series string) []trends.Counted {
		list, err := trends.Read(t.Context(), y.w.pool, "acme", series, first, last)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	switches := 0
	for _, s := range y.eyes {
		switches += s.switches()
	}
	status, changes := read("status"), read("changes")
	known, complete := map[*machine]bool{}, 0
	for i, d := range status {
		want, fresh := map[string]int{"active": switches}, 0
		for m := range y.seen[d.Day] {
			want["active"]++ // by its MAC, also behind the router
			if !known[m] {
				known[m] = true
				fresh++
			}
		}
		if i == 0 {
			fresh += switches
		}
		if !d.Complete {
			continue
		}
		complete++
		if (len(d.Outages) == len(y.eyes)) != (d.Day == y.down) {
			t.Errorf("%v has the outages %v", d.Day, d.Outages)
		}
		active, _ := d.Devices("active")
		provisional, _ := d.Devices("provisional")
		var came int64
		for _, v := range []string{"new", "randomized", "baseline"} {
			n, _ := changes[i].Devices(v)
			came += n
		}
		t.Logf("%v: %d active, %d by address only, %d came", d.Day, active, provisional, came)
		if int(active) != want["active"] || int(provisional) != want["provisional"] || int(came) != fresh {
			t.Errorf("%v: %d are active, %d provisional and %d came; want %d, %d and %d", d.Day, active, provisional, came, want["active"], want["provisional"], fresh)
		}
	}
	for day := first; day < last; day++ {
		y.presence(t, day)
	}
	if complete < int(last-first) {
		t.Errorf("%d days of %d are complete", complete, last-first)
	}
	t.Logf("counting took %s", spread(y.took))
}
