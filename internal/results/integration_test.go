//go:build integration

package results

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	complete = enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE
	cutShort = enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT
	refused  = enrichv1.JobOutcome_JOB_OUTCOME_REFUSED
	more     = enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED
)

// world is a database with the organization acme, the address spaces lan and lab, and the worker
// w1, which is for lan. Every address in the tests is in one of its networks. Its clock only moves when a
// test moves it.
type world struct {
	t    *testing.T
	pool *pgxpool.Pool
	// ownerURL connects as the one who may change the tables.
	ownerURL string
	r        *Results
	now      time.Time
}

func newWorld(t *testing.T, cfg Config) *world {
	t.Helper()
	// Jobs are issued for all organizations at once, and what's old is cleared for all of them.
	return newWorldOn(t, dbtest.NewBeside(t, dbtest.Usual, "enrichment_schedule", "enrichment_jobs", "enrichment_uploads", "enrichment_runs", "tried_ports", "doubted_closings", "web_pages", "web_sites", "stand_ins", "first_scan_allowances", "block_coverage", "device_block_state", "block_harm_events", "block_stops", "round_finds", "device_last_scans", "device_last_services", "-classify_queue", "outbox"), cfg)
}

func newWorldOn(t *testing.T, base *dbtest.DB, cfg Config) *world {
	t.Helper()
	w := &world{t: t, pool: base.Seen, ownerURL: base.OwnerURL, now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	cfg.Now = func() time.Time { return w.now }
	if cfg.trusted == nil { // the database knows nothing of this time
		cfg.trusted = func(_ context.Context, _ db.Querier, now time.Time) (time.Time, error) { return now, nil }
	}
	var err error
	if w.r, err = New(base.App, nil, cfg, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	w.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN'), ('acme', 'lab', 'Lab')`)
	w.exec(`INSERT INTO owned_networks (org_id, cidr) VALUES ('acme', '192.0.2.0/24'), ('acme', '198.51.100.0/24'), ('acme', '203.0.113.0/24'), ('acme', '2001:db8::/32')`)
	// The first one is always there, and has places for whatever a test comes up with.
	w.exec(`INSERT INTO workers (org_id, worker_id, name, places, checked_at) VALUES ('acme', 'w1', 'One', 100000, 'infinity'), ('acme', 'w2', 'Two', 0, NULL)`)
	w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w1', 'lan')`)
	w.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey) VALUES ('acme', 'w1', 'U' || repeat('A', 55))`)
	return w
}

func (w *world) exec(sql string, args ...any) {
	w.t.Helper()
	if _, err := w.pool.Exec(w.t.Context(), sql, args...); err != nil {
		w.t.Fatalf("%s: %v", sql, err)
	}
}

// device adds a device.
func (w *world) device(id string) {
	w.t.Helper()
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', $1, 1, 'mac', 'active', $2, false, $2, $2, $2)`, id, w.now)
}

// bind gives a device an address, and returns the generation. Whoever had it before loses it.
func (w *world) bind(device, space, ip string) (generation int64) {
	w.t.Helper()
	w.unbind(space, ip)
	if err := w.pool.QueryRow(w.t.Context(), `
		INSERT INTO addresses AS a (org_id, address_space_id, ip, generation) VALUES ('acme', $1, $2, 1)
		ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET generation = a.generation + 1 RETURNING generation`, space, ip).Scan(&generation); err != nil {
		w.t.Fatal(err)
	}
	w.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		VALUES ('acme', $1, $2, $3, $4, $5, $6, $6, '30 minutes')`, fmt.Sprintf("%s-%s-%d", space, ip, generation), space, ip, device, generation, w.now)
	return generation
}

func (w *world) unbind(space, ip string) {
	w.t.Helper()
	w.exec(`UPDATE bindings SET closed_at = $3, close_reason = 'absent', relevant_until = $3
		WHERE org_id = 'acme' AND address_space_id = $1 AND ip = $2 AND closed_at IS NULL`, space, ip, w.now)
}

// issue has jobs issued, and returns those that are new in the outbox.
func (w *world) issue() []*enrichv1.Job {
	w.t.Helper()
	if err := w.r.issue(w.t.Context()); err != nil {
		w.t.Fatal(err)
	}
	rows, _ := w.pool.Query(w.t.Context(), `DELETE FROM outbox WHERE subject LIKE 'enrich.%' RETURNING payload`)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*enrichv1.Job, error) {
		var b []byte
		j := &enrichv1.Job{}
		return j, errors.Join(row.Scan(&b), proto.Unmarshal(b, j))
	})
	if err != nil {
		w.t.Fatal(err)
	}
	slices.SortFunc(list, func(a, b *enrichv1.Job) int { return strings.Compare(a.GetDeviceId(), b.GetDeviceId()) })
	return list
}

// ask asks for a look at a device, and returns the job.
func (w *world) ask(device, space string) *enrichv1.Job {
	w.t.Helper()
	w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason, asked_at) VALUES ('acme', $1, $2, $3, 'requested', $3)
		ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET due_at = $3, reason = 'requested', asked_at = greatest($3, enrichment_schedule.issued_at + interval '1 microsecond')`, device, space, w.now)
	for _, j := range w.issue() {
		if j.GetDeviceId() == device {
			return j
		}
	}
	w.t.Fatalf("there's no job for %s", device)
	return nil
}

// ssh is a service with a banner.
func ssh(version string) *enrichv1.Service {
	return &enrichv1.Service{Protocol: "ssh", Product: "OpenSSH", Version: version, Data: "SSH-2.0-OpenSSH_" + version}
}

// found makes a result that says what a look at one target found, at the world's time. Ports in
// closed are closed, and those in silent didn't answer.
func (w *world) found(j *enrichv1.Job, target int, outcome enrichv1.JobOutcome, open map[uint16]*enrichv1.Service, closed, silent []uint16) *contract.Result {
	attempted, shut := contract.Ports(append(slices.Clone(closed), silent...)...), contract.Ports(closed...)
	t := &enrichv1.TargetResult{
		Ip: j.GetTargets()[target].GetIp(), Generation: j.GetTargets()[target].GetGeneration(),
		StartedAt: timestamppb.New(w.now), FinishedAt: timestamppb.New(w.now), Responded: len(open)+len(closed) > 0,
	}
	for port, s := range open {
		attempted.Add(port)
		s = proto.CloneOf(s)
		s.Port, s.Transport, s.ObservedAt = uint32(port), enrichv1.Transport_TRANSPORT_TCP, timestamppb.New(w.now)
		t.Services = append(t.Services, s)
	}
	t.Tcp = &enrichv1.Attempts{Attempted: attempted.Ranges(), Closed: shut.Ranges()}
	return &contract.Result{
		Worker: contract.Worker{OrgID: "acme", AddressSpaceID: j.GetAddressSpaceId(), WorkerID: "w1"}, SentAt: w.now,
		Result: &enrichv1.Result{JobId: j.GetJobId(), DeviceId: j.GetDeviceId(), RunId: db.NewID(), Outcome: outcome, Targets: []*enrichv1.TargetResult{t}},
	}
}

// inParts returns the parts of a result as a worker sends them: each has some of the ports, and the
// last one says how the job ended.
func inParts(res *contract.Result, groups ...[]uint16) (list []*contract.Result) {
	whole := res.GetTargets()[0]
	part := func(change func(*enrichv1.Result)) {
		r := proto.CloneOf(res.Result)
		r.Part, r.Outcome, r.Targets = uint32(len(list)), more, nil //nolint:gosec // a handful
		change(r)
		list = append(list, &contract.Result{Worker: res.Worker, SentAt: res.SentAt, Result: r})
	}
	for _, ports := range groups {
		part(func(r *enrichv1.Result) {
			t := proto.CloneOf(whole)
			t.Services = slices.DeleteFunc(t.GetServices(), func(s *enrichv1.Service) bool { return !slices.Contains(ports, uint16(s.GetPort())) }) //nolint:gosec // a port
			only := func(ranges []*enrichv1.PortRange) []*enrichv1.PortRange {
				set, err := contract.PortsIn(ranges)
				if err != nil {
					panic(err)
				}
				return contract.Ports(slices.DeleteFunc(set.List(), func(p uint16) bool { return !slices.Contains(ports, p) })...).Ranges()
			}
			t.Tcp = &enrichv1.Attempts{Attempted: only(whole.GetTcp().GetAttempted()), Closed: only(whole.GetTcp().GetClosed())}
			r.Targets = []*enrichv1.TargetResult{t}
		})
	}
	part(func(r *enrichv1.Result) { r.Outcome = res.GetOutcome() })
	return list
}

func (w *world) apply(res *contract.Result) {
	w.t.Helper()
	if err := contract.CheckResult(res.Result); err != nil {
		w.t.Fatalf("the test made a bad result: %v", err)
	}
	w.applyUnchecked(res)
}

// applyUnchecked is for results that only newer workers send.
func (w *world) applyUnchecked(res *contract.Result) {
	w.t.Helper()
	if err := w.r.apply(w.t.Context(), res, w.now); err != nil {
		w.t.Fatal(err)
	}
}

// want compares what a query returns, one line for each row.
func (w *world) want(what, sql string, want ...string) {
	w.t.Helper()
	rows, _ := w.pool.Query(w.t.Context(), sql)
	got, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
		values, err := row.Values()
		return strings.Trim(fmt.Sprint(values), "[]"), err
	})
	if err != nil {
		w.t.Fatalf("%s: %v", what, err)
	}
	if !slices.Equal(got, want) {
		w.t.Errorf("%s:\n got %q\nwant %q", what, got, want)
	}
}

// tellClosings has people hear of every port that has closed, as if it had been a while ago.
func (w *world) tellClosings() {
	w.t.Helper()
	if err := w.r.store.Update(w.t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		return tellClosings(ctx, tx, "acme", w.now)
	}); err != nil {
		w.t.Fatal(err)
	}
}

// told returns the events of one type about a device, the oldest first.
func (w *world) told(device, typ string) []*eventsv1.Event {
	w.t.Helper()
	w.tellClosings()
	rows, _ := w.pool.Query(w.t.Context(), `SELECT event FROM events WHERE device_id = $1 AND type = $2 ORDER BY occurred_at, event_id`, device, typ)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*eventsv1.Event, error) {
		var b []byte
		ev := &eventsv1.Event{}
		return ev, errors.Join(row.Scan(&b), proto.Unmarshal(b, ev))
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return list
}

// toldOf returns the events of one type that are about no device.
func (w *world) toldOf(typ string) []*eventsv1.Event {
	w.t.Helper()
	rows, _ := w.pool.Query(w.t.Context(), `SELECT event FROM events WHERE device_id IS NULL AND type = $1 ORDER BY occurred_at, event_id`, typ)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*eventsv1.Event, error) {
		var b []byte
		ev := &eventsv1.Event{}
		return ev, errors.Join(row.Scan(&b), proto.Unmarshal(b, ev))
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return list
}

const (
	services = `SELECT host(ip) || ':' || port, product, version, generation, device_id FROM active_services ORDER BY ip, port`
	events   = `SELECT type, baseline, device_id FROM events ORDER BY recorded_at, occurred_at, type, event_id`
	history  = `SELECT port, version, end_reason FROM active_service_history ORDER BY ended_at, port`
)

func (w *world) step(d time.Duration) { w.now = w.now.Add(d) }

func (w *world) clean() {
	w.t.Helper()
	if err := w.r.clean(w.t.Context()); err != nil {
		w.t.Fatal(err)
	}
}

func TestIntegrationPortsOpenAndClose(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	open := map[uint16]*enrichv1.Service{22: ssh("9.6"), 80: {Protocol: "http"}}
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, open, []uint16{23, 443}, []uint16{25}))
	w.want("the services", services, "192.0.2.10:22 OpenSSH 9.6 1 d1", "192.0.2.10:80   1 d1")
	// It's all there was when it was first looked at, so none of it is news.
	w.want("the events", events, "service.opened true d1", "service.opened true d1")
	w.want("the banner's hash", `SELECT hash IS NOT NULL FROM active_services ORDER BY port`, "true", "false")
	w.want("the device", `SELECT version > 1 FROM devices`, "true")
	w.want("the triggers", `SELECT count(*) > 0 FROM outbox WHERE subject = 'idx.acme.d1'`, "true")

	w.step(24 * time.Hour)
	open[443] = &enrichv1.Service{Protocol: "http"}
	delete(open, 80)
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, open, nil, []uint16{80}))
	w.want("a port that doesn't answer isn't closed", services, "192.0.2.10:22 OpenSSH 9.6 1 d1", "192.0.2.10:80   1 d1", "192.0.2.10:443   1 d1")
	w.want("a new port is news", `SELECT type, baseline FROM events WHERE NOT baseline`, "service.opened false")

	w.step(24 * time.Hour)
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{}, nil, []uint16{22, 80, 443})) // it's asleep
	w.want("a host that's asleep keeps its services", `SELECT count(*) FROM active_services`, "3")

	w.step(24 * time.Hour)
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.7")}, []uint16{80}, nil)) // nobody asked about 443
	w.want("the services at the end", services, "192.0.2.10:22 OpenSSH 9.7 1 d1", "192.0.2.10:443   1 d1")
	w.tellClosings()
	w.want("the news", `SELECT type FROM events WHERE NOT baseline ORDER BY occurred_at`, "service.opened", "service.closed")
	w.want("the history", history, "22 9.6 changed", "80  closed")
	w.want("since when", `SELECT extract(epoch FROM last_seen - since)::int, extract(epoch FROM last_seen - first_seen)::int FROM active_services WHERE port = 22`,
		"0 259200")
}

// A port that a firewall starts to drop is over once three complete looks in a row have found it
// silent, while its host answered on others.
func TestIntegrationSilentPortsAreFiltered(t *testing.T) {
	t.Parallel()
	const count = `SELECT port, silent_looks FROM active_services ORDER BY port`
	web := map[uint16]*enrichv1.Service{22: ssh("9.6"), 80: {Protocol: "http"}}
	only22 := map[uint16]*enrichv1.Service{22: ssh("9.6")}
	type look struct {
		open           map[uint16]*enrichv1.Service
		closed, silent []uint16
		outcome        enrichv1.JobOutcome
		again          bool // the last result arrives twice
	}
	silent := look{open: only22, silent: []uint16{80}, outcome: complete}
	for name, c := range map[string]struct {
		looks []look
		want  []string // the ports, and how often each was silent
	}{
		"twice":                          {[]look{silent, silent}, []string{"22 0", "80 2"}},
		"three times":                    {[]look{silent, silent, silent}, []string{"22 0"}},
		"it only says what's closed":     {[]look{{closed: []uint16{22}, silent: []uint16{80}, outcome: complete}, silent, silent}, []string{"22 0"}},
		"it answers in between":          {[]look{silent, silent, {open: web, outcome: complete}, silent}, []string{"22 0", "80 1"}},
		"it isn't asked in between":      {[]look{silent, silent, {open: only22, outcome: complete}, silent}, []string{"22 0", "80 1"}},
		"the host sleeps in between":     {[]look{silent, silent, {silent: []uint16{22, 80}, outcome: complete}, silent}, []string{"22 0", "80 1"}},
		"a look that was cut short":      {[]look{silent, silent, {open: only22, silent: []uint16{80}, outcome: cutShort}}, []string{"22 0", "80 2"}},
		"a look that arrives twice":      {[]look{silent, {open: only22, silent: []uint16{80}, outcome: complete, again: true}}, []string{"22 0", "80 2"}},
		"a host that answers nothing":    {slices.Repeat([]look{{silent: []uint16{22, 80}, outcome: complete}}, 6), []string{"22 0", "80 0"}},
		"another port answers each time": {[]look{silent, {open: map[uint16]*enrichv1.Service{80: {Protocol: "http"}}, silent: []uint16{22}, outcome: complete}, silent}, []string{"22 0", "80 1"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			w.device("d1")
			w.bind("d1", "lan", "192.0.2.10")
			w.apply(w.found(w.ask("d1", "lan"), 0, complete, web, nil, nil))
			for _, l := range c.looks {
				w.step(24 * time.Hour)
				res := w.found(w.ask("d1", "lan"), 0, l.outcome, l.open, l.closed, l.silent)
				w.apply(res)
				if l.again {
					w.apply(res)
				}
			}
			w.want("the ports", count, c.want...)
			if name != "three times" {
				return
			}
			w.want("the history", history, "80  filtered")
			w.want("the news", `SELECT type, baseline FROM events WHERE NOT baseline`, "service.closed false")
			if list := w.told("d1", "service.closed"); len(list) != 1 || !list[0].GetServiceClosed().GetSilent() {
				t.Errorf("the event doesn't say that the port only went silent: %v", list)
			}
			// It's news if it opens again.
			w.step(24 * time.Hour)
			w.apply(w.found(w.ask("d1", "lan"), 0, complete, web, nil, nil))
			w.want("after that", `SELECT type FROM events WHERE NOT baseline ORDER BY occurred_at`, "service.closed", "service.opened")
		})
	}
}

// A device that was away and comes back to its address is no new one: what it had is known, and what
// it has now that it didn't have before is news.
func TestIntegrationADeviceThatComesBack(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	const news = `SELECT type, baseline FROM events ORDER BY occurred_at, type`
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
	w.want("the first look", news, "service.opened true")

	// Its address is taken away from it a while before it counts as stale.
	for _, status := range []string{"active", "stale"} {
		w.step(30 * time.Minute)
		if status == "active" {
			w.unbind("lan", "192.0.2.10")
		}
		w.exec(`UPDATE devices SET status = $1 WHERE device_id = 'd1'`, status)
		w.clean()
		w.want("while it's away, and "+status, `SELECT port FROM active_services`, "22")
	}
	w.exec(`UPDATE devices SET status = 'active' WHERE device_id = 'd1'`)
	w.bind("d1", "lan", "192.0.2.10")
	w.step(time.Minute)
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6"), 23: {Protocol: "telnet"}}, nil, nil))
	w.want("what's new since then", news, "service.opened true", "service.opened false", "service.uncommon false")

	// It's away again, and someone else gets its address.
	w.unbind("lan", "192.0.2.10")
	w.device("d2")
	w.bind("d2", "lan", "192.0.2.10")
	w.clean()
	w.want("the address isn't its own any more", `SELECT count(*) FROM active_services`, "0")
	w.step(time.Minute)
	w.apply(w.found(w.ask("d2", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: {}}, nil, nil))
	w.want("the first look at the other device", `SELECT device_id, baseline FROM events WHERE device_id = 'd2'`, "d2 true")
}

// arrives records that a device was found, as ingest does.
func (w *world) arrives(device string, baseline bool) {
	w.t.Helper()
	w.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ('acme', $1, $2, 'device.new', $3, $4, '')`,
		db.NewID(), w.now, device, baseline)
}

// What the first scan of a new device finds goes into a digest of its own, except for a database that's
// open to anyone: that's news right away. On a network that's new itself, everything is baseline.
func TestIntegrationTheFirstScanOfANewDevice(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	redis := &enrichv1.Service{Protocol: "redis", Access: enrichv1.Access_ACCESS_OPEN}
	open := map[uint16]*enrichv1.Service{22: ssh("9.6"), 6379: redis, 443: secure(w, 1, 5*day)}
	// news has a line for each kind of event since then, with what it's marked as.
	since := w.now
	news := func(what, device string, want ...string) {
		t.Helper()
		var got []string
		for _, typ := range []string{"service.opened", "service.uncommon", "service.database_open", "service.cert_expiring", "service.closed"} {
			for _, ev := range w.told(device, typ) {
				if ev.GetOccurredAt().AsTime().Before(since) {
					continue
				}
				line := typ
				if ev.GetBaseline() {
					line += " baseline"
				}
				if ev.GetFirstScan() {
					line += " first_scan"
				}
				if !slices.Contains(got, line) {
					got = append(got, line)
				}
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", what, got, want)
		}
	}
	look := func(device string, outcome enrichv1.JobOutcome, open map[uint16]*enrichv1.Service) {
		w.step(booted) // TestIntegrationADeviceThatBoots is about the time until then
		w.apply(w.found(w.ask(device, "lan"), 0, outcome, open, nil, nil))
		w.clean()
	}

	w.device("plugged-in")
	w.arrives("plugged-in", false)
	w.bind("plugged-in", "lan", "192.0.2.10")
	look("plugged-in", complete, open)
	news("a new device on a known network", "plugged-in", "service.opened baseline first_scan", "service.uncommon baseline first_scan", "service.database_open",
		"service.cert_expiring baseline first_scan")

	w.device("was-there")
	w.arrives("was-there", true)
	w.bind("was-there", "lan", "192.0.2.11")
	look("was-there", complete, open)
	quiet := []string{"service.opened baseline", "service.uncommon baseline", "service.database_open baseline", "service.cert_expiring baseline"}
	news("a device on a new network", "was-there", quiet...)

	w.device("old")
	w.bind("old", "lan", "192.0.2.12")
	look("old", complete, open)
	news("a device whose arrival nobody remembers", "old", quiet...)

	// A scan that was cut short wasn't the first one yet.
	w.device("slow")
	w.arrives("slow", false)
	w.bind("slow", "lan", "192.0.2.13")
	look("slow", cutShort, map[uint16]*enrichv1.Service{22: ssh("9.6")})
	look("slow", complete, map[uint16]*enrichv1.Service{22: ssh("9.6"), 6379: redis})
	news("found by the second try", "slow", "service.opened baseline first_scan", "service.uncommon baseline first_scan", "service.database_open")

	// It gets another address, where nobody has looked at it yet. Its database isn't news again.
	w.unbind("lan", "192.0.2.13")
	w.bind("slow", "lan", "192.0.2.14")
	w.step(time.Minute)
	since = w.now
	look("slow", complete, map[uint16]*enrichv1.Service{22: ssh("9.6"), 6379: redis})
	news("at another address", "slow", "service.opened baseline", "service.uncommon baseline", "service.database_open baseline")

	// The device that arrived has turned out to be part of another one.
	w.device("whole")
	w.arrives("part", false)
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, merged_into)
		VALUES ('acme', 'part', 1, 'provisional', 'merged', $1, false, $1, $1, $1, 'whole')`, w.now)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'part', 'whole', $1)`, w.now)
	w.bind("whole", "lan", "192.0.2.15")
	look("whole", complete, map[uint16]*enrichv1.Service{6379: redis})
	news("one that has been merged", "whole", "service.opened baseline first_scan", "service.uncommon baseline first_scan", "service.database_open")
}

// A worker that can't get to a device has finished its job, but hasn't seen the device. What the first
// one that gets there finds is what the first scan finds.
func TestIntegrationAScanThatDidntGetThere(t *testing.T) {
	t.Parallel()
	redis := &enrichv1.Service{Protocol: "redis", Access: enrichv1.Access_ACCESS_OPEN}
	for name, before := range map[string]func(*world, *contract.Result){
		"no route": func(_ *world, res *contract.Result) {
			t := res.GetTargets()[0]
			res.Targets[0] = &enrichv1.TargetResult{Ip: t.GetIp(), Generation: t.GetGeneration(), Refusal: enrichv1.TargetRefusal_TARGET_REFUSAL_UNREACHABLE}
		},
		"excluded": func(_ *world, res *contract.Result) {
			t := res.GetTargets()[0]
			res.Targets[0] = &enrichv1.TargetResult{Ip: t.GetIp(), Generation: t.GetGeneration(), Refusal: enrichv1.TargetRefusal_TARGET_REFUSAL_EXCLUDED}
		},
		"another address by then": func(w *world, _ *contract.Result) { w.bind("d1", "lan", "192.0.2.10") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{Every: 24 * time.Hour})
			w.device("d1")
			w.arrives("d1", false)
			w.bind("d1", "lan", "192.0.2.10")
			res := w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{6379: redis}, nil, nil)
			before(w, res)
			w.apply(res)
			done := "refused true false" // and there's another try soon
			if name == "another address by then" {
				done = "cut_short true false"
			}
			w.want("it's done, and when it's due", `SELECT outcome, first_complete_at IS NULL, due_at > finished_at + interval '20 hours' FROM enrichment_schedule`, done)

			w.step(time.Hour)
			w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6"), 6379: redis}, nil, nil))
			w.want("a complete look", `SELECT first_complete_at IS NULL FROM enrichment_schedule`, "false")
			if list := w.told("d1", "service.database_open"); len(list) != 1 || list[0].GetBaseline() {
				t.Errorf("nobody hears of the database: %v", list)
			}
			if list := w.told("d1", "service.opened"); len(list) != 2 || !list[0].GetFirstScan() || !list[1].GetFirstScan() {
				t.Errorf("the ports aren't from a first scan: %v", list)
			}
		})
	}
}

func TestIntegrationResultsForSomeoneElse(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.device("d2")
	w.bind("d1", "lan", "192.0.2.10")
	first := w.ask("d1", "lan")
	w.apply(w.found(first, 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
	w.step(time.Hour)
	late := w.ask("d1", "lan")

	// The address goes to someone else while the job is on its way.
	w.bind("d2", "lan", "192.0.2.10")
	w.apply(w.found(late, 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.7"), 80: {Protocol: "http"}}, nil, nil))
	w.want("nothing changed", services, "192.0.2.10:22 OpenSSH 9.6 1 d1")
	w.step(time.Hour)
	w.apply(w.found(w.ask("d2", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: {Protocol: "http"}}, nil, nil))
	w.want("the address has the services of its new holder only", services, "192.0.2.10:80   2 d2")
	w.want("the history", history, "22 9.6 moved")
	w.want("nothing was closed", `SELECT count(*) FROM events WHERE type = 'service.closed'`, "0")

	// While several hosts use the address, nobody gets anything.
	w.step(time.Hour)
	j := w.ask("d2", "lan")
	w.exec(`UPDATE bindings SET contested = true WHERE closed_at IS NULL`)
	w.apply(w.found(j, 0, complete, map[uint16]*enrichv1.Service{81: {Protocol: "http"}}, []uint16{80}, nil))
	w.want("a contested address keeps what it had", services, "192.0.2.10:80   2 d2")
}

func TestIntegrationResultsThatAreRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	j := w.ask("d1", "lan")
	// Another organization has a job for the same address.
	w.exec(`INSERT INTO organizations (org_id, name) VALUES ('other', 'Other')`)
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('other', 'their-lan', 'LAN')`)
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('other', 'their-device', 1, 'mac', 'active', $1, false, $1, $1, $1)`, w.now)
	w.exec(`INSERT INTO enrichment_jobs SELECT (jsonb_populate_record(j, '{"org_id": "other", "job_id": "their-job", "address_space_id": "their-lan", "device_id": "their-device"}')).*
		FROM enrichment_jobs j WHERE org_id = 'acme' AND job_id = $1`, j.GetJobId())
	good := func() *contract.Result {
		return w.found(j, 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil)
	}
	for name, c := range map[string]struct {
		change func(*contract.Result)
		want   string
	}{
		"a worker of another address space": {func(r *contract.Result) { r.WorkerID = "w2" }, "unassigned"},
		"a worker that isn't there":         {func(r *contract.Result) { r.WorkerID = "w3" }, "unassigned"},
		"another address space":             {func(r *contract.Result) { r.AddressSpaceID = "lab" }, "unassigned"},
		"a job that nobody issued":          {func(r *contract.Result) { r.JobId = "made-up" }, "unknown_job"},
		"a job of another organization":     {func(r *contract.Result) { r.JobId = "their-job" }, "unknown_job"},
		"in that one's address space":       {func(r *contract.Result) { r.JobId, r.AddressSpaceID = "their-job", "their-lan" }, "unassigned"},
		"another device":                    {func(r *contract.Result) { r.DeviceId = "d2" }, "not_asked_for"},
		"another address":                   {func(r *contract.Result) { r.Targets[0].Ip = []byte{192, 0, 2, 11} }, "not_asked_for"},
		"another generation":                {func(r *contract.Result) { r.Targets[0].Generation = 2 }, "not_asked_for"},
		"a port that nobody asked about":    {func(r *contract.Result) { r.Targets[0].Tcp.Attempted = contract.Ports(22, 60001).Ranges() }, "not_asked_for"},
	} {
		res := good()
		c.change(res)
		err := w.r.apply(t.Context(), res, w.now)
		if r, ok := errors.AsType[*refusal](err); !ok || r.reason != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		}
	}
	w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w1', 'lab')`)
	res := good()
	res.AddressSpaceID = "lab"
	if r, ok := errors.AsType[*refusal](w.r.apply(t.Context(), res, w.now)); !ok || r.reason != "unknown_job" {
		t.Errorf("a job of another address space: %v", r)
	}
	w.exec(`UPDATE worker_keys SET revoked_at = now()`)
	if r, ok := errors.AsType[*refusal](w.r.apply(t.Context(), good(), w.now)); !ok || r.reason != "unassigned" {
		t.Errorf("a worker that was revoked: %v", r)
	}
	w.want("nothing got in", `SELECT count(*) FROM active_services`, "0")
	w.want("the job is still open", `SELECT outcome FROM enrichment_jobs WHERE org_id = 'acme'`, "<nil>")
	w.want("and so is the other one's", `SELECT outcome FROM enrichment_jobs WHERE org_id = 'other'`, "<nil>")
}

func TestIntegrationAWorkerWithAWrongClock(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	for _, wrong := range []time.Duration{100 * 365 * 24 * time.Hour, -50 * 365 * 24 * time.Hour} {
		w.step(time.Hour)
		j := w.ask("d1", "lan")
		res := w.found(j, 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, []uint16{80}, nil)
		off := timestamppb.New(w.now.Add(wrong))
		res.SentAt, res.Targets[0].StartedAt, res.Targets[0].FinishedAt, res.Targets[0].Services[0].ObservedAt = off.AsTime(), off, off, off
		w.apply(res)
		w.want("when it was seen", `SELECT date_part('year', last_seen) FROM active_services`, "2026")
		w.want("when it's due again", `SELECT date_part('year', due_at) FROM enrichment_schedule`, "2026")
	}
}

// Whatever a job's results say counts once, however often they arrive.
func TestIntegrationRepeatsChangeNothing(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	one := w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6"), 80: {Protocol: "http"}}, nil, nil)
	w.apply(one)
	w.step(time.Hour)
	two := w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.7")}, []uint16{80}, nil)
	w.apply(two)
	state := `SELECT (SELECT count(*) FROM events), (SELECT count(*) FROM active_service_history),
		(SELECT string_agg(port || version || last_seen, ',' ORDER BY port) FROM active_services)`
	var before, after string
	read := func(into *string) {
		if err := w.pool.QueryRow(t.Context(), `SELECT (r.*)::text FROM (`+state+`) r`).Scan(into); err != nil {
			t.Fatal(err)
		}
	}
	read(&before)
	for _, res := range []*contract.Result{two, one, one, two} {
		w.apply(res)
	}
	read(&after)
	if before != after {
		t.Errorf("it was %s, and now it's %s", before, after)
	}
}

func TestIntegrationServicesFollowTheirDevice(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.device("d2")
	w.bind("d1", "lan", "192.0.2.10")
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))

	// It goes quiet. Its services stay with its last address.
	w.unbind("lan", "192.0.2.10")
	w.exec(`UPDATE devices SET status = 'stale' WHERE device_id = 'd1'`)
	w.step(time.Hour)
	w.clean()
	w.want("while it's away", services, "192.0.2.10:22 OpenSSH 9.6 1 d1")

	// It comes back, and then turns out to be part of another device.
	w.exec(`UPDATE devices SET status = 'active' WHERE device_id = 'd1'`)
	w.bind("d1", "lan", "192.0.2.10")
	w.clean()
	w.want("when it's back", services, "192.0.2.10:22 OpenSSH 9.6 2 d1")
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'd2' WHERE device_id = 'd1'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd1', 'd2', now())`)
	w.exec(`UPDATE bindings SET device_id = 'd2' WHERE device_id = 'd1'`)
	w.clean()
	w.want("after the merge", `SELECT count(*) FROM active_services`, "1")
	w.want("the schedule", `SELECT device_id FROM enrichment_schedule`, "d2")
	w.step(time.Hour)
	w.apply(w.found(w.ask("d2", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
	w.want("the service is its now", services, "192.0.2.10:22 OpenSSH 9.6 2 d2")
	w.want("nothing ended", `SELECT count(*) FROM active_service_history`, "0")

	// It moves to another address.
	w.unbind("lan", "192.0.2.10")
	w.bind("d2", "lan", "192.0.2.11")
	w.clean()
	w.want("the old address has nothing any more", `SELECT count(*) FROM active_services`, "0")
	w.want("the history", history, "22 9.6 moved")
}

func TestIntegrationCertificatesRunOut(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	cert := &enrichv1.Certificate{
		NotBefore: timestamppb.New(w.now), NotAfter: timestamppb.New(w.now.Add(48 * time.Hour)), Sha1: make([]byte, 20), Sha256: make([]byte, 32),
	}
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{443: {Protocol: "http", Ssl: &enrichv1.Ssl{Cert: cert}}}, nil, nil))
	w.want("a good certificate", `SELECT cert_expired FROM active_services`, "false")
	w.clean()
	w.exec(`UPDATE devices SET version = 100`)
	w.step(49 * time.Hour)
	w.clean()
	w.clean()
	w.want("once it has run out", `SELECT s.cert_expired, d.version FROM active_services s, devices d`, "true 101")
}

// secure is a web server with a certificate that's good for so long.
func secure(w *world, serial byte, left time.Duration) *enrichv1.Service {
	return &enrichv1.Service{Protocol: "http", Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{
		SubjectCn: "nas.example", NotBefore: timestamppb.New(w.now.Add(-time.Hour)), NotAfter: timestamppb.New(w.now.Add(left)),
		Sha1: make([]byte, 20), Sha256: append(make([]byte, 31), serial),
	}}}
}

const day = 24 * time.Hour

// A certificate without a date that makes sense is neither expired nor about to be.
func TestIntegrationACertificateWithoutDates(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	s := secure(w, 1, 0)
	s.Ssl.Cert.NotBefore, s.Ssl.Cert.NotAfter = nil, nil
	w.applyUnchecked(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{443: s}, nil, nil))
	w.clean()
	w.want("the service", `SELECT port, cert_not_after IS NULL, cert_expired FROM active_services`, "443 true false")
	w.want("the events", `SELECT type FROM events`, "service.opened")
}

func TestIntegrationWarningsAboutCertificates(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	look := func(open map[uint16]*enrichv1.Service) {
		t.Helper()
		w.apply(w.found(w.ask("d1", "lan"), 0, complete, open, nil, nil))
		w.clean()
		w.clean()
	}
	const warnings = `SELECT baseline, count(*) FROM events WHERE type = 'service.cert_expiring' GROUP BY 1 ORDER BY 1`
	soon, later := secure(w, 1, 10*day), secure(w, 2, 40*day)
	look(map[uint16]*enrichv1.Service{443: soon, 8443: later})
	w.want("the one that was already about to expire is no news", warnings, "true 1")
	w.step(20 * day)
	w.clean()
	w.want("20 days left", warnings, "true 1")
	w.exec(`UPDATE devices SET version = 100`)
	w.clean()
	w.want("nothing to index again before the day comes", `SELECT version FROM devices`, "100")
	w.step(7 * day)
	w.clean()
	w.clean()
	w.want("13 days left", warnings, "false 1", "true 1")
	w.want("on that day, it's indexed again, once", `SELECT version FROM devices`, "101")
	// A new certificate that isn't much better gets a warning too, and that's news.
	w.step(time.Hour)
	look(map[uint16]*enrichv1.Service{443: secure(w, 3, 5*day), 8443: later})
	w.want("another short one", warnings, "false 2", "true 1")
	w.step(time.Hour)
	look(map[uint16]*enrichv1.Service{443: secure(w, 4, 300*day), 8443: secure(w, 5, 300*day)})
	w.want("good ones", warnings, "false 2", "true 1")

	ev := w.told("d1", "service.cert_expiring")[1]
	c := ev.GetServiceCertExpiring()
	if ev.GetDeviceId() != "d1" || c.GetPort() != 8443 || c.GetCertificate().GetName() != "nas.example" || !slices.Equal(c.GetIp(), []byte{192, 0, 2, 10}) || c.GetTransport() != eventsv1.Transport_TRANSPORT_TCP {
		t.Errorf("the event is %v", ev)
	}
}

func TestIntegrationWhatChangesAboutServices(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan'), ('acme', 'annex', 'Annex', 'lan')`)
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	seen := 0
	look := func(what string, open map[uint16]*enrichv1.Service, closed []uint16, want ...string) {
		t.Helper()
		w.step(time.Hour)
		w.apply(w.found(w.ask("d1", "lan"), 0, complete, open, closed, nil))
		w.tellClosings()
		w.want(what, fmt.Sprintf(`SELECT type FROM (SELECT type, occurred_at, row_number() OVER (ORDER BY occurred_at, type) AS n FROM events) e WHERE n > %d ORDER BY n`, seen), want...)
		if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FROM events`).Scan(&seen); err != nil {
			t.Fatal(err)
		}
	}
	key := func(k string) *enrichv1.Service {
		s := ssh("9.6")
		s.Ssh = &enrichv1.Ssh{Type: "ssh-ed25519", Fingerprint: "SHA256:" + k}
		return s
	}
	redis := func(access enrichv1.Access) *enrichv1.Service {
		return &enrichv1.Service{Protocol: "redis", Access: access}
	}
	open, login := enrichv1.Access_ACCESS_OPEN, enrichv1.Access_ACCESS_LOGIN
	look("the first look", map[uint16]*enrichv1.Service{22: key("a"), 443: secure(w, 1, 300*day)}, nil, "service.opened", "service.opened")
	look("nothing new", map[uint16]*enrichv1.Service{22: key("a"), 443: secure(w, 1, 300*day)}, nil)
	look("another host key and another certificate", map[uint16]*enrichv1.Service{22: key("b"), 443: secure(w, 2, 300*day)}, nil, "service.cert_changed", "service.hostkey_changed")
	look("services that don't say anything", map[uint16]*enrichv1.Service{22: {}, 443: {}}, nil)
	look("what they were before that", map[uint16]*enrichv1.Service{22: key("b"), 443: secure(w, 2, 300*day)}, nil)
	look("a database with a login", map[uint16]*enrichv1.Service{6379: redis(login)}, nil, "service.opened", "service.uncommon")
	look("without one", map[uint16]*enrichv1.Service{6379: redis(open)}, nil, "service.database_open")
	look("still", map[uint16]*enrichv1.Service{6379: redis(open)}, nil)
	look("gone", nil, []uint16{6379}, "service.closed")

	w.exec(`INSERT INTO common_ports (org_id, tcp, udp) VALUES ('acme', '{6379}', '{}')`)
	look("on a list for every site", map[uint16]*enrichv1.Service{6379: redis(login), 80: {}}, nil, "service.opened", "service.opened", "service.uncommon")
	w.exec(`INSERT INTO site_common_ports (org_id, site_id, tcp, udp) VALUES ('acme', 'hq', '{81}', '{}'), ('acme', 'annex', '{82}', '{}')`)
	w.exec(`UPDATE devices SET site_id = 'hq'`)
	look("on its own site's list, and on another's", map[uint16]*enrichv1.Service{81: {}, 82: {}}, nil, "service.opened", "service.opened", "service.uncommon")
	told := w.told("d1", "service.uncommon")
	if p := told[len(told)-1].GetServiceUncommon().GetPort(); p != 82 {
		t.Errorf("the one that isn't common there is %d, want 82", p)
	}
}

func TestIntegrationIssuing(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Never: []netip.Prefix{netip.MustParsePrefix("203.0.113.5/32")}})
	w.exec(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES
		('acme', 'x1', NULL, '198.51.100.0/24'), ('acme', 'x2', 'lan', '192.0.2.128/25'), ('acme', 'x3', 'lab', '192.0.2.10')`)
	w.device("d1")
	for _, ip := range []string{"192.0.2.10", "192.0.2.200", "198.51.100.1", "203.0.113.5", "2001:db8::10", "192.0.2.11"} {
		w.bind("d1", "lan", ip)
	}
	w.exec(`UPDATE bindings SET contested = true WHERE ip = '192.0.2.11'`)
	w.device("elsewhere")
	w.bind("elsewhere", "lab", "192.0.2.10")
	w.device("off")
	w.bind("off", "lan", "192.0.2.12")
	w.exec(`INSERT INTO enrichment_settings (org_id, device_id, off) VALUES ('acme', 'off', true)`)
	w.device("excluded")
	w.bind("excluded", "lan", "192.0.2.201")

	w.clean() // which puts them all into the schedule
	jobs := w.issue()
	if len(jobs) != 1 || jobs[0].GetDeviceId() != "d1" {
		t.Fatalf("got the jobs %v, want one for d1", jobs)
	}
	j := jobs[0]
	if err := contract.CheckJob(j); err != nil {
		t.Error(err)
	}
	var targets, exclusions []string
	for _, target := range j.GetTargets() {
		ip, _ := contract.Addr(target.GetIp())
		targets = append(targets, ip.String())
	}
	slices.Sort(targets)
	if !slices.Equal(targets, []string{"192.0.2.10", "2001:db8::10"}) {
		t.Errorf("the targets are %v", targets)
	}
	list, err := contract.Exclusions(j.GetExclusions())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		exclusions = append(exclusions, p.String())
	}
	slices.Sort(exclusions)
	if !slices.Equal(exclusions, []string{"192.0.2.128/25", "198.51.100.0/24", "203.0.113.5/32"}) {
		t.Errorf("the exclusions are %v", exclusions)
	}
	if more := w.issue(); len(more) != 0 {
		t.Errorf("then come the jobs %v", more)
	}

	// Nothing is heard of it, so it's due again once it can't be running any more.
	w.step(time.Hour + j.GetProfile().GetTimeLimit().AsDuration() + lostAfter + time.Minute)
	if again := w.issue(); len(again) != 1 || again[0].GetJobId() == j.GetJobId() {
		t.Errorf("after the job was lost, got %v", again)
	}

	// The device with the setting is looked at once that's gone.
	w.exec(`DELETE FROM enrichment_settings`)
	w.clean()
	if jobs := w.issue(); len(jobs) != 1 || jobs[0].GetDeviceId() != "off" {
		t.Errorf("after switching it on, got %v", jobs)
	}
	// And the other address space gets its turn when it has a worker.
	w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w1', 'lab')`)
	if jobs := w.issue(); len(jobs) != 0 {
		t.Errorf("192.0.2.10 is excluded there, but got %v", jobs)
	}
	w.exec(`DELETE FROM exclusions WHERE exclusion_id = 'x3'`)
	w.clean()
	if jobs := w.issue(); len(jobs) != 1 || jobs[0].GetAddressSpaceId() != "lab" {
		t.Errorf("for the lab, got %v", jobs)
	}
}

// A look that was cut off doesn't replace what's known, and it's no change either.
func TestIntegrationALookThatWasCutOff(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	look := func(outcome enrichv1.JobOutcome, s *enrichv1.Service) {
		t.Helper()
		w.step(time.Hour)
		w.apply(w.found(w.ask("d1", "lan"), 0, outcome, map[uint16]*enrichv1.Service{443: s}, nil, nil))
	}
	const (
		now  = `SELECT protocol, product, version, to_char(last_seen AT TIME ZONE 'UTC', 'HH24') FROM active_services`
		past = `SELECT protocol, product, end_reason FROM active_service_history`
		news = `SELECT type FROM events WHERE type NOT IN ('service.opened', 'service.uncommon')`
	)
	whole := secure(w, 1, 300*day)
	whole.Product, whole.Version = "nginx", "1.28.0"
	half := secure(w, 1, 300*day)
	half.Protocol, half.Unfinished = "ssl", true
	look(complete, whole)
	look(cutShort, half)
	w.want("after TLS, there was no time for HTTP", now, "http nginx 1.28.0 14")
	look(complete, whole)
	other := secure(w, 2, 300*day)
	other.Protocol, other.Unfinished = "ssl", true
	look(cutShort, other)
	w.want("what it did find out waits for the next look", now, "http nginx 1.28.0 16")
	look(complete, whole)
	slow := secure(w, 1, 300*day)
	slow.Protocol = "ssl"
	look(complete, slow)
	w.want("the web server took too long to answer", now, "http nginx 1.28.0 18")
	w.want("nothing has changed", past)
	w.want("and nobody hears that it has", news)

	// The other way around, all of it takes the place of a part.
	w.device("d2")
	w.bind("d2", "lan", "192.0.2.11")
	for _, s := range []*enrichv1.Service{half, whole} {
		w.step(time.Hour)
		w.apply(w.found(w.ask("d2", "lan"), 0, complete, map[uint16]*enrichv1.Service{443: s}, nil, nil))
	}
	w.want("once it's all known", `SELECT protocol, product, since = first_seen FROM active_services WHERE device_id = 'd2'`, "http nginx true")
	w.want("that's no change", past)

	// What has really changed still shows.
	look(complete, ssh("9.6"))
	w.want("another service", now+` WHERE device_id = 'd1'`, "ssh OpenSSH 9.6 21")
	w.want("the one before", past, "http nginx changed")
}

func TestIntegrationWhenADeviceIsDueAgain(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Every: 24 * time.Hour})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	dueIn := func() time.Duration {
		t.Helper()
		var due time.Time
		if err := w.pool.QueryRow(t.Context(), `SELECT due_at FROM enrichment_schedule`).Scan(&due); err != nil {
			t.Fatal(err)
		}
		return due.Sub(w.now)
	}
	finish := func(j *enrichv1.Job, outcome enrichv1.JobOutcome) {
		w.apply(w.found(j, 0, outcome, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
	}
	near := func(what string, want time.Duration) {
		t.Helper()
		if got := dueIn(); got < want*9/10 || got > want*11/10 {
			t.Errorf("%s: it's due in %v, want about %v", what, got, want)
		}
	}
	finish(w.ask("d1", "lan"), complete)
	near("a job that was done", 24*time.Hour)
	w.exec(`INSERT INTO enrichment_settings (org_id, device_id, every) VALUES ('acme', 'd1', '7 days')`)
	finish(w.ask("d1", "lan"), complete)
	near("a device with a setting of its own", 7*24*time.Hour)

	j := w.ask("d1", "lan")
	finish(j, cutShort)
	near("a job that was cut short", cutShortWait)
	finish(j, complete) // by another worker
	near("the same job, done in the end", 7*24*time.Hour)
	finish(j, cutShort)
	near("the first worker's word arrives again", 7*24*time.Hour)

	j = w.ask("d1", "lan")
	res := w.found(j, 0, refused, nil, nil, []uint16{22})
	res.Targets = nil
	w.apply(res)
	near("a job that was refused", refusedWait)

	// Someone asks while a job is running.
	j = w.ask("d1", "lan")
	w.step(time.Minute)
	if err := pgx.BeginFunc(t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error {
		return Ask(t.Context(), tx, "acme", "d1", "lan", identity.EnrichIPv4Changed)
	}); err != nil {
		t.Fatal(err)
	}
	w.exec(`UPDATE enrichment_schedule SET asked_at = $1`, w.now)
	finish(j, complete)
	if got := dueIn(); got > 0 {
		t.Errorf("someone asked meanwhile, and it's due in %v", got)
	}
	w.want("why", `SELECT reason FROM enrichment_schedule`, "address_changed")
}

// There's never a second job for a device while the first can still be running. One that tries every
// port can take hours, and it may start late.
func TestIntegrationOneJobAtATime(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	for i := range 12 {
		w.bind("d1", "lan", fmt.Sprintf("192.0.2.%d", 10+i))
	}
	w.configure("d1", Settings{Full: true})
	j := w.ask("d1", "lan")
	if err := contract.CheckJob(j); err != nil {
		t.Fatal(err)
	}
	limit := j.GetProfile().GetTimeLimit().AsDuration()
	if limit <= 2*time.Hour {
		t.Errorf("every port of twelve addresses gets %v", limit)
	}
	for end := j.GetStartBefore().AsTime().Add(limit); !w.now.After(end); w.step(10 * time.Minute) {
		w.clean()
		if more := w.issue(); len(more) != 0 {
			t.Fatalf("there's another one after %v, and the first may run until %v", w.now.Sub(j.GetIssuedAt().AsTime()), end.Sub(j.GetIssuedAt().AsTime()))
		}
	}
	w.step(lostAfter)
	if more := w.issue(); len(more) != 1 {
		t.Errorf("once it's lost, there are %d jobs, want one", len(more))
	}
}

// A device that can't be looked at completely gets one more try soon, and then its own interval.
func TestIntegrationLooksThatAreAlwaysCutShort(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Every: 24 * time.Hour})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	w.configure("d1", Settings{Every: 7 * 24 * time.Hour})
	near := func(what string, want time.Duration) {
		t.Helper()
		var due time.Time
		if err := w.pool.QueryRow(t.Context(), `SELECT due_at FROM enrichment_schedule`).Scan(&due); err != nil {
			t.Fatal(err)
		}
		if got := due.Sub(w.now); got < want*9/10 || got > want*11/10 {
			t.Errorf("%s: it's due in %v, want about %v", what, got, want)
		}
	}
	look := func(outcome enrichv1.JobOutcome) *contract.Result {
		w.step(time.Hour)
		res := w.found(w.ask("d1", "lan"), 0, outcome, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil)
		w.apply(res)
		return res
	}
	res := look(cutShort)
	near("the first time", cutShortWait)
	w.apply(res)
	near("when the same message comes again", cutShortWait)
	for i := range 3 {
		look(cutShort)
		near(fmt.Sprintf("time %d", i+2), 7*24*time.Hour)
	}
	look(complete)
	near("a complete one", 7*24*time.Hour)
	look(cutShort)
	near("the first time after that", cutShortWait)
	w.configure("d1", Settings{Every: time.Hour})
	look(complete)
	look(cutShort)
	near("a device that's due every hour anyway", time.Hour)
}

// What can't be looked at isn't due again every minute.
func TestIntegrationNothingToLookAt(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Never: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}})
	w.exec(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x1', NULL, '198.51.100.0/24'), ('acme', 'x2', 'lab', '192.0.2.0/24')`)
	for i, ip := range []string{"198.51.100.7", "169.254.3.4", "fe80::1", "203.0.113.9"} {
		id := fmt.Sprintf("d%d", i)
		w.device(id)
		w.bind(id, "lan", ip)
		// As ingest does it for a new device.
		w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', $1, 'lan', $2, 'new_device')`, id, w.now)
	}
	if jobs := w.issue(); len(jobs) != 0 {
		t.Fatalf("got the jobs %v", jobs)
	}
	for range 3 {
		w.step(time.Minute)
		w.clean()
		w.want("nobody is due", `SELECT device_id FROM enrichment_schedule WHERE due_at <> 'infinity'`)
	}
	// A device that's excluded elsewhere is.
	w.device("other")
	w.bind("other", "lan", "192.0.2.10")
	w.exec(`DELETE FROM exclusions WHERE exclusion_id = 'x1'`)
	w.clean()
	w.want("once it isn't excluded any more", `SELECT device_id FROM enrichment_schedule WHERE due_at <> 'infinity' ORDER BY 1`, "d0", "other")
}

// The end of a result can overtake a part that couldn't be applied the first time.
func TestIntegrationTheEndComesFirst(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Every: 24 * time.Hour})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	const (
		job  = `SELECT coalesce(outcome, 'open') FROM enrichment_jobs ORDER BY issued_at DESC LIMIT 1`
		news = `SELECT type, baseline FROM events ORDER BY occurred_at, type`
	)
	open := map[uint16]*enrichv1.Service{22: ssh("9.6"), 80: {}}

	// The first look at an address is no news, however its parts arrive.
	parts := inParts(w.found(w.ask("d1", "lan"), 0, complete, open, nil, nil), []uint16{22}, []uint16{80})
	w.apply(parts[0])
	w.apply(parts[2])
	w.want("while a part is missing", job, "open")
	w.want("the first look isn't over", `SELECT first_looked_at IS NULL FROM enriched_addresses`, "true")
	w.step(time.Minute)
	w.apply(parts[1])
	w.want("once it's there", job, "complete")
	w.want("both were there from the start", news, "service.opened true", "service.opened true")
	w.apply(parts[1])
	w.apply(parts[2])
	w.want("nothing comes of a part that comes again", `SELECT count(*) FROM events`, "2")

	// A port that's silent three times in a row is over, although the part about it comes last.
	for i := range silentLooks {
		w.step(24 * time.Hour)
		parts := inParts(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, []uint16{80}), []uint16{22}, []uint16{80})
		w.apply(parts[2])
		w.apply(parts[0])
		w.apply(parts[1])
		left := []string{"22", "80"}
		if i == silentLooks-1 {
			left = left[:1]
		}
		w.want(fmt.Sprintf("after %d silent looks", i+1), `SELECT port FROM active_services ORDER BY 1`, left...)
	}
}

// If a part never arrives, the job isn't done, and there's another one.
func TestIntegrationAPartThatNeverComes(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Every: 7 * 24 * time.Hour})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	open := map[uint16]*enrichv1.Service{22: ssh("9.6"), 80: {}}
	j := w.ask("d1", "lan")
	parts := inParts(w.found(j, 0, complete, open, nil, nil), []uint16{22}, []uint16{80})
	w.apply(parts[0])
	w.apply(parts[2])
	w.step(j.GetStartBefore().AsTime().Sub(w.now) + j.GetProfile().GetTimeLimit().AsDuration() + lostAfter + time.Minute)
	jobs := w.issue()
	if len(jobs) != 1 {
		t.Fatalf("there are %d jobs, want another one", len(jobs))
	}
	// What the first one missed was there from the start as well.
	for _, p := range inParts(w.found(jobs[0], 0, complete, open, nil, nil), []uint16{22, 80}) {
		w.apply(p)
	}
	w.want("nobody hears of port 80", `SELECT type, baseline FROM events ORDER BY occurred_at, type`, "service.opened true", "service.opened true")

	// Another run of a job doesn't fill the gaps of the first: its parts are other ones.
	w.step(time.Hour)
	j = w.ask("d1", "lan")
	first := inParts(w.found(j, 0, cutShort, open, nil, nil), []uint16{22}, []uint16{80})
	second := inParts(w.found(j, 0, complete, open, nil, nil), []uint16{80}, []uint16{22})
	w.apply(first[0])
	w.apply(second[1])
	w.apply(second[2])
	w.want("two halves of different runs", `SELECT count(*) FROM enrichment_jobs WHERE finished_at IS NULL AND job_id = '`+j.GetJobId()+`'`, "1")
	w.apply(second[0])
	w.want("one whole run", `SELECT outcome FROM enrichment_jobs WHERE job_id = '`+j.GetJobId()+`'`, "complete")
}

// Whoever asks for a look while one is going on gets another one, whichever clock is ahead: the one of the
// database, which Ask goes by, or the one of the program that issued the job.
func TestIntegrationAskingWithTwoClocks(t *testing.T) {
	t.Parallel()
	for name, ahead := range map[string]time.Duration{"the program's is ahead": time.Hour, "the database's is ahead": -time.Hour} {
		for how, ask := range map[string]func(*world) error{
			"Ask": func(w *world) error {
				return pgx.BeginFunc(t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error {
					return Ask(t.Context(), tx, "acme", "d1", "lan", identity.EnrichIPv4Changed)
				})
			},
			"Request": func(w *world) error { // by a program with a third clock
				return pgx.BeginFunc(t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error { return Request(t.Context(), tx, "acme", "d1", w.now.Add(-2*ahead)) })
			},
		} {
			t.Run(name+", "+how, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t, Config{Every: 24 * time.Hour})
				w.now = time.Now().Add(ahead)
				w.device("d1")
				w.bind("d1", "lan", "192.0.2.10")
				if err := ask(w); err != nil { // before there's a job, so that job is the answer to it
					t.Fatal(err)
				}
				w.exec(`UPDATE enrichment_schedule SET due_at = $1`, w.now)
				jobs := w.issue()
				if len(jobs) != 1 {
					t.Fatalf("there are %d jobs, want one", len(jobs))
				}
				const again = `SELECT asked_at > issued_at FROM enrichment_schedule`
				w.want("nobody has asked since", again, "false")
				w.step(time.Second)
				if err := ask(w); err != nil {
					t.Fatal(err)
				}
				w.want("somebody has asked since", again, "true")
				if jobs := w.issue(); len(jobs) != 0 {
					t.Errorf("there's a second look while the first is going on")
				}
				res := w.found(jobs[0], 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil)
				w.apply(res)
				w.step(time.Second)
				if jobs := w.issue(); len(jobs) != 1 {
					t.Errorf("there are %d more looks, want one", len(jobs))
				}
			})
		}
	}
}

// Results that waited on the bus for longer than jobs are kept still find theirs.
func TestIntegrationResultsThatWaitedLong(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		waiting bool
		err     error
		after   time.Duration
		kept    bool
	}{
		"nothing waits":             {after: 8 * day},
		"nothing waits yet":         {after: 6 * day, kept: true},
		"results wait":              {waiting: true, after: 8 * day, kept: true},
		"nobody knows":              {err: errors.New("the bus is away"), after: 8 * day, kept: true},
		"results wait for too long": {waiting: true, after: 31 * day},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			w.r.waiting = func(context.Context) (bool, error) { return tt.waiting, tt.err }
			w.device("d1")
			w.bind("d1", "lan", "192.0.2.10")
			parts := inParts(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6"), 80: {}}, nil, nil), []uint16{22}, []uint16{80})
			w.apply(parts[0])
			w.step(tt.after)
			w.clean()
			for _, p := range parts[1:] {
				err := w.r.apply(t.Context(), p, w.now)
				if r, isRefusal := errors.AsType[*refusal](err); tt.kept && err != nil || !tt.kept && (!isRefusal || r.reason != "unknown_job") {
					t.Errorf("got %v", err)
				}
			}
			if tt.kept {
				w.want("all of it", `SELECT port, (SELECT outcome FROM enrichment_jobs) FROM active_services ORDER BY port`, "22 complete", "80 complete")
			}
		})
	}
}

// Whatever ingest finds out while a worker is at a device waits until that's done.
func TestIntegrationAskingWhileAJobRuns(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Every: 24 * time.Hour})
	w.now = time.Now().UTC().Truncate(time.Second) // Ask goes by the database's clock
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	ask := func(reason identity.EnrichReason) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error { return Ask(t.Context(), tx, "acme", "d1", "lan", reason) }); err != nil {
			t.Fatal(err)
		}
		w.exec(`UPDATE enrichment_schedule SET asked_at = $1`, w.now) // by the world's clock
	}
	j := w.ask("d1", "lan")
	w.step(time.Minute)
	w.bind("d1", "lan", "2001:db8::10")
	ask(identity.EnrichIPv4Changed)
	w.clean()
	if more := w.issue(); len(more) != 0 {
		t.Fatalf("there's a second scan while the first is running: %v", more)
	}
	w.step(time.Minute)
	w.apply(w.found(j, 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
	if more := w.issue(); len(more) != 1 || len(more[0].GetTargets()) != 2 {
		t.Errorf("after the first one, got the jobs %v, want one for both addresses", more)
	}

	// One that's lost doesn't stand in the way for ever.
	ask(identity.EnrichIPv4Changed)
	w.step(24 * time.Hour)
	if more := w.issue(); len(more) != 1 {
		t.Errorf("once the second one is lost, there are %d jobs, want one", len(more))
	}
}

func TestIntegrationRequest(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	if err := w.request("d1"); !errors.Is(err, ErrNotNow) {
		t.Errorf("without an address: %v", err)
	}
	w.bind("d1", "lan", "192.0.2.10")
	w.bind("d1", "lab", "192.0.2.10")
	if err := w.request("d1"); err != nil {
		t.Fatal(err)
	}
	w.want("the schedule", `SELECT address_space_id, reason FROM enrichment_schedule ORDER BY 1`, "lab requested", "lan requested")

	// However often someone asks, there's one look at a time, and one more after it.
	jobs := w.issue()
	if len(jobs) != 1 || jobs[0].GetReason() != enrichv1.JobReason_JOB_REASON_REQUESTED {
		t.Fatalf("got the jobs %v, want one for the address space with a worker", jobs)
	}
	for range 3 {
		w.step(time.Second)
		if err := w.request("d1"); err != nil {
			t.Fatal(err)
		}
		if more := w.issue(); len(more) != 0 {
			t.Fatalf("a second look while the first is underway: %v", more)
		}
	}
	w.step(time.Second)
	w.apply(w.found(jobs[0], 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
	if jobs = w.issue(); len(jobs) != 1 {
		t.Fatalf("after it, there are %d looks, want one", len(jobs))
	}
	w.step(time.Second)
	w.apply(w.found(jobs[0], 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
	if more := w.issue(); len(more) != 0 {
		t.Errorf("nobody has asked since, but there's %v", more)
	}
	// One that nothing is heard of doesn't stand in the way forever.
	if err := w.request("d1"); err != nil {
		t.Fatal(err)
	}
	if jobs = w.issue(); len(jobs) != 1 {
		t.Fatalf("asking again: %d looks, want one", len(jobs))
	}
	w.step(time.Hour + jobs[0].GetProfile().GetTimeLimit().AsDuration() + lostAfter + time.Second)
	if err := w.request("d1"); err != nil {
		t.Fatal(err)
	}
	if jobs = w.issue(); len(jobs) != 1 {
		t.Errorf("after one was lost: %d looks, want one", len(jobs))
	}

	w.configure("d1", Settings{Off: true})
	if err := w.request("d1"); !errors.Is(err, ErrNotNow) {
		t.Errorf("a device that's switched off: %v", err)
	}
}

// unsettled says whether an address on the lan keeps changing hands.
func (w *world) unsettled(ip string, yes bool) {
	w.t.Helper()
	if !yes {
		w.exec(`DELETE FROM unsettled_addresses WHERE ip = $1`, ip)
		return
	}
	w.exec(`INSERT INTO unsettled_addresses (org_id, address_space_id, ip, since, announced_device_id)
		SELECT org_id, address_space_id, ip, $2, device_id FROM bindings WHERE address_space_id = 'lan' AND ip = $1 AND closed_at IS NULL`, ip, w.now)
}

// Nobody looks at an address that keeps changing hands, whoever asks.
func TestIntegrationUnsettledAddresses(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	w.bind("d1", "lan", "2001:db8::10")
	w.unsettled("192.0.2.10", true)
	w.clean()
	jobs := w.issue()
	if len(jobs) != 1 || len(jobs[0].GetTargets()) != 1 || len(jobs[0].GetTargets()[0].GetIp()) != 16 {
		t.Fatalf("got the jobs %v, want one for the IPv6 address alone", jobs)
	}
	w.apply(w.found(jobs[0], 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))

	w.unsettled("2001:db8::10", true)
	if err := w.request("d1"); !errors.Is(err, ErrNotNow) {
		t.Errorf("asking for a look at nothing but unsettled addresses: %v", err)
	}
	w.step(100 * 24 * time.Hour)
	if jobs := w.issue(); len(jobs) != 0 {
		t.Errorf("then it was due, and there were the jobs %v", jobs)
	}
	w.clean()
	if jobs := w.issue(); len(jobs) != 0 {
		t.Errorf("after a clean-up, there were the jobs %v", jobs)
	}
	w.unsettled("192.0.2.10", false)
	w.clean()
	if jobs := w.issue(); len(jobs) != 1 || len(jobs[0].GetTargets()) != 1 || len(jobs[0].GetTargets()[0].GetIp()) != 4 {
		t.Errorf("once one has settled, got the jobs %v, want one for it", jobs)
	}
}

func (w *world) request(device identity.DeviceID) error {
	return pgx.BeginFunc(w.t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error { return Request(w.t.Context(), tx, "acme", device, w.now) })
}

func (w *world) configure(device identity.DeviceID, s Settings) {
	w.t.Helper()
	if err := pgx.BeginFunc(w.t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error { return Configure(w.t.Context(), tx, "acme", device, s, w.now) }); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) settings(device identity.DeviceID) Settings {
	w.t.Helper()
	s, err := SettingsOf(w.t.Context(), dbtest.AppOf(w.pool), "acme", device)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// Turning scanning off for a device turns it off for all that were merged into it, each for itself. So they stay off if
// somebody undoes that. Anything else is only about the whole.
func TestIntegrationSettingsOfParts(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Every: 24 * time.Hour})
	for _, d := range []string{"d1", "d2", "d3"} {
		w.device(d)
	}
	w.configure("d2", Settings{Full: true})
	w.configure("d3", Settings{Off: true})
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd2', 'd1', $1)`, w.now)
	w.configure("d1", Settings{Off: true, Every: time.Hour})
	w.exec(`DELETE FROM device_aliases`)
	for id, want := range map[identity.DeviceID]Settings{"d1": {Off: true, Every: time.Hour}, "d2": {Off: true}, "d3": {Off: true}} {
		if got := w.settings(id); got != want {
			t.Errorf("%s has the settings %+v, want %+v", id, got, want)
		}
	}
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd2', 'd1', $1)`, w.now)
	w.configure("d1", Settings{Full: true})
	w.exec(`DELETE FROM device_aliases`)
	if got := w.settings("d2"); got != (Settings{}) {
		t.Errorf("once it's on again, d2 has the settings %+v", got)
	}
}

func TestIntegrationSettings(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Every: 24 * time.Hour})
	for i, d := range []string{"d1", "d2", "d3"} {
		w.device(d)
		w.bind(d, "lan", fmt.Sprintf("192.0.2.%d", 10+i))
	}
	for _, s := range []Settings{{}, {Every: 7 * 24 * time.Hour}, {Off: true, Full: true}, {Full: true}, {Every: MinEvery, Full: true}, {}} {
		w.configure("d1", s)
		if got := w.settings("d1"); got != s {
			t.Errorf("got %+v, want %+v", got, s)
		}
	}
	w.want("nothing is kept of what's usual", `SELECT count(*) FROM enrichment_settings`, "0")
	for _, every := range []time.Duration{-1, time.Second, MinEvery - 1, MaxEvery + 1} {
		if err := pgx.BeginFunc(t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error {
			return Configure(t.Context(), tx, "acme", "d1", Settings{Every: every}, w.now)
		}); err == nil {
			t.Errorf("it takes %v", every)
		}
	}

	// Someone has said to leave d2 alone, and then it turns out to be d1.
	w.configure("d1", Settings{Every: 48 * time.Hour})
	w.configure("d2", Settings{Off: true, Every: 72 * time.Hour})
	w.configure("d3", Settings{Full: true})
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'd1' WHERE device_id = 'd2'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd2', 'd1', $1)`, w.now)
	w.exec(`UPDATE bindings SET device_id = 'd1' WHERE device_id = 'd2'`)
	if got, want := w.settings("d1"), (Settings{Off: true, Every: 48 * time.Hour}); got != want {
		t.Errorf("after the merge: %+v, want %+v", got, want)
	}
	w.clean()
	if jobs := w.issue(); len(jobs) != 1 || jobs[0].GetDeviceId() != "d3" {
		t.Errorf("got the jobs %v, want one for d3", jobs)
	}
	w.configure("d1", Settings{})
	if got := w.settings("d1"); got != (Settings{}) {
		t.Errorf("after switching it on again: %+v", got)
	}
}

// A change of how often counts from the last look, not from the next.
func TestIntegrationSettingsMoveTheNextLook(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Every: 24 * time.Hour})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	due := func(what string, want time.Duration) {
		t.Helper()
		var at time.Time
		if err := w.pool.QueryRow(t.Context(), `SELECT due_at FROM enrichment_schedule`).Scan(&at); err != nil {
			t.Fatal(err)
		}
		if got := at.Sub(w.now); got.Round(time.Second) != want {
			t.Errorf("%s: it's due in %v, want %v", what, got, want)
		}
	}
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
	w.step(2 * time.Hour)
	w.configure("d1", Settings{Every: 10 * time.Hour})
	due("more often", 8*time.Hour)
	w.configure("d1", Settings{Every: 10 * time.Hour, Full: true})
	due("at more ports, but as often", 8*time.Hour)
	w.configure("d1", Settings{Every: 100 * time.Hour})
	due("less often", 98*time.Hour)
	w.configure("d1", Settings{Every: time.Hour})
	due("it would have been due before", 0)
	w.configure("d1", Settings{Every: 100 * time.Hour})
	w.configure("d1", Settings{})
	due("as usual", 0)

	jobs := w.issue()
	if len(jobs) != 1 {
		t.Fatalf("got the jobs %v", jobs)
	}
	w.configure("d1", Settings{Every: time.Hour})
	if more := w.issue(); len(more) != 0 {
		t.Errorf("a second look while the first is underway: %v", more)
	}
}

// leftAlone turns what was found at a target into a refusal.
func leftAlone(res *contract.Result, why enrichv1.TargetRefusal) *contract.Result {
	for i, t := range res.GetTargets() {
		res.Targets[i] = &enrichv1.TargetResult{Ip: t.GetIp(), Generation: t.GetGeneration(), Refusal: why}
	}
	return res
}

// A worker is kept from all of a device's addresses. That's no scan: what's known stays, nobody waits a day for the
// next try, and it says why. Workers from before that called it complete.
func TestIntegrationNothingWasLookedAt(t *testing.T) {
	t.Parallel()
	const forbidden = enrichv1.TargetRefusal_TARGET_REFUSAL_FORBIDDEN
	const due = `SELECT outcome, refused_looks, to_char(due_at - finished_at, 'DD HH24:MI'), jsonb_array_length(refusals), refusals #>> '{0,ip}', refusals #>> '{0,why}' FROM enrichment_schedule`
	const why = "1 192.0.2.10 forbidden"
	for name, says := range map[string]enrichv1.JobOutcome{"an older worker": complete, "a worker": refused} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{Every: 24 * time.Hour})
			w.device("d1")
			w.bind("d1", "lan", "192.0.2.10")
			w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
			w.step(24 * time.Hour)
			look := func(change func(*contract.Result)) *contract.Result {
				t.Helper()
				w.step(time.Minute)
				w.exec(`UPDATE enrichment_schedule SET due_at = $1`, w.now)
				jobs := w.issue()
				if len(jobs) != 1 {
					t.Fatalf("there are the jobs %v", jobs)
				}
				w.step(time.Second)
				res := w.found(jobs[0], 0, says, nil, nil, []uint16{22})
				change(res)
				w.apply(res)
				return res
			}
			kept := func(res *contract.Result) { leftAlone(res, forbidden) }
			for n, wait := range []string{"00 00:02", "00 00:04", "00 00:08", "00 00:16", "00 00:32", "00 01:04", "00 02:08", "00 04:16", "00 08:32", "00 17:04", "01 00:00", "01 00:00"} {
				res := look(kept)
				w.want("after it was kept out", due, fmt.Sprintf("refused %d %s %s", n+1, wait, why))
				w.apply(res) // a second time
				w.want("after the same once more", due, fmt.Sprintf("refused %d %s %s", n+1, wait, why))
			}
			w.want("what's known stays", services, "192.0.2.10:22 OpenSSH 9.6 1 d1")
			w.want("nothing has ended", `SELECT count(*) FROM active_service_history`, "0")
			w.want("nobody hears of anything", `SELECT count(*) FROM events WHERE NOT baseline`, "0")
			// A job that was too old says nothing about that, and doesn't start it over.
			look(func(res *contract.Result) { res.Outcome, res.Targets = refused, nil })
			w.want("after one that was too old", `SELECT outcome, refused_looks, due_at - finished_at = interval '10 minutes', jsonb_array_length(refusals) FROM enrichment_schedule`, "refused 12 true 0")
			look(func(res *contract.Result) { res.Outcome = complete })
			w.want("after nothing answered", `SELECT outcome, refused_looks, due_at - finished_at > interval '20 hours', jsonb_array_length(refusals), silent FROM enrichment_schedule`, "complete 0 true 0 true")
			look(kept)
			w.want("the next time", due, "refused 1 00 00:02 "+why)

			// Somebody asks while it's out.
			w.exec(`UPDATE enrichment_schedule SET due_at = $1`, w.now)
			job := w.issue()[0]
			w.step(time.Second)
			if err := w.request("d1"); err != nil {
				t.Fatal(err)
			}
			w.apply(leftAlone(w.found(job, 0, says, nil, nil, []uint16{22}), forbidden))
			w.want("somebody asked in the meantime", `SELECT due_at = finished_at FROM enrichment_schedule`, "true")
		})
	}
}

// The worker is let near one of a device's addresses, and not near the other. The parts come in any order.
func TestIntegrationSomeWereLeftAlone(t *testing.T) {
	t.Parallel()
	for _, order := range [][]int{{0, 1, 2}, {2, 1, 0}, {1, 2, 0}} {
		w := newWorld(t, Config{Every: 24 * time.Hour})
		w.device("d1")
		w.bind("d1", "lan", "192.0.2.10")
		w.bind("d1", "lan", "192.0.2.11")
		job := w.ask("d1", "lan")
		first := w.found(job, 0, more, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil)
		second := leftAlone(w.found(job, 1, more, nil, nil, []uint16{22}), enrichv1.TargetRefusal_TARGET_REFUSAL_UNREACHABLE)
		end := w.found(job, 0, complete, nil, nil, []uint16{22})
		end.Targets = nil
		parts := []*contract.Result{first, second, end}
		for n, p := range parts {
			p.RunId, p.Part = first.GetRunId(), uint32(n) //nolint:gosec // a handful
		}
		for _, n := range order {
			w.apply(parts[n])
		}
		left, _ := contract.Addr(job.GetTargets()[1].GetIp())
		w.want(fmt.Sprint("in the order ", order), `SELECT outcome, refused_looks, silent, due_at > finished_at + interval '20 hours', refusals #>> '{0,ip}', refusals #>> '{0,why}' FROM enrichment_schedule`,
			fmt.Sprintf("complete 0 false true %s unreachable", left))
		list, err := Scans(t.Context(), dbtest.AppOf(w.pool), "acme", "d1", w.now)
		if err != nil || len(list) != 1 || !slices.Equal(list[0].Refused, []Refusal{{left, RefusedUnreachable}}) || list[0].Silent {
			t.Errorf("it stands like this: %+v, %v", list, err)
		}
	}
}

// Somebody says that the devices of a range aren't to be scanned, and later that they are.
func TestIntegrationARangeThatIsntScanned(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Every: 24 * time.Hour})
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan'), ('acme', 'west', 'hq', 'West', 'lan')`)
	for _, eye := range []string{"east", "west"} { // both have the same one
		w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', $1, 'hq', 'lan', $1, 'attached', '192.0.2.0/24', 'eth0')`, eye)
	}
	state := func(what string, want State) {
		t.Helper()
		list, err := Scans(t.Context(), dbtest.AppOf(w.pool), "acme", "d1", w.now)
		if err != nil || len(list) == 0 || list[len(list)-1].State != want {
			t.Errorf("%s: %+v, %v, want the state %d", what, list, err, want)
		}
	}
	jobs := func(what string, want ...string) {
		t.Helper()
		w.clean()
		var got []string
		for _, j := range w.issue() {
			for _, a := range j.GetTargets() {
				ip, _ := contract.Addr(a.GetIp())
				got = append(got, j.GetDeviceId()+" "+ip.String())
			}
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			t.Errorf("%s: there are jobs for %v, want %v", what, got, want)
		}
	}
	w.device("d1")
	w.device("d2")
	w.bind("d1", "lan", "192.0.2.10")
	w.bind("d2", "lan", "192.0.2.20")
	w.bind("d2", "lan", "198.51.100.20")
	w.exec(`UPDATE ranges SET port_scan = false WHERE range_id = 'west'`)
	state("switched off for one of the two eyes", RangeOff)
	jobs("while it's off", "d2 198.51.100.20")
	jobs("and a minute later")
	var left []netip.Prefix
	if err := w.pool.QueryRow(t.Context(), `SELECT leave_alone FROM check_worker((SELECT nkey FROM worker_keys), '', 0)`).Scan(&left); err != nil || !slices.Equal(left, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) {
		t.Errorf("a worker with a job from before hears that it has to leave %v alone, %v", left, err)
	}
	w.exec(`UPDATE ranges SET port_scan = true`)
	state("switched on again", Planned)
	jobs("once it's on again", "d1 192.0.2.10")
}

// The firewall guard on the worker's host didn't let it to a device. Once that has changed, nobody waits for the
// next try.
func TestIntegrationTheGuardLetsTheWorkerIn(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Every: 24 * time.Hour})
	w.device("d1")
	w.bind("d1", "lan", "192.0.2.10")
	w.exec(`UPDATE workers SET guard_reach = '{"only": true}', guard_reach_at = $1`, w.now)
	const due = `SELECT due_at <= $1 FROM enrichment_schedule`
	dueNow := func(what string, want bool) {
		t.Helper()
		w.clean()
		var got bool
		if err := w.pool.QueryRow(t.Context(), due, w.now).Scan(&got); err != nil || got != want {
			t.Errorf("%s: it's due: %v, %v", what, got, err)
		}
	}
	for range 8 { // by now, it's hours until the next one
		w.step(time.Hour * 24)
		w.apply(leftAlone(w.found(w.ask("d1", "lan"), 0, refused, nil, nil, []uint16{22}), enrichv1.TargetRefusal_TARGET_REFUSAL_GUARDED))
	}
	w.step(time.Minute)
	dueNow("nothing has changed", false)
	w.exec(`UPDATE workers SET guard_reach = '{"only": false}', guard_reach_at = $1 WHERE worker_id = 'w2'`, w.now)
	dueNow("a worker of another address space", false)
	w.exec(`UPDATE workers SET guard_reach = '{"only": false}', guard_reach_at = $1 WHERE worker_id = 'w1'`, w.now)
	dueNow("its own guard", true)
	// It's refused once more, and that's that until something changes again.
	job := w.issue()[0]
	w.step(time.Second)
	w.apply(leftAlone(w.found(job, 0, refused, nil, nil, []uint16{22}), enrichv1.TargetRefusal_TARGET_REFUSAL_GUARDED))
	dueNow("refused again", false)
	if list, err := Scans(t.Context(), dbtest.AppOf(w.pool), "acme", "d1", w.now); err != nil || len(list) != 1 || len(list[0].Refused) != 1 || list[0].Refused[0].Why != RefusedGuarded {
		t.Errorf("it stands like this: %+v, %v", list, err)
	}
}

func TestIntegrationScans(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Every: 24 * time.Hour})
	w.device("d1")
	// want has a line for each address space.
	want := func(what string, lines ...string) {
		t.Helper()
		list, err := Scans(t.Context(), dbtest.AppOf(w.pool), "acme", "d1", w.now)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		names := map[State]string{Planned: "planned", Underway: "underway", Off: "off", NoAddress: "no address", Excluded: "excluded", NoWorker: "no worker", Unsettled: "unsettled", NotOurs: "not ours", TooFar: "too far", RangeOff: "range off"}
		for _, s := range list {
			line := s.SpaceID + ": " + names[s.State]
			if s.State == Planned {
				line += fmt.Sprintf(" in %v", s.Due.Sub(w.now).Round(24*time.Hour))
			}
			if s.Again {
				line += ", and again"
			}
			if !s.Finished.IsZero() {
				line += fmt.Sprintf(", last %v ago by %s: %s", w.now.Sub(s.Finished), s.WorkerID, s.Outcome)
			}
			got = append(got, line)
		}
		if !slices.Equal(got, lines) {
			t.Errorf("%s: got %q, want %q", what, got, lines)
		}
	}
	want("a device without an address")
	w.bind("d1", "lan", "192.0.2.10")
	w.bind("d1", "lab", "192.0.2.10")
	want("not in the schedule yet", "lab: no worker", "lan: planned in 0s")
	w.clean()
	want("in the schedule", "lab: no worker", "lan: planned in 0s")
	jobs := w.issue()
	if len(jobs) != 1 {
		t.Fatalf("got the jobs %v", jobs)
	}
	want("issued", "lab: no worker", "lan: underway")
	w.step(time.Second)
	if err := w.request("d1"); err != nil {
		t.Fatal(err)
	}
	want("asked for meanwhile", "lab: no worker", "lan: underway, and again")
	w.apply(w.found(jobs[0], 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
	want("done, and asked for", "lab: no worker", "lan: planned in 0s, last 0s ago by w1: complete")
	jobs = w.issue()
	w.step(time.Second)
	w.apply(w.found(jobs[0], 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil))
	want("done", "lab: no worker", "lan: planned in 24h0m0s, last 0s ago by w1: complete")

	w.exec(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x1', 'lan', '192.0.2.0/28')`)
	want("excluded", "lab: no worker", "lan: excluded, last 0s ago by w1: complete")
	w.bind("d1", "lan", "192.0.2.77")
	want("with another address that isn't", "lab: no worker", "lan: planned in 24h0m0s, last 0s ago by w1: complete")
	w.unsettled("192.0.2.77", true)
	want("which keeps changing hands", "lab: no worker", "lan: unsettled, last 0s ago by w1: complete")
	w.unsettled("192.0.2.77", false)
	w.exec(`UPDATE bindings SET contested = true WHERE ip = '192.0.2.77'`)
	want("which others use too", "lab: no worker", "lan: excluded, last 0s ago by w1: complete")
	w.unbind("lan", "192.0.2.10")
	w.unbind("lab", "192.0.2.10")
	want("gone", "lab: no address", "lan: no address, last 0s ago by w1: complete")
	w.configure("d1", Settings{Off: true})
	want("switched off", "lab: off", "lan: off, last 0s ago by w1: complete")
	w.configure("d1", Settings{})

	w.exec(`DELETE FROM owned_networks`)
	w.bind("d1", "lab", "192.0.2.10")
	want("on the internet", "lab: not ours", "lan: no address, last 0s ago by w1: complete")
	w.bind("d1", "lab", "10.0.0.10")
	want("also with a private address", "lab: no worker", "lan: no address, last 0s ago by w1: complete")

	// An IPv6 address on the internet that an eye has met can be scanned, but only by a worker on its network.
	w.bind("d1", "lan", "2001:db8:5::7")
	want("with an address that a stranger could have", "lab: no worker", "lan: not ours, last 0s ago by w1: complete")
	w.exec(`UPDATE bindings SET sources = '[{"method": "nd", "reporter": "east"}]' WHERE ip = '2001:db8:5::7'`)
	look := func(refusal enrichv1.TargetRefusal) {
		t.Helper()
		j := w.ask("d1", "lan")
		if len(j.GetTargets()) != 0 || len(j.GetNearTargets()) != 1 || netip.MustParseAddr("2001:db8:5::7") != netip.AddrFrom16([16]byte(j.GetNearTargets()[0].GetIp())) {
			t.Fatalf("the job has the targets %v, and near ones %v", j.GetTargets(), j.GetNearTargets())
		}
		as := proto.CloneOf(j)
		as.Targets = j.GetNearTargets()
		res := w.found(as, 0, enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, map[uint16]*enrichv1.Service{22: ssh("9.6")}, nil, nil)
		if refusal != 0 {
			res.Targets[0] = &enrichv1.TargetResult{Ip: res.Targets[0].GetIp(), Generation: res.Targets[0].GetGeneration(), Refusal: refusal}
		}
		w.apply(res)
		w.now = w.now.Add(time.Minute)
	}
	look(enrichv1.TargetRefusal_TARGET_REFUSAL_TOO_FAR)
	want("behind a router for the worker", "lab: no worker", "lan: too far, last 1m0s ago by w1: refused")
	// That doesn't change every few minutes.
	w.want("when it's tried again", `SELECT due_at > finished_at + interval '20 hours' FROM enrichment_schedule WHERE address_space_id = 'lan'`, "true")
	w.bind("d1", "lan", "10.0.0.77")
	want("with another address that can be scanned", "lab: no worker", "lan: planned in 24h0m0s, last 1m0s ago by w1: refused")
	w.unbind("lan", "10.0.0.77")
	look(0)
	want("with a worker on the same network, which looks again once the host must have booted", "lab: no worker", "lan: planned in 0s, last 1m0s ago by w1: complete")
	w.want("what it found", `SELECT host(ip), port FROM active_services WHERE family(ip) = 6`, "2001:db8:5::7 22")
}

// Nothing connects to an address on the internet unless it's known to be the organization's own, whoever
// says that a device has it, and whoever asks.
func TestIntegrationStrangers(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.exec(`DELETE FROM owned_networks`)
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`)
	w.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'router', 'Router', '10.1.0.1', 'hq', 'lan')`)
	// The router's inside is 1, and also 3, which has no IPv4 address. Its other side is 2.
	w.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
		('acme', 'router', 'lan', '10.1.0.1', 1, 24), ('acme', 'router', 'lan', '2001:db8:1::1', 1, 64),
		('acme', 'router', 'lan', '198.51.100.20', 2, 24), ('acme', 'router', 'lan', '2001:db8:2::20', 2, 64),
		('acme', 'router', 'lan', '2001:db8:3::1', 3, 64), ('acme', 'router', 'lan', '2001:db8:4::1', 1, 128)`)
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'r1', 'hq', 'lan', 'east', 'attached', '203.0.113.0/28', 'eth0'), ('acme', 'r2', 'hq', 'lab', 'east', 'attached', '203.0.113.16/28', 'eth1')`)

	const router, eye = `[{"method": "snmp_neighbors", "reporter": "router"}]`, `[{"method": "snmp_neighbors", "reporter": "router"}, {"method": "nd", "reporter": "east"}]`
	for i, tc := range []struct {
		what, ip, sources string
		ours              bool
	}{
		{"private", "10.1.0.7", router, true},
		{"private, with IPv6", "fd00:1::7", router, true},
		{"the provider's router", "198.51.100.1", router, false},
		{"our router's own address on that side", "198.51.100.20", `[{"method": "snmp_addresses", "reporter": "router"}]`, false},
		{"an address on the internet that somebody claims to have", "198.51.100.99", `[{"method": "arp", "reporter": "east"}]`, false},
		{"what a provider's customers have", "100.64.0.1", router, false},
		{"in a range", "203.0.113.7", router, true},
		{"in a range of another address space", "203.0.113.17", router, false},
		{"the provider's router, with IPv6", "2001:db8:2::1", router, false},
		{"behind the router, with IPv6", "2001:db8:1::7", router, true},
		{"on an interface that nothing's known about", "2001:db8:3::7", router, false},
		{"next to an address without a network", "2001:db8:4::7", router, false},
		{"private, and seen by an eye, with IPv6", "fd00:1::8", eye, true},
		{"announced to an eye, with IPv6", "2001:db8:6::7", `[{"method": "mdns", "reporter": "east"}]`, false},
	} {
		id := fmt.Sprintf("d%02d", i)
		w.device(id)
		w.bind(id, "lan", tc.ip)
		w.exec(`UPDATE bindings SET sources = $2 WHERE device_id = $1`, id, tc.sources)

		if err := w.request(identity.DeviceID(id)); err == nil != tc.ours || err != nil && !errors.Is(err, ErrNotNow) {
			t.Errorf("%s, %s: asking for a look: %v", tc.what, tc.ip, err)
		}
		// Nor if it's in the schedule already, as it is after an update, or by itself.
		w.exec(`DELETE FROM enrichment_schedule`)
		w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', $1, 'lan', $2, 'new_device')`, id, w.now)
		for _, how := range []string{"in the schedule", "by itself"} {
			jobs := w.issue()
			if len(jobs) == 1 != tc.ours {
				t.Errorf("%s, %s, %s: got the jobs %v", tc.what, tc.ip, how, jobs)
			}
			w.exec(`DELETE FROM enrichment_schedule`)
			w.clean()
		}
		w.unbind("lan", tc.ip)
		w.exec(`DELETE FROM enrichment_schedule`)
		w.exec(`DELETE FROM enrichment_jobs`)
	}

	// What an eye has met on its network can have a stranger's address. No worker connects to it like to others.
	for i, sources := range []string{eye, `[{"method": "ipv6_probe", "reporter": "east"}, {"method": "neighbor_table", "reporter": "east"}]`} {
		id, ip := fmt.Sprintf("met%d", i), fmt.Sprintf("2001:db8:5::%d", 7+i)
		w.device(id)
		w.bind(id, "lan", ip)
		w.exec(`UPDATE bindings SET sources = $2 WHERE device_id = $1`, id, sources)
		w.clean()
		if jobs := w.issue(); len(jobs) != 1 || len(jobs[0].GetTargets()) != 0 || len(jobs[0].GetNearTargets()) != 1 {
			t.Errorf("%s, which an eye has met by %s: got the jobs %v", ip, sources, jobs)
		}
		w.unbind("lan", ip)
		w.exec(`DELETE FROM enrichment_schedule`)
		w.exec(`DELETE FROM enrichment_jobs`)
	}

	// It's ours once somebody says so, and then it's looked at without anybody asking.
	w.device("office")
	w.bind("office", "lan", "198.51.100.77")
	w.clean()
	if jobs := w.issue(); len(jobs) != 0 {
		t.Fatalf("before anybody says that it's ours: %v", jobs)
	}
	w.exec(`INSERT INTO owned_networks (org_id, cidr) VALUES ('acme', '198.51.100.0/24')`)
	w.clean()
	if jobs := w.issue(); len(jobs) != 1 || jobs[0].GetDeviceId() != "office" {
		t.Errorf("after somebody says that it's ours: %v", jobs)
	}
}

// Results come in parts, and those can arrive in any order and more than once, also mixed with the
// ones of other jobs. In the end, each port is what the newest look at it said, leaving out what was
// overtaken by newer looks. The environment can set the seed and the number of rounds.
func TestIntegrationAnyOrder(t *testing.T) {
	t.Parallel()
	number := func(name string, def uint64) uint64 {
		if n, err := strconv.ParseUint(os.Getenv(name), 10, 64); err == nil {
			return n
		}
		return def
	}
	seed, rounds := number("PANOPTES_TEST_SEED", 0), number("PANOPTES_TEST_ROUNDS", 25)
	w := newWorld(t, Config{})
	ports := []uint16{21, 22, 23, 80}
	for i := range rounds {
		rng := rand.New(rand.NewPCG(seed+i, 3))
		device, ip := fmt.Sprintf("d%d", i), netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 12: byte(i >> 24), 13: byte(i >> 16), 14: byte(i >> 8), 15: byte(i)})
		w.device(device)
		w.bind(device, "lan", ip.String())
		type look struct {
			open           map[uint16]string // the version
			closed, silent []uint16
		}
		type message struct {
			look, parts int
			ports       []uint16
			end         bool
			result      *contract.Result
			arrived     time.Time
		}
		var looks []look
		var messages []message
		for n := range 2 + rng.IntN(9) {
			w.step(time.Hour)
			open, closed, silent := map[uint16]*enrichv1.Service{}, []uint16{}, []uint16{}
			l := look{open: map[uint16]string{}}
			for _, p := range ports {
				switch kind := rng.IntN(8); {
				case kind == 0:
					v := fmt.Sprintf("%d.%d", n, rng.IntN(3))
					open[p], l.open[p] = ssh(v), v
				case kind == 1:
					closed = append(closed, p)
				case kind < 7: // most of them, or there are hardly ever three in a row
					silent = append(silent, p)
				}
			}
			groups := make([][]uint16, 1+rng.IntN(3))
			for _, p := range ports {
				g := rng.IntN(len(groups))
				groups[g] = append(groups[g], p)
			}
			for g, part := range inParts(w.found(w.ask(device, "lan"), 0, complete, open, closed, silent), groups...) {
				m := message{look: n, parts: len(groups) + 1, end: g == len(groups), result: part, arrived: w.now}
				if g < len(groups) {
					m.ports = groups[g]
				}
				messages = append(messages, m)
			}
			l.closed, l.silent = closed, silent
			looks = append(looks, l)
		}
		order := rng.Perm(len(messages))
		if rng.IntN(2) == 0 { // nearly in order, or else hardly any job is ever done before a newer one starts
			slices.Sort(order)
			for range 1 + rng.IntN(4) {
				at := rng.IntN(len(order))
				to := min(len(order)-1, at+rng.IntN(4))
				order[at], order[to] = order[to], order[at]
			}
		}
		order = append(order, rng.Perm(len(messages))[:rng.IntN(len(messages))]...)
		want, newest, silent := map[uint16]string{}, -1, map[uint16]int{}
		seen, marked := map[int]map[int]bool{}, map[uint16]int{} // by look: its messages; by port: the look that found it silent
		for _, k := range order {
			m := messages[k]
			if err := w.r.apply(context.Background(), m.result, m.arrived); err != nil {
				t.Fatalf("seed %d: %v", seed+i, err)
			}
			if rng.IntN(5) == 0 {
				w.clean() // which has nothing to do with it
			}
			l := looks[m.look]
			if seen[m.look] == nil {
				seen[m.look] = map[int]bool{}
			}
			if seen[m.look][k] {
				continue
			}
			seen[m.look][k] = true
			if m.look >= newest && !m.end {
				newest = m.look
				for _, p := range m.ports {
					switch {
					case l.open[p] != "":
						want[p], silent[p] = l.open[p], 0
						delete(marked, p)
					case slices.Contains(l.closed, p):
						delete(want, p)
					case want[p] != "" && slices.Contains(l.silent, p) && len(l.open)+len(l.closed) > 0:
						marked[p] = m.look + 1
					}
				}
			}
			if len(seen[m.look]) < m.parts || m.look != newest {
				continue
			}
			for _, p := range ports {
				if want[p] == "" {
					silent[p] = 0
					continue
				}
				if marked[p] == m.look+1 {
					silent[p]++
				} else {
					silent[p] = 0
				}
				delete(marked, p)
				if silent[p] == silentLooks {
					delete(want, p)
					silent[p] = 0
				}
			}
		}
		rows, _ := w.pool.Query(t.Context(), `SELECT port, version FROM active_services WHERE device_id = $1`, device)
		got := map[uint16]string{}
		var port uint16
		var version string
		if _, err := pgx.ForEachRow(rows, []any{&port, &version}, func() error { got[port] = version; return nil }); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("seed %d, in the order %v: got %v, want %v", seed+i, order, got, want)
		}
		w.tellClosings()
		// The events tell the same story: whatever opened and didn't close is there. Two of the ports
		// aren't common, and each time that one of those opens, there's an event more.
		var left, uncommon, extra int
		if err := w.pool.QueryRow(t.Context(), `
			SELECT count(*) FILTER (WHERE type = 'service.opened') - count(*) FILTER (WHERE type = 'service.closed'),
				count(*) FILTER (WHERE type = 'service.uncommon'), count(*) FILTER (WHERE type NOT IN ('service.opened', 'service.closed', 'service.uncommon'))
			FROM events WHERE device_id = $1`, device).Scan(&left, &uncommon, &extra); err != nil {
			t.Fatal(err)
		}
		odd := 0
		for _, ev := range w.told(device, "service.opened") {
			if p := ev.GetServiceOpened().GetPort(); p == 21 || p == 23 {
				odd++
			}
		}
		if left != len(want) || uncommon != odd || extra != 0 {
			t.Fatalf("seed %d, in the order %v: the events leave %d ports open, want %d; %d are about uncommon ones, want %d, and %d about something else",
				seed+i, order, left, len(want), uncommon, odd, extra)
		}
	}
}

// What another organization excludes everywhere, or says is its own network, is about its devices, and not about ours.
func TestIntegrationAnotherOrganizationsNetworks(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.exec(`DELETE FROM owned_networks WHERE cidr = '203.0.113.0/24'`)
	w.exec(`INSERT INTO organizations (org_id, name) VALUES ('other', 'Other')`)
	w.exec(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('other', 'x1', '0.0.0.0/0'), ('other', 'x2', '::/0')`)
	w.exec(`INSERT INTO owned_networks (org_id, cidr) VALUES ('other', '0.0.0.0/0')`)
	w.device("ours")
	w.bind("ours", "lan", "192.0.2.10")
	w.device("stranger")
	w.bind("stranger", "lan", "203.0.113.10")
	for device, want := range map[identity.DeviceID]State{"ours": Planned, "stranger": NotOurs} {
		list, err := Scans(t.Context(), dbtest.AppOf(w.pool), "acme", device, w.now)
		if err != nil || len(list) != 1 || list[0].State != want {
			t.Errorf("%s: %+v, %v; want the state %d", device, list, err, want)
		}
	}
	w.clean()
	if jobs := w.issue(); len(jobs) != 1 || jobs[0].GetDeviceId() != "ours" || len(jobs[0].GetTargets()) != 1 || len(jobs[0].GetExclusions()) != 0 {
		t.Errorf("the jobs are %v, want one for our device that has nothing to leave alone", jobs)
	}
	if err := w.request("stranger"); !errors.Is(err, ErrNotNow) {
		t.Errorf("asking for a look at the stranger: %v", err)
	}
}
