//go:build integration

package api

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/notifier"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
	"github.com/melonsmasher/panoptes/internal/relay"
	scanning "github.com/melonsmasher/panoptes/internal/results"
)

// madeUp is a device in a made-up network, and how it takes being tried on every port.
type madeUp struct {
	ip   string
	open []uint16
	// hangs says that it stops answering while all of its ports are being tried, and then not even the next usual scan
	// gets an answer.
	hangs bool
}

// madeUpWorker does what a worker does for jobs from the bus, without any network.
type madeUpWorker struct {
	f       *fixture
	mu      sync.Mutex
	devices map[string]*madeUp
	hung    map[string]bool
	// rounds are the parts that it was asked for: "<day> <device> <part>".
	rounds []string
	begun  time.Time
	failed error
}

func (w *madeUpWorker) run(ctx context.Context, nc *nats.Conn) {
	js, err := nc.JetStream()
	if err == nil {
		var sub *nats.Subscription
		if sub, err = js.PullSubscribe("", "", nats.Bind(relay.StreamEnrich, natsauth.EnrichConsumer("acme", "lan")), nats.SkipConsumerLookup()); err == nil {
			for ctx.Err() == nil && err == nil {
				list, _ := sub.Fetch(1, nats.MaxWait(200*time.Millisecond))
				for _, m := range list {
					job := &enrichv1.Job{}
					if err = proto.Unmarshal(m.Data, job); err == nil {
						err = w.do(js, job)
					}
					_ = m.Ack()
				}
			}
		}
	}
	if err != nil && ctx.Err() == nil {
		w.mu.Lock()
		w.failed = err
		w.mu.Unlock()
	}
}

func (w *madeUpWorker) do(js nats.JetStreamContext, job *enrichv1.Job) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	d, target := w.devices[job.GetDeviceId()], job.GetTargets()[0]
	now := timestamppb.New(w.f.clock.now())
	send := func(change func(*enrichv1.Result, *enrichv1.TargetResult)) error {
		t := &enrichv1.TargetResult{Ip: target.GetIp(), Generation: target.GetGeneration(), StartedAt: now, FinishedAt: now, Responded: true, Tcp: &enrichv1.Attempts{}, Udp: &enrichv1.Attempts{}}
		r := &enrichv1.Result{JobId: job.GetJobId(), DeviceId: job.GetDeviceId(), RunId: db.NewID(), Outcome: enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, Targets: []*enrichv1.TargetResult{t}}
		change(r, t)
		if err := contract.CheckResult(r); err != nil {
			return err
		}
		from := contract.Worker{OrgID: "acme", AddressSpaceID: "lan", WorkerID: "w-lan"}
		id, data, err := from.Wrap(r)
		if err != nil {
			return err
		}
		// By its own clock, which is the one of this test.
		sent := &envelopev1.Envelope{}
		if err := proto.Unmarshal(data, sent); err != nil {
			return err
		}
		sent.CreatedAt = now
		if data, err = proto.Marshal(sent); err != nil {
			return err
		}
		_, err = js.PublishMsg(&nats.Msg{Subject: natsauth.WorkerSubject(from.ResultSubject()), Data: data}, nats.MsgId(id))
		return err
	}
	// tries fills in which of these ports are open and which are closed.
	tries := func(t *enrichv1.TargetResult, ports []uint16) {
		var shut []uint16
		for _, p := range ports {
			if !slices.Contains(d.open, p) {
				shut = append(shut, p)
				continue
			}
			s := &enrichv1.Service{Port: uint32(p), Transport: enrichv1.Transport_TRANSPORT_TCP, ObservedAt: now, Protocol: "http"}
			if name := map[uint16]string{22: "ssh", 9100: "jetdirect"}[p]; name != "" {
				s.Protocol = name
			}
			t.Services = append(t.Services, s)
		}
		t.Tcp = &enrichv1.Attempts{Attempted: contract.Ports(ports...).Ranges(), Closed: contract.Ports(shut...).Ranges()}
	}
	b := job.GetBlock()
	if !b.GetOnly() {
		usual, err := contract.PortsIn(job.GetProfile().GetTcpPorts())
		if err != nil {
			return err
		}
		silent := w.hung[job.GetDeviceId()]
		if err := send(func(_ *enrichv1.Result, t *enrichv1.TargetResult) {
			if silent {
				t.Responded, t.Tcp = false, &enrichv1.Attempts{Attempted: usual.Ranges()}
				return
			}
			tries(t, usual.List())
		}); err != nil || silent {
			return err
		}
	}
	if b == nil {
		return nil
	}
	w.rounds = append(w.rounds, fmt.Sprintf("%d %s %d", int(w.f.clock.now().Sub(w.begun).Hours()/24), job.GetDeviceId(), b.GetNumber()))
	return send(func(r *enrichv1.Result, t *enrichv1.TargetResult) {
		r.Block, r.BlockNumber, r.BlockIp = true, b.GetNumber(), target.GetIp()
		if d.hangs {
			w.hung[job.GetDeviceId()] = true
			t.StoppedAnswering, r.Outcome = true, enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT
			return
		}
		var ports []uint16
		for p := b.GetStartPort(); p <= b.GetEndPort(); p++ {
			ports = append(ports, uint16(p)) //nolint:gosec // a port
		}
		tries(t, ports)
		r.BlockCoveredTo = b.GetEndPort()
	})
}

// since returns what it was asked for since the last time.
func (w *madeUpWorker) since() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	list := w.rounds
	w.rounds = nil
	return list
}

// Everything that people have to do with, from end to end, with the real server, scheduler, bus and notifier: a week goes by.
func TestIntegrationAWeekOfEveryPort(t *testing.T) {
	t.Parallel()
	bus := natstest.Start(t)
	f := newFixture(t, keepsSecrets(t))
	// The bus says when a result arrived, and nothing counts as found after that. So all of this has to be in the past.
	f.clock.advance(time.Since(f.clock.now()) - 20*24*time.Hour)
	f.networks()
	_, nkey := natstest.NewUser(t)
	begun := f.clock.now()
	f.exec(`INSERT INTO workers (org_id, worker_id, name, checked_at) VALUES ('acme', 'w-lan', 'Scanner', $1)`, begun)
	f.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey, enrolled_at) VALUES ('acme', 'w-lan', $1, $2)`, nkey, begun)
	f.exec(`SELECT note_worker_places($1, 20)`, nkey) // all are due at the same time here
	f.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w-lan', 'lan')`)
	f.exec(`INSERT INTO owned_networks (org_id, cidr) VALUES ('acme', '192.0.2.0/24'), ('acme', '198.51.100.0/24'), ('acme', '203.0.113.0/24')`)
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'office', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'eth0'), ('acme', 'plugs', 'hq', 'lan', 'east', 'attached', '198.51.100.0/24', 'eth1'),
		('acme', 'lamps', 'hq', 'lan', 'east', 'attached', '203.0.113.0/24', 'eth2')`)
	w := &madeUpWorker{f: f, begun: begun, hung: map[string]bool{}, devices: map[string]*madeUp{
		"server":  {ip: "192.0.2.10", open: []uint16{22, 80, 41235}},
		"printer": {ip: "192.0.2.12", open: []uint16{80, 9100}},
		"plug-1":  {ip: "198.51.100.11", open: []uint16{80}, hangs: true},
		"plug-2":  {ip: "198.51.100.12", open: []uint16{80}, hangs: true},
		"plug-3":  {ip: "198.51.100.13", open: []uint16{80}, hangs: true},
		"tv":      {ip: "198.51.100.14", open: []uint16{80}},
		"lamp-1":  {ip: "203.0.113.21", open: []uint16{80}},
		"lamp-2":  {ip: "203.0.113.22", open: []uint16{80}},
	}}
	for id, d := range w.devices {
		f.device("acme", id, "active")
		f.bind("acme", id, "lan", d.ip, begun.Add(-time.Hour), "", time.Time{})
		f.exec(`UPDATE devices SET first_seen = $2, last_seen = $2, indexed_last_seen = $2, status_at = $2 WHERE org_id = 'acme' AND device_id = $1`, id, begun)
	}

	// The real parts.
	js, err := jetstream.New(bus.Service(t, permissions.Relay))
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.EnsureStreams(t.Context(), js, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := js.CreateOrUpdateConsumer(t.Context(), relay.StreamEnrich, relay.JobConsumer("acme", "lan")); err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.NewTextHandler(f.log, nil))
	carrier, err := relay.New(f.pool, bus.Service(t, permissions.Relay), relay.Config{Poll: 10 * time.Millisecond}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	results, err := scanning.New(f.pool, bus.Service(t, permissions.Results), scanning.Config{Now: f.clock.now, Tick: 10 * time.Millisecond}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := outbound.New(outbound.Config{})
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := notifier.New(f.pool, bus.Service(t, permissions.Notifier), guard, notifier.Config{Now: f.clock.now, Keys: f.srv.cfg.Secrets, Tick: 50 * time.Millisecond}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	news := scanning.NewRoundNews(f.pool) // the notifier only looks once a minute
	ctx, cancel := context.WithCancel(t.Context())
	var running sync.WaitGroup
	t.Cleanup(running.Wait)
	t.Cleanup(cancel)
	running.Go(func() { _ = carrier.Run(ctx) })
	running.Go(func() { _ = results.Run(ctx) })
	running.Go(func() { _ = alerts.Run(ctx) })
	running.Go(func() { w.run(ctx, bus.Worker(t, "acme", "w-lan", []string{"lan"})) })

	busy := func() (what string) {
		if err := f.pool.QueryRow(ctx, `SELECT concat_ws(', ', (SELECT 'jobs: ' || string_agg(device_id, ' ') FROM enrichment_jobs WHERE finished_at IS NULL),
			(SELECT 'on their way: ' || count(*) FROM outbox WHERE subject NOT LIKE 'idx.%' HAVING count(*) > 0),
			(SELECT 'due: ' || string_agg(device_id, ' ') FROM enrichment_schedule WHERE due_at <= $1))`, f.clock.now()).Scan(&what); err != nil {
			return err.Error()
		}
		return what
	}
	settle := func() {
		t.Helper()
		idle := 0
		for until := time.Now().Add(20 * time.Second); idle < 3; time.Sleep(10 * time.Millisecond) {
			w.mu.Lock()
			failed := w.failed
			w.mu.Unlock()
			what := busy()
			if failed != nil || time.Now().After(until) {
				t.Fatalf("after %s, it isn't over: %s, %v\n%s", f.clock.now().Sub(begun), what, failed, f.log.String())
			}
			if idle++; what != "" {
				idle = 0
			}
		}
		if err := news.Look(ctx, f.clock.now()); err != nil {
			t.Fatal(err)
		}
	}
	pass := func(d time.Duration) {
		t.Helper()
		const step = 50 * time.Minute // while a usual scan is an hour late, no other ports are tried
		for ; d > 0; d -= step {
			f.clock.advance(min(step, d))
			f.exec(`UPDATE workers SET checked_at = $1 WHERE org_id = 'acme'`, f.clock.now())
			f.exec(`UPDATE devices SET last_seen = $1 WHERE org_id = 'acme'`, f.clock.now())
			settle()
		}
	}
	day := 24 * time.Hour
	told := func(want string) {
		t.Helper()
		var titles []string
		for until := time.Now().Add(10 * time.Second); time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
			rows, _ := f.pool.Query(ctx, `SELECT content #>> '{event,trigger}' || ': ' || (content -> 'title')::text FROM alerts WHERE org_id = 'acme' ORDER BY created_at`)
			var err error
			if titles, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
				t.Fatal(err)
			}
			if slices.ContainsFunc(titles, func(s string) bool { return strings.Contains(s, want) }) {
				return
			}
		}
		t.Errorf("nobody was told %q, but %q", want, titles)
	}
	blocks := func(device string) *apiv1.BlockCoverage {
		t.Helper()
		return call(t, f.as("acme-admin").scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: device}).GetScans()[0].GetBlocks()
	}

	// Somebody wants to hear of trouble. The usual scans go on for a while before anybody decides.
	admin := func() *browser { return f.as("acme-admin") } // a session doesn't last for all of this
	channel := call(t, admin().notifications().CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("Pager"), Secret: hookSecret}).GetChannel().GetChannelId()
	call(t, admin().notifications().SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: "every_port", Subscriptions: []*apiv1.Subscription{{ChannelId: channel, AllSites: true}}})
	f.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) SELECT 'acme', device_id, 'lan', $1, 'scheduled' FROM devices WHERE org_id = 'acme' ON CONFLICT DO NOTHING`, begun)
	settle()
	pass(day)
	if got := w.since(); len(got) > 0 {
		t.Fatalf("before anybody has switched it on, it tried %q", got)
	}
	if e := call(t, admin().settings().GetEveryPort, &apiv1.GetEveryPortRequest{}); len(e.GetEstimates()) != 1 || e.GetEstimates()[0].GetDevices() != 7 || e.GetEstimates()[0].GetDays() != 7 || e.GetPrinters().GetTotal() != 1 {
		t.Errorf("the estimate before: %v", e)
	}

	// Switched on. The worker says that it can do it, and the plugs hang.
	call(t, admin().settings().SetWholeBlocks, &apiv1.SetWholeBlocksRequest{Enabled: true})
	f.exec(`SELECT note_worker_blocks($1, true)`, nkey)
	// The first scan after that only looks whether they're machines. All are due together here, or else the plugs' trouble wouldn't
	// come within an hour.
	together := func() {
		t.Helper()
		f.exec(`UPDATE enrichment_schedule SET due_at = $1 WHERE org_id = 'acme'`, f.clock.now())
		settle()
	}
	together()
	if got := w.since(); len(got) > 0 {
		t.Errorf("before a usual scan had looked what they are, it tried %q", got)
	}
	f.exec(`UPDATE enrichment_schedule SET due_at = $1 WHERE org_id = 'acme'`, f.clock.now().Add(day)) // nothing is late then
	f.clock.advance(day)
	f.exec(`UPDATE workers SET checked_at = $1 WHERE org_id = 'acme'`, f.clock.now())
	together()
	told("Not scanning every port for a day in ")
	got := w.since()
	for _, id := range []string{"plug-1", "plug-2", "plug-3"} {
		if n := len(slices.DeleteFunc(slices.Clone(got), func(s string) bool { return !strings.Contains(s, " "+id+" ") })); n != 1 {
			t.Errorf("%s was tried %d times on the first day: %q", id, n, got)
		}
	}
	// They don't even answer the usual scan, so they're left alone for good.
	pass(day + 6*time.Hour)
	told("Not scanning every port any more of 3 devices in ") // and not one for each
	if why := blocks("plug-1").GetWhyNot(); why != "harm_suspected" && why != "stopped_answering" {
		t.Errorf("plug-1's page says %q", why)
	}

	// The week goes on. Nobody touches the plugs or the printer, and the server gets through.
	w.since()
	pass(7 * day)
	for _, s := range w.since() {
		if strings.Contains(s, "plug") || strings.Contains(s, "printer") {
			t.Errorf("it tried one that's left alone: %s", s)
		}
	}
	if b := blocks("server"); !b.GetComplete() || b.GetTriedPorts() != 65535 {
		t.Errorf("after a week, the server's page says %v", b)
	}
	var found []uint32
	for _, e := range call(t, admin().devices().ListTimeline, &apiv1.ListTimelineRequest{DeviceId: "server"}).GetEntries() {
		for _, p := range e.GetPortsFound().GetPorts() {
			found = append(found, p.GetPort())
		}
	}
	if !slices.Equal(found, []uint32{41235}) {
		t.Errorf("the timeline says that it found %v", found)
	}
	var closed int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM active_service_history WHERE org_id = 'acme' AND device_id = 'server'`).Scan(&closed); err != nil || closed > 0 {
		t.Errorf("%d of the server's ports closed, though all were open all along, %v", closed, err)
	}

	// Two lamps hang, days apart. People hear of each at once, and again once it's left alone, and nobody speaks of a network.
	heard := func(want string) (n int) {
		t.Helper()
		if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM alerts WHERE org_id = 'acme' AND (content -> 'title')::text LIKE '%' || $1 || '%'`, want).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	networks := heard("203.0.113.0/24")
	for i, id := range []string{"lamp-1", "lamp-2"} {
		w.mu.Lock()
		w.devices[id].hangs = true
		w.mu.Unlock()
		for days := 0; blocks(id).GetWhyNot() == ""; days++ {
			if days > 3 {
				t.Fatalf("%s wasn't tried in %d days", id, days)
			}
			pass(day)
		}
		told("Stopped answering while every port was being scanned: ")
		pass(3 * day)
		told("Not scanning every port any more: ")
		for _, title := range []string{"Stopped answering while every port was being scanned: ", "Not scanning every port any more: "} {
			for until := time.Now().Add(5 * time.Second); heard(title) != i+1 && time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
			}
			if n := heard(title); n != i+1 {
				t.Errorf("after %s, people have heard %q %d times, want %d", id, title, n, i+1)
			}
		}
	}
	if n := heard("203.0.113.0/24"); n != networks {
		t.Error("two lamps, days apart, make an alert about their network")
	}

	// Somebody has replaced the plug, and allows it again.
	w.mu.Lock()
	w.devices["plug-1"].hangs = false
	delete(w.hung, "plug-1")
	w.mu.Unlock()
	if !blocks("plug-1").GetMayAllow() {
		t.Error("plug-1's page has no button to allow it again")
	}
	call(t, admin().scans().AllowAllPorts, &apiv1.AllowAllPortsRequest{DeviceId: "plug-1"})
	pass(3 * day)
	if !slices.ContainsFunc(w.since(), func(s string) bool { return strings.Contains(s, " plug-1 ") }) {
		t.Errorf("allowed again, plug-1 isn't tried: %v", blocks("plug-1"))
	}

	// A range that's left out, and then everything.
	call(t, admin().settings().SetRangeEveryPort, &apiv1.SetRangeEveryPortRequest{RangeId: "plugs", Off: true})
	pass(2 * day)
	if got := w.since(); len(got) == 0 || slices.ContainsFunc(got, func(s string) bool { return !strings.Contains(s, " server ") }) {
		t.Errorf("with the plugs' range left out, it tried %q", got)
	}
	call(t, admin().settings().SetWholeBlocks, &apiv1.SetWholeBlocksRequest{})
	pass(2 * day)
	if got := w.since(); len(got) > 0 {
		t.Errorf("switched off, it still tried %q", got)
	}
	refused(t, "by hand", admin().scans().ScanAllPorts, &apiv1.ScanAllPortsRequest{DeviceId: "server"}, connect.CodeFailedPrecondition, "switched off")
}
