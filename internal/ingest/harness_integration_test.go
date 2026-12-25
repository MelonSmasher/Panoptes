//go:build integration

package ingest

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/identitytest"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// The hosts in these stories.
const (
	macA = "00:00:5e:00:53:0a"
	macB = "00:00:5e:00:53:0b"
	macC = "00:00:5e:00:53:0c"
	macR = "00:00:5e:00:53:01" // a router
)

// world is an installation with one organization, "acme". Its eyes "east" and "west" are at
// the site "hq". The range "office", 192.0.2.0/24, is attached to east on vlan30, and
// "annex", 198.51.100.0/24, is routed. Stories take place in the hours before now, because
// the message bus stamps every message with the real time.
type world struct {
	pool  *pgxpool.Pool
	seen  *pgxpool.Pool // for the test itself, see dbtest.NewBeside
	start time.Time
	ids   int
}

func newWorld(t *testing.T) *world {
	t.Helper()
	return newWorldOn(t, dbtest.NewBeside(t, dbtest.IfAsked))
}

// newWorldBeside is for tests of what would find another organization's rows if it forgot to say whose it wants.
// There, the tests in two_organizations_integration_test.go wouldn't notice.
func newWorldBeside(t *testing.T) *world {
	t.Helper()
	return newWorldOn(t, dbtest.NewBeside(t, dbtest.Usual))
}

func newWorldOn(t *testing.T, d *dbtest.DB) *world {
	t.Helper()
	w := &world{pool: d.App, seen: d.Seen, start: time.Now().UTC().Add(-12 * time.Hour).Truncate(time.Minute)}
	w.exec(t, `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	w.exec(t, `INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN'), ('acme', 'lab', 'Lab')`)
	w.exec(t, `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	w.exec(t, `INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES
		('acme', 'east', 'hq', 'East', 'lan'), ('acme', 'west', 'hq', 'West', 'lan')`)
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, anchor) VALUES
		('acme', 'office', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'vlan30', NULL),
		('acme', 'annex', 'hq', 'lan', 'east', 'routed', '198.51.100.0/24', NULL, '198.51.100.1')`)
	return w
}

func (w *world) exec(t testing.TB, sql string, args ...any) {
	t.Helper()
	if _, err := w.seen.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// query returns the rows of a query, each as one line of text.
func (w *world) query(t testing.TB, sql string, args ...any) []string {
	t.Helper()
	rows, err := w.seen.Query(t.Context(), `SELECT concat_ws(' ', VARIADIC ARRAY(SELECT coalesce(value, '-') FROM jsonb_each_text(to_jsonb(q)))) FROM (`+sql+`) q`, args...)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return list
}

func (w *world) want(t testing.TB, what, sql string, want ...string) {
	t.Helper()
	if got := w.query(t, sql); !slices.Equal(got, want) {
		t.Errorf("%s: got\n  %s\nwant\n  %s", what, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// at is a time in the story, in minutes from its start.
func (w *world) at(minutes float64) time.Time {
	return w.start.Add(time.Duration(minutes * float64(time.Minute)))
}

// onOneDay has the story begin earlier if midnight, by UTC, would come before that minute. A device that's seen on another day than
// before gets a new version, though nothing else about it is new. Whoever says that a version stays needs this, or it depends on
// when the test runs. It has to come before anything that happens.
func (w *world) onOneDay(minutes float64) {
	midnight := w.start.Truncate(24 * time.Hour).Add(24 * time.Hour)
	if last := w.at(minutes); !last.Before(midnight) {
		w.start = midnight.Add(-last.Sub(w.start) - time.Minute)
	}
}

// ingest returns the role, connected to nothing but the database.
func (w *world) ingest(t testing.TB, cfg Config) *Ingest {
	t.Helper()
	if cfg.trusted == nil {
		// A story goes on for months in no time, and the database's clock doesn't know that.
		cfg.trusted = func(_ context.Context, _ db.Querier, now time.Time) (time.Time, error) { return now, nil }
	}
	i, err := New(w.pool, &nats.Conn{}, cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// deliver has the role work on messages as if they'd just come in together.
func (w *world) deliver(t testing.TB, i *Ingest, envs ...*envelopev1.Envelope) []*delivery {
	t.Helper()
	return w.deliverTo(t, i, "acme", envs...)
}

func (w *world) deliverTo(t testing.TB, i *Ingest, org string, envs ...*envelopev1.Envelope) []*delivery {
	t.Helper()
	var list []*delivery
	for _, env := range envs {
		m, err := open(subjectOf(env), env.GetCreatedAt().AsTime(), encode(t, env))
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, &delivery{message: m})
	}
	if err := i.apply(t.Context(), org, list); err != nil {
		t.Fatal(err)
	}
	return list
}

func addr(s string) []byte { return netip.MustParseAddr(s).AsSlice() }

func hw(s string) []byte { m := identity.MustParseMAC(s); return m[:] }

// message makes an envelope that was sent a second after `at`.
func (w *world) message(eye string, kind envelopev1.Kind, at time.Time) *envelopev1.Envelope {
	w.ids++
	return &envelopev1.Envelope{
		SchemaVersion: envelopev1.SchemaVersion_SCHEMA_VERSION_1, MessageId: fmt.Sprintf("m%05d", w.ids), Kind: kind,
		CreatedAt: timestamppb.New(at.Add(time.Second)), ConfigVersion: proto.Uint64(1),
		Producer: &envelopev1.Producer{
			Type: envelopev1.ProducerType_PRODUCER_TYPE_EYE, OrgId: "acme", SiteId: proto.String("hq"), ProducerId: eye,
		},
	}
}

func (w *world) passive(at time.Time, protocol envelopev1.PassiveProtocol, srcMAC, srcIP string, fill func(*envelopev1.PassiveEvent)) *envelopev1.Envelope {
	env := w.message("east", envelopev1.Kind_KIND_PASSIVE, at)
	p := &envelopev1.PassiveEvent{
		Protocol: protocol, Interface: &envelopev1.EyeInterface{Name: "vlan30", AddressSpaceId: proto.String("lan")}, ObservedAt: timestamppb.New(at),
	}
	if srcMAC != "" {
		p.Source = &envelopev1.PacketSource{Mac: hw(srcMAC)}
		if srcIP != "" {
			p.Source.Ip = addr(srcIP)
		}
	}
	fill(p)
	env.Payload = &envelopev1.Envelope_Passive{Passive: p}
	return env
}

// on moves a passive event to another interface of the eye.
func on(iface string, env *envelopev1.Envelope) *envelopev1.Envelope {
	env.GetPassive().Interface.Name = iface
	return env
}

// arp is an ARP announcement: this MAC uses this address.
func (w *world) arp(at time.Time, mac, ip string) *envelopev1.Envelope {
	return w.passive(at, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP, mac, "", func(p *envelopev1.PassiveEvent) {
		p.Event = &envelopev1.PassiveEvent_Arp{Arp: &envelopev1.ArpEvent{
			Operation: envelopev1.ArpOperation_ARP_OPERATION_REQUEST, SenderMac: hw(mac), SenderIp: addr(ip), TargetMac: make([]byte, 6), TargetIp: addr(ip),
		}}
	})
}

// dhcp is a message of a client or, with a server, an ACK to it.
func (w *world) dhcp(at time.Time, typ envelopev1.DhcpMessageType, mac string, change func(*envelopev1.DhcpEvent)) *envelopev1.Envelope {
	src, ip := mac, "0.0.0.0"
	if typ == envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK {
		src, ip = macR, "192.0.2.1"
	}
	return w.passive(at, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP, src, ip, func(p *envelopev1.PassiveEvent) {
		d := &envelopev1.DhcpEvent{Type: typ, TransactionId: 7, ClientMac: hw(mac), ServerIp: addr("192.0.2.1")}
		if change != nil {
			change(d)
		}
		p.Event = &envelopev1.PassiveEvent_Dhcp{Dhcp: d}
	})
}

// run makes a snapshot of a run that took a minute.
func (w *world) run(eye string, at time.Time, method envelopev1.Method, target *envelopev1.Target, fill func(*envelopev1.SnapshotChunk)) *envelopev1.Envelope {
	env := w.message(eye, envelopev1.Kind_KIND_SNAPSHOT, at.Add(time.Minute))
	c := &envelopev1.SnapshotChunk{ChunkCount: 1, Header: &envelopev1.SnapshotHeader{
		SnapshotId: "s" + env.GetMessageId(), Method: method, Target: target,
		StartedAt: timestamppb.New(at), CompletedAt: timestamppb.New(at.Add(time.Minute)), Complete: true,
	}}
	fill(c)
	env.Payload = &envelopev1.Envelope_Snapshot{Snapshot: c}
	return env
}

func rangeTarget(id, prefix string, skipped ...string) *envelopev1.Target {
	conv := func(s string) *envelopev1.IpPrefix {
		p := netip.MustParsePrefix(s)
		return &envelopev1.IpPrefix{NetworkIp: p.Addr().AsSlice(), Length: uint32(p.Bits())}
	}
	r := &envelopev1.RangeTarget{RangeId: id, AddressSpaceId: "lan", Prefix: conv(prefix)}
	if id == "office" {
		r.InterfaceName = proto.String("vlan30")
	}
	for _, s := range skipped {
		r.Skipped = append(r.Skipped, conv(s))
	}
	return &envelopev1.Target{Target: &envelopev1.Target_Range{Range: r}}
}

// sweep is a complete ARP sweep of the office. pairs are "MAC IP".
func (w *world) sweep(at time.Time, pairs ...string) *envelopev1.Envelope {
	return w.run("east", at, envelopev1.Method_METHOD_ARP_SWEEP, rangeTarget("office", "192.0.2.0/24"), func(c *envelopev1.SnapshotChunk) {
		rows := &envelopev1.ArpSweepRows{}
		for n, p := range pairs {
			mac, ip, _ := strings.Cut(p, " ")
			rows.Rows = append(rows.Rows, &envelopev1.ArpSweepRow{
				Ip: addr(ip), Mac: hw(mac), RepliedAt: timestamppb.New(at.Add(time.Second + time.Duration(n)*time.Millisecond)),
			})
		}
		c.Rows = &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: rows}
	})
}

// answers is a complete IP sweep of the annex, which these addresses answered by ICMP.
func (w *world) answers(at time.Time, ips ...string) *envelopev1.Envelope {
	return w.run("east", at, envelopev1.Method_METHOD_IP_SWEEP, rangeTarget("annex", "198.51.100.0/24"), func(c *envelopev1.SnapshotChunk) {
		c.Header.IpSweepRun = &envelopev1.IpSweepRun{
			TcpPorts: []uint32{22, 443}, PathCheck: &envelopev1.PathCheck{AnchorIp: addr("198.51.100.1"), AnsweredAtStart: true, AnsweredAtEnd: true},
		}
		rows := &envelopev1.IpSweepRows{}
		for n, ip := range ips {
			rows.Rows = append(rows.Rows, &envelopev1.IpSweepRow{
				Ip: addr(ip), Answer: envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_ICMP_ECHO_REPLY, AnsweredAt: timestamppb.New(at.Add(time.Second + time.Duration(n)*time.Millisecond)),
			})
		}
		c.Rows = &envelopev1.SnapshotChunk_IpSweep{IpSweep: rows}
	})
}

// chunks splits an ARP sweep's envelope into several, with one row or none in each.
func (w *world) chunks(env *envelopev1.Envelope, n int) []*envelopev1.Envelope {
	var list []*envelopev1.Envelope
	rows := env.GetSnapshot().GetArpSweep().GetRows()
	for i := range n {
		part := proto.CloneOf(env)
		w.ids++
		part.MessageId = fmt.Sprintf("m%05d", w.ids)
		c := part.GetSnapshot()
		c.ChunkIndex, c.ChunkCount = uint32(i), uint32(n)
		c.GetArpSweep().Rows = nil
		if i < len(rows) {
			c.GetArpSweep().Rows = rows[i : i+1]
		}
		if i == n-1 && len(rows) > n {
			c.GetArpSweep().Rows = rows[i:]
		}
		list = append(list, part)
	}
	return list
}

// ---------------------------------------------------------------- the message bus

type bus struct {
	srv *server.Server
	js  jetstream.JetStream
}

func newBus(t *testing.T) *bus {
	t.Helper()
	srv, err := server.NewServer(&server.Options{
		ServerName: "test", Host: "127.0.0.1", Port: server.RANDOM_PORT, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	if !srv.ReadyForConnections(20 * time.Second) {
		t.Fatal("the embedded NATS server didn't start")
	}
	t.Cleanup(func() { srv.Shutdown(); srv.WaitForShutdown() })
	b := &bus{srv: srv}
	if b.js, err = jetstream.New(b.connect(t)); err != nil {
		t.Fatal(err)
	}
	if err := EnsureStream(t.Context(), b.js, 64<<20, 1); err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *bus) connect(t *testing.T) *nats.Conn {
	t.Helper()
	nc, err := nats.Connect(b.srv.ClientURL(), nats.MaxReconnects(-1), nats.ReconnectWait(10*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	return nc
}

func (b *bus) publish(t testing.TB, envs ...*envelopev1.Envelope) {
	t.Helper()
	for _, env := range envs {
		if _, err := b.js.Publish(t.Context(), subjectOf(env), encode(t, env), jetstream.WithMsgID(env.GetMessageId())); err != nil {
			t.Fatal(err)
		}
	}
}

// start runs the role until the function it returns is called, or the test ends.
func (b *bus) start(t *testing.T, pool *pgxpool.Pool, cfg Config) (i *Ingest, stop func()) {
	t.Helper()
	if cfg.Tick == 0 {
		cfg.Tick = 50 * time.Millisecond
	}
	i, err := New(pool, b.connect(t), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- i.Run(ctx) }()
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("the role didn't stop")
		}
	}
	t.Cleanup(stop)
	return i, stop
}

// settle waits until every message has been dealt with.
func (b *bus) settle(t testing.TB) {
	t.Helper()
	eventually(t, "every message is dealt with", func() bool {
		s, err := b.js.Stream(t.Context(), relay.StreamObservations)
		if err != nil {
			t.Fatal(err)
		}
		return s.CachedInfo().State.Msgs == 0
	})
}

func eventually(t testing.TB, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ---------------------------------------------------------------- comparing

// facts is an inventory without its IDs, which are made up as it goes: who has and had each
// address, when each MAC was seen, and which events there were.
func (w *world) facts(t testing.TB) []string {
	t.Helper()
	return slices.Concat(
		w.query(t, `SELECT 'binding' AS a, address_space_id AS b, host(ip) AS c, coalesce(mac::text, 'no MAC') AS d, coalesce(close_reason, 'open') AS e,
			to_char(opened_at, 'HH24:MI:SS.US') AS f, to_char(last_bound, 'HH24:MI:SS.US') AS g, to_char(last_observed, 'HH24:MI:SS.US') AS h FROM bindings ORDER BY 2, 3, 4, 5, 6`),
		w.query(t, `SELECT 'device' AS a, coalesce((SELECT string_agg(m.mac::text, ',' ORDER BY m.mac) FROM device_macs m WHERE m.device_id = d.device_id), 'no MAC') AS b,
			kind AS c, status AS d, to_char(first_seen, 'HH24:MI:SS.US') AS e, to_char(last_seen, 'HH24:MI:SS.US') AS f,
			(SELECT string_agg(source || '=' || name, ',' ORDER BY source, name) FROM device_names n WHERE n.device_id = d.device_id) AS g FROM devices d ORDER BY 2, 3, 5`),
	)
}

// inMemory returns the same facts for the engine's own store, given the same messages, one
// at a time. It leaves out everything that ingest decides by itself.
func (w *world) inMemory(t testing.TB, envs []*envelopev1.Envelope) []string {
	t.Helper()
	engine, err := identity.New(identity.Config{NewID: db.NewID, ClockTolerance: clockTolerance})
	if err != nil {
		t.Fatal(err)
	}
	store := identitytest.New()
	cfg := Config{}.withDefaults()
	n, err := loadNetwork(t.Context(), w.pool, "acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range envs {
		m, err := open(subjectOf(env), env.GetCreatedAt().AsTime(), encode(t, env))
		if err != nil {
			t.Fatal(err)
		}
		e := newEvidence("acme", time.Now(), n, &cfg, map[place]bool{})
		if m.passive != nil {
			e.addEvent(m, false)
			for _, a := range e.askers {
				e.addClient(a.heard, a.message)
			}
			e.believe()
		} else {
			r := newRun(m.origin, m.configVersion, m.received, m.snapshot)
			if err := r.checkAssignment(n); err != nil {
				t.Fatal(err)
			}
			e.addRun(r, false)
		}
		st, err := engine.Load(t.Context(), store, e.batch)
		if err != nil {
			t.Fatal(err)
		}
		ch, err := engine.Apply(st, e.batch)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Commit(ch); err != nil {
			t.Fatal(err)
		}
	}
	const clock = "15:04:05.000000"
	var bindings, devices []string
	for _, b := range store.AllBindings() {
		mac, reason := b.MAC.String(), string(b.CloseReason)
		if mac == "" {
			mac = "no MAC"
		}
		if b.Open() {
			reason = "open"
		}
		bound := "-"
		if !b.LastBound.IsZero() {
			bound = b.LastBound.Format(clock)
		}
		bindings = append(bindings, strings.Join([]string{"binding", string(b.Addr.Space), b.Addr.IP.String(), mac, reason, b.OpenedAt.Format(clock), bound, b.LastObserved.Format(clock)}, " "))
	}
	for _, d := range store.AllDevices() {
		macs, names := []string{}, []string{}
		for _, m := range d.MACs {
			macs = append(macs, m.MAC.String())
		}
		if len(macs) == 0 {
			macs = []string{"no MAC"}
		}
		for _, x := range d.Names {
			names = append(names, string(x.Source)+"="+x.Name)
		}
		slices.Sort(names)
		list := strings.Join(names, ",")
		if list == "" {
			list = "-"
		}
		devices = append(devices, strings.Join([]string{"device", strings.Join(macs, ","), string(d.Kind), string(d.Status), d.FirstSeen.Format(clock), d.LastSeen.Format(clock), list}, " "))
	}
	slices.Sort(bindings)
	slices.Sort(devices)
	return append(bindings, devices...)
}

func sameFacts(t testing.TB, what string, want, got []string) {
	t.Helper()
	want, got = slices.Sorted(slices.Values(want)), slices.Sorted(slices.Values(got))
	if slices.Equal(want, got) {
		return
	}
	only := func(a, b []string) []string {
		return slices.DeleteFunc(slices.Clone(a), func(s string) bool { return slices.Contains(b, s) })
	}
	t.Errorf("%s: got\n  %s\ninstead of\n  %s", what, strings.Join(only(got, want), "\n  "), strings.Join(only(want, got), "\n  "))
}
