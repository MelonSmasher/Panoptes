//go:build integration

package notifier

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/notifier/email"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
	"github.com/melonsmasher/panoptes/internal/notifier/webhook"
)

const signingKey = "0123456789abcdef"

// world is an installation of the organization "acme", with sites "hq" and "lab" in one
// address space, "lan". There's an eye "east" at hq, with the range "office", 192.0.2.0/24.
//
// Its devices:
//
//	printer  "Front Desk Printer" at hq, at 192.0.2.7 and 2001:db8::7, from Example Systems
//	phone    with a random MAC address and no name, at lab, at 192.0.2.8
//	gone     "old-nas" at hq, which had 192.0.2.9 last
//	bare     with nothing but a MAC address
//	merged   is part of printer now
type world struct {
	pool  *pgxpool.Pool
	store *channel.Store
	keys  *secrets.Keyring
	// ownerURL connects as the one who may change the tables.
	ownerURL string

	mu  sync.Mutex
	now time.Time
}

func newWorld(t *testing.T) *world {
	t.Helper()
	// Deliveries, restores and outages are seen to for all organizations at once.
	return newWorldOn(t, dbtest.NewBeside(t, dbtest.Usual, "-alert_deliveries", "-restores", "-outbox", "eye_outages", "alerts", "events"))
}

func newWorldOn(t *testing.T, base *dbtest.DB) *world {
	t.Helper()
	k, err := secrets.Parse(strings.Repeat("a", 2*secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	w := &world{pool: base.Seen, ownerURL: base.OwnerURL, keys: k, now: time.Date(2027, 1, 15, 8, 30, 0, 0, time.UTC)}
	w.store = channel.NewStore(dbtest.AppOf(w.pool), k, w.clock)
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'Main Office', 'lan'), ('acme', 'lab', 'Lab', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`,
		`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
			('acme', 'office', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'vlan30')`,
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen, merged_into)
			SELECT 'acme', id, 1, 'mac', status, now(), random, site, now(), now(), now(), now(), into_id FROM (VALUES
				('printer', 'active', false, 'hq', NULL), ('phone', 'active', true, 'lab', NULL), ('gone', 'stale', false, 'hq', NULL),
				('bare', 'active', false, NULL, NULL), ('merged', 'merged', false, 'hq', 'printer')) v (id, status, random, site, into_id)`,
		`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'merged', 'printer', now())`,
		`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES
			('acme', '00:00:5e:00:53:07', 'printer', 'Example Systems'), ('acme', '02:00:5e:00:53:08', 'phone', ''),
			('acme', '00:00:5e:00:53:09', 'gone', ''), ('acme', '00:00:5e:00:53:0a', 'bare', '')`,
		`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES
			('acme', 'printer', 'rdns', 'dhcp-7.example.com', now(), now()), ('acme', 'printer', 'mdns', 'Front Desk Printer', now(), now()),
			('acme', 'gone', 'netbios', 'old-nas', now(), now())`,
		`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, closed_at, close_reason, last_bound, last_observed, source_interval, relevant_until)
			SELECT 'acme', id, 'lan', ip::inet, mac::macaddr, device, 1, '2027-01-01', closed::timestamptz, reason, held::timestamptz, held::timestamptz, '30 minutes', closed::timestamptz FROM (VALUES
				('b1', '192.0.2.7', '00:00:5e:00:53:07', 'printer', NULL, NULL, '2027-01-10'),
				('b2', '2001:db8::7', '00:00:5e:00:53:07', 'printer', NULL, NULL, '2027-01-10'),
				('b3', '192.0.2.70', '00:00:5e:00:53:07', 'printer', '2027-01-05', 'absent', '2027-01-04'),
				('b4', '192.0.2.8', '02:00:5e:00:53:08', 'phone', NULL, NULL, '2027-01-10'),
				('b5', '192.0.2.99', '00:00:5e:00:53:09', 'gone', '2027-01-06', 'contested', '2027-01-06'),
				('b6', '192.0.2.9', '00:00:5e:00:53:09', 'gone', '2027-01-05', 'absent', '2027-01-05'),
				('b7', '192.0.2.10', '00:00:5e:00:53:09', 'gone', '2027-01-04', 'absent', '2027-01-04')) v (id, ip, mac, device, closed, reason, held)`,
	} {
		w.exec(t, sql)
	}
	return w
}

func (w *world) clock() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.now
}

func (w *world) pass(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.now = w.now.Add(d)
}

func (w *world) exec(t testing.TB, sql string, args ...any) {
	t.Helper()
	if _, err := w.pool.Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// query returns the rows of a query, each as one line of text.
func (w *world) query(t testing.TB, sql string, args ...any) []string {
	t.Helper()
	rows, err := w.pool.Query(t.Context(), `SELECT concat_ws(' ', VARIADIC ARRAY(SELECT coalesce(value, '-') FROM json_each_text(to_json(q)))) FROM (`+sql+`) q`, args...)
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

// outside stands in for everything that alerts are sent to.
type outside struct {
	mu   sync.Mutex
	sent []string // "<channel> <target> <title>"
	// answer decides what becomes of a delivery. Nil: it arrives.
	answer func(ctx context.Context, c *channel.Channel, target string, a *alert.Alert) (int, error)
}

func (o *outside) send(ctx context.Context, c *channel.Channel, _, target string, a *alert.Alert) (int, error) {
	o.mu.Lock()
	o.sent = append(o.sent, strings.Join([]string{c.Name, target, a.Subject()}, " | "))
	answer := o.answer
	o.mu.Unlock()
	if answer == nil {
		return 200, nil
	}
	return answer(ctx, c, target, a)
}

// got returns what was sent since the last time.
func (o *outside) got() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	sent := o.sent
	o.sent = nil
	return sent
}

func (o *outside) answers(f func(context.Context, *channel.Channel, string, *alert.Alert) (int, error)) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.answer = f
}

// notifier returns a notifier that's connected to the database, and to o instead of the
// outside. Tests call its parts by hand. It takes 100 alerts for a storm.
func (w *world) notifier(t testing.TB, o *outside) *Notifier {
	t.Helper()
	guard, err := outbound.New(outbound.Config{})
	if err != nil {
		t.Fatal(err)
	}
	n, err := New(dbtest.AppOf(w.pool), &nats.Conn{}, guard, Config{
		PublicURL: "https://panoptes.example.com/", Keys: w.keys, Now: w.clock, Poll: 5 * time.Millisecond, Tick: 5 * time.Millisecond, StormAlerts: 100,
		// The world's time is simulated, and the database knows nothing of it. See TestIntegrationOutagesWaitForTheClock.
		trusted: func(_ context.Context, _ db.Querier, now time.Time) (time.Time, error) { return now, nil },
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if o != nil {
		for kind := range n.senders {
			n.senders[kind] = o.send
		}
	}
	return n
}

// step has the notifier make every delivery that's due, one channel after another.
func (w *world) step(t testing.TB, n *Notifier) {
	t.Helper()
	for {
		jobs, err := n.claim(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(jobs) == 0 {
			return
		}
		for _, list := range jobs {
			n.work(t.Context(), list)
		}
	}
}

func (w *world) channel(t testing.TB, s channel.Settings) *channel.Channel {
	t.Helper()
	secret := ""
	if s.Webhook != nil {
		secret = signingKey
	}
	s.Enabled = true
	c, err := w.store.Create(t.Context(), "acme", s, secret)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (w *world) hook(t testing.TB, name string) *channel.Channel {
	t.Helper()
	return w.channel(t, channel.Settings{Name: name, Webhook: &webhook.Config{URL: "https://hooks.example.com/"}})
}

func (w *world) mail(t testing.TB, name string, to ...string) *channel.Channel {
	t.Helper()
	return w.channel(t, channel.Settings{Name: name, Email: &email.Config{
		Host: "mail.example.com", Port: 465, Security: email.TLS, From: "panoptes@example.com", Recipients: to,
	}})
}

// subscribe has a channel get every alert, except for those about ports.
func (w *world) subscribe(t testing.TB, subs ...channel.Subscription) {
	t.Helper()
	for _, trigger := range alert.Triggers() {
		if channel.HasPorts(trigger) {
			continue // there are none to choose
		}
		if err := w.store.Subscribe(t.Context(), "acme", trigger, subs); err != nil {
			t.Fatal(err)
		}
	}
}

func to(c *channel.Channel) channel.Subscription {
	return channel.Subscription{ChannelID: c.ID, AllSites: true}
}

func ip(s string) []byte { return netip.MustParseAddr(s).AsSlice() }

// event makes an event about a device. "" means that it's about none.
func (w *world) event(device string, fill func(*eventsv1.Event)) *eventsv1.Event {
	ev := &eventsv1.Event{EventId: db.NewID(), OrgId: "acme", OccurredAt: timestamppb.New(w.clock().Add(-time.Minute))}
	if device != "" {
		ev.DeviceId = proto.String(device)
	}
	fill(ev)
	return ev
}

func isNew(ev *eventsv1.Event) {
	ev.Detail = &eventsv1.Event_DeviceNew{DeviceNew: &eventsv1.DeviceNew{}}
}

func (w *world) newDevice(device string) *eventsv1.Event { return w.event(device, isNew) }

func handle(t testing.TB, n *Notifier, events ...*eventsv1.Event) {
	t.Helper()
	for _, ev := range events {
		if err := n.event(t.Context(), ev); err != nil {
			t.Fatalf("%v: %v", ev, err)
		}
	}
}

// more adds devices d0, d1 and so on, which have names and are at hq.
func (w *world) more(t testing.TB, count int) (ids []string) {
	t.Helper()
	for i := range count {
		ids = append(ids, fmt.Sprintf("d%d", i))
	}
	w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', unnest($1::text[]), 1, 'mac', 'active', now(), false, 'hq', now(), now(), now()`, ids)
	w.exec(t, `INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen)
		SELECT 'acme', id, 'dhcp', 'host-' || id, now(), now() FROM unnest($1::text[]) id`, ids)
	return ids
}
