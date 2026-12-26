//go:build integration

package ingest

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/notifier"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
	"github.com/melonsmasher/panoptes/internal/notifier/webhook"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// people has somebody who hears of everything, from the real notifier behind a real bus. hear waits until all events are worked in, and
// compares what they were told of these devices since the last time, at once or in a digest that waits.
func (s *signIns) people() (hear func(what string, want ...string)) {
	s.t.Helper()
	keys, err := secrets.Parse(strings.Repeat("a", 2*secrets.KeySize))
	if err != nil {
		s.t.Fatal(err)
	}
	now := s.clock.now
	store := channel.NewStore(s.pool, keys, now)
	// Nobody is there. What's told is read from the database.
	c, err := store.Create(s.t.Context(), "acme", channel.Settings{Name: "all", Enabled: true, Webhook: &webhook.Config{URL: "https://127.0.0.1:1/"}}, "0123456789abcdef")
	if err != nil {
		s.t.Fatal(err)
	}
	for _, trigger := range []alert.Trigger{alert.NewDevice, alert.DeviceGone, alert.HostnameChanged} {
		if err := store.Subscribe(s.t.Context(), "acme", trigger, []channel.Subscription{{ChannelID: c.ID, AllSites: true}}); err != nil {
			s.t.Fatal(err)
		}
	}
	b := newBus(s.t)
	if err := relay.EnsureStreams(s.t.Context(), b.js, 1); err != nil {
		s.t.Fatal(err)
	}
	carrier, err := relay.New(s.pool, b.connect(s.t), relay.Config{Poll: 10 * time.Millisecond}, slog.New(slog.DiscardHandler))
	if err != nil {
		s.t.Fatal(err)
	}
	guard, err := outbound.New(outbound.Config{})
	if err != nil {
		s.t.Fatal(err)
	}
	n, err := notifier.New(s.pool, b.connect(s.t), guard, notifier.Config{Now: now, Keys: keys, Tick: 50 * time.Millisecond}, slog.New(slog.DiscardHandler))
	if err != nil {
		s.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	s.t.Cleanup(running.Wait)
	s.t.Cleanup(cancel)
	running.Go(func() { _ = carrier.Run(ctx) })
	running.Go(func() { _ = n.Run(ctx) })
	return func(what string, want ...string) {
		s.t.Helper()
		eventually(s.t, "every event is worked in", func() bool {
			if s.query(s.t, `SELECT count(*)::text AS a FROM outbox WHERE subject LIKE 'evt.%'`)[0] != "0" {
				return false
			}
			c, err := b.js.Consumer(s.t.Context(), relay.StreamEvents, notifier.ConsumerName)
			if err != nil {
				return false
			}
			info, err := c.Info(s.t.Context())
			return err == nil && info.NumPending == 0 && info.NumAckPending == 0
		})
		s.want(s.t, what, `SELECT how || ' ' || trigger AS a FROM (
				SELECT 'at once' AS how, a.trigger, a.content::text AS of FROM alerts a WHERE a.type = 'alert'
				UNION ALL SELECT 'in a digest', i.trigger, i.content::text FROM alert_digest_items i) x
			WHERE EXISTS (SELECT 1 FROM device_macs m WHERE m.mac <> '`+macA+`' AND position(m.device_id IN x.of) > 0) ORDER BY 1`, want...)
	}
}

// People hear of a device that signs in as if nobody had signed in: not when it's written down, not when it's quiet, and not when it's back,
// also not in a digest. Once an eye sees it, they do.
func TestIntegrationNobodyHearsOfSignIns(t *testing.T) {
	t.Parallel()
	const pc = "00:00:5e:00:53:41"
	s := newSignIns(t)
	hear := s.people()
	status := `SELECT d.status AS a FROM devices d JOIN device_macs m USING (org_id, device_id) WHERE m.mac = '` + pc + `'`
	s.report(-1500, s.record(-1501, pc)) // 25 hours ago
	s.want(t, "it's there", status, "active")
	hear("when it's written down")

	s.clock.set(s.at(0))
	if err := s.i.noticeQuiet(t.Context(), "acme", s.clock.now()); err != nil {
		t.Fatal(err)
	}
	s.want(t, "it's quiet", status, "stale")
	hear("when it's quiet")

	s.report(10, s.record(9, pc))
	s.passes(12)
	s.want(t, "it's back", status, "active")
	hear("when it's back")

	s.one(t, s.i, s.sweep(s.at(90), macA+" "+apAddress, pc+" 192.0.2.62"))
	hear("once an eye sees it", "at once new_device")

	rows, _ := s.pool.Query(t.Context(), `SELECT e.event FROM events e JOIN device_macs m USING (org_id, device_id) WHERE m.mac = $1::text::macaddr AND e.type IN ('device.new', 'device.stale', 'device.returned') ORDER BY e.occurred_at`, pc)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
		var raw []byte
		ev := &eventsv1.Event{}
		if err := row.Scan(&raw); err != nil {
			return "", err
		}
		err := proto.Unmarshal(raw, ev)
		return wire.EventType(ev) + " " + outbox.WhyQuiet(ev).String(), err
	})
	if err != nil {
		t.Fatal(err)
	}
	const quiet = " QUIET_REASON_ONLY_SIGNED_IN"
	if want := []string{"device.new" + quiet, "device.stale" + quiet, "device.returned" + quiet, "device.new QUIET_REASON_UNSPECIFIED"}; !slices.Equal(list, want) {
		t.Errorf("the page says %q, want %q", list, want)
	}
}

// What a computer signs in with isn't what a device says of itself. So it's no news if that's what it's called from then on.
func TestIntegrationANameFromASignInIsNoNews(t *testing.T) {
	t.Parallel()
	const pc = "00:00:5e:00:53:41"
	s := newSignIns(t)
	hear := s.people()
	s.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'laptop', 1, 'mac', 'stale', $1, false, 'hq', $1, $1, $1, $1)`, s.at(-3000))
	s.exec(t, `INSERT INTO device_macs (org_id, mac, device_id, vendor, presence) VALUES ('acme', $1::text::macaddr, 'laptop', '', jsonb_build_array(jsonb_build_object(
		'space', 'lan', 'first_seen', $2::timestamptz, 'last_seen', $2::timestamptz, 'sources', jsonb_build_array(jsonb_build_object('method', 'mdns', 'reporter', 'east', 'first', $2::timestamptz, 'last', $2::timestamptz)))))`, pc, s.at(-3000))
	s.exec(t, `INSERT INTO device_names (org_id, device_id, mac, address_space_id, source, name, reporter, first_seen, last_seen) VALUES ('acme', 'laptop', $1::text::macaddr, 'lan', 'mdns', 'old-laptop', 'east', $2, $2)`, pc, s.at(-3000))
	itself := s.record(1, pc)
	itself.Account, itself.SID = `EXAMPLE\PC-042$`, "S-1-5-21-1-2-3-77"
	s.report(2, itself)
	s.passes(4)
	s.want(t, "what it's called", allDevices, pc+" active PC-042")
	hear("the new name")
}
