//go:build integration

package ingest

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// notThisOne has the work on a device at some address fail every time, whatever it's about.
func notThisOne(ip string) func(context.Context, pgx.Tx, identity.OrgID, identity.EnrichRequest) error {
	return func(_ context.Context, _ pgx.Tx, _ identity.OrgID, r identity.EnrichRequest) error {
		if r.Targets[0].IP == netip.MustParseAddr(ip) {
			return errors.New("something's wrong with this one")
		}
		return nil
	}
}

const (
	stillWaiting = `SELECT host(ip) AS a FROM addresses WHERE claim_since IS NOT NULL ORDER BY ip`
	setAsides    = `SELECT subject AS a, attempts AS b, seq AS c FROM bus_set_aside ORDER BY subject`
	toldOfAside  = `SELECT count(*) AS a FROM events WHERE type = 'bus.set_aside'`
)

// waitingAt has these addresses answer behind a router that hasn't been asked since.
func waitingAt(t *testing.T, ips ...string) (*world, *lan) {
	t.Helper()
	now := time.Time{}
	w, n, i := behindARouter(t, Config{Now: func() time.Time { return now }})
	now = w.at(1)
	w.one(t, i, n.read(t, w, w.at(0), "router-1")...)
	now = w.at(11)
	w.one(t, i, w.answers(w.at(10), ips...))
	w.want(t, "what waits", stillWaiting, ips...)
	return w, n
}

// noTimer keeps the timer from doing anything while the test runs.
func (w *world) noTimer(t *testing.T) {
	t.Helper()
	conn, err := w.pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Release)
	if _, err := conn.Exec(t.Context(), `SELECT pg_advisory_lock($1)`, timerLock); err != nil {
		t.Fatal(err)
	}
}

// An answer that can't become a device isn't the fault of the messages that come after it. None of them is lost,
// and the other answers don't wait for it. After a few tries it's put aside, and somebody hears of it.
func TestIntegrationOneBadAnswerDoesNotHoldUpTheRest(t *testing.T) {
	t.Parallel()
	w, _ := waitingAt(t, "198.51.100.10", "198.51.100.11", "198.51.100.12")
	w.noTimer(t)
	b, later := newBus(t), w.at(60*48)
	i, stop := b.start(t, w.pool, Config{retry: 10 * time.Millisecond, Now: func() time.Time { return later }, Enrich: notThisOne("198.51.100.11")})
	b.publish(t, w.arp(w.at(12), macA, "192.0.2.10"), w.arp(w.at(12), macB, "192.0.2.11"))
	b.settle(t)
	stop()
	w.want(t, "the hosts of the messages", `SELECT mac AS a FROM device_macs JOIN devices d USING (org_id, device_id) WHERE d.kind = 'mac' ORDER BY 1`, macA, macB)
	w.want(t, "who's there", whereTheyAre, "198.51.100.10 provisional hq", "198.51.100.12 provisional hq")
	w.want(t, "what waits after a try", stillWaiting, "198.51.100.11")
	w.want(t, "what's put aside after a try", setAsides)
	if n := i.Counts()["message_failed"]; n != 0 {
		t.Errorf("%d messages were given up", n)
	}

	for n := range 2 {
		if err := i.passTime(t.Context(), "acme", later.Add(time.Duration(n+1)*time.Minute)); err != nil {
			t.Error(err)
		}
	}
	w.want(t, "what waits after three tries", stillWaiting)
	w.want(t, "what's put aside", setAsides, "what was seen at 198.51.100.11 in LAN 3 0")
	w.want(t, "what's kept of it", `SELECT jsonb_array_length(d -> 'answers') AS a, d #>> '{answers,0,method}' AS b, d #>> '{address,ip}' AS c
		FROM (SELECT convert_from(data, 'UTF8')::jsonb AS d FROM bus_set_aside) x`, "1 ip_sweep 198.51.100.11")
	w.want(t, "what people hear", toldOfAside, "1")
	if n := i.Counts()["claim_failed"]; n != 1 {
		t.Errorf("%d answers were given up, want 1", n)
	}

	// It answers again, and fails again. That's no news on the same day.
	again := w.ingest(t, Config{Now: func() time.Time { return w.at(31) }, Enrich: notThisOne("198.51.100.11")})
	w.one(t, again, w.answers(w.at(30), "198.51.100.11"))
	w.want(t, "what waits when it answers again", stillWaiting, "198.51.100.11")
	for n := range 3 {
		if err := again.passTime(t.Context(), "acme", later.Add(time.Duration(n+1)*time.Hour)); err != nil {
			t.Error(err)
		}
	}
	w.want(t, "what waits in the end", stillWaiting)
	w.want(t, "what people hear in the end", toldOfAside, "1")

	// Once the mistake is mended, the next answer is as good as any.
	mended := w.ingest(t, Config{Now: func() time.Time { return w.at(51) }})
	w.one(t, mended, w.answers(w.at(50), "198.51.100.11"))
	if err := mended.passTime(t.Context(), "acme", later.Add(5*time.Hour)); err != nil {
		t.Error(err)
	}
	w.want(t, "who's there once it's mended", whereTheyAre, "198.51.100.11 provisional hq") // the others were silent the last two times
}

// What's on record about an address can't even be read.
func TestIntegrationABadRecordDoesNotHoldUpTheRest(t *testing.T) {
	t.Parallel()
	w, _ := waitingAt(t, "198.51.100.10", "198.51.100.11")
	w.one(t, w.ingest(t, Config{}), w.arp(w.at(11), macA, "192.0.2.10"))
	w.exec(t, `UPDATE addresses SET contests = '{"what": "is this"}' WHERE ip IN ('192.0.2.10', '198.51.100.10')`)
	w.exec(t, `UPDATE addresses SET contest_until = 'infinity' WHERE ip = '192.0.2.10'`)
	i, later := w.ingest(t, Config{}), w.at(60*48)
	for n := range 3 {
		if err := i.passTime(t.Context(), "acme", later.Add(time.Duration(n)*time.Minute)); err != nil {
			t.Error(err)
		}
		w.want(t, "who's there", whereTheyAre, "198.51.100.11 provisional hq")
	}
	w.want(t, "what waits", stillWaiting)
	w.want(t, "what's put aside", setAsides, "what was seen at 192.0.2.10 in LAN 3 0", "what was seen at 198.51.100.10 in LAN 3 0")
	w.one(t, i, w.answers(w.at(30), "198.51.100.10"))
	w.want(t, "what waits when it answers again", stillWaiting, "198.51.100.10")
}

// Some messages end a wait before its time, such as what a router says when it's asked. They fail for as long
// as the bad answer is there, but not so often that they're lost.
func TestIntegrationABadAnswerDoesNotCostARoutersWord(t *testing.T) {
	t.Parallel()
	w, n := waitingAt(t, "198.51.100.10", "198.51.100.11", "198.51.100.12")
	w.noTimer(t)
	b, now := newBus(t), w.at(13)
	i, _ := b.start(t, w.pool, Config{
		retry: 10 * time.Millisecond, Now: func() time.Time { return now }, received: func(jetstream.Msg) time.Time { return now }, Enrich: notThisOne("198.51.100.11"),
	})
	n.boxes["router-1"].cache["198.51.100.12"] = farA
	b.publish(t, only(n.read(t, w, w.at(12), "router-1"), cache)...)
	b.settle(t)
	if n := i.Counts()["message_failed"]; n != 0 {
		t.Errorf("%d messages were given up", n)
	}
	w.want(t, "what waits", stillWaiting)
	w.want(t, "who's there", whereTheyAre, "198.51.100.10 provisional hq", "198.51.100.12 mac hq")
	w.want(t, "what's put aside", setAsides, "what was seen at 198.51.100.11 in LAN 3 0")
}
