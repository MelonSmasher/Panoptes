//go:build integration && netns

package main

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
)

// soon is how long an eye may take until nothing goes to what has just been excluded, counted from the moment
// that somebody excludes it, or that its connection is back. docs/install.md says so.
const soon = 10 * time.Second

// lastAfter does something, and returns how long after it began each count changed for the last time.
func lastAfter(do func(), watch time.Duration, counts ...func() int) []time.Duration {
	last, seen := make([]time.Duration, len(counts)), make([]int, len(counts))
	for i, count := range counts {
		seen[i] = count()
	}
	began, done := time.Now(), make(chan struct{})
	go func() { defer close(done); do() }()
	for time.Since(began) < watch {
		time.Sleep(5 * time.Millisecond)
		for i, count := range counts {
			if n := count(); n != seen[i] {
				seen[i], last[i] = n, time.Since(began)
			}
		}
	}
	<-done
	return last
}

// Somebody excludes a network that a sweep is in the middle of, and a host that the eye asks again and again.
// This measures how long it takes from there to the last packet for each: with a connection, and when the
// message bus comes back after an outage. Meanwhile, an eye goes by what it knows.
func TestNetnsTheLastPacketToWhatsExcluded(t *testing.T) {
	if !enter(t) {
		return
	}
	l := newLab(t, enrolltest.Options{})
	vlan := l.addVLAN(30, "192.0.2.2/24")
	l.addHost(30, "00:00:5e:00:53:09", "192.0.2.9/24")
	l.setGuard(guards(vlan))
	l.enroll(newEye)
	network, unreached, host := l.questions(vlan, "192.0.2.128/25"), l.questions(vlan, "192.0.2.240/28"), l.questions(vlan, "192.0.2.9/32")
	rest := l.questions(vlan, "192.0.2.16/28")
	l.addRange("office", "192.0.2.0/24", vlan)
	change := func(sql ...string) {
		t.Helper()
		l.Tx(t, func(tx pgx.Tx) error {
			for _, s := range sql {
				if _, err := tx.Exec(t.Context(), s); err != nil {
					return err
				}
			}
			_, err := l.Configs.Write(t.Context(), tx, "acme", l.id, 0)
			return err
		})
	}
	change(`UPDATE ranges SET packets_per_second = 20`) // so a sweep takes 13 seconds
	l.start()
	// Everything runs again as soon as it's over, so the host is asked about once a second.
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	nc := l.NATS.Admin(t)
	go func() {
		for ctx.Err() == nil {
			once, cancel := context.WithTimeout(ctx, time.Second)
			_, _ = bus.Send(once, nc, "acme", l.id, &eyev1.Command{Command: &eyev1.Command_CollectNow{CollectNow: &eyev1.CollectNow{}}})
			cancel()
			time.Sleep(200 * time.Millisecond)
		}
	}()
	underway := func() {
		t.Helper()
		asked := host()
		eventually(t, time.Minute, "the host is asked again and again", func() bool { return host() >= asked+3 })
		// And right now, a sweep has just come to the network. It takes seconds for the 128 addresses.
		for deadline, outside := time.Now().Add(time.Minute), false; ; {
			before := network()
			time.Sleep(500 * time.Millisecond)
			n := network() - before
			if outside && n >= 3 {
				return
			}
			outside = outside && n > 0 || n == 0
			if time.Now().After(deadline) {
				t.Fatal("no sweep comes through the network")
			}
		}
	}
	const exclude = `INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x1', '192.0.2.128/25'), ('acme', 'x2', '192.0.2.9/32')`
	const watch = 20 * time.Second // more than a whole sweep
	check := func(what string, do func()) {
		t.Helper()
		others := rest()
		before := network()
		last := lastAfter(do, watch, network, host)
		t.Logf("%s, the last packet to the network went out after %v, and to the host after %v", what, last[0].Round(time.Millisecond), last[1].Round(time.Millisecond))
		if last[0] > soon || last[1] > soon {
			t.Errorf("%s, it took %v and %v, and may take %v", what, last[0], last[1], soon)
		}
		t.Logf("%s, %d more packets went to the network", what, network()-before)
		if n := rest() - others; n < 10 {
			t.Errorf("%s, the others were only asked %d times, so this shows nothing", what, n)
		}
	}

	underway()
	ahead := unreached()
	check("with a connection", func() { change(exclude) })
	if n := unreached() - ahead; n > 0 {
		t.Errorf("the sweep hadn't come to the last addresses by then, and still asked for them %d times", n)
	}

	change(`DELETE FROM exclusions`)
	underway()
	l.NATS.Stop()
	change(exclude)
	asked := network() + host()
	time.Sleep(5 * time.Second)
	if network()+host() == asked {
		t.Error("without a connection, nothing went on, so the rest shows nothing")
	}
	check("after an outage", func() { l.NATS.Restart(t) })
}
