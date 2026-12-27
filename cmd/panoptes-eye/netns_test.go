//go:build integration && netns

package main

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/ingest"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

const (
	collecting      = eyev1.Activity_ACTIVITY_COLLECTING
	waitingForGuard = eyev1.Activity_ACTIVITY_WAITING_FOR_GUARD

	// long is how long to wait for what has to happen.
	long = time.Minute
)

var newEye = server.TokenRequest{SiteID: "hq"}

// startIngest runs the role that makes devices from observations.
func (l *lab) startIngest(t *testing.T) {
	t.Helper()
	i, err := ingest.New(l.DB.App, l.NATS.Service(t, permissions.Ingest), ingest.Config{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	running.Go(func() {
		if err := i.Run(ctx); err != nil {
			t.Errorf("ingest: %v", err)
		}
	})
	t.Cleanup(func() { cancel(); running.Wait() })
	l.ingesting = true
}

// inventory returns who has which address, going by the database.
func (l *lab) inventory(t *testing.T) []string {
	t.Helper()
	rows, err := l.DB.App.Query(t.Context(), `
		SELECT host(ip) || ' ' || mac::text FROM bindings
		WHERE closed_at IS NULL AND mac IS NOT NULL AND device_id IS NOT NULL AND family(ip) = 4 ORDER BY ip`)
	if err != nil {
		t.Fatal(err)
	}
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestNetnsAnEyeFillsTheInventory(t *testing.T) {
	if !enter(t) {
		return
	}
	l := newLab(t, enrolltest.Options{})
	l.startIngest(t)
	vlan := l.addVLAN(30, "192.0.2.2/24")
	l.addHost(30, "00:00:5e:00:53:0a", "192.0.2.10/24")
	l.addHost(30, "00:00:5e:00:53:0b", "192.0.2.11/24")
	in := l.listen()

	// It can be started first. Then it waits for its identity, its config and its guard.
	eye := l.start()
	eventually(t, long, "the healthcheck says that it hasn't enrolled", func() bool {
		code, out := l.say("healthcheck")
		return code == 1 && strings.Contains(out, "hasn't enrolled")
	})
	eventually(t, long, "it can be enrolled while the eye waits", func() bool {
		code, out := l.say("enroll", "--server", l.URL, "--token", l.Token(t, newEye).Text(), "--name", "East")
		if m := enrolledAs.FindStringSubmatch(out); code == 0 && m != nil {
			l.id = m[1]
			return true
		}
		return false // the eye was just looking
	})
	eventually(t, long, "it says that it waits for its guard", in.says(func(h *eyev1.Heartbeat) bool {
		return h.GetActivity() == waitingForGuard && h.GetGuard().GetState() == eyev1.GuardState_GUARD_STATE_MISSING
	}))
	l.setGuard(guards(vlan))
	l.addRange("office", "192.0.2.0/24", vlan)

	want := []string{"192.0.2.10 00:00:5e:00:53:0a", "192.0.2.11 00:00:5e:00:53:0b"}
	eventually(t, long, "both hosts are in the inventory", func() bool { return slices.Equal(l.inventory(t), want) })
	eventually(t, long, "the heartbeat says what it runs", in.says(func(h *eyev1.Heartbeat) bool {
		return h.GetActivity() == collecting && h.GetAppliedConfig().GetVersion() == 2 && h.GetGuard().GetRuleSet() == "abc" &&
			slices.ContainsFunc(h.GetCollectors(), func(c *eyev1.CollectorStatus) bool {
				return c.GetMethod() == envelopev1.Method_METHOD_ARP_SWEEP && c.GetTarget() == "office" &&
					c.GetState() == eyev1.CollectorState_COLLECTOR_STATE_OK
			})
	}))
	if code, out := l.say("healthcheck"); code != 0 || !strings.Contains(out, "collecting") {
		t.Errorf("healthcheck: exit code %d, %s", code, out)
	}
	// The hosts talk by themselves too, and answer to IPv6.
	eventually(t, long, "it hears something", func() bool {
		in.mu.Lock()
		defer in.mu.Unlock()
		return slices.ContainsFunc(in.observations, func(e *envelopev1.Envelope) bool { return e.GetPassive() != nil })
	})
	eventually(t, long, "it finds IPv6 hosts", func() bool {
		return slices.ContainsFunc(in.snapshots(envelopev1.Method_METHOD_IPV6_PROBE), func(s *envelopev1.SnapshotChunk) bool {
			return len(s.GetIpv6Probe().GetRows()) > 0
		})
	})

	// A new host shows up when an admin asks for a sweep. One that's running already may have
	// been past its address when it came.
	l.addHost(30, "00:00:5e:00:53:0c", "192.0.2.12/24")
	eventually(t, long, "it starts a sweep", func() bool {
		reply, err := bus.Send(t.Context(), l.API, "acme", l.id, &eyev1.Command{Command: &eyev1.Command_CollectNow{CollectNow: &eyev1.CollectNow{
			RangeIds: []string{"office"}, Methods: []envelopev1.Method{envelopev1.Method_METHOD_ARP_SWEEP},
		}}})
		if err != nil || reply.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED || reply.GetStarted()+reply.GetAlreadyRunning() != 1 {
			t.Fatalf("the answer is %v, and the error %v", reply, err)
		}
		return reply.GetStarted() == 1
	})
	want = append(want, "192.0.2.12 00:00:5e:00:53:0c")
	eventually(t, long, "the third host is in the inventory", func() bool { return slices.Equal(l.inventory(t), want) })
	reply, err := bus.Send(t.Context(), l.API, "acme", l.id, &eyev1.Command{Command: &eyev1.Command_CollectNow{CollectNow: &eyev1.CollectNow{RangeIds: []string{"other"}}}})
	if err != nil || reply.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_IN_CONFIG {
		t.Errorf("for a range that it doesn't have, the answer is %v, and the error %v", reply, err)
	}
	eye.stop()
	if code, _ := l.say("healthcheck"); code != 0 {
		t.Log("the health file is from a moment ago, so this is fine too") // it only counts for so long
	}
}

func TestNetnsTheGuardDecides(t *testing.T) {
	if !enter(t) {
		return
	}
	l := newLab(t, enrolltest.Options{})
	vlan30, vlan40 := l.addVLAN(30, "192.0.2.2/24"), l.addVLAN(40, "198.51.100.2/24")
	on30, on40 := l.tap(vlan30), l.tap(vlan40)
	l.enroll(newEye)
	l.addRange("office", "192.0.2.0/24", vlan30)
	l.addRange("lab", "198.51.100.0/24", vlan40)
	in := l.listen()
	l.start()

	eventually(t, long, "it has its config, and waits for the guard", in.says(func(h *eyev1.Heartbeat) bool {
		return h.GetActivity() == waitingForGuard && h.GetAppliedConfig().GetVersion() == 3
	}))
	if code, out := l.say("healthcheck"); code != 1 || !strings.Contains(out, "guard") {
		t.Errorf("healthcheck: exit code %d, %s", code, out)
	}
	quiet := func(why string, counts ...func() int) {
		t.Helper()
		var before []int
		for _, count := range counts {
			before = append(before, count())
		}
		time.Sleep(3 * time.Second)
		for i, count := range counts {
			if n := count() - before[i]; n > 0 {
				t.Errorf("%s: it has sent %d ARP requests", why, n)
			}
		}
	}
	quiet("without a guard", on30, on40)

	// The guard only covers one of the two.
	l.setGuard(guards(vlan30))
	eventually(t, long, "it sweeps what's guarded", func() bool { return in.swept("office") > 0 })
	eventually(t, long, "it says what isn't", in.says(func(h *eyev1.Heartbeat) bool {
		return slices.ContainsFunc(h.GetConfigProblems(), func(p *eyev1.ConfigProblem) bool {
			return p.GetRangeId() == "lab" && strings.Contains(p.GetMessage(), "isn't guarded")
		})
	}))
	if n := on40(); n > 0 {
		t.Errorf("it has sent %d ARP requests on %s, which isn't guarded", n, vlan40)
	}
	l.setGuard(guards(vlan30, vlan40))
	eventually(t, long, "it sweeps the other one too", func() bool { return in.swept("lab") > 0 })

	// When the guard fails or stops in the middle of a sweep, that stops too. Once it's back, the
	// eye goes on.
	collectNow := &eyev1.Command{Command: &eyev1.Command_CollectNow{CollectNow: &eyev1.CollectNow{}}}
	for _, c := range []struct {
		name  string
		guard *status.Status
		late  time.Duration
		state eyev1.GuardState
	}{
		{"failed", &status.Status{State: status.Failed, Problem: "someone flushed the rules"}, 0, eyev1.GuardState_GUARD_STATE_FAILED},
		{"stale", guards(vlan30, vlan40), status.MaxAge + time.Second, eyev1.GuardState_GUARD_STATE_STALE},
	} {
		if _, err := bus.Send(t.Context(), l.API, "acme", l.id, collectNow); err != nil {
			t.Fatal(err)
		}
		l.setLateGuard(c.guard, c.late)
		eventually(t, long, c.name+": it says so", in.says(func(h *eyev1.Heartbeat) bool {
			return h.GetActivity() == waitingForGuard && h.GetGuard().GetState() == c.state
		}))
		silent := func() bool {
			before := on30() + on40()
			time.Sleep(3 * time.Second)
			return on30()+on40() == before
		}
		eventually(t, long, c.name+": it stops sending", silent)
		reply, err := bus.Send(t.Context(), l.API, "acme", l.id, collectNow)
		if err != nil || reply.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING {
			t.Errorf("%s: the answer to a command is %v, and the error %v", c.name, reply, err)
		}
		swept := in.swept("office")
		l.setGuard(guards(vlan30, vlan40))
		eventually(t, long, c.name+": it goes on once the guard is back", func() bool { return in.swept("office") > swept })
	}
}

// A sweep that a new config changes nothing for goes on. One that has to leave something out
// from now on starts again.
func TestNetnsANewConfigOnlyRestartsWhatItChanges(t *testing.T) {
	if !enter(t) {
		return
	}
	l := newLab(t, enrolltest.Options{})
	vlan30, vlan40 := l.addVLAN(30, "192.0.2.2/24"), l.addVLAN(40, "198.51.100.2/24")
	l.setGuard(guards(vlan30, vlan40))
	l.enroll(newEye)
	l.addRange("office", "192.0.2.0/24", vlan30)
	change := func(sql string) {
		t.Helper()
		l.Tx(t, func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), sql); err != nil {
				return err
			}
			_, err := l.Configs.Write(t.Context(), tx, "acme", l.id, 0)
			return err
		})
	}
	change(`UPDATE ranges SET packets_per_second = 25`) // so a sweep takes ten seconds
	in, on30 := l.listen(), l.tap(vlan30)
	l.start()
	eventually(t, long, "the slow sweep has started", func() bool { return on30() > 0 })
	l.addRange("lab", "198.51.100.0/24", vlan40)
	eventually(t, long, "the other range is swept", func() bool { return in.swept("lab") > 0 })
	if len(in.snapshots(envelopev1.Method_METHOD_ARP_SWEEP)) != 1 {
		t.Error("the slow sweep was over before the other one, or was cut short")
	}
	eventually(t, long, "the slow sweep is complete", func() bool { return in.swept("office") > 0 })
	of := func(id string) (list []*envelopev1.Envelope) {
		in.mu.Lock()
		defer in.mu.Unlock()
		for _, env := range in.observations {
			if h := env.GetSnapshot().GetHeader(); h.GetMethod() == envelopev1.Method_METHOD_ARP_SWEEP && h.GetTarget().GetRange().GetRangeId() == id {
				list = append(list, env)
			}
		}
		return list
	}
	if first := of("office")[0]; !first.GetSnapshot().GetHeader().GetComplete() || first.GetConfigVersion() != 3 || of("lab")[0].GetConfigVersion() != 4 {
		t.Errorf("the slow sweep is complete: %v, under version %d; the other one is under version %d",
			first.GetSnapshot().GetHeader().GetComplete(), first.GetConfigVersion(), of("lab")[0].GetConfigVersion())
	}

	// The next one is on its way when an exclusion comes.
	eventually(t, long, "it starts another sweep", func() bool {
		reply, err := bus.Send(t.Context(), l.API, "acme", l.id, &eyev1.Command{Command: &eyev1.Command_CollectNow{CollectNow: &eyev1.CollectNow{
			RangeIds: []string{"office"}, Methods: []envelopev1.Method{envelopev1.Method_METHOD_ARP_SWEEP},
		}}})
		return err == nil && reply.GetStarted()+reply.GetAlreadyRunning() == 1
	})
	before := len(of("office"))
	time.Sleep(time.Second)
	change(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '192.0.2.200/32')`)
	eventually(t, long, "that one is cut short, and another is complete", func() bool { return len(of("office")) >= before+2 })
	cut, whole := of("office")[before].GetSnapshot().GetHeader(), of("office")[before+1].GetSnapshot().GetHeader()
	left := func(h *envelopev1.SnapshotHeader) bool {
		return slices.ContainsFunc(h.GetTarget().GetRange().GetSkipped(), func(p *envelopev1.IpPrefix) bool {
			return bytes.Equal(p.GetNetworkIp(), []byte{192, 0, 2, 200})
		})
	}
	if cut.GetComplete() || left(cut) || !whole.GetComplete() || !left(whole) {
		t.Errorf("the first is complete: %v, and leaves the address out: %v; the second: %v, %v", cut.GetComplete(), left(cut), whole.GetComplete(), left(whole))
	}
}

// Whatever is excluded while the eye is off, it knows before it sends anything again, however it was
// stopped.
func TestNetnsWhatWasExcludedMeanwhile(t *testing.T) {
	if !enter(t) {
		return
	}
	l := newLab(t, enrolltest.Options{})
	vlan := l.addVLAN(30, "192.0.2.2/24")
	l.setGuard(guards(vlan))
	l.enroll(newEye)
	l.addRange("office", "192.0.2.0/24", vlan)
	in := l.listen()
	js, err := l.NATS.Admin(t).JetStream()
	if err != nil {
		t.Fatal(err)
	}
	// Each network is what an admin excludes next. A sweep starts with the lowest address.
	exclude := func(network string) {
		t.Helper()
		l.Tx(t, func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), `INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', $1, $2)`, "x"+network, network); err != nil {
				return err
			}
			_, err := l.Configs.Write(t.Context(), tx, "acme", l.id, 0)
			return err
		})
		eventually(t, long, "the new config waits for the eye", func() bool {
			info, err := js.ConsumerInfo(natsauth.EyeConfigStream, natsauth.EyeConfigConsumer("acme", l.id))
			return err == nil && info.NumPending == 1
		})
	}
	eye := l.start()
	eventually(t, long, "it sweeps", func() bool { return in.swept("office") > 0 })
	for _, c := range []struct {
		name, network string
		end           func()
	}{
		{"it was stopped", "192.0.2.0/29", func() { eye.stop() }},
		{"it crashed", "192.0.2.8/29", func() { eye.kill() }},
	} {
		c.end()
		asked := l.questions(vlan, c.network)
		exclude(c.network)
		before := in.swept("office")
		eye = l.start()
		eventually(t, long, c.name+": it sweeps again", func() bool { return in.swept("office") > before })
		if n := asked(); n > 0 {
			t.Errorf("%s, and %s was excluded meanwhile. Then it still asked there %d times", c.name, c.network, n)
		}
	}

	// It can't know what happens while it's cut off. It goes by what it last heard, and only after it
	// has tried. As soon as it's back, it knows.
	eye.stop()
	asked := l.questions(vlan, "192.0.2.16/29")
	exclude("192.0.2.16/29")
	l.NATS.Stop()
	started := time.Now()
	eye = l.start()
	eventually(t, long, "it goes by its old config", func() bool { return asked() > 0 })
	if took := time.Since(started); took < 9*time.Second {
		t.Errorf("without the bus, it collects after %s already", took)
	}
	l.NATS.Restart(t)
	eventually(t, long, "it has the new config", in.says(func(h *eyev1.Heartbeat) bool {
		return h.GetActivity() == collecting && h.GetAppliedConfig().GetVersion() == 5
	}))
	n, swept := asked(), in.swept("office")
	eventually(t, long, "it sweeps with that", func() bool { return in.swept("office") > swept })
	if more := asked() - n; more > 0 {
		t.Errorf("it knows about the exclusion, and has still asked there %d times", more)
	}
	eye.stop()
}

func TestNetnsWhatIsFoundDuringAnOutageArrives(t *testing.T) {
	if !enter(t) {
		return
	}
	l := newLab(t, enrolltest.Options{})
	vlan := l.addVLAN(30, "192.0.2.2/24")
	l.addHost(30, "00:00:5e:00:53:0a", "192.0.2.10/24")
	l.setGuard(guards(vlan))
	l.enroll(newEye)
	l.addRange("office", "192.0.2.0/24", vlan)
	in := l.listen()
	eye := l.start()
	eventually(t, long, "the first sweep arrives", func() bool { return in.swept("office") > 0 })

	// The bus goes away, and the eye with it, without a warning. It starts again from what it
	// has on disk.
	l.NATS.Stop()
	l.SetEndpoint(false)
	eye.kill()
	before := in.swept("office")
	eye = l.start()
	eventually(t, long, "it collects without the central services", func() bool {
		code, out := l.say("healthcheck")
		return code == 0 && strings.Contains(out, "not connected")
	})
	eye.waitForStoredRuns("arp_sweep", 1)
	eye.kill() // once more, now with a sweep in its outbox
	eye = l.start()
	eye.waitForRuns("arp_sweep", 1)
	during := time.Now()

	l.NATS.Restart(t)
	l.SetEndpoint(true)
	eventually(t, long, "both sweeps arrive", func() bool { return in.swept("office") >= before+2 })
	for _, s := range in.snapshots(envelopev1.Method_METHOD_ARP_SWEEP)[before:][:2] {
		if s.GetHeader().GetCompletedAt().AsTime().After(during) {
			t.Error("that sweep was made after the outage")
		}
		if rows := s.GetArpSweep().GetRows(); len(rows) != 1 {
			t.Errorf("the sweep has %d rows", len(rows))
		}
	}
	eventually(t, long, "it's back", in.says(doing(collecting)))
	eye.stop()
}

func TestNetnsARevokedEyeStops(t *testing.T) {
	if !enter(t) {
		return
	}
	l := newLab(t, enrolltest.Options{})
	vlan := l.addVLAN(30, "192.0.2.2/24")
	count := l.tap(vlan)
	l.setGuard(guards(vlan))
	l.enroll(newEye)
	l.addRange("office", "192.0.2.0/24", vlan)
	in := l.listen()
	eye := l.start()
	eventually(t, long, "the first sweep arrives", func() bool { return in.swept("office") > 0 })

	l.Tx(t, func(tx pgx.Tx) error { return server.RevokeEye(t.Context(), tx, "acme", l.id) })
	says := func() bool {
		code, out := l.say("healthcheck")
		return code == 1 && strings.Contains(out, "revoked")
	}
	eventually(t, long, "it says that it has been revoked", says)
	quiet := func(why string) {
		t.Helper()
		before := count()
		time.Sleep(3 * time.Second)
		if n := count() - before; n > 0 {
			t.Errorf("%s: it has sent %d ARP requests", why, n)
		}
	}
	quiet("revoked")
	eye.stop()
	l.SetEndpoint(false) // nobody can tell it any more
	eye = l.start()
	eventually(t, long, "it still knows after a restart", says)
	quiet("after a restart")
	l.SetEndpoint(true)

	// An admin lets it back in. It doesn't have to be stopped for that.
	old := l.id
	eventually(t, long, "it can be enrolled again", func() bool {
		code, out := l.say("enroll", "--replace", "--server", l.URL, "--token", l.Token(t, server.TokenRequest{EyeID: old}).Text())
		if m := enrolledAs.FindStringSubmatch(out); code == 0 && m != nil {
			l.id = m[1]
			return true
		}
		return false
	})
	if l.id != old {
		t.Errorf("it's the eye %s now, and was %s", l.id, old)
	}
	swept := in.swept("office")
	eventually(t, long, "it sweeps again", func() bool { return in.swept("office") > swept })
	eye.stop()
}

func TestNetnsAnExpiredEyeRecovers(t *testing.T) {
	if !enter(t) {
		return
	}
	l := newLab(t, enrolltest.Options{JWTTTL: 6 * time.Second})
	vlan := l.addVLAN(30, "192.0.2.2/24")
	l.setGuard(guards(vlan))
	l.enroll(newEye)
	l.addRange("office", "192.0.2.0/24", vlan)
	in := l.listen()
	eye := l.start()
	eventually(t, long, "the first sweep arrives", func() bool { return in.swept("office") > 0 })

	// It keeps collecting while it can't get a new JWT. Then it's restarted, long after the old
	// one has expired.
	l.SetEndpoint(false)
	eventually(t, long, "the bus has turned it away", func() bool {
		code, out := l.say("healthcheck")
		return code == 0 && strings.Contains(out, "not connected")
	})
	eye.stop()
	swept := in.swept("office")
	l.start()
	time.Sleep(5 * time.Second)
	if in.swept("office") > swept {
		t.Error("it publishes with a JWT that has expired")
	}
	l.SetEndpoint(true)
	eventually(t, long, "what it has found since arrives", func() bool { return in.swept("office") > swept })
}

func TestNetnsRoutedRanges(t *testing.T) {
	if !enter(t) {
		return
	}
	l := newLab(t, enrolltest.Options{})
	// A router on the VLAN, with a network of its own behind it.
	vlan := l.addVLAN(30, "192.0.2.2/24")
	router := l.addHost(30, "00:00:5e:00:53:01", "192.0.2.1/24")
	router.Run(t, "ip", "link", "add", "lan0", "type", "dummy")
	router.Run(t, "ip", "link", "set", "lan0", "up")
	for i := range 3 {
		router.AddAddr(t, "lan0", fmt.Sprintf("10.20.30.%d/28", i+1))
	}
	l.eyeNS.Run(t, "ip", "route", "add", "10.20.30.0/28", "via", "192.0.2.1")
	l.setGuard(guards(vlan))
	l.enroll(newEye)
	l.Tx(t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `
			INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor, tcp_ports)
			VALUES ('acme', 'annex', 'hq', 'home', $1, 'routed', '10.20.30.0/28', '10.20.30.1', '{22}')`, l.id); err != nil {
			return err
		}
		_, err := l.Configs.Write(t.Context(), tx, "acme", l.id, 0)
		return err
	})
	in := l.listen()
	l.start()
	// On a busy machine, an answer can be too late for one sweep. Then there's another.
	asked := time.Time{}
	eventually(t, long, "a complete sweep finds the router's addresses and nothing else", func() bool {
		for _, s := range in.snapshots(envelopev1.Method_METHOD_IP_SWEEP) {
			var found []string
			for _, r := range s.GetIpSweep().GetRows() {
				a, _ := netip.AddrFromSlice(r.GetIp())
				found = append(found, a.String())
			}
			slices.Sort(found)
			if s.GetHeader().GetComplete() && slices.Equal(found, []string{"10.20.30.1", "10.20.30.2", "10.20.30.3"}) {
				return true
			}
		}
		if time.Since(asked) > 5*time.Second {
			_, _ = bus.Send(t.Context(), l.API, "acme", l.id, &eyev1.Command{Command: &eyev1.Command_CollectNow{CollectNow: &eyev1.CollectNow{RangeIds: []string{"annex"}}}})
			asked = time.Now()
		}
		return false
	})
	eventually(t, long, "it says where the range is", in.says(func(h *eyev1.Heartbeat) bool {
		return slices.ContainsFunc(h.GetCollectors(), func(c *eyev1.CollectorStatus) bool {
			return c.GetTarget() == "annex" && c.GetEgressInterface() == vlan
		})
	}))
}

// TestNetnsThePortBelowTheVLANs puts all kinds of untagged frames on the port that carries the
// VLANs. hostguard doesn't list that port, so the eye may take in LLDP and CDP there, and
// nothing else, and mustn't send anything.
func TestNetnsThePortBelowTheVLANs(t *testing.T) {
	if !enter(t) {
		return
	}
	l := newLab(t, enrolltest.Options{})
	// The kernel would talk by itself if the port had an address.
	l.eyeNS.Run(t, "ip", "link", "set", "trunk0", "down")
	l.eyeNS.Run(t, "ip", "link", "set", "trunk0", "addrgenmode", "none")
	l.eyeNS.Run(t, "ip", "link", "set", "trunk0", "up")
	vlan := l.addVLAN(30, "192.0.2.2/24")
	l.setGuard(guards(vlan))
	l.enroll(newEye)
	l.addRange("office", "192.0.2.0/24", vlan)
	in := l.listen()
	send, sent := l.untagged()
	// This cable is a veth pair, which leads to containers for all that the eye knows.
	l.start("PANOPTES_ALLOW_CONTAINER_INTERFACES=1")
	eventually(t, long, "it says that it listens on the port", in.says(func(h *eyev1.Heartbeat) bool {
		listening := 0
		for _, c := range h.GetCollectors() {
			if c.GetTarget() == "trunk0" && c.GetState() == eyev1.CollectorState_COLLECTOR_STATE_OK {
				listening++
			}
		}
		return listening == 2 && len(h.GetConfigProblems()) == 0
	}))

	// The two that count come last, so the others would have been reported before them.
	stranger := net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0x77}
	heard := func() []string {
		in.mu.Lock()
		defer in.mu.Unlock()
		var out []string
		for _, env := range in.observations {
			if e := env.GetPassive(); e.GetInterface().GetName() == "trunk0" || bytes.Equal(e.GetSource().GetMac(), stranger) {
				out = append(out, fmt.Sprintf("%v on %s in %q", e.GetProtocol(), e.GetInterface().GetName(), e.GetInterface().GetAddressSpaceId()))
			}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	eventually(t, long, "it hears both", func() bool {
		for _, frame := range untaggedFrames(stranger) {
			send(frame)
		}
		time.Sleep(200 * time.Millisecond)
		return len(heard()) >= 2
	})
	// The light queries come after five seconds.
	eventually(t, long, "it has swept the VLAN, and sent its light queries", func() bool {
		in.mu.Lock()
		began := in.first
		in.mu.Unlock()
		return in.swept("office") > 0 && time.Since(began) > 8*time.Second
	})
	if got, want := heard(), []string{`PASSIVE_PROTOCOL_CDP on trunk0 in ""`, `PASSIVE_PROTOCOL_LLDP on trunk0 in ""`}; !slices.Equal(got, want) {
		t.Errorf("it has heard %q, want %q", got, want)
	}
	if frames := sent(); len(frames) > 0 {
		t.Errorf("it has sent %d frames without a tag, the first of them %x", len(frames), frames[0])
	}
}
