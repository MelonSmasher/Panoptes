package eye

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/vishvananda/netlink"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

// fakeIdentity is an eye on a real bus, whose configs come from the test.
type fakeIdentity struct {
	nc      *nats.Conn
	revoked chan struct{}
	asked   chan struct{} // nil: it knows from the start that there's no newer config

	mu     sync.Mutex
	urls   []string
	config *enrollv1.EyeConfig
	apply  func(*enrollv1.EyeConfig)
}

func (f *fakeIdentity) Identity() client.Identity {
	f.mu.Lock()
	defer f.mu.Unlock()
	return client.Identity{OrgID: "acme", SiteID: "hq", EyeID: "east", NATSURLs: f.urls, Server: "https://192.0.2.5:8443"}
}

func (f *fakeIdentity) Run(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return nil
	case <-f.revoked:
		return client.ErrRevoked
	}
}

func (f *fakeIdentity) Connect(...nats.Option) (*nats.Conn, error) { return f.nc, nil }

func (f *fakeIdentity) WatchConfigs(ctx context.Context, _ *nats.Conn, apply func(*enrollv1.EyeConfig)) error {
	f.mu.Lock()
	f.apply = apply
	f.mu.Unlock()
	<-ctx.Done()
	return nil
}

func (f *fakeIdentity) Asked() <-chan struct{} {
	if f.asked != nil {
		return f.asked
	}
	known := make(chan struct{})
	close(known)
	return known
}

func (f *fakeIdentity) Config() *enrollv1.EyeConfig {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.config
}

func (f *fakeIdentity) Applied() *enrollv1.AppliedEyeConfig {
	if c := f.Config(); c != nil {
		return &enrollv1.AppliedEyeConfig{Version: c.GetVersion(), Sha256: []byte("hash")}
	}
	return nil
}

func (f *fakeIdentity) set(c *enrollv1.EyeConfig) {
	f.mu.Lock()
	f.config = c
	apply := f.apply
	f.mu.Unlock()
	if apply != nil {
		apply(c)
	}
}

// keepGuard writes a guard's status until the test ends, as hostguard does. One that's written
// once would get too old if the test took long.
func keepGuard(t *testing.T, dir string, s status.Status) {
	t.Helper()
	write := func() error {
		now, err := status.Now()
		if err != nil {
			return err
		}
		s.Checked = now
		return status.Write(dir, s)
	}
	if err := write(); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var writing sync.WaitGroup
	writing.Go(func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Second):
			}
			if err := write(); err != nil {
				t.Error(err)
				return
			}
		}
	})
	t.Cleanup(func() { close(stop); writing.Wait() })
}

// The test context is cancelled before cleanup. Wait for the eye to finish
// writing its state before TempDir removes it and the test bus shuts down.
func runUntilCleanup(t *testing.T, s *service) {
	t.Helper()
	ctx := t.Context()
	ended := make(chan error, 1)
	go func() { ended <- s.run(ctx) }()
	t.Cleanup(func() {
		if err := <-ended; err != nil {
			t.Errorf("the eye ended with %v", err)
		}
	})
}

func TestAnEyeAtWork(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	api := srv.Service(t, permissions.API)
	id := &fakeIdentity{nc: srv.Eye(t, "acme", "hq", "east"), revoked: make(chan struct{}), urls: []string{srv.URL()}}
	engine := &fakeEngine{start: time.Now(), takes: 10 * time.Millisecond}
	o := Options{StateDir: t.TempDir(), GuardDir: t.TempDir(), Version: "1.2.3", Log: slog.New(slog.DiscardHandler)}
	s := newService(o, id)
	s.engine = engine
	s.exits = func() ([]*eyev1.DefaultGateway, error) {
		return []*eyev1.DefaultGateway{{Interface: "eth0", Ip: []byte{192, 0, 2, 1}, Mac: []byte{0, 0, 0x5e, 0, 0x53, 1}}}, nil
	}
	s.cards = func() ([][]byte, error) {
		return [][]byte{{0, 0, 0x5e, 0, 0x53, 0x10}, {0, 0, 0x5e, 0, 0x53, 0x11}}, nil
	}

	s.addresses = func() ([]*eyev1.HostAddress, error) {
		return []*eyev1.HostAddress{{Interface: "eth0", Ip: []byte{192, 0, 2, 5}, PrefixLength: 24, Up: true}}, nil
	}
	s.host.WayTo = func(ip netip.Addr) (collect.Way, error) {
		if !ip.IsLoopback() { // where this server is
			return collect.Way{}, fmt.Errorf("it asks for the way to %v", ip)
		}
		return collect.Way{Interface: "wg0"}, nil
	}

	var mu sync.Mutex
	var latest *eyev1.Heartbeat
	if _, err := srv.Admin(t).Subscribe(bus.Heartbeats, func(m *nats.Msg) {
		h, err := bus.OpenHeartbeat(m.Subject, m.Data)
		if err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		latest = h.Heartbeat
	}); err != nil {
		t.Fatal(err)
	}
	if err := api.Flush(); err != nil {
		t.Fatal(err)
	}
	says := func(what string, match func(*eyev1.Heartbeat) bool) {
		t.Helper()
		waitFor(t, "it says "+what, func() bool {
			mu.Lock()
			defer mu.Unlock()
			return latest != nil && match(latest)
		})
	}
	send := func(c *eyev1.Command) *eyev1.CommandReply {
		t.Helper()
		reply, err := bus.Send(t.Context(), api, "acme", "east", c)
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	collectNow := &eyev1.Command{Command: &eyev1.Command_CollectNow{CollectNow: &eyev1.CollectNow{}}}

	ended := make(chan error, 1)
	go func() { ended <- s.run(t.Context()) }()

	says("what its default gateway is, even before it has a config", func(h *eyev1.Heartbeat) bool {
		g := h.GetDefaultGateways()
		return len(g) == 1 && g[0].GetInterface() == "eth0" && len(g[0].GetMac()) == 6
	})
	says("which MAC addresses its machine has", func(h *eyev1.Heartbeat) bool {
		m := h.GetOwnMacs()
		return len(m) == 2 && m[1][5] == 0x11
	})
	says("which addresses its machine has", func(h *eyev1.Heartbeat) bool {
		a := h.GetHostAddresses()
		return len(a) == 1 && a[0].GetInterface() == "eth0" && a[0].GetIp()[3] == 5 && a[0].GetPrefixLength() == 24 && a[0].GetUp()
	})
	says("through which interface it reaches the server", func(h *eyev1.Heartbeat) bool { return h.GetServerInterface() == "wg0" })
	says("that it has no config", func(h *eyev1.Heartbeat) bool {
		return h.GetActivity() == eyev1.Activity_ACTIVITY_WAITING_FOR_CONFIG && h.GetVersion() == "1.2.3" && h.GetAppliedConfig() == nil
	})
	if r := send(collectNow); r.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING || !strings.Contains(r.GetMessage(), "config") {
		t.Errorf("without a config, it answers %v", r)
	}
	id.set(&enrollv1.EyeConfig{Version: 1, Ranges: []*enrollv1.Range{attached("office", "home", "192.0.2.0/24", "eno1")}})
	says("that it has no guard", func(h *eyev1.Heartbeat) bool {
		return h.GetActivity() == eyev1.Activity_ACTIVITY_WAITING_FOR_GUARD && h.GetAppliedConfig().GetVersion() == 1
	})
	if started := engine.take(); len(started) > 0 {
		t.Errorf("without a guard, it runs %q", started)
	}

	// hostguard says which the management interface is.
	keepGuard(t, o.GuardDir, status.Status{State: status.OK, Management: []string{"eno1"}, Allows: true, Unused: "it hasn't been checked"})
	says("what its guard can do, and doesn't use", func(h *eyev1.Heartbeat) bool {
		return h.GetGuard().GetCanAllow() && h.GetGuard().GetUnused() == "it hasn't been checked"
	})
	says("that it collects", func(h *eyev1.Heartbeat) bool {
		return h.GetActivity() == eyev1.Activity_ACTIVITY_COLLECTING && len(h.GetGuard().GetManagementInterfaces()) == 1 && len(h.GetConfigProblems()) == 0
	})
	waitFor(t, "it sweeps", func() bool { return strings.Contains(strings.Join(engine.take(), " "), "arp_sweep office") })
	if r := send(collectNow); r.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED || r.GetStarted()+r.GetAlreadyRunning() != 4 {
		t.Errorf("it answers %v", r)
	}
	if r := send(&eyev1.Command{}); r.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_UNKNOWN_COMMAND {
		t.Errorf("to a command from the future, it answers %v", r)
	}

	// With an exclusion that it can't read, it must not go on with the old config either.
	id.set(&enrollv1.EyeConfig{Version: 2, Ranges: []*enrollv1.Range{attached("office", "home", "192.0.2.0/24", "eno1")}, Exclusions: []*enrollv1.Exclusion{{}}})
	says("that it can't use the config", func(h *eyev1.Heartbeat) bool {
		return h.GetActivity() == eyev1.Activity_ACTIVITY_CONFIG_REFUSED && len(h.GetConfigProblems()) == 1 && len(h.GetCollectors()) == 2
	})
	engine.take()
	if r := send(collectNow); r.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING {
		t.Errorf("then it answers %v", r)
	}
	id.set(&enrollv1.EyeConfig{Version: 3, Ranges: []*enrollv1.Range{attached("office", "home", "192.0.2.0/24", "eno1")}})
	says("that it collects again", func(h *eyev1.Heartbeat) bool {
		return h.GetActivity() == eyev1.Activity_ACTIVITY_COLLECTING && h.GetAppliedConfig().GetVersion() == 3
	})

	// Reloading applies the same config again.
	applied := func() int {
		engine.mu.Lock()
		defer engine.mu.Unlock()
		return engine.applied
	}
	before := applied()
	if r := send(&eyev1.Command{Command: &eyev1.Command_Reload{Reload: &eyev1.Reload{}}}); r.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED {
		t.Errorf("to a reload, it answers %v", r)
	}
	waitFor(t, "it reloads", func() bool { return applied() == before+1 })

	close(id.revoked)
	select {
	case err := <-ended:
		if !errors.Is(err, client.ErrRevoked) {
			t.Errorf("a revoked eye returns %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("a revoked eye goes on")
	}
	engine.take()
	time.Sleep(1500 * time.Millisecond)
	if started := engine.take(); len(started) > 0 {
		t.Errorf("a revoked eye runs %q", started)
	}
}

// An eye that starts with a stored config doesn't use it before it knows that there's no newer one.
func TestAStoredConfigHasToWait(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	api := srv.Service(t, permissions.API)
	config := func(version uint64) *enrollv1.EyeConfig {
		return &enrollv1.EyeConfig{Version: version, Ranges: []*enrollv1.Range{attached("office", "home", "192.0.2.0/24", "eno1")}}
	}
	id := &fakeIdentity{
		nc: srv.Eye(t, "acme", "hq", "east"), revoked: make(chan struct{}), urls: []string{srv.URL()},
		asked: make(chan struct{}), config: config(1),
	}
	o := Options{StateDir: t.TempDir(), GuardDir: t.TempDir(), Log: slog.New(slog.DiscardHandler)}
	keepGuard(t, o.GuardDir, status.Status{State: status.OK, Management: []string{"eno1"}})
	s := newService(o, id)
	engine := &fakeEngine{start: time.Now()}
	s.engine = engine
	runUntilCleanup(t, s)

	collectNow := &eyev1.Command{Command: &eyev1.Command_CollectNow{CollectNow: &eyev1.CollectNow{}}}
	waitFor(t, "it says what it waits for", func() bool {
		r, err := bus.Send(t.Context(), api, "acme", "east", collectNow)
		h, hErr := ReadHealth(o.StateDir)
		return err == nil && r.GetOutcome() == eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING && strings.Contains(r.GetMessage(), "newest") &&
			hErr == nil && h.OK && strings.Contains(h.Message, "newest")
	})
	engine.mu.Lock()
	applied := engine.applied
	engine.mu.Unlock()
	if started := engine.take(); len(started) > 0 || applied > 0 {
		t.Errorf("it doesn't know yet whether its config is the newest, and runs %q", started)
	}
	id.set(config(2))
	close(id.asked)
	waitFor(t, "it collects", func() bool { return len(engine.take()) > 0 })
	if v := s.situation().version; v != 2 {
		t.Errorf("it collects under version %d, want 2", v)
	}
}

// Some commands come without anyone waiting for the answer. That's nothing to complain about.
func TestACommandThatNobodyWaitsFor(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	id := &fakeIdentity{nc: srv.Eye(t, "acme", "hq", "east"), revoked: make(chan struct{}), urls: []string{srv.URL()}}
	log := &lines{}
	s := newService(Options{StateDir: t.TempDir(), GuardDir: t.TempDir(), Log: slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))}, id)
	s.engine = &fakeEngine{start: time.Now()}
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- s.run(ctx) }()
	ingest := srv.Service(t, permissions.Ingest)
	waitFor(t, "it gets the command", func() bool {
		if err := bus.Tell(ingest, "acme", "east", &eyev1.Command{Command: &eyev1.Command_AfterSweep{AfterSweep: &eyev1.AfterSweep{}}}); err != nil {
			t.Fatal(err)
		}
		return strings.Contains(log.String(), "got a command")
	})
	cancel()
	if err := <-ended; err != nil {
		t.Errorf("it ended with %v", err)
	}
	if text := log.String(); strings.Contains(text, "couldn't answer") {
		t.Errorf("it complains:\n%s", text)
	}
}

func TestAnEyeFollowsTheBus(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	id := &fakeIdentity{nc: srv.Eye(t, "acme", "hq", "east"), revoked: make(chan struct{}), urls: []string{srv.URL()}}
	s := newService(Options{StateDir: t.TempDir(), GuardDir: t.TempDir(), Log: slog.New(slog.DiscardHandler)}, id)
	s.engine = &fakeEngine{start: time.Now()}
	ended := make(chan error, 1)
	go func() { ended <- s.run(t.Context()) }()
	time.Sleep(100 * time.Millisecond)
	id.mu.Lock()
	id.urls = []string{"nats://192.0.2.77:4222"}
	id.mu.Unlock()
	select {
	case err := <-ended:
		if !errors.Is(err, errMoved) {
			t.Errorf("it returns %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("it stays where it was")
	}
}

// While the eye can't look at the host's network, it goes by what it last saw there. But whoever excludes a
// device mustn't have to wait for that.
func TestAnExclusionCountsWhileTheHostCannotBeRead(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	config := func(version uint64, excluded ...*enrollv1.Exclusion) *enrollv1.EyeConfig {
		return &enrollv1.EyeConfig{Version: version, Ranges: []*enrollv1.Range{attached("office", "home", "192.0.2.0/24", "eno1")}, Exclusions: excluded}
	}
	id := &fakeIdentity{nc: srv.Eye(t, "acme", "hq", "east"), revoked: make(chan struct{}), urls: []string{srv.URL()}, config: config(1)}
	log := &lines{}
	o := Options{StateDir: t.TempDir(), GuardDir: t.TempDir(), Log: slog.New(slog.NewTextHandler(log, nil))}
	keepGuard(t, o.GuardDir, status.Status{State: status.OK, Management: []string{"eno1"}})
	s := newService(o, id)
	s.engine = &fakeEngine{start: time.Now()}
	var broken atomic.Bool
	var looks atomic.Int64
	broken.Store(true)
	s.around = func(management []string, _ []netip.Addr) (surroundings, error) {
		looks.Add(1)
		if broken.Load() {
			return surroundings{}, netlink.ErrDumpInterrupted
		}
		return surroundings{Management: management}, nil
	}
	runUntilCleanup(t, s)
	looksAgain := func() {
		t.Helper()
		seen := looks.Load()
		waitFor(t, "it looks a few times", func() bool { return looks.Load() >= seen+3 })
	}
	looksAgain()
	if v := s.situation().version; v != 0 {
		t.Errorf("it has never seen the host, and collects under version %d", v)
	}
	broken.Store(false)
	waitFor(t, "it collects", func() bool { return s.situation().version == 1 })

	broken.Store(true)
	looksAgain()
	id.set(config(2, &enrollv1.Exclusion{Prefix: ipPrefix("192.0.2.77/32")}))
	waitFor(t, "it knows about the exclusion", func() bool {
		now := s.situation()
		return now.version == 2 && now.activity == eyev1.Activity_ACTIVITY_COLLECTING && len(now.plan.collect.Exclude) == 1
	})
	looksAgain()
	broken.Store(false)
	looksAgain()
	for text, want := range map[string]int{"couldn't look at the host's network": 2, "can look at the host's network again": 2} {
		if got := strings.Count(log.String(), text); got != want {
			t.Errorf("%q is in the log %d times, want %d:\n%s", text, got, want, log)
		}
	}
}

// Somebody excludes an address while the guard is away. When it's back, nothing is sent before that counts, although the
// guard alone would let the old plan go on.
func TestAnExclusionCountsBeforeTheGuardLetsAnythingOut(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	config := func(version uint64, excluded ...*enrollv1.Exclusion) *enrollv1.EyeConfig {
		return &enrollv1.EyeConfig{Version: version, Ranges: []*enrollv1.Range{attached("office", "home", "192.0.2.0/24", "vlan30")}, Exclusions: excluded}
	}
	id := &fakeIdentity{nc: srv.Eye(t, "acme", "hq", "east"), revoked: make(chan struct{}), urls: []string{srv.URL()}, config: config(1)}
	o := Options{StateDir: t.TempDir(), GuardDir: t.TempDir(), Log: slog.New(slog.DiscardHandler)}
	writeGuard(t, o.GuardDir, status.OK, 0, "vlan30")
	s := newService(o, id)
	s.engine = &fakeEngine{start: time.Now()}
	var early, earlyAllows atomic.Value // what the sentry says while the eye is still looking, before the new plan is in force
	s.around = func([]string, []netip.Addr) (surroundings, error) {
		if id.Config().GetVersion() == 2 {
			early.CompareAndSwap(nil, fmt.Sprint(s.sentry.check()))
			earlyAllows.CompareAndSwap(nil, fmt.Sprint(s.sentry.allows("vlan30")))
		}
		return surroundings{Management: []string{"eno1"}}, nil
	}
	runUntilCleanup(t, s)
	waitFor(t, "it collects", func() bool { return s.situation().version == 1 })

	writeGuard(t, o.GuardDir, status.Failed, 0, "vlan30")
	waitFor(t, "it waits for the guard", func() bool { return s.situation().activity == eyev1.Activity_ACTIVITY_WAITING_FOR_GUARD })
	id.set(config(2, &enrollv1.Exclusion{Prefix: ipPrefix("192.0.2.77/32")}))
	writeGuard(t, o.GuardDir, status.OK, 0, "vlan30")
	waitFor(t, "it goes on with the exclusion", func() bool {
		now := s.situation()
		return now.version == 2 && now.activity == eyev1.Activity_ACTIVITY_COLLECTING && len(now.plan.collect.Exclude) == 1
	})
	if got := early.Load(); got != errHeld.Error() {
		t.Errorf("before that, the sentry says %v, want %v", got, errHeld)
	}
	if got := earlyAllows.Load(); got != errHeld.Error() {
		t.Errorf("before that, sentry.allows says %v, want %v", got, errHeld)
	}
	if err := s.sentry.check(); err != nil {
		t.Errorf("afterwards, it still says %v", err)
	}
	if err := s.sentry.allows("vlan30"); err != nil {
		t.Errorf("afterwards, sentry.allows still says %v", err)
	}
}
