package eye

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/eye/home"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/snmp"
)

const (
	// lookEvery is how often the eye looks at the guard, the host and its config.
	lookEvery = time.Second
	// newsGap is how soon after a heartbeat the next one can go out because something changed.
	newsGap = 2 * time.Second
	// cutOffAfter is how long the eye has to be without a connection before it collects under the
	// config that it has stored, without having asked for a newer one.
	cutOffAfter = 10 * time.Second
	// gatewaysEvery is how often to look up the host's default gateways. It's less than the time between two
	// heartbeats, so that each has fresh ones.
	gatewaysEvery = bus.HeartbeatInterval / 2
	// directoryEvery is how often to look up the central services again.
	directoryEvery = 5 * time.Minute
	// flushWait is how long the eye tries to deliver what it still has when it stops. The rest
	// stays in the outbox.
	flushWait = 3 * time.Second
)

// errMoved means that the message bus is somewhere else now, so the eye has to connect again.
var errMoved = errors.New("the message bus has moved")

// identity is an eye that has enrolled. It's a client.Eye, but for tests.
type identity interface {
	Identity() client.Identity
	Run(context.Context) error
	Connect(...nats.Option) (*nats.Conn, error)
	WatchConfigs(context.Context, *nats.Conn, func(*enrollv1.EyeConfig)) error
	Config() *enrollv1.EyeConfig
	Asked() <-chan struct{}
	Applied() *enrollv1.AppliedEyeConfig
}

// service is an eye at work.
type service struct {
	o       Options
	eye     identity
	log     *slog.Logger
	started time.Time
	sentry  *sentry
	central directory

	box     *outbox.Outbox
	records *recorder
	engine  engine
	runner  *runner
	// switches reads infrastructure devices, singles reads explicitly approved single devices, and
	// tests has a token for each test in progress.
	switches    switches
	singles     singles
	singleLocks *snmp.SingleLocks
	// home knows whether the eye is in its own networks. nil: nobody looks, which is for tests.
	home  *home.Keeper
	asker *asker
	tests chan struct{}
	// singleTest runs a one-shot single-device test (replaced in unit tests).
	singleTest func(context.Context, snmp.SingleTestOptions) (snmp.SingleTestReport, error)
	courier    *courier
	nc         *nats.Conn

	// news wakes the loop up before its next turn: there's a new config, or a command.
	news chan struct{}

	mu     sync.Mutex
	reload bool
	now    situation

	// Only the loop uses the rest.
	reports     reporter
	planned     inputs // what the plan in force was made from
	lastTargets []netip.Addr
	around      func(management []string, targets []netip.Addr) (surroundings, error)
	exits       func() ([]*eyev1.DefaultGateway, error)
	cards       func() ([][]byte, error)
	addresses   func() ([]*eyev1.HostAddress, error)
	host        home.Host
	blind       bool      // around has failed the last time
	asked       bool      // the eye goes by its config, and doesn't wait for a newer one any more
	linked      time.Time // when there was last a connection, or when the eye started
	said        string    // the gist of the last heartbeat
	saidAt      time.Time
	gateways    []*eyev1.DefaultGateway
	macs        [][]byte
	own         []*eyev1.HostAddress
	toServer    string    // the interface that the connection goes through
	gatewaysAt  time.Time // when all three were read
	wroteAt     time.Time
	healthy     bool
	problems    string
}

// situation is what the eye is doing.
type situation struct {
	activity eyev1.Activity
	// asking is whether there's a config, but not yet the answer to whether it's the newest.
	asking bool
	// version is the version of the config that the plan was made from.
	version uint64
	plan    plan
	// refused is why nothing may be collected under the config.
	refused error
	guard   status.Status
	guardAt time.Time
	// unguarded is why the guard isn't good.
	unguarded  error
	management []string
}

// idle says why nothing is collected. It's empty if something is.
func (n situation) idle() string {
	switch {
	case n.asking:
		return "it's asking whether its config is still the newest"
	case n.activity == eyev1.Activity_ACTIVITY_WAITING_FOR_CONFIG:
		return "it has no config yet"
	case n.unguarded != nil:
		return n.unguarded.Error()
	case n.refused != nil:
		return n.refused.Error()
	}
	return ""
}

// inputs are what a plan depends on.
type inputs struct {
	config *enrollv1.EyeConfig
	around surroundings
}

func newService(o Options, eye identity) *service {
	return &service{
		o: o, eye: eye, log: o.Log, started: time.Now(), sentry: &sentry{dir: o.GuardDir, chosen: len(o.Management) > 0},
		singleLocks: snmp.NewSingleLocks(),
		news:        make(chan struct{}, 1), tests: make(chan struct{}, maxTests), linked: time.Now(),
		around: newHostLooker().look, exits: defaultGateways, cards: hostMACs, addresses: hostAddresses, host: home.RealHost(),
	}
}

// who is who the eye is. The api can move it to another site.
func (s *service) who() bus.Eye {
	id := s.eye.Identity()
	return bus.Eye{OrgID: id.OrgID, SiteID: id.SiteID, EyeID: id.EyeID}
}

// run works until ctx ends, and then returns nil. If the eye is revoked, it stops and returns
// ErrRevoked.
func (s *service) run(ctx context.Context) (err error) {
	id := s.eye.Identity()
	s.box, err = outbox.Open(filepath.Join(s.o.StateDir, outboxFile), outbox.Options{
		Owner: id.OrgID + "/" + id.EyeID, MaxBytes: s.o.OutboxBytes, MaxAge: s.o.OutboxAge,
		ConfigVersion: func() uint64 { return s.eye.Config().GetVersion() }, Log: s.log,
	})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.box.Close()) }()
	s.records = newRecorder(s.box, s.log)
	if s.engine == nil {
		s.engine, err = collect.New(collect.Options{
			Guard: s.sentry.check, Events: s.records.event, AllowContainerInterfaces: s.o.AllowContainerInterfaces,
		})
		if err != nil {
			return err
		}
	}
	s.runner = newRunner(s.engine, s.sentry.check, s.collected, s.log)
	host := s.host
	if host.Allows == nil {
		host.Allows = s.sentry.allows
	}
	if host.Ask == nil {
		host.Ask = func(ctx context.Context, name string, about []collect.Neighbor, done func([]collect.Neighbor) bool) ([]collect.Neighbor, error) {
			if err := s.sentry.allows(name); err != nil {
				return nil, err
			}
			return s.engine.AskNeighbors(ctx, name, about, done)
		}
	}
	s.home = home.New(home.Options{
		Host: host, File: filepath.Join(s.o.StateDir, homesFile), Owner: id.OrgID + "/" + id.EyeID, Sweep: s.sweepOn, Back: func() { s.switches.Back() }, Log: s.log,
	})
	if s.switches == nil {
		s.switches, err = snmp.NewPoller(s.reading())
		if err != nil {
			return err
		}
	}
	if s.singles == nil {
		s.singles, err = snmp.NewSinglePoller(snmp.SingleOptions{
			Guard: s.sentry.check, Report: s.polledSingle, Log: s.log, Locks: s.singleLocks, StateFile: filepath.Join(s.o.StateDir, singleFile), WhoHas: collect.WhoHas,
			Way: func(to netip.Addr, w snmp.Ways) (int, error) {
				way, err := wayOut(s.sentry, collect.WayTo, to, w)
				return way.Index, err
			},
			May: s.home.May,
		})
		if err != nil {
			return err
		}
	}
	s.asker = &asker{
		ask: snmp.AskNetwork, guard: s.sentry.check, keep: s.records.stored,
		way:  askThrough(s.sentry, collect.WayTo, s.o.AllowContainerInterfaces),
		past: openAskLog(filepath.Join(s.o.StateDir, askedFile)), lately: openLately(filepath.Join(s.o.StateDir, latelyFile), time.Now()), log: s.log,
	}
	if s.nc, err = s.eye.Connect(); err != nil {
		return err
	}
	defer s.nc.Close()
	if s.courier, err = newCourier(s.box, s.nc, s.who, s.log); err != nil {
		return err
	}
	work, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	if err := s.listenForCommands(work, id); err != nil {
		return err
	}

	s.log.InfoContext(ctx, "the eye is running", "version", s.o.Version, "org", id.OrgID, "site", id.SiteID, "eye", id.EyeID)
	var working, recording sync.WaitGroup
	record, stopRecording := context.WithCancel(context.Background())
	defer stopRecording()
	recording.Go(func() { s.records.run(record) })
	working.Go(func() {
		if err := s.eye.Run(work); err != nil {
			stop(err)
		}
	})
	working.Go(func() {
		if err := s.eye.WatchConfigs(work, s.nc, func(*enrollv1.EyeConfig) { s.wake() }); err != nil {
			stop(err)
		}
	})
	working.Go(func() { s.courier.run(work) })
	working.Go(func() { s.watchDirectory(work) })
	working.Go(func() { s.home.Watch(work) })
	if err := s.loop(work, id.NATSURLs); err != nil {
		stop(err)
	}

	// Collecting stops first, then what it has found goes into the outbox, and then as much of
	// that as possible to the bus.
	s.runner.stop()
	s.switches.Stop()
	s.singles.Stop()
	s.asker.stop()
	stop(nil)
	working.Wait()
	stopRecording()
	recording.Wait()
	if err := s.box.Finish(); err != nil {
		s.log.WarnContext(ctx, "couldn't write down that this is all; the next start will say that something may be missing", "error", err)
	}
	if cause := context.Cause(work); ctx.Err() == nil {
		return cause
	}
	flush, cancel := context.WithTimeout(context.Background(), flushWait)
	defer cancel()
	s.courier.flush(flush)
	s.log.InfoContext(ctx, "the eye has stopped", "undelivered", s.box.Health().Messages)
	return nil
}

// whoHasAll is collect.WhoHasAll, with the error that the poller goes by if nobody can see who has the address.
func whoHasAll(ctx context.Context, ip netip.Addr) ([]net.HardwareAddr, error) {
	all, err := collect.WhoHasAll(ctx, ip)
	if errors.Is(err, collect.ErrNotAttached) {
		return nil, snmp.ErrNotAttached
	}
	return all, err //nolint:wrapcheck // it's what the poller asks for
}

// reading is how the eye reads infrastructure devices.
func (s *service) reading() snmp.Options {
	o := snmp.Options{
		Guard: s.sentry.check, Report: s.polled, StateFile: filepath.Join(s.o.StateDir, switchesFile), LoginsFile: filepath.Join(s.o.StateDir, loginsFile), WhoHas: collect.WhoHas, WhoHasAll: whoHasAll,
		Way: func(to netip.Addr, w snmp.Ways) (int, error) {
			way, err := wayOut(s.sentry, collect.WayTo, to, w)
			return way.Index, err
		},
		Parallel: s.o.SwitchesAtOnce, MaxRepetitions: s.o.SwitchRows, Timeout: s.o.SwitchTimeout,
	}
	if s.home != nil {
		o.May = s.home.May
	}
	return o
}

func (s *service) wake() {
	select {
	case s.news <- struct{}{}:
	default:
	}
}

// watchDirectory keeps the addresses of the central services up to date.
func (s *service) watchDirectory(ctx context.Context) {
	for ctx.Err() == nil {
		s.lookUpCentral(ctx)
		select {
		case <-ctx.Done():
		case <-time.After(directoryEvery):
		}
	}
}

func (s *service) lookUpCentral(ctx context.Context) {
	id := s.eye.Identity()
	s.central.update(ctx, append(slices.Clone(id.NATSURLs), id.Server))
}

// loop keeps the plan in line with the config and the host, and reports, until ctx ends. It
// also ends when the bus isn't at these URLs any more.
func (s *service) loop(ctx context.Context, urls []string) error {
	s.lookUpCentral(ctx) // so that not even the first sweep asks for them
	// The answer to whether there's a newer config takes a few milliseconds, so there's no need to
	// tell everybody that the eye is waiting for it.
	select {
	case <-ctx.Done():
	case <-s.eye.Asked():
	case <-time.After(lookEvery):
	}
	tick := time.NewTicker(lookEvery)
	defer tick.Stop()
	for ctx.Err() == nil {
		if !slices.Equal(s.eye.Identity().NATSURLs, urls) {
			return errMoved
		}
		s.look(ctx)
		s.report(ctx)
		select {
		case <-ctx.Done():
		case <-tick.C:
		case <-s.news:
		}
	}
	return nil
}

// current reports whether the eye may go by its config. A stored one is from before it was stopped,
// and somebody may have excluded a device since. So it first asks whether there's a newer one, and
// waits for as long as that takes. Only an eye that's cut off goes by what it last heard.
func (s *service) current(ctx context.Context) bool {
	if s.asked {
		return true
	}
	select {
	case <-s.eye.Asked():
		s.asked = true
		return true
	default:
	}
	if s.nc.IsConnected() {
		s.linked = time.Now()
	}
	if s.asked = time.Since(s.linked) >= cutOffAfter; s.asked {
		s.log.WarnContext(ctx, "the message bus can't be reached, so the eye goes by its last config; it doesn't know about anything that has been excluded since",
			"version", s.eye.Config().GetVersion())
	}
	return s.asked
}

// look checks the guard, the host and the config, and makes a new plan if one of them needs
// it.
func (s *service) look(ctx context.Context) {
	s.mu.Lock()
	now, again := s.now, s.reload
	s.reload = false
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.now = now
	}()

	guard, err := status.Read(s.o.GuardDir)
	if (err == nil) != (now.unguarded == nil) || now.guardAt.IsZero() && now.unguarded == nil {
		if err != nil {
			s.log.ErrorContext(ctx, "nothing is collected until the host's guard is in place", "error", err)
		} else {
			s.log.InfoContext(ctx, "the host's guard is in place", "vlans", guard.VLANs)
		}
	}
	now.guard, now.guardAt, now.unguarded = guard, guard.Checked.Time, err
	config := s.eye.Config()
	now.asking = config != nil && !s.current(ctx)
	switch {
	case config == nil, now.asking:
		now.activity = eyev1.Activity_ACTIVITY_WAITING_FOR_CONFIG
		return
	case err != nil:
		// The engine has stopped by itself. Once the guard is back, it starts again under the newest config: that can have
		// an exclusion which nobody has looked at meanwhile.
		s.sentry.hold(true)
		now.activity = eyev1.Activity_ACTIVITY_WAITING_FOR_GUARD
		return
	}

	management := s.o.Management
	if len(management) == 0 {
		management = guard.Management
	}
	sameConfig := config == s.planned.config
	tgts := s.lastTargets
	if !sameConfig {
		tgts = targets(config)
	}
	around, err := s.around(management, tgts)
	if err != nil {
		if !s.blind {
			s.log.ErrorContext(ctx, "couldn't look at the host's network; until that works again, the eye goes by what it last saw of it", "error", err)
		}
		if s.blind = true; s.planned.config == nil {
			return
		}
		// The config still counts, because it can have a new exclusion.
		around = s.planned.around
	} else if s.blind {
		s.blind = false
		s.log.InfoContext(ctx, "the eye can look at the host's network again")
	}
	around.VLANs = slices.Sorted(slices.Values(guard.VLANs))
	around.RoutersEveryMinute = s.o.RoutersEveryMinute
	around.Central = s.central.addresses()
	now.management = around.Management
	next := inputs{config, around}
	if !again && (sameConfig || proto.Equal(config, s.planned.config)) && reflect.DeepEqual(around, s.planned.around) {
		if now.refused == nil {
			s.sentry.hold(false)
			now.activity = eyev1.Activity_ACTIVITY_COLLECTING
		}
		return
	}
	s.planned = next
	s.lastTargets = tgts
	if again {
		s.runner.stop() // or what's the same as before would just go on
	}
	now.version = config.GetVersion()
	stopOthers := sync.OnceFunc(func() {
		s.sentry.hold(true)
		s.switches.Stop()
		if s.singles != nil {
			s.singles.Stop()
		}
		s.asker.stop()
	})
	now.plan, now.refused = makePlan(config, around)
	if now.refused == nil {
		s.sentry.set(around.Management, now.plan.uses)
		s.recognize(config) // before anything is read under it
		now.refused = s.runner.apply(now.plan, stopOthers)
	}
	if now.refused == nil {
		now.refused = s.switches.Apply(now.plan.snmp)
	}
	if now.refused == nil && s.singles != nil {
		now.refused = s.singles.Apply(now.plan.single)
	}
	if now.refused == nil {
		s.asker.apply(now.plan.snmp.Version, now.plan.asks)
	}
	if now.refused != nil {
		stopOthers()
		s.runner.stop()
		now.activity = eyev1.Activity_ACTIVITY_CONFIG_REFUSED
		now.plan.problems = append(now.plan.problems, problem{message: now.refused.Error()})
		s.log.ErrorContext(ctx, "nothing is collected under this config", "version", config.GetVersion(), "error", now.refused)
		return
	}
	s.sentry.hold(false)
	now.activity = eyev1.Activity_ACTIVITY_COLLECTING
	s.log.InfoContext(ctx, "collecting", "version", config.GetVersion(), "ranges", len(now.plan.collect.Ranges),
		"interfaces", len(now.plan.collect.Interfaces), "tasks", len(now.plan.tasks), "devices", len(now.plan.snmp.Devices))
	for _, p := range now.plan.problems {
		s.log.WarnContext(ctx, "part of the config is left out", "range", p.rng, "interface", p.iface, "device", p.device, "problem", p.message)
	}
}

// targets returns the anchor addresses of the routed ranges, and the addresses of the infrastructure devices.
func targets(config *enrollv1.EyeConfig) []netip.Addr {
	var out []netip.Addr
	for _, r := range config.GetRanges() {
		if a, ok := netip.AddrFromSlice(r.GetRouted().GetAnchorIp()); ok {
			out = append(out, a)
		}
	}
	for _, d := range config.GetInfrastructureDevices() {
		if a, ok := netip.AddrFromSlice(d.GetIp()); ok {
			out = append(out, a.Unmap())
		}
	}
	for _, d := range config.GetSingleDevices() {
		if a, ok := netip.AddrFromSlice(d.GetTarget().GetIp()); ok {
			out = append(out, a.Unmap())
		}
	}
	return out
}

// report sends a heartbeat if one is due or something has changed, and updates the health
// file.
func (s *service) report(ctx context.Context) {
	if time.Since(s.gatewaysAt) >= gatewaysEvery {
		gateways, err := s.exits()
		if err != nil && (s.gateways != nil || s.gatewaysAt.IsZero()) { // once, and not every time
			s.log.WarnContext(ctx, "couldn't look up the host's default gateways", "error", err)
		}
		macs, err := s.cards()
		if err != nil && (s.macs != nil || s.gatewaysAt.IsZero()) {
			s.log.WarnContext(ctx, "couldn't look up the host's own MAC addresses", "error", err)
		}
		own, err := s.addresses()
		if err != nil && (s.own != nil || s.gatewaysAt.IsZero()) {
			s.log.WarnContext(ctx, "couldn't look up the host's own addresses", "error", err)
		}
		toServer, err := s.wayToServer()
		if err != nil {
			s.log.DebugContext(ctx, "couldn't look up the way to the server", "error", err)
		}
		s.gateways, s.macs, s.own, s.toServer, s.gatewaysAt = gateways, macs, own, toServer, time.Now()
	}
	h := s.heartbeat()
	since, news := time.Since(s.saidAt), gist(h) != s.said
	if since >= bus.HeartbeatInterval || news && since >= newsGap {
		who := s.who()
		data, err := who.Wrap(small(h), h.GetAppliedConfig().GetVersion())
		if err == nil {
			// Without a connection this fails, and it's tried again in a second.
			err = s.nc.Publish(natsauth.EyeSubject(bus.HeartbeatSubject(who.OrgID, who.EyeID)), data)
		}
		if err == nil {
			s.said, s.saidAt = gist(h), time.Now()
		} else if s.nc.IsConnected() {
			s.log.WarnContext(ctx, "couldn't send a heartbeat", "error", err)
		}
	}

	ok, message := s.health(h)
	if s.o.ageNotice != "" {
		message = strings.TrimSpace(message + " " + s.o.ageNotice)
	}
	if time.Since(s.wroteAt) < healthEvery && ok == s.healthy && message == s.problems {
		return
	}
	if err := writeHealth(s.o.StateDir, ok, message); err != nil {
		s.log.ErrorContext(ctx, "couldn't write the health file", "error", err)
		return
	}
	s.wroteAt, s.healthy, s.problems = time.Now(), ok, message
}

// wayToServer returns the interface that the connection to the central services goes through, or "" without one.
func (s *service) wayToServer() (string, error) {
	addr := s.nc.ConnectedAddr()
	if addr == "" || s.host.WayTo == nil {
		return "", nil
	}
	to, err := netip.ParseAddrPort(addr)
	if err != nil {
		return "", err
	}
	way, err := s.host.WayTo(to.Addr().Unmap())
	return way.Interface, err
}

// heartbeat says how the eye is doing.
func (s *service) heartbeat() *eyev1.Heartbeat {
	s.mu.Lock()
	now := s.now
	s.mu.Unlock()
	h := &eyev1.Heartbeat{
		BusNames: bus.Names,
		Version:  s.o.Version, StartedAt: timestamppb.New(s.started),
		AppliedConfig: s.eye.Applied(), Activity: now.activity, ConfigProblems: configProblems(now.plan.problems),
		DefaultGateways: s.gateways, OwnMacs: s.macs, HostAddresses: s.own, AsksForOwnMacs: true, ServerInterface: s.toServer,
		SingleDevices:        true,
		SingleDeviceProblems: s.singleDeviceProblems(now),
		Guard: &eyev1.GuardStatus{
			State: guardState(now.unguarded), RuleSet: now.guard.RuleSet,
			VlanInterfaces: now.guard.VLANs, ManagementInterfaces: now.management,
			CanAllow: now.guard.Allows, Unused: limited(now.guard.Unused),
		},
	}
	if now.unguarded != nil {
		h.Guard.Problem = limited(now.unguarded.Error())
	}
	if !now.guardAt.IsZero() {
		h.Guard.CheckedAt = timestamppb.New(now.guardAt)
	}
	engine := s.engine.Health()
	devices := s.switches.Health()
	h.Collectors = s.reports.collectors(now.plan, engine, devices, time.Now())
	h.LoginChanges = loginChanges(now.plan, devices)
	if s.home != nil {
		h.Networks = networkChecks(s.home.Checks())
	}
	if engine.ConntrackErr == nil {
		h.Conntrack = &eyev1.ConntrackStatus{Entries: uint64(max(engine.Conntrack.Used, 0)), Max: uint64(max(engine.Conntrack.Max, 0))}
	}

	box := s.box.Health()
	h.Outbox = &eyev1.OutboxStatus{
		Messages: uint64(max(box.Messages, 0)), Bytes: uint64(max(box.Bytes, 0)), MaxBytes: uint64(max(box.MaxBytes, 0)), Dropped: box.Dropped,
	}
	if !box.Oldest.IsZero() {
		h.Outbox.OldestAt = timestamppb.New(box.Oldest)
	}
	if err := errors.Join(box.Problem, s.courier.health()); err != nil {
		h.Outbox.Problem = limited(err.Error())
	}
	return h
}

func (s *service) singleDeviceProblems(now situation) []*eyev1.SingleDeviceProblem {
	stopped := map[string]string{}
	if now.unguarded != nil {
		for _, d := range s.eye.Config().GetSingleDevices() {
			if id := d.GetTarget().GetDeviceId(); id != "" {
				stopped[id] = "hostguard isn't running on the eye's host"
			}
		}
	}
	for id, msg := range now.plan.singleStopped {
		if msg != "" {
			stopped[id] = msg
		}
	}
	if s.singles != nil {
		for id, msg := range s.singles.Stopped() {
			if msg != "" {
				stopped[id] = msg
			}
		}
	}
	if len(stopped) == 0 {
		return nil
	}
	out := make([]*eyev1.SingleDeviceProblem, 0, len(stopped))
	for _, id := range slices.Sorted(maps.Keys(stopped)) {
		out = append(out, &eyev1.SingleDeviceProblem{
			DeviceId: id,
			Message:  limited(strings.TrimRight(stopped[id], ".")),
		})
	}
	return out
}

// health says in one line what a person at the host should know.
func (s *service) health(h *eyev1.Heartbeat) (ok bool, message string) {
	switch {
	case s.box.Health().Problem != nil:
		return false, "the eye can't store what it collects: " + h.GetOutbox().GetProblem()
	case h.GetActivity() == eyev1.Activity_ACTIVITY_WAITING_FOR_CONFIG && h.GetAppliedConfig() != nil:
		message = "asking whether its config is still the newest"
	case h.GetActivity() == eyev1.Activity_ACTIVITY_WAITING_FOR_CONFIG:
		message = "waiting for the first config"
	case h.GetActivity() == eyev1.Activity_ACTIVITY_WAITING_FOR_GUARD:
		return false, "nothing is collected: " + h.GetGuard().GetProblem()
	case h.GetActivity() == eyev1.Activity_ACTIVITY_CONFIG_REFUSED:
		return false, "nothing is collected under this config"
	default:
		message = "collecting"
	}
	if !s.nc.IsConnected() {
		message += "; not connected to the message bus"
	}
	return true, message
}

// listenForCommands answers the commands of the central services.
func (s *service) listenForCommands(ctx context.Context, id client.Identity) error {
	reader, err := wire.NewConsumer(wire.Commands, id.OrgID, s.log)
	if err != nil {
		return err
	}
	subject := bus.CommandSubject(id.OrgID, id.EyeID)
	_, err = s.nc.Subscribe(natsauth.EyeSubject(subject), func(m *nats.Msg) {
		got, err := reader.Decode(subject, m.Header, m.Data)
		if err != nil {
			s.log.Warn("got a command that makes no sense", "kind", "unknown", "outcome", eyev1.CommandOutcome_COMMAND_OUTCOME_UNKNOWN_COMMAND.String())
			s.answer(m, &eyev1.CommandReply{Outcome: eyev1.CommandOutcome_COMMAND_OUTCOME_UNKNOWN_COMMAND, Message: "the command couldn't be decoded"})
			return
		}
		command := got.Body.(*eyev1.Command)
		do := func() {
			reply := s.obey(ctx, command)
			level := slog.LevelInfo
			if command.GetAfterSweep() != nil {
				level = slog.LevelDebug // nobody asked for it, and it comes all day long
			}
			attrs := []any{"kind", commandKind(command), "outcome", reply.GetOutcome().String()}
			if reqID := commandRequestID(command); reqID != "" {
				attrs = append(attrs, "request_id", reqID)
			}
			s.log.Log(ctx, level, "got a command", attrs...)
			s.answer(m, reply)
		}
		if command.GetTestDevice() != nil || command.GetTestSingleDevice() != nil {
			go do() // it takes a while, and other commands don't wait for it
		} else {
			do()
		}
	})
	return err
}

func (s *service) answer(m *nats.Msg, reply *eyev1.CommandReply) {
	if m.Reply == "" {
		return // nobody wants to know
	}
	data, err := s.who().Wrap(reply, s.eye.Config().GetVersion())
	if err == nil {
		err = m.Respond(data)
	}
	if err != nil {
		s.log.Warn("couldn't answer a command", "error", err)
	}
}

// obey starts what a command asks for, and says what to answer.
func (s *service) obey(ctx context.Context, command *eyev1.Command) *eyev1.CommandReply {
	switch c := command.GetCommand().(type) {
	case *eyev1.Command_Reload:
		s.mu.Lock()
		s.reload = true
		s.mu.Unlock()
		s.wake()
		return &eyev1.CommandReply{Outcome: eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED}
	case *eyev1.Command_CollectNow:
		return s.collectNow(c.CollectNow)
	case *eyev1.Command_TestDevice:
		return s.testDevice(ctx, c.TestDevice)
	case *eyev1.Command_TestSingleDevice:
		return s.testSingleDevice(ctx, c.TestSingleDevice)
	case *eyev1.Command_AfterSweep:
		return s.afterSweep(c.AfterSweep)
	}
	return &eyev1.CommandReply{
		Outcome: eyev1.CommandOutcome_COMMAND_OUTCOME_UNKNOWN_COMMAND, Message: "this eye doesn't know that command; it may have to be upgraded",
	}
}

func (s *service) collectNow(c *eyev1.CollectNow) *eyev1.CommandReply {
	s.mu.Lock()
	now := s.now
	s.mu.Unlock()
	reply := &eyev1.CommandReply{Outcome: eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING}
	if why := now.idle(); why != "" {
		reply.Message = limited(why)
		return reply
	}
	everywhere := len(c.GetRangeIds()) == 0 && len(c.GetInterfaces()) == 0 && len(c.GetInfrastructureDeviceIds()) == 0
	started, already := s.runner.trigger(func(t collector) bool {
		return (len(c.GetMethods()) == 0 || slices.Contains(c.GetMethods(), t.method)) &&
			(everywhere || t.rng != "" && slices.Contains(c.GetRangeIds(), t.rng) || t.iface != "" && slices.Contains(c.GetInterfaces(), t.iface))
	})
	devices, busy := s.pollNow(c, everywhere)
	started, already = started+devices, already+busy
	if s.singles != nil && everywhere && (len(c.GetMethods()) == 0 || slices.Contains(c.GetMethods(), envelopev1.Method_METHOD_SINGLE)) {
		sStarted, sAlready := s.singles.PollNow()
		started, already = started+sStarted, already+sAlready
	}
	reply.Outcome = eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED
	reply.Started, reply.AlreadyRunning = uint32(started), uint32(already) //nolint:gosec // small
	if started+already == 0 {
		reply.Outcome, reply.Message = eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_IN_CONFIG, "the eye's config has nothing like that"
	}
	return reply
}
