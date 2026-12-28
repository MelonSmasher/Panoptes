// Package collect is what an eye collects with: the sweeps, probes and lookups that find
// hosts, and the capture of what they say by themselves.
//
// The eye's runtime drives it through an Engine. It passes in the config (Apply), decides
// when each job runs (Run) and when to send light queries (Ask), and gets snapshots and
// events back. The package knows nothing about the bus, enrollment or schedules, and it
// keeps nothing on disk.
//
// Three promises hold for everything in here, whatever the config or the network does:
//   - Nothing is sent to an excluded address. Frames for everyone on a link reach excluded
//     hosts too, but what those answer is left out of the snapshots.
//   - No more is sent than the rates allow.
//   - Everything stops within a second of being told to.
//
// Sending goes through a gate, which keeps all three.
//
// A run always ends in a snapshot, unless there was nothing to run. If it couldn't look at
// all of its target, for whatever reason, the snapshot says that it's incomplete and why,
// so that nobody takes its silence for an absence.
package collect

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/oklog/ulid/v2"
	"golang.org/x/net/bpf"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

var (
	// ErrNotConfigured means that there's no config to run anything under: Apply hasn't been
	// called yet, or is still switching to a new one, or the engine has stopped.
	ErrNotConfigured = errors.New("no config is in force")
	// ErrBusy means that the same job is still running.
	ErrBusy = errors.New("the job is still running")
	// ErrNotInConfig means that the config doesn't have what the job names.
	ErrNotInConfig = errors.New("not in the config")
)

// guardInterval is how often a run looks at the host's guard.
const guardInterval = time.Second

// Options are what an Engine needs from the eye's runtime.
type Options struct {
	// Guard returns an error unless the host's firewall guard is in place, going by its
	// status file. Nothing is collected while it does. It's called about once a second.
	// Required.
	Guard func() error
	// Events gets everything that's heard on the interfaces that the config listens on. It can
	// be called from several goroutines at the same time. While it runs, that interface isn't
	// read, so it has to return quickly. It mustn't call Apply or Stop, which wait for it.
	// Required if a config listens anywhere.
	Events func(Event)
	// Clock defaults to the system's.
	Clock Clock

	// AllowContainerInterfaces lets the eye collect on interfaces that lead to containers on
	// its own host. An eye never does that. It's for tests, where every interface does.
	AllowContainerInterfaces bool
}

// Engine runs an eye's collectors. All of its methods can be called at the same time.
type Engine struct {
	opts  Options
	clk   Clock
	known *knownHosts
	names *foundAddrs
	last  *Config // last applied config, even across Stop; protected by applying

	// How it reaches the host. Tests replace these.
	host       func() (hostState, error)
	route      func(to netip.Addr) (link int, err error)
	openLink   func(hostLink, []bpf.Instruction) (linkConn, error)
	openProber func(Clock) (prober, error)
	neighbors  func(hostLink) ([]neighbor, error)
	resolvers  func() ([]netip.AddrPort, error)
	joinGroups func(hostLink, protocols) (port uint16, release func(), err error)
	exchange   func(ctx context.Context, network string, server netip.AddrPort, q *dns.Msg) (*dns.Msg, error)

	queue    *queue                            // where every packet waits for its limits
	paces    atomic.Pointer[map[string][]pace] // by interface, under the config in force
	entries  *entries                          // of all configs: what an old one's sweeps left is still there
	connects chan struct{}                     // a token for each open TCP connect

	applying sync.Mutex           // held through Apply and Stop
	services map[string]*services // by address space and interface. Guarded by applying.

	mu   sync.Mutex
	now  *configured         // nil when no config is in force
	runs map[Job]*activity   // what's in progress, under this config or one before it
	jobs map[Job]*JobHealth  // how their last runs went, for the jobs that the config still has
	asks map[string]*limiter // of the questions about neighbors, by interface
}

// configured is a config that's in force. What it shares with the one before it, such as a
// limiter whose rate is the same, is taken over, because so are the runs that use it.
type configured struct {
	cfg     *Config
	limits  map[string]*limiter    // by interface
	paces   map[string]*limiter    // of attached ranges that have a rate of their own, by ID
	paths   map[string]probeLimits // the same for routed ranges
	routed  probeLimits            // shared by all routed ranges
	lookups *limiter               // shared by all reverse lookups

	listeners []*listener // in order of their interfaces
}

// activity is a run in progress.
type activity struct {
	cancel func()
	done   chan struct{} // closes when it's over
}

// New returns an engine that does nothing until it gets a config.
func New(opts Options) (*Engine, error) {
	if opts.Guard == nil {
		return nil, errors.New("collect: the engine needs a guard to check")
	}
	if opts.Clock == nil {
		opts.Clock = SystemClock()
	}
	e := &Engine{
		opts:       opts,
		clk:        opts.Clock,
		known:      newKnownHosts(),
		names:      newFoundAddrs(),
		services:   map[string]*services{},
		host:       readHost,
		route:      readRoute,
		openLink:   openPacket,
		openProber: openProber,
		neighbors:  readNeighbors,
		resolvers:  hostResolvers,
		joinGroups: joinHostGroups,
		queue:      newQueue(opts.Clock),
		entries:    newEntries(opts.Clock, readConntrack),
		connects:   make(chan struct{}, maxConnects),
		runs:       map[Job]*activity{},
		jobs:       map[Job]*JobHealth{},
		asks:       map[string]*limiter{},
	}
	e.exchange = e.exchangeDNS
	e.paces.Store(&map[string][]pace{})
	return e, nil
}

// Apply puts a config in force, and starts listening where it says. What it doesn't change goes
// on: the runs whose range, exclusions and limits are the same, and the listeners whose
// interface is. It stops everything else first, and the snapshots of those runs say so. If the
// config is wrong, it returns an error and changes nothing.
//
// An exclusion that's added is in force everywhere once Apply returns: a run that could have
// sent something to it has been stopped by then.
func (e *Engine) Apply(cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("collect: config version %d: %w", cfg.Version, err)
	}
	listens := slices.ContainsFunc(cfg.Interfaces, func(i Interface) bool { return len(i.Listen) > 0 })
	if listens && e.opts.Events == nil {
		return fmt.Errorf("collect: config version %d listens, and nobody wants the events", cfg.Version)
	}
	e.applying.Lock()
	defer e.applying.Unlock()
	old := e.halt(&cfg)
	if e.last != nil {
		e.forgetMoved(e.last, &cfg)
	}
	e.last = &cfg

	next := &configured{cfg: &cfg, limits: map[string]*limiter{}, paces: map[string]*limiter{}, paths: map[string]probeLimits{}}
	for _, i := range cfg.Interfaces {
		if before, ok := old.cfg.interfaceByName(i.Name); ok && before.rate() == i.rate() {
			next.limits[i.Name] = old.limits[i.Name]
		} else {
			next.limits[i.Name] = newLimiter(e.queue, i.rate())
		}
	}
	for _, r := range cfg.Ranges {
		before, _ := old.cfg.rangeByID(r.ID)
		same := before.Rate == r.Rate && before.routed() == r.routed()
		switch {
		case r.Rate == 0:
		case r.routed():
			if next.paths[r.ID] = old.paths[r.ID]; !same || next.paths[r.ID].echo == nil {
				next.paths[r.ID] = newProbeLimits(e.queue, r.Rate)
			}
		default:
			if next.paces[r.ID] = old.paces[r.ID]; !same || next.paces[r.ID] == nil {
				next.paces[r.ID] = newLimiter(e.queue, r.Rate)
			}
		}
	}
	if next.lookups = old.lookups; old.lookups == nil || old.cfg.lookupRate() != cfg.lookupRate() {
		next.lookups = newLimiter(e.queue, cfg.lookupRate())
	}
	if next.routed = old.routed; old.routed.echo == nil || old.cfg.routedRate() != cfg.routedRate() {
		next.routed = newProbeLimits(e.queue, cfg.routedRate())
	}
	e.entries.setShare(cmp.Or(cfg.ConntrackShare, DefaultConntrackShare))
	for _, l := range old.listeners { // halt has left the ones that go on
		l.version.Store(cfg.Version)
		next.listeners = append(next.listeners, l)
	}
	for _, i := range cfg.Interfaces {
		if len(i.Listen) > 0 && !slices.ContainsFunc(old.listeners, func(l *listener) bool { return l.iface.Name == i.Name }) {
			next.listeners = append(next.listeners, startListener(e, next, i))
		}
	}
	slices.SortFunc(next.listeners, func(a, b *listener) int { return cmp.Compare(a.iface.Name, b.iface.Name) })
	paces := map[string][]pace{}
	for _, r := range cfg.Ranges {
		if limit := next.paces[r.ID]; limit != nil {
			paces[r.Interface] = append(paces[r.Interface], pace{prefix: r.Prefix, limit: limit})
		}
	}
	e.paces.Store(&paces)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = next
	return nil
}

// Stop stops everything, and returns once it has. Apply starts the engine again.
func (e *Engine) Stop() {
	e.applying.Lock()
	defer e.applying.Unlock()
	e.halt(nil)
}

// halt takes the config out of force, and stops what's different under the next one. If there's
// no next one, that's everything. It returns the old config with what goes on.
func (e *Engine) halt(next *Config) *configured {
	e.mu.Lock()
	old := e.now
	if old == nil {
		old = &configured{cfg: &Config{}}
	}
	e.now = nil // so nothing new starts
	goesOn := func(j Job) bool { return next != nil && old.cfg.sameFor(next, j) }
	var ending []*activity
	for j, a := range e.runs {
		if !goesOn(j) {
			a.cancel()
			ending = append(ending, a)
		}
	}
	e.mu.Unlock()

	kept := *old
	kept.listeners = nil
	for _, l := range old.listeners {
		if next != nil && old.cfg.sameToHear(next, l.iface.Name) {
			kept.listeners = append(kept.listeners, l)
		} else {
			l.stop()
		}
	}
	for _, a := range ending {
		<-a.done
	}
	for _, l := range old.listeners {
		if !slices.Contains(kept.listeners, l) {
			l.work.Wait()
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	for j := range e.jobs {
		if !goesOn(j) {
			delete(e.jobs, j)
		}
	}
	return &kept
}

// forgetMoved runs after the workers that used the old targets have stopped.
// An interface name or range ID can be reused in another address space.
func (e *Engine) forgetMoved(old, next *Config) {
	for _, i := range old.Interfaces {
		if n, ok := next.interfaceByName(i.Name); ok && n.AddressSpaceID == i.AddressSpaceID {
			continue
		}
		e.known.mu.Lock()
		delete(e.known.links, i.Name)
		e.known.mu.Unlock()
		e.names.mu.Lock()
		delete(e.names.places, i.Name)
		e.names.mu.Unlock()
	}

	// A new range or a renamed one can still cover some or all of the old addresses.
	gone, kept := map[string][]netip.Prefix{}, map[string][]netip.Prefix{}
	for _, r := range next.Ranges {
		place := r.Interface
		if r.routed() {
			place = routedPlace(r.AddressSpaceID)
		}
		kept[place] = append(kept[place], r.Prefix)
	}
	for _, r := range old.Ranges {
		place := r.Interface
		if r.routed() {
			place = routedPlace(r.AddressSpaceID)
		}
		n, ok := next.rangeByID(r.ID)
		if ok && n.AddressSpaceID == r.AddressSpaceID && n.Interface == r.Interface && n.Prefix == r.Prefix {
			continue
		}
		gone[place] = append(gone[place], r.Prefix)
		if r.routed() && (!ok || n.AddressSpaceID != r.AddressSpaceID) {
			e.known.mu.Lock()
			delete(e.known.sweeps, r.ID)
			e.known.mu.Unlock()
		}
	}
	for place, prefixes := range gone {
		remove, keep := newAddrSet(prefixes...), newAddrSet(kept[place]...)
		e.known.mu.Lock()
		if h := e.known.links[place]; h != nil {
			for p := range h.pairs {
				if remove.contains(p.ip) && !keep.contains(p.ip) {
					h.remove(p)
				}
			}
		}
		e.known.mu.Unlock()
		e.names.mu.Lock()
		if p := e.names.places[place]; p != nil {
			for ip, a := range p.addrs {
				if remove.contains(ip) && !keep.contains(ip) {
					p.count(ip, a.mac, -1)
					delete(p.addrs, ip)
				}
			}
		}
		e.names.mu.Unlock()
	}
}

// A collector runs one method.
type collector struct {
	// takes is whether it can look at a job's target: a range, or if that's nil, an interface.
	takes func(*Range) bool
	// empty sets up the snapshot of a run that hasn't found anything yet.
	empty func(*run)
	// collect fills in the rows of the run's snapshot. It returns an error if it couldn't
	// cover all of the target.
	collect func(*Engine, context.Context, *run) error
}

func attachedRange(r *Range) bool { return r != nil && !r.routed() }
func routedRange(r *Range) bool   { return r != nil && r.routed() }
func onlyInterface(r *Range) bool { return r == nil }
func anyTarget(*Range) bool       { return true }

var collectors = map[envelopev1.Method]collector{
	envelopev1.Method_METHOD_ARP_SWEEP: {
		takes: attachedRange,
		empty: func(r *run) {
			r.snapshot.Rows = &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: &envelopev1.ArpSweepRows{}}
		},
		collect: (*Engine).arpSweep,
	},
	envelopev1.Method_METHOD_ARP_REFRESH: {
		takes: attachedRange,
		empty: func(r *run) {
			r.snapshot.Rows = &envelopev1.SnapshotChunk_ArpRefresh{ArpRefresh: &envelopev1.ArpRefreshRows{}}
		},
		collect: (*Engine).arpRefresh,
	},
	envelopev1.Method_METHOD_IP_SWEEP: {
		takes: routedRange,
		empty: func(r *run) {
			r.snapshot.Rows = &envelopev1.SnapshotChunk_IpSweep{IpSweep: &envelopev1.IpSweepRows{}}
			r.ipSweep = &envelopev1.IpSweepRun{PathCheck: &envelopev1.PathCheck{AnchorIp: r.rng.Anchor.AsSlice()}}
			for _, port := range r.rng.TCPPorts {
				r.ipSweep.TcpPorts = append(r.ipSweep.TcpPorts, uint32(port))
			}
		},
		collect: (*Engine).ipSweep,
	},
	envelopev1.Method_METHOD_IPV6_PROBE: {
		takes: onlyInterface,
		empty: func(r *run) {
			r.snapshot.Rows = &envelopev1.SnapshotChunk_Ipv6Probe{Ipv6Probe: &envelopev1.Ipv6ProbeRows{}}
		},
		collect: (*Engine).ipv6Probe,
	},
	envelopev1.Method_METHOD_NEIGHBOR_TABLE: {
		takes: onlyInterface,
		empty: func(r *run) {
			r.snapshot.Rows = &envelopev1.SnapshotChunk_NeighborTable{NeighborTable: &envelopev1.NeighborTableRows{}}
		},
		collect: (*Engine).neighborTable,
	},
	envelopev1.Method_METHOD_REVERSE_DNS: {
		takes: anyTarget,
		empty: func(r *run) {
			r.snapshot.Rows = &envelopev1.SnapshotChunk_ReverseDns{ReverseDns: &envelopev1.ReverseDnsRows{}}
		},
		collect: (*Engine).reverseDNS,
	},
}

// Run does a job and returns what it collected. That can take minutes. Canceling ctx cuts
// it short, and so do Apply, Stop and a failing guard. The snapshot then has what was found
// until that moment, and isn't complete.
//
// It only returns an error when there was nothing to run: ErrNotConfigured, ErrNotInConfig
// or ErrBusy.
func (e *Engine) Run(ctx context.Context, job Job) (*Result, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	under, r, err := e.begin(job, func() { cancel(context.Canceled) })
	if err != nil {
		return nil, fmt.Errorf("collect: %v: %w", job, err)
	}
	defer e.end(r)

	// Without the host's own addresses the exclusions aren't complete, so nothing may be sent.
	r.host, err = e.host()
	excluded := under.cfg.excluded(cmp.Or(r.rng.AddressSpaceID, r.iface.AddressSpaceID), r.host)
	r.target = r.newTarget(excluded)
	r.gate = e.gate(under, r, excluded)
	r.lookups = []*limiter{under.lookups}
	if link := under.limits[r.iface.Name]; link != nil {
		// They leave the host like everything else, so they count there too.
		r.lookups = append(r.lookups, link)
	}
	if err == nil {
		err = e.guarded(ctx, cancel, func() error { return collectors[job.Method].collect(e, ctx, r) })
	}
	if err != nil && ctx.Err() != nil {
		err = context.Cause(ctx) // whatever failed, it's because of this
	}
	r.finish(e.newID(r.started), e.clk.Now(), err)
	return &Result{ConfigVersion: under.cfg.Version, Snapshot: r.snapshot, More: r.more && err == nil}, nil
}

// begin starts a run under the config that's in force. cancel cuts it short. The caller calls
// end when it's over.
func (e *Engine) begin(job Job, cancel func()) (*configured, *run, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	under := e.now
	if under == nil {
		return nil, nil, ErrNotConfigured
	}
	c, ok := collectors[job.Method]
	if !ok {
		return nil, nil, fmt.Errorf("%w: no collector has that method", ErrNotInConfig)
	}
	r, err := newRun(under.cfg, job, c)
	if err != nil {
		return nil, nil, err
	}
	if e.runs[job] != nil {
		return nil, nil, ErrBusy
	}
	health := e.jobs[job]
	if health == nil {
		health = &JobHealth{Job: job}
		e.jobs[job] = health
	}
	r.started = e.clk.Now()
	health.Running, health.Started = true, r.started
	e.runs[job] = &activity{cancel: cancel, done: make(chan struct{})}
	return under, r, nil
}

// newRun finds what a job names in the config.
func newRun(cfg *Config, job Job, c collector) (*run, error) {
	r := &run{job: job, cfg: cfg, snapshot: &envelopev1.SnapshotChunk{}}
	missing := func(what string) error {
		return fmt.Errorf("%w: there's no such %s for that method", ErrNotInConfig, what)
	}
	interfaceName := job.Interface
	if (job.Range == "") == (job.Interface == "") {
		return nil, fmt.Errorf("%w: a job is about either a range or an interface", ErrNotInConfig)
	}
	if job.Range != "" {
		rng, ok := cfg.rangeByID(job.Range)
		if !ok || !c.takes(&rng) {
			return nil, missing("range")
		}
		r.rng, interfaceName = rng, rng.Interface
	} else if !c.takes(nil) {
		return nil, missing("interface")
	}
	if interfaceName != "" {
		iface, ok := cfg.interfaceByName(interfaceName)
		if !ok || iface.AddressSpaceID == "" {
			return nil, missing("interface")
		}
		r.iface = iface
	}
	c.empty(r)
	return r, nil
}

// end notes how a run went.
func (e *Engine) end(r *run) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if h := r.snapshot.Header; h != nil {
		health := e.jobs[r.job]
		health.Finished = h.CompletedAt.AsTime()
		health.Complete = h.Complete
		health.Errors = h.Errors
		health.Egress = r.egress
		health.BlanketResponder = r.ipSweep.GetBlanketResponder()
	}
	e.jobs[r.job].Running = false
	close(e.runs[r.job].done)
	delete(e.runs, r.job)
}

// gate returns what a run sends through. It limits the run to the rate that it shares with everything else
// on the interface, or with all other routed ranges, and to those of the ranges that it sends to.
func (e *Engine) gate(c *configured, r *run, excluded addrSet) *gate {
	g := &gate{kind: sweeps, excluded: excluded, entries: e.entries}
	if r.iface.Name == "" {
		if own := c.paths[r.rng.ID]; own.echo != nil {
			g.echo, g.syn = append(g.echo, own.echo), append(g.syn, own.syn)
		}
		g.echo, g.syn = append(g.echo, c.routed.echo), append(g.syn, c.routed.syn)
		return g
	}
	if r.job.Method != envelopev1.Method_METHOD_ARP_SWEEP {
		g.kind = checks
	}
	g.link, g.paces = c.limits[r.iface.Name], e.pacesOn(r.iface.Name)
	return g
}

// pacesOn returns the limits of the ranges on an interface that have a rate of their own, as they are when
// it's asked. So a new rate also holds for what goes on under the new config.
func (e *Engine) pacesOn(iface string) func() []pace {
	return func() []pace { return (*e.paces.Load())[iface] }
}

// guarded runs collect while the host's guard is in place. When it isn't, or stops being,
// it ends the run through cancel.
func (e *Engine) guarded(ctx context.Context, cancel context.CancelCauseFunc, collect func() error) error {
	check := func() error {
		if err := e.opts.Guard(); err != nil {
			return &runError{
				code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD,
				msg:  fmt.Sprintf("the host's guard isn't in place: %v", err),
			}
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	finished := make(chan struct{})
	var watcher sync.WaitGroup
	watcher.Go(func() {
		for {
			tick, stop := after(e.clk, guardInterval)
			select {
			case <-finished:
				stop()
				return
			case <-ctx.Done():
				stop()
				return
			case <-tick:
			}
			if err := check(); err != nil {
				cancel(err)
				return
			}
		}
	})
	err := collect()
	close(finished)
	watcher.Wait()
	// It may have failed since the last look.
	if err == nil {
		err = check()
	}
	return err
}

func (e *Engine) newID(at time.Time) string {
	return ulid.MustNew(ulid.Timestamp(at), rand.Reader).String()
}

// Health is what the collectors have to say in the eye's heartbeats.
type Health struct {
	// Configured is whether a config is in force, and ConfigVersion is its version.
	Configured    bool
	ConfigVersion uint64
	// Jobs are the ones that have run, or are running, since the config last changed for them,
	// in order.
	Jobs []JobHealth
	// Conntrack is how full the host's connection tracking table is. ConntrackErr is set if
	// that can't be read, and then no IP sweep runs.
	Conntrack    ConntrackHealth
	ConntrackErr error
	// Listeners are the interfaces that the config listens on, in order.
	Listeners []ListenHealth
}

// JobHealth is how a job's last run went. While a job is running, everything but Started is
// still about the run before.
type JobHealth struct {
	Job     Job
	Running bool
	Started time.Time
	// Finished is zero until a run has finished.
	Finished time.Time
	Complete bool
	// Errors are the errors of its snapshot. They say what to fix.
	Errors []*envelopev1.SnapshotError
	// Egress is the interface that the host reaches a routed range through.
	Egress string
	// BlanketResponder is whether something seems to answer for all of a routed range.
	BlanketResponder bool
}

// Health returns how the collectors are doing.
func (e *Engine) Health() Health {
	var h Health
	h.Conntrack, h.ConntrackErr = e.entries.health()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.now == nil {
		return h
	}
	h.Configured, h.ConfigVersion = true, e.now.cfg.Version
	for _, l := range e.now.listeners {
		l.count(func(listening *ListenHealth) { h.Listeners = append(h.Listeners, *listening) })
	}
	for _, j := range e.jobs {
		h.Jobs = append(h.Jobs, *j)
	}
	slices.SortFunc(h.Jobs, func(a, b JobHealth) int {
		return cmp.Or(cmp.Compare(a.Job.Method, b.Job.Method), cmp.Compare(a.Job.Range, b.Job.Range),
			cmp.Compare(a.Job.Interface, b.Job.Interface))
	})
	return h
}
