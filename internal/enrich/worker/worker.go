// Package worker runs enrichment jobs: it takes them from the message bus, has them done, and
// sends back what came out.
//
// A job stays on the bus until its results are there. If the worker dies, another one gets the
// job, or the same one after it has started again.
package worker

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nats-io/nats.go"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enrich/probe"
	"github.com/melonsmasher/panoptes/internal/enrich/scan"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/screenshot"
)

// Options say how a worker works. Zero values mean the defaults.
type Options struct {
	// StateDir has the worker's identity.
	StateDir string
	// Jobs is how many jobs it does at a time. Default 4.
	Jobs int
	// Rate and Concurrency are its limits over all jobs. See dial.Config.
	Rate, Concurrency int
	// NearHops is how far away the networks of its host are. See dial.Config.
	NearHops int
	// NeedsGuard is set if it mustn't scan anything unless hostguard's rules on its host say where it may go. Without it, a worker goes on
	// without them.
	NeedsGuard bool
	// Never are addresses that it leaves alone whatever a job says, on top of its own and those
	// of the services it uses.
	Never []netip.Prefix
	// BrowserDir and OCRDir are the directories that it shares with the containers of the browser and
	// the text recognizer. Without the first, there are no screenshots, and without the second, no
	// text from them.
	BrowserDir, OCRDir string
	// DecoderDir is the same for the decoder, which only exists if somebody has built it.
	DecoderDir string
	// GuardDir is where the host's firewall guard writes its status, if there is one. See package
	// hostguard/status, which has the default.
	GuardDir string
	// Version is the program's, for people to see.
	Version string
	Log     *slog.Logger
}

const (
	defaultJobs = 4
	streamJobs  = "ENRICH"
	// fetchWait is how long one request for a job waits for it. It's also how long a job rests that a
	// worker gives back: the bus may not have noticed that the worker has stopped asking, and would
	// give it the same job again. Nobody else would get it until the bus has given up on that.
	fetchWait = 5 * time.Second
	// fewLanes is up to how many lanes each keeps both of its subscriptions.
	fewLanes = 40
	// askAgain is how long an address space waits that has asked for a job without waiting for one, because the
	// others need the free slots too.
	askAgain = 500 * time.Millisecond
	// beatEvery is how often it says that it's still working on a job. The bus gives the job to
	// someone else after two minutes without that.
	beatEvery = 20 * time.Second
	// maxDeliveries is how often a job is tried that never comes to an end.
	maxDeliveries = 5
	// sendFor is how long it tries to send a result, and sendStopping how long once it has been
	// told to stop.
	sendFor      = 5 * time.Minute
	sendStopping = 10 * time.Second
	// checkEvery is how often it asks what's excluded, checkRetry how soon again after that has
	// failed, and checkTimeout how long the answer may take. Several can fail before dial.MaxAge
	// is up, and then there are no more connections.
	checkEvery   = 20 * time.Second
	checkRetry   = 5 * time.Second
	checkTimeout = 15 * time.Second
	// retryAfter is how long a job waits that couldn't be done for a reason on this side.
	retryAfter = time.Minute
)

// Lock makes sure that only one process uses a state directory.
func Lock(dir string) (unlock func(), err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // the worker's own directory
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // descriptors are small
		_ = f.Close()
		return nil, fmt.Errorf("a worker is running with %s; stop it first", dir)
	}
	return func() { _ = f.Close() }, nil
}

// enrolled returns the worker as soon as it has an identity, with the directory locked. While it
// waits for that, it leaves the lock to the one who enrolls. It returns nil if ctx is over first.
func enrolled(ctx context.Context, o Options) (w *client.Worker, unlock func(), err error) {
	for waited := false; ; waited = true {
		_, err := client.OpenWorker(o.StateDir, o.Log)
		if err == nil {
			if unlock, err = Lock(o.StateDir); err == nil {
				if w, err = client.OpenWorker(o.StateDir, o.Log); err != nil {
					unlock()
				}
				return w, unlock, err
			}
			if !waited {
				return nil, nil, err
			}
			// Whoever is enrolling it is about to finish.
		} else if !errors.Is(err, client.ErrWorkerNotEnrolled) {
			return nil, nil, err
		}
		if !waited {
			o.Log.WarnContext(ctx, notEnrolled)
		}
		if err := os.MkdirAll(o.StateDir, 0o700); err != nil {
			return nil, nil, err
		}
		if err := writeHealth(o.StateDir, false, notEnrolled); err != nil {
			return nil, nil, err
		}
		select {
		case <-ctx.Done():
			return nil, nil, nil
		case <-time.After(identityPoll):
		}
	}
}

const (
	notEnrolled = "this worker hasn't enrolled yet; run panoptes-worker enroll"
	// identityPoll is how often it looks for its identity.
	identityPoll = 2 * time.Second
)

// Run does jobs until ctx is cancelled. Then it sends what it has found so far, leaves the jobs
// for others, and returns nil. If the worker hasn't enrolled yet, it waits until it has. If it has
// been revoked, Run returns client.ErrRevoked.
func Run(ctx context.Context, o Options) error {
	w, unlock, err := enrolled(ctx, o)
	if err != nil || w == nil {
		return err
	}
	defer unlock()
	nc, err := w.Connect()
	if err != nil {
		return err
	}
	defer nc.Close()
	r, err := newRunner(nc, w.Identity, o)
	if err != nil {
		return err
	}
	if o.BrowserDir != "" { // before anything runs that looks at it
		r.studio, r.upload = screenshot.NewStudio(o.BrowserDir, o.OCRDir, o.DecoderDir, o.Log), w.Upload
	}
	o.Log.InfoContext(ctx, "started", "worker", w.Identity().WorkerID, "address_spaces", w.Identity().AddressSpaceIDs)

	guardDir := cmp.Or(o.GuardDir, status.DefaultDir)
	r.lookAtGuard(ctx, guardDir) // before it reports for the first time

	// The JWT has to stay fresh until the last results are sent.
	access, done := context.WithCancel(context.WithoutCancel(ctx))
	defer done()
	group, ctx := errgroup.WithContext(ctx)
	group.Go(func() error { return w.Run(access) })
	group.Go(func() error {
		defer done()
		r.run(ctx)
		return nil
	})
	group.Go(func() error { return r.reportHealth(ctx, o.StateDir) })
	group.Go(func() error {
		r.watchGuard(ctx, guardDir)
		return nil
	})
	if r.studio != nil {
		group.Go(func() error { return r.studio.Run(ctx) })
	}
	group.Go(func() error {
		return r.watch(ctx, func(ctx context.Context) (map[string][]netip.Prefix, error) {
			at := dial.Moment()
			limits, err := w.Check(ctx, r.report())
			if err == nil {
				r.gate.SetRouted(w.Routed())
				r.cancel(w.Cancelled())
				r.setSites(w.Sites())
				stops := map[string]dial.BlockStops{}
				for space, bs := range w.BlockStops() {
					stops[space] = dial.BlockStops{Off: bs.Off, Exclusions: bs.Exclusions}
				}
				r.limits.SetBlocks(at, stops)
			}
			if err == nil && r.awaits() != "" {
				// It has said so to the server. And it has forgotten the limits as soon as it saw that, so nothing gets connected to.
				return nil, errNeedsGuard
			}
			return limits, err
		})
	})
	return group.Wait()
}

// runner does the jobs that come over one connection.
type runner struct {
	nc       *nats.Conn
	js       nats.JetStreamContext
	identity func() client.Identity
	opts     Options
	log      *slog.Logger
	gate     *dial.Gate
	limits   *dial.Limits
	memory   scan.Memory
	slots    chan struct{}
	sending  chan struct{}      // has a place for one result on its way
	studio   *screenshot.Studio // nil: no screenshots
	upload   func(ctx context.Context, secret string, file []byte) error

	// pulling is how many lanes there are to ask for jobs in, and waiting how many of those keep a slot
	// while they do.
	pulling, waiting atomic.Int32

	mu      sync.Mutex
	working int
	// ends has a function for each job in progress that ends it, lanes where each came from, and cancelled the ones that somebody doesn't want.
	ends      map[string]context.CancelCauseFunc
	cancelled map[string]bool
	from      map[string]lane
	problem   map[string]string // by lane, why it gets no jobs
	// sites are the ones that the worker is only for, as it was told last. The JWT can still be for others.
	sites []string
	// unguarded is why hostguard's rules don't hold, or empty.
	unguarded string
	// reach is which networks hostguard lets the worker into, connected are the directly attached networks
	// hostguard proved, and host is the name of its host. hasGuard records whether hostguard is present
	// (even if currently failed or stale). ownNets caches dial.OwnNets when running on the host without hostguard.
	reach     *status.Reach
	allows    bool // that guard has the command allow
	connected []netip.Prefix
	hasGuard  bool
	ownNets   []netip.Prefix
	host      string

	// For tests.
	scan  func(ctx context.Context, job *enrichv1.Job, send func(*enrichv1.Result) error) error
	check time.Duration
	poll  time.Duration
	pause time.Duration
	again time.Duration
	fetch time.Duration
	rest  time.Duration
}

func newRunner(nc *nats.Conn, identity func() client.Identity, o Options) (*runner, error) {
	js, err := nc.JetStream()
	if err != nil {
		return nil, err
	}
	if o.Jobs <= 0 {
		o.Jobs = defaultJobs
	}
	r := &runner{
		nc: nc, js: js, identity: identity, opts: o, log: o.Log, slots: make(chan struct{}, o.Jobs), sending: make(chan struct{}, 1),
		limits: &dial.Limits{}, problem: map[string]string{}, check: checkEvery, poll: 5 * time.Second, pause: 5 * time.Second, again: retryAfter, fetch: fetchWait, rest: askAgain,
	}
	if o.NearHops <= 1 {
		r.ownNets = dial.OwnNets()
	}
	if r.gate, err = dial.NewGate(dial.Config{Rate: o.Rate, Concurrency: o.Concurrency, NearHops: o.NearHops, Own: r.own, Limits: r.limits, Lets: r.lets, Nets: r.nets}); err != nil {
		return nil, err
	}
	r.scan = r.scanTargets
	return r, nil
}

// own returns the addresses that the worker never connects to as part of a job: its own, and
// those of the services that it uses.
func (r *runner) own(ctx context.Context) ([]netip.Prefix, error) {
	list := slices.Clone(r.opts.Never)
	add := func(ip netip.Addr) {
		ip = ip.Unmap().WithZone("")
		list = append(list, netip.PrefixFrom(ip, ip.BitLen()))
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			return nil, err
		}
		add(p.Addr())
	}
	id := r.identity()
	for _, service := range append(id.NATSURLs, id.Server) {
		u, err := url.Parse(service)
		if err != nil || u.Hostname() == "" {
			continue // nothing that could be connected to
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
		if err != nil {
			return nil, fmt.Errorf("looking up %s: %w", u.Hostname(), err)
		}
		for _, ip := range ips {
			add(ip)
		}
	}
	if to, err := netip.ParseAddrPort(r.nc.ConnectedAddr()); err == nil {
		add(to.Addr())
	}
	return list, nil
}

func (r *runner) scanTargets(ctx context.Context, job *enrichv1.Job, send func(*enrichv1.Result) error) error {
	d, err := r.gate.For(ctx, job)
	if err != nil {
		return err
	}
	var camera scan.Camera
	if r.studio != nil && len(job.GetUploads())+len(job.GetScreens())+len(job.GetCameras()) > 0 {
		camera = r.studio.For(job, d.WithMaxRead(screenshot.MaxRead).WithLifetime(screenshot.MaxLifetime), r.upload)
	}
	var asker scan.Asker
	if q := probe.Questions(d, job); q != nil {
		asker = q
	}
	return scan.Run(ctx, job, line{d, r}, probe.New(d), r.controls(d, job), asker, camera, r.log, thenProve(ctx, send, d.ProveNear))
}

// thenProve sends each result, and then has somebody find out whether its targets are near, by what they answered. That takes
// more connections, and they don't go by a block's stops. So it's never done after a result of a block, and not at a
// device that has stopped answering. What the usual scan finds out before a block holds for that, too.
func thenProve(ctx context.Context, send func(*enrichv1.Result) error, prove func(context.Context, netip.Addr, []*enrichv1.Service) bool) func(*enrichv1.Result) error {
	return func(res *enrichv1.Result) error {
		if err := send(res); err != nil || res.GetBlock() {
			return err
		}
		for _, t := range res.GetTargets() {
			if ip, ok := contract.Addr(t.GetIp()); ok && !t.GetStoppedAnswering() && ctx.Err() == nil {
				prove(ctx, ip, t.GetServices())
			}
		}
		return nil
	}
}

// controls returns what a job's controls are asked with, by the same rules as d.
func (r *runner) controls(d *dial.Dialer, job *enrichv1.Job) *scan.Controls {
	others := d.Controls(job)
	return &scan.Controls{Dialer: others, Prober: probe.New(others), WorkerID: r.identity().WorkerID, Memory: &r.memory}
}

// line is the dialer of a job, which has others for its whole block.
type line struct {
	*dial.Dialer
	r *runner
}

var _ scan.Blocks = line{}

// ForBlock implements scan.Blocks. All that a block does goes through one dialer, so that its pace and its stops hold for
// questions and comparisons, too.
func (l line) ForBlock(job *enrichv1.Job, listens func(uint16) bool) scan.Block {
	d := l.Dialer.ForBlock(job, listens)
	return scan.Block{Dialer: d, Prober: probe.New(d), Controls: l.r.controls(d, job)}
}

// watch keeps the worker's knowledge of what's excluded up to date, until ctx is cancelled. If the
// worker has been revoked, it returns client.ErrRevoked.
func (r *runner) watch(ctx context.Context, ask func(context.Context) (map[string][]netip.Prefix, error)) error {
	failing := false
	for {
		at := dial.Moment() // before asking, because the answer may be from any time after that
		once, cancel := context.WithTimeout(ctx, checkTimeout)
		limits, err := ask(once)
		cancel()
		wait := r.check
		switch {
		case ctx.Err() != nil:
			return nil //nolint:nilerr // told to stop
		case errors.Is(err, client.ErrRevoked):
			return err
		case err != nil:
			wait = min(checkRetry, r.check)
			if !failing {
				r.log.WarnContext(ctx, "can't find out what's excluded; without an answer soon, nothing gets connected to", "error", err)
			}
			failing = true
		default:
			r.limits.Set(at, limits)
			if failing {
				r.log.InfoContext(ctx, "it's known again what's excluded")
			}
			failing = false
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

// run gets jobs for the address spaces that the worker is assigned to, which can change at any
// time.
func (r *runner) run(ctx context.Context) {
	pulling := map[lane]context.CancelFunc{}
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		// The JWT can still allow one that has been taken away.
		assigned := r.lanes()
		r.pulling.Store(int32(len(assigned))) //nolint:gosec // a handful, and it's before any of them asks
		for _, l := range assigned {
			if pulling[l] == nil {
				ctx, cancel := context.WithCancel(ctx)
				pulling[l] = cancel
				wg.Go(func() { r.pull(ctx, l) })
			}
		}
		for l, cancel := range pulling {
			if !slices.Contains(assigned, l) {
				r.log.InfoContext(ctx, "not assigned to an address space any more, or not at a site", "address_space", l.space, "site", l.site)
				cancel()
				delete(pulling, l)
				r.setProblem(l.String(), nil)
			}
		}
		select {
		case <-ctx.Done():
			for _, cancel := range pulling {
				cancel()
			}
			return
		case <-time.After(r.poll):
		}
	}
}

// lane is an address space that the worker does the jobs of, or only what's its site's own there.
type lane struct{ space, site string }

func (l lane) String() string { return natsauth.SiteLane(l.space, l.site) }

// lanes returns where the worker gets its jobs. One with sites only has theirs, also while its JWT isn't for them yet.
func (r *runner) lanes() (out []lane) {
	id := r.identity()
	r.mu.Lock()
	sites := r.sites
	r.mu.Unlock()
	for _, space := range id.AddressSpaceIDs {
		if !r.limits.Assigned(space) { // the JWT can still allow one that has been taken away
			continue
		}
		if len(sites) == 0 {
			out = append(out, lane{space: space})
		}
		for _, site := range sites {
			if slices.Contains(id.SiteIDs, site) {
				out = append(out, lane{space, site})
			}
		}
	}
	return out
}

// errOtherSites ends a job that isn't for this worker any more, since it has other sites. Whoever has them now does all of it.
var errOtherSites = errors.New("this worker has other sites now")

// setSites takes over the sites that the worker is only for, and ends the jobs that aren't. The bus gives them to somebody else, and there mustn't
// be two at one device.
func (r *runner) setSites(sites []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sites = sites
	for job, l := range r.from {
		if end := r.ends[job]; end != nil && (l.site == "" && len(sites) > 0 || l.site != "" && !slices.Contains(sites, l.site)) {
			end(errOtherSites)
		}
	}
}

// pull does the jobs of one lane, until ctx is cancelled.
func (r *runner) pull(ctx context.Context, l lane) {
	space := l.String()
	var jobs sync.WaitGroup
	defer jobs.Wait()
	var sub, inbox *nats.Subscription
	defer func() {
		for _, s := range []*nats.Subscription{sub, inbox} {
			if s != nil {
				_ = s.Unsubscribe()
			}
		}
	}()
	for {
		// A job that's taken off the bus is out of every other worker's reach. So this asks for one only
		// when it can start right away.
		select {
		case r.slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		release := func() { <-r.slots }
		if !r.limits.Fresh() {
			release()
			if r.limits.Wait(ctx) != nil {
				return
			}
			continue
		}
		// While it waits for a job, it keeps the slot. Unless there's one for every other address space too, and one
		// more, somebody new would have to wait for that. So then it only looks whether there's a job, and lets others
		// have their turn.
		wait := r.pulling.Load() == 1 || int(r.pulling.Load()-r.waiting.Load()) <= cap(r.slots)-len(r.slots)
		var msg *nats.Msg
		var err error
		r.onlyOne(wait, &sub, &inbox)
		if wait {
			r.waiting.Add(1)
			msg, err = r.next(ctx, &sub, space)
			r.waiting.Add(-1)
		} else {
			msg, err = r.look(ctx, &inbox, space)
		}
		if msg == nil {
			release()
			if err == nil && !wait {
				select {
				case <-ctx.Done():
				case <-time.After(r.rest):
				}
			}
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				r.setProblem(space, err)
				select {
				case <-ctx.Done():
				case <-time.After(r.pause):
				}
			}
			continue
		}
		r.setProblem(space, nil)
		held := hold(msg)
		jobs.Go(func() {
			defer func() { release(); held() }()
			r.do(ctx, l, msg)
		})
	}
}

// onlyOne has a lane let go of the subscription that it doesn't need now, if there are many lanes. The bus lets a worker have 100, and there can
// be 64 lanes.
func (r *runner) onlyOne(wait bool, sub, inbox **nats.Subscription) {
	other := sub
	if wait {
		other = inbox
	}
	if *other != nil && r.pulling.Load() > fewLanes {
		_ = (*other).Unsubscribe()
		*other = nil
	}
}

// next returns the next job of an address space, or nil if there's none for a while. A worker
// may only fetch from the consumer that has been made for it, and not look it up.
func (r *runner) next(ctx context.Context, sub **nats.Subscription, space string) (*nats.Msg, error) {
	if *sub == nil {
		s, err := r.js.PullSubscribe("", "", nats.Bind(streamJobs, natsauth.EnrichConsumer(r.identity().OrgID, space)), nats.SkipConsumerLookup())
		if err != nil {
			return nil, err
		}
		*sub = s
	}
	ctx, cancel := context.WithTimeout(ctx, r.fetch)
	defer cancel()
	msgs, err := (*sub).Fetch(1, nats.Context(ctx))
	switch {
	case len(msgs) > 0:
		return msgs[0], nil
	case errors.Is(err, context.DeadlineExceeded):
		// The bus took the request, and had nothing to say against it. So whatever was wrong is over, although
		// the next job may be a day away.
		r.setProblem(space, nil)
		return nil, nil
	case errors.Is(err, nats.ErrTimeout), errors.Is(err, context.Canceled):
		return nil, nil
	}
	return nil, err
}

// errNoAnswer says that the bus didn't reply to a look in time.
var errNoAnswer = errors.New("the bus doesn't say whether there's a job")

// look returns the next job of an address space if there's one already, and nil otherwise. The package that next uses
// can't ask for that.
func (r *runner) look(ctx context.Context, inbox **nats.Subscription, space string) (*nats.Msg, error) {
	if *inbox == nil {
		s, err := r.nc.SubscribeSync(r.nc.NewInbox())
		if err != nil {
			return nil, err
		}
		*inbox = s
	}
	if err := r.nc.PublishRequest("$JS.API.CONSUMER.MSG.NEXT."+streamJobs+"."+natsauth.EnrichConsumer(r.identity().OrgID, space), (*inbox).Subject, []byte(`{"batch":1,"no_wait":true}`)); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.fetch)
	defer cancel()
	// Whatever comes is good, even if it's the answer to an earlier question that took too long.
	msg, err := (*inbox).NextMsgWithContext(ctx)
	switch {
	case errors.Is(err, context.Canceled):
		return nil, nil
	case errors.Is(err, context.DeadlineExceeded):
		// Without a connection, that isn't worth a word: it's the connection's problem. With one, there's no answer
		// if there's nobody to give one, or if the bus doesn't let the worker ask.
		if r.nc.IsConnected() {
			return nil, errNoAnswer
		}
		return nil, nil
	case err != nil:
		return nil, err
	}
	switch status := msg.Header.Get("Status"); {
	case status == "" || len(msg.Data) > 0:
		return msg, nil
	case status == "404" || status == "408":
		r.setProblem(space, nil) // the bus has nothing to say against the question
		return nil, nil
	case status == "503":
		return nil, nats.ErrNoResponders
	default:
		return nil, fmt.Errorf("the bus answers %s %s", status, msg.Header.Get("Description"))
	}
}

// hold keeps a job from being given to someone else, until the function that it returns is
// called.
func hold(msg *nats.Msg) (release func()) {
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		t := time.NewTicker(beatEvery)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				_ = msg.InProgress() // without a connection, there'll be another try
			}
		}
	}()
	return func() { close(stop); <-stopped }
}

// do does one job, and deals with its message.
func (r *runner) do(ctx context.Context, l lane, msg *nats.Msg) {
	r.count(1)
	defer r.count(-1)
	log := r.log.With("subject", msg.Subject)
	job, err := r.open(msg)
	if err != nil {
		log.ErrorContext(ctx, "dropped a job that makes no sense", "error", err)
		_ = msg.Term()
		return
	}
	log = r.log.With("job", job.GetJobId(), "device", job.GetDeviceId())
	if ctx.Err() != nil {
		_ = msg.NakWithDelay(r.fetch) // it came just as the worker was told to stop
		return
	}
	if why := r.awaits(); why != "" {
		log.InfoContext(ctx, "gave a job back, and waits for the firewall guard", "because", why)
		_ = msg.NakWithDelay(r.fetch)
		return
	}
	if !slices.Contains(r.lanes(), l) {
		// It was on its way when the worker got other sites. Whoever has those now does it, and this wasn't a look.
		log.InfoContext(ctx, "gave a job back that isn't for this worker any more", "site", l.site)
		_ = msg.NakWithDelay(r.fetch)
		return
	}
	refuse, delivery := "", uint32(0)
	if meta, err := msg.Metadata(); err == nil {
		delivery = uint32(min(meta.NumDelivered, contract.MaxDelivery)) //nolint:gosec // it fits
		if meta.NumDelivered > maxDeliveries {
			refuse = "it has been tried too often"
		}
	}
	send := func(result *enrichv1.Result) error {
		result.Delivery = delivery
		return r.send(ctx, l.space, result)
	}
	// A block may have been too much for a device, and this worker or another one couldn't say so any more. So only the
	// first delivery has it. If that isn't known, nobody knows whether this is the first one either.
	again := job.GetBlock() != nil && delivery != 1
	if again && job.GetBlock().GetOnly() {
		refuse = "it's only a block, and that isn't tried twice"
	}
	if late := time.Since(job.GetStartBefore().AsTime()); late > 0 {
		refuse = "it's too old"
	}
	ctx, over := r.begin(ctx, l, job.GetJobId())
	defer over()
	if errors.Is(context.Cause(ctx), scan.ErrCancelled) {
		refuse = "somebody has cancelled it"
	}
	if refuse != "" {
		log.WarnContext(ctx, "refused a job", "reason", refuse)
		if err := send(scan.Refuse(job)); err != nil {
			log.WarnContext(ctx, "couldn't send that a job was refused", "error", err)
			_ = msg.NakWithDelay(r.again)
			return
		}
		r.finish(ctx, log, msg)
		return
	}

	start := time.Now()
	// Only the first delivery can use the reservation. Missing metadata also fails closed.
	if delivery != 1 {
		job.Screens, job.Cameras = nil, nil
		withoutQuestions(job)
	}
	if again {
		without := proto.CloneOf(job)
		without.Block = nil
		if err = r.scan(ctx, without, send); err == nil && ctx.Err() == nil {
			err = send(scan.RefusedBlock(job)) // the server waits for its end
		}
	} else {
		err = r.scan(ctx, job, send)
	}
	switch {
	case err != nil:
		log.WarnContext(ctx, "a job failed; it will be tried again", "error", err, "in", r.again)
		_ = msg.NakWithDelay(r.again)
	case errors.Is(context.Cause(ctx), scan.ErrCancelled):
		log.InfoContext(ctx, "somebody has cancelled a job", "took", time.Since(start).Round(time.Millisecond))
		r.finish(ctx, log, msg)
	case ctx.Err() != nil:
		// It was cut short, and somebody else can do all of it.
		_ = msg.NakWithDelay(r.fetch)
	default:
		log.InfoContext(ctx, "did a job", "targets", len(contract.Targets(job)), "took", time.Since(start).Round(time.Millisecond))
		r.finish(ctx, log, msg)
	}
}

// withoutQuestions takes out of a job what its device may have been asked already, when somebody else had the job. Whoever
// that was may have been gone before it could say so, or before the device's wish for a login had arrived. The questions
// have their turn again with the next job. What a port answered the last time stays, or it would get a web request instead.
func withoutQuestions(job *enrichv1.Job) {
	job.Questions = nil
	for _, k := range job.GetKnownPorts() {
		k.Questions = slices.DeleteFunc(k.GetQuestions(), func(q enrichv1.Question) bool { return q != contract.QuestionFor(k.GetProtocol()) })
	}
}

// begin returns the context of a job, which ends with scan.ErrCancelled if somebody cancels it. That may have
// happened already. over is to be called at the end.
func (r *runner) begin(ctx context.Context, l lane, job string) (_ context.Context, over func()) {
	ctx, end := context.WithCancelCause(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ends == nil {
		r.ends, r.from = map[string]context.CancelCauseFunc{}, map[string]lane{}
	}
	r.ends[job], r.from[job] = end, l
	if r.cancelled[job] {
		end(scan.ErrCancelled)
	}
	return ctx, func() {
		r.mu.Lock()
		delete(r.ends, job)
		delete(r.from, job)
		r.mu.Unlock()
		end(nil)
	}
}

// cancel ends the jobs that somebody has cancelled, and keeps the others of them from beginning.
func (r *runner) cancel(jobs []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cancelled = map[string]bool{}
	for _, job := range jobs {
		r.cancelled[job] = true
		if end := r.ends[job]; end != nil {
			end(scan.ErrCancelled)
		}
	}
}

// open reads a job and checks it.
func (r *runner) open(msg *nats.Msg) (*enrichv1.Job, error) {
	c, err := wire.NewConsumer(wire.EnrichJobs, r.identity().OrgID, r.log)
	if err != nil {
		return nil, err
	}
	m, err := c.Decode(msg.Subject, msg.Header, msg.Data)
	if err != nil {
		return nil, err
	}
	job, ok := m.Body.(*enrichv1.Job)
	if !ok {
		return nil, wire.ErrUnknownType
	}
	return job, contract.CheckJob(job)
}

// finish takes a job off the bus.
func (r *runner) finish(ctx context.Context, log *slog.Logger, msg *nats.Msg) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sendStopping)
	defer cancel()
	if err := msg.AckSync(nats.Context(ctx)); err != nil {
		// Then it's done once more, without what can only be done once.
		log.WarnContext(ctx, "couldn't acknowledge a job", "error", err)
	}
}

// send publishes a result, and keeps trying for a while, or for sendStopping once the worker has been told
// to stop. The ID stays the same, so the results role drops a second copy.
func (r *runner) send(ctx context.Context, space string, result *enrichv1.Result) error {
	id := r.identity()
	from := contract.Worker{OrgID: id.OrgID, AddressSpaceID: space, WorkerID: id.WorkerID}
	msgID, data, err := from.Wrap(result)
	if err != nil {
		return err
	}
	until := time.Now().Add(sendFor)
	// One at a time. Over a slow line a large result takes a minute, and whatever is sent after it waits
	// for that long. After two minutes without a sign of life, the bus gives a job to somebody else.
	select {
	case r.sending <- struct{}{}:
		defer func() { <-r.sending }()
	case <-ctx.Done(): // there's no time for taking turns any more
	}
	life, end := lingering(ctx, sendStopping)
	defer end()
	for again := false; ; again = true {
		err := r.sendOnce(life, &nats.Msg{Subject: natsauth.WorkerSubject(from.ResultSubject()), Data: data}, msgID, again)
		if err == nil {
			return nil
		}
		if life.Err() != nil || time.Now().Add(r.pause).After(until) {
			return fmt.Errorf("sending a result: %w", err)
		}
		select {
		case <-life.Done():
		case <-time.After(r.pause):
		}
	}
}

// sendOnce tries to send a result, for as long as its size takes over a slow line.
func (r *runner) sendOnce(ctx context.Context, msg *nats.Msg, id string, again bool) error {
	ctx, cancel := context.WithTimeout(ctx, sendStopping/2+enroll.TimeFor(len(msg.Data)))
	defer cancel()
	if again {
		// The last copy may still be on its way, and another would only queue up behind it. The bus
		// answers this once it has everything from before.
		if err := r.nc.FlushWithContext(ctx); err != nil {
			return err
		}
	}
	_, err := r.js.PublishMsg(msg, nats.MsgId(id), nats.Context(ctx))
	return err
}

// lingering returns a context that ends some time after ctx does.
func lingering(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	out, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() {
		select {
		case <-out.Done():
		case <-time.After(d):
			cancel()
		}
	})
	return out, func() { stop(); cancel() }
}

// ---------------------------------------------------------------- how it's doing

func (r *runner) count(n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.working += n
}

// setProblem remembers why there are no jobs from a lane, and logs it once.
func (r *runner) setProblem(lane string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		if r.problem[lane] != "" {
			r.log.Info("getting jobs again", "address_space", lane)
			delete(r.problem, lane)
		}
		return
	}
	if r.problem[lane] != err.Error() {
		r.log.Warn("can't get jobs; still trying", "address_space", lane, "error", err)
		r.problem[lane] = err.Error()
	}
}

// status says what the worker is doing, and whether that's its work.
func (r *runner) status() (ok bool, message string) {
	lanes := len(r.lanes())
	r.mu.Lock()
	defer r.mu.Unlock()
	spaces := len(r.identity().AddressSpaceIDs)
	switch {
	case !r.nc.IsConnected():
		return false, "not connected to the message bus"
	case r.awaitsLocked() != "":
		return false, "scans nothing until the firewall guard limits it: " + r.awaitsLocked()
	case !r.limits.Fresh():
		return false, "it isn't known what's excluded, so nothing gets connected to"
	case spaces == 0:
		return true, "waiting for an admin to assign address spaces"
	case lanes > 0 && len(r.problem) == lanes:
		return false, "can't get jobs"
	}
	message = "doing " + Counted(r.working, "job", "jobs") + ", in " + Counted(spaces, "address space", "address spaces")
	if len(r.sites) > 0 {
		message += " at " + Counted(len(r.sites), "site", "sites")
	}
	if r.studio != nil {
		// It's still a worker without them.
		if p := r.studio.Problem(); p != "" {
			message += "; " + p
		}
	}
	if r.unguarded != "" {
		message += "; it may reach every network that its host does, because " + r.unguarded
	}
	return true, message
}

// Counted is a number with what it counts.
func Counted(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
