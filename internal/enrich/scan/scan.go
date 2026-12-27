// Package scan does an enrichment job: it finds out which ports of the job's targets are open,
// has a Prober ask each of them what it is, and puts the results together.
package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

// Dialer is what a scan needs of dial.Dialer.
type Dialer interface {
	Check(ip netip.Addr) error
	// Route returns dial.ErrNoRoute if there's no way to the address.
	Route(ctx context.Context, ip netip.Addr) error
	TCP(ctx context.Context, to netip.AddrPort) (net.Conn, error)
}

// Prober finds out what's behind a port. It has at most one connection open at a time.
//
// It fills in everything about a service except for its port, transport and time. Whatever the
// device does, it comes to an end soon after ctx does.
type Prober interface {
	// TCP asks an open port what it is. It gets the connection that found the port open, and
	// closes it. It never returns nil: if it can't tell, the service has nothing filled in.
	TCP(ctx context.Context, conn net.Conn, to netip.AddrPort) *enrichv1.Service
	// Listen is TCP for a port that nothing is sent to for now.
	Listen(ctx context.Context, conn net.Conn, to netip.AddrPort) *enrichv1.Service
	// Usual reports whether TCP asks one of the further questions on a port anyway.
	Usual(port uint16, question enrichv1.Question) bool
	// More asks an open port that has said nothing what a job has for it on top of the usual, in an order of its own. It
	// comes to an end soon after ctx does.
	More(ctx context.Context, to netip.AddrPort, questions []enrichv1.Question) contract.More
	// Named asks a web server by a name, with TLS or without. It doesn't look the name up, and connects to that port alone. The
	// service is nil if that isn't what the port speaks. With an error, it wasn't asked.
	Named(ctx context.Context, to netip.AddrPort, name string, secure bool) (*enrichv1.Service, error)
	// Site asks a web server for one page by a name, with one connection. The text is the same for pages that only differ in the
	// name. With an error, nothing is known of the site.
	Site(ctx context.Context, to netip.AddrPort, name string, secure bool) (*enrichv1.Site, string, error)
	// UDP sends a probe. It returns dial.ErrClosed or dial.ErrSilent if that's what the port
	// is. With any other error, the port wasn't really tried.
	UDP(ctx context.Context, ip netip.Addr, probe enrichv1.UdpProbe) (*enrichv1.Service, error)
}

// Asker asks questions that aren't for every device, once it's known what's on its ports.
type Asker interface {
	// See looks at what was found at an address, and says whether there's something to ask there. It comes for every
	// address before Ask comes for any, and Ask only comes if every port of every address could be tried, and none was one
	// of a machine's.
	See(services []*enrichv1.Service) bool
	// Ask adds the answers to some of the services at an address. It comes to an end soon after ctx does.
	Ask(ctx context.Context, ip netip.Addr, services []*enrichv1.Service)
}

// Camera takes pictures of web pages, for as long as the job has uploads for them.
type Camera interface {
	// Take sets the screenshots of some of the services at an address. It comes to an end soon
	// after ctx does. It comes a second time if some of them have only been found by their names.
	Take(ctx context.Context, ip netip.Addr, services []*enrichv1.Service)
	// Look does the same for the VNC screens that the job allows, and says what came of each.
	Look(ctx context.Context, ip netip.Addr, services []*enrichv1.Service) []*enrichv1.ScreenLook
	// Watch does the same for the cameras that the job allows.
	Watch(ctx context.Context, ip netip.Addr, services []*enrichv1.Service) []*enrichv1.CameraLook
	// Begun returns the ports that Look and Watch have connected to, or were just about to, even if something went wrong then.
	Begun() *enrichv1.Looks
}

const (
	// maxTargets is how many of a job's targets are scanned at the same time.
	maxTargets = 4
	// maxOpen is how many open ports of one target are looked at. Whatever has more isn't a
	// device with services, but something that takes every connection. Then that's all there is to
	// find out, and the rest don't count as attempted.
	maxOpen = 256
	// firstWait is how long the ports that are tried first get to say what they are, once it's known which of them
	// are open. Most take a second. One that takes longer is in the last result only.
	firstWait = 5 * time.Second
	// partSize is how big the services in one result get, more or less.
	partSize = 512 << 10
)

// ErrCancelled is why the context of a job ends if somebody has cancelled it. Then the job is over.
var ErrCancelled = errors.New("somebody has cancelled the job")

// Run does a job that has passed contract.CheckJob, and hands each result to send as soon as
// it's there. The last one says how the job ended. asker and camera can be nil, and then there are no further questions
// and no pictures.
//
// If the job has ports to try first, they come first on every target, and what's open there is sent before the
// rest is known.
//
// It returns an error only if send does. When ctx ends, it sends what it has.
func Run(ctx context.Context, job *enrichv1.Job, d Dialer, p Prober, controls *Controls, asker Asker, camera Camera, log *slog.Logger, send func(*enrichv1.Result) error) error {
	if job.GetBlock() != nil && job.GetBlock().GetOnly() {
		return runBlock(ctx, job, nil, blockWith(job, d, p, controls), log, send)
	}
	limited, cancel := context.WithTimeout(ctx, job.GetProfile().GetTimeLimit().AsDuration())
	defer cancel()
	// Some of the time is for comparing, or else a scan that's cut short finds what nobody has.
	scanning, stop := limited, func() {}
	if end, ok := limited.Deadline(); ok && controls != nil && slices.ContainsFunc(job.GetTargets(), func(t *enrichv1.Target) bool { return len(t.GetControls()) > 0 }) {
		scanning, stop = context.WithDeadline(limited, end.Add(-min(compareFor, job.GetProfile().GetTimeLimit().AsDuration()/10)))
	}
	defer stop()
	var mu sync.Mutex
	var failed error
	part, runID := uint32(0), newRun()
	complete, looked := true, false
	report := func(r *enrichv1.Result) {
		r.JobId, r.DeviceId, r.RunId, r.Part = job.GetJobId(), job.GetDeviceId(), runID, part
		part++
		if failed == nil {
			failed = send(r)
		}
	}
	first, err := contract.PortsIn(job.GetProfile().GetFirstTcpPorts())
	if err != nil {
		return err // it has been checked
	}
	// The targets share the job's connections. Each port that's being tried gets one for as long as
	// that takes, or else a probe could spend all of its time waiting for its next connection.
	busy := make(chan struct{}, max(1, job.GetProfile().GetConcurrency()))
	var scanners []*scanner
	for _, t := range contract.Targets(job) {
		scanners = append(scanners, &scanner{job: job, on: t, dialer: d, prober: p, controls: controls, log: log, busy: busy, first: first})
	}
	each := func(do func(*scanner)) {
		slots := make(chan struct{}, maxTargets)
		var wg sync.WaitGroup
		for _, s := range scanners {
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				do(s)
			})
		}
		wg.Wait()
	}
	var early sync.WaitGroup
	if len(first.List()) > 0 {
		each(func(s *scanner) {
			if !s.begin(limited) {
				return
			}
			known := s.tryFirst(scanning)
			s.sent = make(chan struct{})
			early.Go(func() {
				defer close(s.sent)
				select {
				case <-known:
				case <-time.After(firstWait):
				case <-scanning.Done():
				}
				if found := s.open(scanning); found != nil {
					mu.Lock()
					defer mu.Unlock()
					for _, part := range split(found) {
						report(&enrichv1.Result{Targets: []*enrichv1.TargetResult{part}})
					}
				}
			})
		})
	}
	finish := func(s *scanner, found *enrichv1.TargetResult) {
		for _, service := range found.GetServices() {
			s.fit(service)
		}
		mu.Lock()
		defer mu.Unlock()
		for _, part := range split(found) {
			report(&enrichv1.Result{Targets: []*enrichv1.TargetResult{part}})
		}
	}
	// Those that there's something to ask at wait for all the others. Only then is it known whether the device is one that
	// nobody should bother. known says that nothing is missing for that: every port has been tried, at every address, and none
	// of a machine's was open.
	type waiting struct {
		*scanner
		found *enrichv1.TargetResult
		fits  bool // there are questions to the device
	}
	var ask []waiting
	known := true
	each(func(s *scanner) {
		found, whole := s.target(scanning, limited)
		// Whatever becomes of the rest, the ports have been looked at, and that's what whole is about. By now, what
		// something else answered in place of the target is out.
		fits := false
		if ip, ok := contract.Addr(s.on.GetIp()); ok && len(found.GetServices()) > 0 {
			if asker != nil {
				s.guard("what to ask "+ip.String(), func() { fits = asker.See(found.GetServices()) })
			}
			// A machine or a medical device gets no pictures at all. Nobody opens the pages of what could be one, either. Whether
			// that may be looked at over VNC, somebody has decided for the device.
			if camera != nil && !s.machine && !found.GetStoppedAnswering() && limited.Err() == nil {
				if !s.doubtful {
					s.guard("the screenshots of "+ip.String(), func() { camera.Take(limited, ip, found.GetServices()) })
				}
				s.guard("the screens of "+ip.String(), func() { found.Screens = camera.Look(limited, ip, found.GetServices()) })
				s.guard("the cameras at "+ip.String(), func() { found.Cameras = camera.Watch(limited, ip, found.GetServices()) })
			}
		}
		may := found.GetRefusal() == enrichv1.TargetRefusal_TARGET_REFUSAL_UNSPECIFIED
		mu.Lock()
		complete = complete && whole
		looked = looked || may
		known = known && whole && may && !s.doubtful
		wait := fits || s.hasSilent(found) || s.hasNameless(found) || s.sitesAt(found) != nil
		if wait {
			ask = append(ask, waiting{s, found, fits})
		}
		mu.Unlock()
		if !wait {
			finish(s, found)
		}
	})
	if known {
		silent := map[*scanner]*enrichv1.TargetResult{}
		for _, w := range ask {
			silent[w.scanner] = w.found
		}
		askSilent(limited, silent)
		askByName(limited, silent)
		// Only now is it known what some of the web servers are.
		for i, w := range ask {
			if limited.Err() != nil || !slices.ContainsFunc(w.found.GetServices(), func(one *enrichv1.Service) bool { return one.GetAskedAs() != "" }) {
				continue
			}
			if asker != nil && !w.fits {
				w.guard("what to ask by name", func() { ask[i].fits = asker.See(w.found.GetServices()) })
			}
			if ip, ok := contract.Addr(w.on.GetIp()); ok && camera != nil && !w.found.GetStoppedAnswering() {
				w.guard("the screenshots by name of "+ip.String(), func() { camera.Take(limited, ip, w.found.GetServices()) })
			}
		}
	} else {
		for _, w := range ask {
			w.unnamed(w.found)
		}
	}
	for _, w := range ask {
		if ip, ok := contract.Addr(w.on.GetIp()); ok && known && w.fits && limited.Err() == nil {
			w.guard("the questions to "+ip.String(), func() { asker.Ask(limited, ip, w.found.GetServices()) })
		}
		w.unasked(w.found)
		if known && limited.Err() == nil && !w.found.GetStoppedAnswering() {
			w.guard("the sites of a web server", func() { w.askSites(limited, w.found) })
		}
		finish(w.scanner, w.found)
	}
	early.Wait()
	outcome := enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE
	switch {
	case !looked:
		// Nothing was connected to, and each target says why. That's no scan that found nothing.
		outcome = enrichv1.JobOutcome_JOB_OUTCOME_REFUSED
	case !complete:
		outcome = enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT
	}
	begun := &enrichv1.Looks{}
	if camera != nil {
		begun = camera.Begun()
	}
	report(&enrichv1.Result{Outcome: outcome, Looks: begun, GivenBack: outcome == enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT && ctx.Err() != nil && !errors.Is(context.Cause(ctx), ErrCancelled)})
	if failed != nil || job.GetBlock() == nil || ctx.Err() != nil || outcome == enrichv1.JobOutcome_JOB_OUTCOME_REFUSED {
		return failed
	}
	// Unless everything went well, nobody knows what the device is, or it has had enough already.
	var chosen *scanner
	if outcome == enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
		chosen = pickBlockTarget(scanners, job.GetBlock().GetEyeSaw())
	}
	if chosen == nil {
		return send(RefusedBlock(job)) // so that the job settles
	}
	return runBlock(ctx, job, chosen, blockWith(job, d, p, controls), log, send)
}

func newRun() string { return ulid.Make().String() }

// Refuse returns the result of a job that the worker doesn't start.
func Refuse(job *enrichv1.Job) *enrichv1.Result {
	if job.GetBlock().GetOnly() {
		return RefusedBlock(job)
	}
	return &enrichv1.Result{JobId: job.GetJobId(), DeviceId: job.GetDeviceId(), RunId: newRun(), Outcome: enrichv1.JobOutcome_JOB_OUTCOME_REFUSED, Looks: &enrichv1.Looks{}}
}

// scanner scans one target.
type scanner struct {
	job    *enrichv1.Job
	on     *enrichv1.Target
	dialer Dialer
	prober Prober
	// controls is nil if nothing can be compared.
	controls *Controls
	log      *slog.Logger
	busy     chan struct{} // has room for as many ports as may be tried at once, over all targets
	// first are the TCP ports that are tried before all others. sent is closed once what's known of them has been
	// sent, and nil if there's nothing to send.
	first *contract.PortSet
	sent  chan struct{}
	// listens reports whether a TCP port is only listened to. nil: that's as usual.
	listens func(port uint16) bool

	begun   bool
	refused enrichv1.TargetRefusal
	stopped bool // the host doesn't answer any more
	started time.Time
	trying  sync.WaitGroup

	mu        sync.Mutex
	partly    bool // something couldn't be tried
	skipped   bool // a port wasn't tried, because too many others are open
	doubtful  bool // it could be a machine, for all that its ports say
	machine   bool // it is one: a port of one is open
	responded bool
	tcp, udp  ports
	services  []*enrichv1.Service
	standIns  []*enrichv1.StandIn
	// sshAsked is when an SSH server was asked whether the host is there.
	sshAsked []time.Time
}

type ports struct{ attempted, closed contract.PortSet }

// begin finds out whether the target may be connected to, and is where it starts.
func (s *scanner) begin(ctx context.Context) bool {
	if !s.begun {
		s.begun = true
		ip, _ := contract.Addr(s.on.GetIp())
		s.refused = s.refuses(ctx, ip)
		s.started = time.Now()
	}
	return s.refused == enrichv1.TargetRefusal_TARGET_REFUSAL_UNSPECIFIED
}

// refuses returns why the target is left alone, if it is.
func (s *scanner) refuses(ctx context.Context, ip netip.Addr) enrichv1.TargetRefusal {
	err := s.dialer.Check(ip)
	if _, ok := errors.AsType[*dial.RefusedError](err); !ok {
		// Any other error passes, and this waits until it does. By then, there may be a refusal.
		err = s.dialer.Route(ctx, ip)
	}
	if errors.Is(err, dial.ErrTooFar) {
		s.log.Info("a job has a target that would have to be on the same network, and there's a router in between", "job", s.job.GetJobId(), "target", ip)
		return enrichv1.TargetRefusal_TARGET_REFUSAL_TOO_FAR
	}
	if refused, ok := errors.AsType[*dial.RefusedError](err); ok {
		s.log.Warn("a job has a target that can't be connected to", "job", s.job.GetJobId(), "error", err)
		switch refused.Why {
		case dial.Excluded:
			return enrichv1.TargetRefusal_TARGET_REFUSAL_EXCLUDED
		case dial.Guarded:
			return enrichv1.TargetRefusal_TARGET_REFUSAL_GUARDED
		}
		return enrichv1.TargetRefusal_TARGET_REFUSAL_FORBIDDEN
	}
	if errors.Is(err, dial.ErrNoRoute) {
		// Trying again won't help until someone changes the host, and the device's other addresses
		// can still be done.
		s.log.Warn("a job has a target that can't be reached from here", "job", s.job.GetJobId(), "target", ip, "error", err)
		return enrichv1.TargetRefusal_TARGET_REFUSAL_UNREACHABLE
	}
	return enrichv1.TargetRefusal_TARGET_REFUSAL_UNSPECIFIED
}

// target returns what it found out, and whether it tried everything. It scans until ctx is over, and has
// until all is to compare what it found.
func (s *scanner) target(ctx, all context.Context) (r *enrichv1.TargetResult, whole bool) {
	r = &enrichv1.TargetResult{Ip: s.on.GetIp(), Generation: s.on.GetGeneration()}
	if !s.begin(ctx) {
		r.Refusal = s.refused
		return r, true
	}
	whole = s.scan(ctx)
	if d, ok := s.dialer.(interface{ Near(ip netip.Addr) string }); ok {
		ip, _ := contract.Addr(s.on.GetIp())
		why := d.Near(ip)
		s.log.Debug("where a host is", "job", s.job.GetJobId(), "target", ip, "near", why != "", "because", cmp.Or(why, "nothing shows that no router is in between"))
	}
	if s.sent != nil {
		<-s.sent // so that the results are in order, and nobody reads the services any more
	}
	s.doubtful = s.mayBeMachine()
	ip, _ := contract.Addr(s.on.GetIp())
	compared, err := s.compare(all, ip, s.on)
	if err != nil {
		s.log.Error("a job doesn't say which ports are the target's own", "job", s.job.GetJobId(), "error", err) // CheckJob should have
	}
	whole = whole && compared
	s.doubtful = s.doubtful || hidesMachine(s.standIns)
	s.times(r)
	r.Responded, r.Services, r.StandIns, r.StoppedAnswering = s.responded, s.services, s.standIns, s.stopped
	r.Tcp = &enrichv1.Attempts{Attempted: s.tcp.attempted.Ranges(), Closed: s.tcp.closed.Ranges()}
	r.Udp = &enrichv1.Attempts{Attempted: s.udp.attempted.Ranges(), Closed: s.udp.closed.Ranges()}
	return r, whole
}

// mayBeMachine reports whether a port of a machine is open, or could be without anybody knowing. It has to come before
// the comparison: a firewall that takes every connection hides such a port among all the others, and the comparison
// takes out what says nothing.
func (s *scanner) mayBeMachine() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.machine = slices.ContainsFunc(s.services, func(one *enrichv1.Service) bool { return ofMachine(one.GetTransport(), one.GetPort()) })
	return s.skipped || len(s.services) >= maxOpen || s.machine
}

// hidesMachine reports whether something else answers where a machine's port could be. Zero is for every port.
func hidesMachine(standIns []*enrichv1.StandIn) bool {
	return slices.ContainsFunc(standIns, func(one *enrichv1.StandIn) bool {
		return one.GetPort() == 0 || ofMachine(one.GetTransport(), one.GetPort())
	})
}

func ofMachine(transport enrichv1.Transport, port uint32) bool {
	return transport == enrichv1.Transport_TRANSPORT_TCP && dial.Machine(uint16(port)) //nolint:gosec // this package set it
}

func (s *scanner) times(r *enrichv1.TargetResult) {
	r.StartedAt, r.FinishedAt = timestamppb.New(s.started), timestamppb.Now()
	if r.GetFinishedAt().AsTime().Before(r.GetStartedAt().AsTime()) {
		r.FinishedAt = r.GetStartedAt() // the clock was set back
	}
}

// open returns what's known by now of the ports that come first and are open, or nil if none is. It says nothing about any other
// port: whether one that didn't answer is worth a word depends on whether the host answers anything at all, and that
// isn't known before the end. It leaves out what may not be the target's own.
func (s *scanner) open(ctx context.Context) *enrichv1.TargetResult {
	r := &enrichv1.TargetResult{Ip: s.on.GetIp(), Generation: s.on.GetGeneration(), Responded: true}
	s.mu.Lock()
	for _, service := range s.services {
		// Some of the others may have been tried by now.
		if service.GetTransport() == enrichv1.Transport_TRANSPORT_TCP && s.first.Has(uint16(service.GetPort())) && //nolint:gosec // this package set it
			(!contract.Wordless(service) || s.last(placeOf(service).port) == enrichv1.Question_QUESTION_UNSPECIFIED) { // or it hasn't been asked yet
			known := proto.CloneOf(service)
			known.Unfinished = known.GetUnfinished() || s.wantsName(known) // it's asked by name at the end
			r.Services = append(r.Services, known)
		}
	}
	s.mu.Unlock()
	r.Services = s.likelyOwn(ctx, r.GetServices())
	if len(r.GetServices()) == 0 {
		return nil
	}
	open := &contract.PortSet{}
	for _, service := range r.GetServices() {
		open.Add(uint16(service.GetPort())) //nolint:gosec // this package set it
	}
	s.times(r)
	r.Tcp, r.Udp = &enrichv1.Attempts{Attempted: open.Ranges()}, &enrichv1.Attempts{}
	return r
}

// tryFirst tries the ports that come first, and returns once each of them has answered, or hasn't in time. known is
// closed when it's also known what's behind them.
func (s *scanner) tryFirst(ctx context.Context) (known <-chan struct{}) {
	ip, _ := contract.Addr(s.on.GetIp())
	var dialed, asked sync.WaitGroup
	var tasks []func() bool
	for _, port := range s.first.List() {
		dialed.Add(1)
		asked.Add(1)
		tasks = append(tasks, func() bool {
			defer asked.Done()
			return s.tryTCP(ctx, netip.AddrPortFrom(ip, port), dialed.Done)
		})
	}
	s.run(tasks)
	dialed.Wait()
	done := make(chan struct{})
	go func() { asked.Wait(); close(done) }()
	return done
}

// scan tries everything that hasn't been tried, and reports whether nothing is missing. Now and then it makes sure that the
// host still answers. If it doesn't, that's the end.
func (s *scanner) scan(ctx context.Context) (whole bool) {
	ip, _ := contract.Addr(s.on.GetIp())
	profile, watch := s.job.GetProfile(), s.newWatch()
	var tasks []func() bool
	for _, probe := range profile.GetUdpProbes() {
		tasks = append(tasks, func() bool {
			if !watch.goesOn(ctx) {
				return true
			}
			ok := s.askUDP(ctx, ip, probe)
			watch.tried(ctx, ip)
			return ok
		})
	}
	tcp, err := contract.PortsIn(profile.GetTcpPorts())
	if err != nil {
		return false
	}
	for _, port := range tcp.List() {
		if !s.first.Has(port) {
			tasks = append(tasks, func() bool {
				if !watch.goesOn(ctx) {
					return true // the last sign of life says how far it got
				}
				ok := s.tryTCP(ctx, netip.AddrPortFrom(ip, port), func() {})
				watch.tried(ctx, ip)
				return ok
			})
		}
	}
	s.run(tasks)
	s.trying.Wait()
	watch.end(ctx, ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	// Without a last sign of life, nobody knows what became of the ports since the one before. One of a machine can be among
	// them, so this must not look like a scan that got to its end.
	return !s.partly && !s.stopped && !watch.unsure
}

// run does some tasks, as many at a time as the profile allows. Each of them returns at once when the scan's time is
// up, and says whether it could do what it's for. trying is done when all of them are.
func (s *scanner) run(tasks []func() bool) {
	// In no particular order, so that a job that's cut short tries different ports each time.
	rand.Shuffle(len(tasks), func(i, j int) { tasks[i], tasks[j] = tasks[j], tasks[i] })
	queue := make(chan func() bool, len(tasks))
	for _, task := range tasks {
		queue <- task
	}
	close(queue)
	for range min(int(s.job.GetProfile().GetConcurrency()), len(tasks)) {
		s.trying.Go(func() {
			for task := range queue {
				if !task() {
					s.mu.Lock()
					s.partly = true
					s.mu.Unlock()
				}
			}
		})
	}
}

// tryTCP reports whether the port was tried, and if it's open, whether there was time to find out
// what it is. dialed is called once it's known whether it's open.
func (s *scanner) tryTCP(ctx context.Context, to netip.AddrPort, dialed func()) bool {
	dialed = sync.OnceFunc(dialed)
	defer dialed()
	// Only for as long as it's really at it. While the target is waited for, the job's others go on.
	s.busy <- struct{}{}
	defer func() { <-s.busy }()
	if ctx.Err() != nil {
		return false
	}
	if s.full() {
		s.mu.Lock()
		s.skipped = true
		s.mu.Unlock()
		return true
	}
	conn, err := s.dialer.TCP(ctx, to)
	dialed()
	if errors.Is(err, dial.ErrReset) {
		s.found(&s.tcp, &enrichv1.Service{}, enrichv1.Transport_TRANSPORT_TCP, to.Port(), time.Now())
		return true
	}
	if err != nil {
		return s.note(&s.tcp, to.Port(), err)
	}
	observed := time.Now()
	service := &enrichv1.Service{}
	if s.job.GetProfile().GetIdentify() {
		s.guard(to.String(), func() { service = s.identify(s.prober)(ctx, conn, to) })
	}
	_ = conn.Close() // a second time, usually
	s.cutOff(ctx, to.Addr(), service)
	s.found(&s.tcp, service, enrichv1.Transport_TRANSPORT_TCP, to.Port(), observed)
	return ctx.Err() == nil
}

// cutOff marks a service whose probe didn't get to its end, because of the job or because the
// connection was cut by an exclusion.
func (s *scanner) cutOff(ctx context.Context, ip netip.Addr, service *enrichv1.Service) {
	if service != nil && (ctx.Err() != nil || s.dialer.Check(ip) != nil) {
		service.Unfinished = true
	}
}

// askUDP reports whether the probe was sent, and if there was an answer, whether there was time to
// read it all.
func (s *scanner) askUDP(ctx context.Context, ip netip.Addr, probe enrichv1.UdpProbe) bool {
	s.busy <- struct{}{}
	defer func() { <-s.busy }()
	port := contract.UDPPort(probe)
	if ctx.Err() != nil || port == 0 {
		return false // it's a probe that only newer workers know
	}
	var service *enrichv1.Service
	err := errors.New("the probe failed")
	observed := time.Now()
	s.guard(probe.String(), func() { service, err = s.prober.UDP(ctx, ip, probe) })
	if err != nil {
		return s.note(&s.udp, port, err)
	}
	s.cutOff(ctx, ip, service)
	s.found(&s.udp, service, enrichv1.Transport_TRANSPORT_UDP, port, observed)
	return ctx.Err() == nil
}

// guard keeps a mistake in a probe, which a device might have found, from taking the worker
// down.
func (s *scanner) guard(what string, f func()) {
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("a probe crashed", "job", s.job.GetJobId(), "on", what, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
		}
	}()
	f()
}

func (s *scanner) full() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.services) >= maxOpen
}

// note writes down why a port isn't open. It reports whether that says anything about the
// port.
func (s *scanner) note(p *ports, port uint16, err error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case errors.Is(err, dial.ErrClosed):
		p.attempted.Add(port)
		p.closed.Add(port)
		s.responded = true
		return true
	case errors.Is(err, dial.ErrSilent):
		p.attempted.Add(port)
		return true
	}
	s.log.Debug("couldn't try a port", "job", s.job.GetJobId(), "port", port, "error", err)
	return false
}

func (s *scanner) found(p *ports, service *enrichv1.Service, transport enrichv1.Transport, port uint16, at time.Time) {
	if service == nil {
		service = &enrichv1.Service{}
	}
	service.Port, service.Transport, service.ObservedAt = uint32(port), transport, timestamppb.New(at)
	s.fit(service)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.responded = true
	p.attempted.Add(port)
	s.services = append(s.services, service)
}

// fit makes a service fit to be sent. If there's something wrong with it that nobody has thought of,
// only its details are lost, and not everything else in the result.
func (s *scanner) fit(service *enrichv1.Service) {
	contract.Tidy(service)
	err := contract.CheckService(service)
	if err != nil && service.GetScreenshot() != nil {
		// It may only be the picture.
		s.log.Error("left out the picture of a service", "job", s.job.GetJobId(), "port", service.GetPort(), "error", err)
		service.Screenshot = nil
		err = contract.CheckService(service)
	}
	if err != nil && len(service.GetAbout())+len(service.GetAsked()) > 0 {
		// Or what it tells of other things.
		s.log.Error("left out what a service tells of the things behind it", "job", s.job.GetJobId(), "port", service.GetPort(), "error", err)
		service.About, service.Asked, service.AboutLooked = nil, nil, false
		err = contract.CheckService(service)
	}
	if err != nil {
		s.log.Error("left out the details of a service", "job", s.job.GetJobId(), "port", service.GetPort(), "error", err)
		port, transport, at := service.GetPort(), service.GetTransport(), service.GetObservedAt()
		proto.Reset(service)
		service.Port, service.Transport, service.ObservedAt, service.Unfinished = port, transport, at, true
	}
}

// split cuts a target's result into parts that are small enough to send. A port is in only one
// of them, together with everything about it.
func split(r *enrichv1.TargetResult) []*enrichv1.TargetResult {
	parts := []*enrichv1.TargetResult{r}
	size := 0
	sites := proto.Size(&enrichv1.TargetResult{Sites: r.GetSites()})
	theirs := func(s *enrichv1.Service) bool { // the web server that has the sites
		return len(r.GetSites()) > 0 && s.GetTransport() == enrichv1.Transport_TRANSPORT_TCP && s.GetPort() == r.GetSites()[0].GetPort()
	}
	for i, s := range r.GetServices() {
		n := proto.Size(s)
		if theirs(s) {
			n += sites
		}
		if size > 0 && size+n > partSize {
			rest := &enrichv1.TargetResult{
				Ip: r.GetIp(), Generation: r.GetGeneration(), Responded: r.GetResponded(),
				StartedAt: r.GetStartedAt(), FinishedAt: r.GetFinishedAt(), Services: r.GetServices()[i:],
				StandIns: r.GetStandIns(), Screens: r.GetScreens(), Cameras: r.GetCameras(), // each part is applied by itself, and has to know
			}
			if slices.ContainsFunc(rest.GetServices(), theirs) {
				rest.Sites, rest.AskedNobody, r.Sites, r.AskedNobody = r.GetSites(), r.GetAskedNobody(), nil, false
			}
			r.Services = r.GetServices()[:i]
			rest.Tcp, r.Tcp = divide(r.GetTcp(), rest.GetServices(), enrichv1.Transport_TRANSPORT_TCP)
			rest.Udp, r.Udp = divide(r.GetUdp(), rest.GetServices(), enrichv1.Transport_TRANSPORT_UDP)
			return append(parts, split(rest)...)
		}
		size += n
	}
	return parts
}

// divide moves the attempts on the ports of some services out of a.
func divide(a *enrichv1.Attempts, services []*enrichv1.Service, transport enrichv1.Transport) (moved, rest *enrichv1.Attempts) {
	theirs := &contract.PortSet{}
	for _, s := range services {
		if s.GetTransport() == transport {
			theirs.Add(uint16(s.GetPort())) //nolint:gosec // this package set it
		}
	}
	others := &contract.PortSet{}
	attempted, _ := contract.PortsIn(a.GetAttempted()) // this package made the list
	for _, p := range attempted.List() {
		if !theirs.Has(p) {
			others.Add(p)
		}
	}
	return &enrichv1.Attempts{Attempted: theirs.Ranges()}, &enrichv1.Attempts{Attempted: others.Ranges(), Closed: a.GetClosed()}
}
