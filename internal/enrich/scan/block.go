package scan

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enrich/profile"
)

// A whole block is thousands of ports that nobody has a reason to expect anything on, at a device that may be fragile. So
// these hold for all of it:
//
//   - Everything goes through the block's own dialer, with its pace and its stops: ports, questions and comparisons.
//   - Once something stops it, nothing more is sent.
//   - What was tried only counts once the device itself has answered after it. That a question couldn't be asked is no
//     answer, and neither is what something else says in its place.
//   - If it left the last question unanswered, that may have been the block, whatever ended it.
//   - A port of a machine or a printer ends it.

const (
	// maxBlockWordless is the most open ports in a block that say nothing before the block aborts
	// as a host/firewall that takes every connection (0 services stored).
	maxBlockWordless = 32
	// earlySilentCheck asks for an early sign of life after this many consecutive silent attempts
	// before the first good sign-of-life check in the block has succeeded.
	earlySilentCheck = 60
	// stopLook is how often a block looks whether it may go on, besides before each connection. It's what ends the
	// connections that are open, and the pauses between two questions.
	stopLook = 250 * time.Millisecond
)

// Block is what a whole block connects with and asks with. Everything in it goes by the block's own pace, and by what's
// off for whole blocks.
type Block struct {
	Dialer   Dialer
	Prober   Prober
	Controls *Controls
}

// Blocks is a Dialer that has others for whole blocks. listens says on which ports nothing may be written.
type Blocks interface {
	ForBlock(job *enrichv1.Job, listens func(port uint16) bool) Block
}

// blockWith returns what a job's block works with. Only the dialers of tests have nothing of their own for it.
func blockWith(job *enrichv1.Job, d Dialer, p Prober, controls *Controls) Block {
	if own, ok := d.(Blocks); ok {
		return own.ForBlock(job, listensOn(job.GetBlock()))
	}
	return Block{d, p, controls}
}

// listensOn returns the ports of a block that are only listened to.
func listensOn(b *enrichv1.Block) func(uint16) bool {
	return func(port uint16) bool {
		return dial.ReadOnly(port) || b.GetListenOnly() && !profile.IsUsualTCP(port)
	}
}

// checkBlockAllowed verifies block-only stops (and 75s stale CheckWorker) if the dialer supports it.
func checkBlockAllowed(d Dialer, ip netip.Addr) error {
	if bg, ok := d.(interface{ CheckBlock(netip.Addr) error }); ok {
		return bg.CheckBlock(ip)
	}
	return d.Check(ip)
}

func isBlockStopErr(err error) bool {
	return errors.Is(err, dial.ErrBlockStopped) || errors.Is(err, dial.ErrOutdated)
}

// otherwise are the protocols that show that a port is no machine's or printer's after all, such as an SSH server on 2222.
// Telnet isn't one: that's what an adapter with a serial port behind it speaks.
var otherwise = []string{"ssh", "http", "ftp", "smtp", "pop3", "imap", "sieve", "mysql", "vnc", "rsync", "irc", "nntp", "mpd", "asterisk-ami"}

// endsBlocks reports whether a port with this protocol says that the device is one that gets no blocks.
func endsBlocks(port uint16, protocol string) bool {
	return dial.ReadOnly(port) && !slices.Contains(otherwise, protocol)
}

// knownForNone reports whether a port that the job knows of the device says so. It needn't be open now: a controller
// refuses connections while its only one is taken.
func knownForNone(job *enrichv1.Job) bool {
	return slices.ContainsFunc(job.GetKnownPorts(), func(k *enrichv1.KnownPort) bool {
		return k.GetTransport() == enrichv1.Transport_TRANSPORT_TCP && endsBlocks(uint16(k.GetPort()), k.GetProtocol()) //nolint:gosec // CheckJob has looked
	})
}

// pickBlockTarget chooses ONE target for the whole-block phase after phase 1:
// an address that answered in phase 1 (or any non-refused target if eyeSaw), IPv4 before IPv6,
// preserving the server's order (longest-held first). Returns nil if phase 1 saw any machine/medical/printer port.
// An address where ports are known and none is open any more isn't one: see lostAll.
func pickBlockTarget(scanners []*scanner, eyeSaw bool) *scanner {
	for _, s := range scanners {
		if s.doubtful || hasRawPrinter(s) || knownForNone(s.job) {
			return nil
		}
	}
	for _, wantV4 := range []bool{true, false} {
		for _, s := range scanners {
			if s.refused != enrichv1.TargetRefusal_TARGET_REFUSAL_UNSPECIFIED || !s.responded && !eyeSaw || lostAll(s.job, s.on, s.signs()) {
				continue
			}
			if ip, ok := contract.Addr(s.on.GetIp()); ok && ip.Is4() == wantV4 {
				return s
			}
		}
	}
	return nil
}

// hasRawPrinter reports whether phase 1 saw an open raw printing port that did not identify as another service.
func hasRawPrinter(s *scanner) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.services, func(svc *enrichv1.Service) bool {
		port := uint16(svc.GetPort()) //nolint:gosec // port set by scanner
		return svc.GetTransport() == enrichv1.Transport_TRANSPORT_TCP && dial.Printer(port) && endsBlocks(port, svc.GetProtocol())
	})
}

// lostAll reports whether TCP ports of the device are known at an address, and none of them is open any more. Then most
// likely a security system has shut the worker out, and answers in the device's name. More connections would only prolong
// that, and nothing that's refused says anything about the device.
func lostAll(job *enrichv1.Job, on *enrichv1.Target, g signs) bool {
	return len(g.open) == 0 && slices.ContainsFunc(job.GetKnownPorts(), func(k *enrichv1.KnownPort) bool { return knownAt(k, on) })
}

// knownAt reports whether a port is a TCP port that's known at an address.
func knownAt(k *enrichv1.KnownPort, on *enrichv1.Target) bool {
	return k.GetTransport() == enrichv1.Transport_TRANSPORT_TCP &&
		(len(k.GetAt()) == 0 || slices.ContainsFunc(k.GetAt(), func(ip []byte) bool { return bytes.Equal(ip, on.GetIp()) }))
}

// RefusedBlock is the result of a block that nothing was tried in.
func RefusedBlock(job *enrichv1.Job) *enrichv1.Result {
	return &enrichv1.Result{
		JobId: job.GetJobId(), DeviceId: job.GetDeviceId(), RunId: newRun(),
		Block: true, BlockNumber: job.GetBlock().GetNumber(), Outcome: enrichv1.JobOutcome_JOB_OUTCOME_REFUSED,
	}
}

// standaloneTarget is the address for a block without a first phase: IPv4 before IPv6, and then the server's order.
func standaloneTarget(job *enrichv1.Job) *enrichv1.Target {
	for _, wantV4 := range []bool{true, false} {
		for _, t := range contract.Targets(job) {
			if ip, ok := contract.Addr(t.GetIp()); ok && ip.Is4() == wantV4 {
				return t
			}
		}
	}
	return nil
}

// piece is some of a block's ports, and what came of them. It counts once the device has answered after it.
type piece struct {
	ports []uint16
	high  uint16 // the block is covered up to here with it

	attempted, closed contract.PortSet
	services          []*enrichv1.Service
}

// pieces cuts a block's ports into pieces, in order. There's always one, so that somebody asks for a sign of life.
func pieces(ports []uint16, end uint16) (list []*piece) {
	for chunk := range slices.Chunk(ports, pieceSize) {
		list = append(list, &piece{ports: slices.Clone(chunk), high: chunk[len(chunk)-1]})
	}
	if len(list) == 0 {
		list = append(list, &piece{})
	}
	list[len(list)-1].high = end
	return list
}

// blockScan is a whole block on its way.
type blockScan struct {
	*scanner
	ip netip.Addr
	at int // how many ports at a time
	// stop ends everything that the block does.
	stop context.CancelCauseFunc

	block sync.Mutex // for what's below
	g     signs
	alive bool // there has been a sign of life
	// missed says that the device has left a question unanswered, and has answered none since.
	missed bool
	// silentInRow is how many ports in a row haven't answered, and wordless how many open ones have said nothing.
	silentInRow, wordless int
	// pause is there while somebody asks for an early sign of life.
	pause chan struct{}
	// Why the block ends before its last port, besides stop: a port that only some devices have, too many open ports, a
	// device that doesn't answer any more, or something that couldn't be tried.
	endedBy     *enrichv1.Service
	takesAll    bool
	hung, stuck bool
}

// over reports whether the block ends here.
func (b *blockScan) over() bool { return b.endedBy != nil || b.takesAll || b.hung || b.stuck }

// runBlock executes the whole-block phase (either after phase 1 or standalone when job.Block.Only is true).
// It always emits results under a fresh run_id with Block=true so phase 1's end is never followed by more
// parts of the same run.
func runBlock(ctx context.Context, job *enrichv1.Job, phase1 *scanner, with Block, log *slog.Logger, send func(*enrichv1.Result) error) error {
	spec := job.GetBlock()
	target := standaloneTarget(job)
	if phase1 != nil {
		target = phase1.on
	}
	runID, part := newRun(), uint32(0)
	var failed error
	emit := func(r *enrichv1.Result) {
		r.JobId, r.DeviceId, r.RunId, r.Part = job.GetJobId(), job.GetDeviceId(), runID, part
		r.Block, r.BlockNumber, r.BlockIp = true, spec.GetNumber(), target.GetIp()
		part++
		if failed == nil {
			failed = send(r)
		}
	}
	ip, ok := contract.Addr(target.GetIp())
	if !ok || knownForNone(job) {
		emit(RefusedBlock(job))
		return failed
	}
	skip, err := contract.PortsIn(spec.GetSkipPorts())
	if err != nil {
		return err // it has been checked
	}

	// Check block-only stops before connecting to anything.
	if err := checkBlockAllowed(with.Dialer, ip); isBlockStopErr(err) {
		emit(&enrichv1.Result{Outcome: enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT, BlockStopped: true})
		return failed
	} else if refused, ok := errors.AsType[*dial.RefusedError](err); ok {
		tr := &enrichv1.TargetResult{Ip: target.GetIp(), Generation: target.GetGeneration(), Refusal: enrichv1.TargetRefusal_TARGET_REFUSAL_FORBIDDEN}
		switch refused.Why {
		case dial.Excluded:
			tr.Refusal = enrichv1.TargetRefusal_TARGET_REFUSAL_EXCLUDED
		case dial.Guarded:
			tr.Refusal = enrichv1.TargetRefusal_TARGET_REFUSAL_GUARDED
		}
		emit(&enrichv1.Result{Targets: []*enrichv1.TargetResult{tr}})
		emit(RefusedBlock(job))
		return failed
	}

	limit := spec.GetTimeLimit().AsDuration()
	if limit <= 0 {
		limit = job.GetProfile().GetTimeLimit().AsDuration()
	}
	limited, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	// all ends with the reason as soon as the block may not go on.
	all, stop := context.WithCancelCause(limited)
	defer stop(nil)
	go func() {
		tick := time.NewTicker(stopLook)
		defer tick.Stop()
		for {
			select {
			case <-all.Done():
				return
			case <-tick.C:
				if err := checkBlockAllowed(with.Dialer, ip); err != nil {
					stop(err)
				}
			}
		}
	}()
	// Some of the time is for comparing, as in Run.
	trying, done := context.WithTimeout(all, limit-min(compareFor, limit/10))
	defer done()

	at := max(1, int(spec.GetConcurrency()))
	if spec.GetConcurrency() == 0 {
		at = max(1, int(job.GetProfile().GetConcurrency()))
	}
	b := &blockScan{ip: ip, at: at, stop: stop, scanner: &scanner{
		job: job, on: target, dialer: with.Dialer, prober: with.Prober, controls: with.Controls, log: log,
		busy: make(chan struct{}, at), first: &contract.PortSet{}, started: time.Now(), listens: listensOn(spec),
	}}
	if phase1 != nil {
		b.g, b.sshAsked = phase1.signs(), slices.Clone(phase1.sshAsked)
		if b.g.ssh {
			b.askedSSH() // to find out what it is
		}
	} else {
		// Whether the host is near is found out with the standard ports for that, which the block may not have.
		if kn, ok := with.Dialer.(interface {
			KnockNear(context.Context, netip.Addr)
		}); ok {
			kn.KnockNear(trying, ip)
		}
		b.g = b.knownSigns(trying)
	}
	if all.Err() == nil && (!b.g.any() && !spec.GetEyeSaw() || lostAll(job, target, b.g)) {
		emit(RefusedBlock(job))
		return failed
	}

	var ports []uint16
	for p := spec.GetStartPort(); p <= spec.GetEndPort(); p++ {
		port := uint16(p) //nolint:gosec // CheckJob has looked
		if !skip.Has(port) && (phase1 == nil || !phase1.tcp.attempted.Has(port)) {
			ports = append(ports, port)
		}
	}
	covered, triedTo, whole := uint16(0), uint16(0), true
	// waiting are the pieces that only count once an SSH server has answered after them.
	var waiting []*piece
	list := pieces(ports, uint16(spec.GetEndPort())) //nolint:gosec // likewise
	for i, p := range list {
		b.try(trying, p)
		if whole = trying.Err() == nil && !b.over(); !whole {
			break
		}
		if !b.g.any() {
			// An eye had seen it, and nothing here has answered. It may be there and drop everything, or this was too much
			// for it. Only the eye can tell.
			triedTo, whole = p.high, false
			break
		}
		var later bool
		if whole, later = b.confirmed(trying, i == len(list)-1); !whole {
			break
		}
		if waiting = append(waiting, p); later {
			continue
		}
		covered = p.high
		for _, p := range waiting {
			b.commit(p)
		}
		waiting = nil
	}

	if err := checkBlockAllowed(with.Dialer, ip); err != nil {
		stop(err) // the last one to find out may have been a question whether the device is there
	}
	unchecked := len(b.g.open) == 0
	tr := &enrichv1.TargetResult{Ip: target.GetIp(), Generation: target.GetGeneration(), StoppedAnswering: b.missed, Tcp: &enrichv1.Attempts{}, Udp: &enrichv1.Attempts{}}
	if b.takesAll {
		covered, tr.Responded = 0, true
	} else {
		comparing := all
		if b.over() || b.missed {
			// The device has had enough, or gets nothing more. So this only goes by what's known already.
			var end context.CancelFunc
			comparing, end = context.WithCancel(all)
			end()
		}
		if to, told := b.compareBlock(comparing, covered); !told {
			covered, whole = to, false
		}
		if b.endedBy != nil {
			b.services = append(b.services, b.endedBy)
			b.tcp.attempted.Add(placeOf(b.endedBy).port)
		}
		tr.Services, tr.StandIns = b.services, b.standIns
		tr.Tcp = &enrichv1.Attempts{Attempted: b.tcp.attempted.Ranges(), Closed: b.tcp.closed.Ranges()}
		tr.Responded = b.responded || len(b.services) > 0
	}
	b.times(tr)
	why := context.Cause(all)
	about := func(r *enrichv1.Result) *enrichv1.Result {
		r.BlockCoveredTo, r.BlockTriedTo, r.BlockTakesEverything, r.BlockUnchecked = uint32(covered), uint32(triedTo), b.takesAll, unchecked
		r.BlockStopped, r.BlockEndedByPort = isBlockStopErr(why), b.endedBy.GetPort()
		return r
	}
	for _, p := range split(tr) {
		emit(about(&enrichv1.Result{Targets: []*enrichv1.TargetResult{p}}))
	}
	end := &enrichv1.Result{Outcome: enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE}
	if !whole || why != nil {
		end.Outcome = enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT
		// Whatever was hard on the device mustn't come again right away, even if the worker is being stopped just now.
		end.GivenBack = ctx.Err() != nil && !errors.Is(context.Cause(ctx), ErrCancelled) && !b.missed && b.endedBy == nil
	}
	emit(about(end))
	return failed
}

// try tries the ports of a piece, in no particular order.
func (b *blockScan) try(ctx context.Context, p *piece) {
	for {
		var left []uint16
		for _, port := range p.ports {
			if !p.attempted.Has(port) {
				left = append(left, port)
			}
		}
		if len(left) == 0 || ctx.Err() != nil || b.over() {
			return
		}
		rand.Shuffle(len(left), func(i, j int) { left[i], left[j] = left[j], left[i] })
		queue := make(chan uint16, len(left))
		for _, port := range left {
			queue <- port
		}
		close(queue)
		// It ends early if the block does, and also if a port turns up that could be a machine's. If that isn't one, the
		// rest has another turn. That port has had its own, so this comes to an end.
		these, cancel := context.WithCancel(ctx)
		var wg sync.WaitGroup
		for range min(b.at, len(left)) {
			wg.Go(func() {
				for port := range queue {
					if !b.goesOn(these) {
						return
					}
					b.port(ctx, these, cancel, p, port)
				}
			})
		}
		wg.Wait()
		cancel()
	}
}

// goesOn waits while somebody asks for a sign of life, and reports whether the next port may be tried.
func (b *blockScan) goesOn(ctx context.Context) bool {
	for {
		b.block.Lock()
		pause, over := b.pause, b.over()
		b.block.Unlock()
		if over || ctx.Err() != nil {
			return false
		}
		if pause == nil {
			return true
		}
		select {
		case <-pause:
		case <-ctx.Done():
			return false
		}
	}
}

// port tries one port. ctx is for the piece, and these for the ports that are tried at the same time, which cancel ends.
func (b *blockScan) port(ctx, these context.Context, cancel context.CancelFunc, p *piece, port uint16) {
	to := netip.AddrPortFrom(b.ip, port)
	b.busy <- struct{}{}
	conn, err := b.dialer.TCP(these, to)
	<-b.busy
	switch {
	case err == nil || errors.Is(err, dial.ErrReset):
		b.opened(ctx, these, cancel, p, conn, to)
	case errors.Is(err, dial.ErrClosed):
		b.block.Lock()
		defer b.block.Unlock()
		p.attempted.Add(port)
		p.closed.Add(port)
		b.silentInRow = 0
		if !b.g.any() || b.g.ssh && b.g.closed == 0 {
			b.g.closed = port
		}
	case errors.Is(err, dial.ErrSilent):
		b.block.Lock()
		p.attempted.Add(port)
		b.silentInRow++
		// An SSH server isn't asked that often. If there's nothing else, the pace follows it, see confirmed.
		early := b.silentInRow >= earlySilentCheck && b.pause == nil && b.g.any() && (!b.g.ssh || b.g.closed > 0 || !b.alive)
		if early {
			b.pause, b.silentInRow = make(chan struct{}), 0
		}
		b.block.Unlock()
		if early {
			b.confirmed(these, false)
			b.block.Lock()
			close(b.pause)
			b.pause = nil
			b.block.Unlock()
		}
	case these.Err() != nil:
	default:
		if _, refused := errors.AsType[*dial.RefusedError](err); refused || isBlockStopErr(err) {
			b.stop(err)
			return
		}
		b.log.Debug("couldn't try a port", "job", b.job.GetJobId(), "port", port, "error", err)
		b.block.Lock()
		b.stuck = true
		b.block.Unlock()
		cancel()
	}
}

// opened finds out what's behind an open port. conn is nil if it reset the connection.
func (b *blockScan) opened(ctx, these context.Context, cancel context.CancelFunc, p *piece, conn net.Conn, to netip.AddrPort) {
	port, service, observed := to.Port(), &enrichv1.Service{}, time.Now()
	mayEnd := dial.ReadOnly(port)
	if mayEnd {
		cancel() // nothing else goes there until it's known what this is
		these = ctx
	}
	if conn != nil {
		if b.job.GetProfile().GetIdentify() {
			b.guard(to.String(), func() { service = b.identify(b.prober)(these, conn, to) })
		}
		_ = conn.Close()
		if these.Err() != nil {
			return // it wasn't heard to the end. If the block goes on, the port has another turn
		}
	}
	if service == nil {
		service = &enrichv1.Service{}
	}
	service.Port, service.Transport, service.ObservedAt = uint32(port), enrichv1.Transport_TRANSPORT_TCP, timestamppb.New(observed)
	if contract.Wordless(service) && b.last(port) != enrichv1.Question_QUESTION_UNSPECIFIED {
		service.Unfinished = true // its own question isn't for blocks, so what's known of it stays
	}
	b.fit(service)

	b.block.Lock()
	defer b.block.Unlock()
	b.silentInRow = 0
	if mayEnd && endsBlocks(port, service.GetProtocol()) {
		if b.endedBy == nil {
			b.endedBy = service
		}
		return
	}
	p.attempted.Add(port)
	p.services = append(p.services, service)
	if contract.Wordless(service) {
		if b.wordless++; b.wordless > maxBlockWordless {
			b.takesAll = true
			cancel()
		}
	}
	if (len(b.g.open) == 0 || b.g.ssh && !isSSH(service)) && conn != nil && !mayEnd && !b.inPlace(service) {
		closed := b.g.closed
		if b.g = signsAmong([]*enrichv1.Service{service}); b.g.ssh {
			b.g.closed = closed
			b.askedSSH() // to find out what it is
		} // or else a refused one is no sign any more, see asks
	}
}

// confirmed asks whether the device is still there, and again after a while. If it isn't, the block is over. last says that there's no piece
// after this one.
//
// If only an SSH server is open, that one is asked every sshEvery at most. In between, a refused port has to do. later says that it did: then
// the device hasn't hung, but it could be a security system that refuses in its name, and what has been tried only counts after the next
// answer of the SSH server. If nothing is refused either, the block waits here.
func (b *blockScan) confirmed(ctx context.Context, last bool) (yes, later bool) {
	b.block.Lock()
	g := b.g
	b.block.Unlock()
	ask := func() (sign, bool) { return b.asks(ctx, b.ip, g) }
	if g.ssh {
		if g.closed > 0 {
			ask = func() (sign, bool) { return b.asks(ctx, b.ip, signs{closed: g.closed}) }
			later = true
		}
		if wait := b.sshWait(1) - (sshWithin - sshEvery); !later || last || wait <= 0 {
			if later { // whether the host has hung is known sooner that way
				if said, missed := patiently(ctx, ask); said != aSign {
					return b.settles(ctx, said, missed), false
				}
			}
			later, ask = false, func() (sign, bool) { return b.askSSH(ctx, b.ip, g.open[0]) }
			select {
			case <-ctx.Done():
			case <-time.After(wait):
			}
		}
	}
	said, missed := patiently(ctx, ask)
	return b.settles(ctx, said, missed), later
}

// settles notes what came of a question for a sign of life.
func (b *blockScan) settles(ctx context.Context, said sign, missed bool) bool {
	b.block.Lock()
	defer b.block.Unlock()
	b.missed = said != aSign && (b.missed || missed)
	switch {
	case said == aSign:
		b.alive = true
	case said == noSign:
		b.hung = true
		b.log.Warn("a host has stopped answering in the middle of a whole block, so that ends here", "job", b.job.GetJobId(), "target", b.ip)
	case ctx.Err() == nil:
		b.stuck = true
	}
	return said == aSign
}

// commit adds what came of a piece to what counts.
func (b *blockScan) commit(p *piece) {
	for _, port := range p.attempted.List() {
		b.tcp.attempted.Add(port)
	}
	for _, port := range p.closed.List() {
		b.tcp.closed.Add(port)
	}
	b.services = append(b.services, p.services...)
	b.responded = b.responded || len(p.services)+len(p.closed.List()) > 0
}

// compareBlock takes out what isn't the device's. If there was no time to tell for a port, the block is only covered up to
// the one before it, so that the next one tries it again.
func (b *blockScan) compareBlock(ctx context.Context, covered uint16) (to uint16, whole bool) {
	found := slices.Clone(b.services)
	whole, err := b.compare(ctx, b.ip, b.on)
	if err != nil {
		b.log.Error("a job doesn't say which ports are the target's own", "job", b.job.GetJobId(), "error", err) // CheckJob should have
	}
	if whole {
		return covered, true
	}
	for _, service := range found {
		told := slices.Contains(b.services, service) || slices.ContainsFunc(b.standIns, func(s *enrichv1.StandIn) bool {
			return s.GetPort() == service.GetPort() || s.GetPort() == 0 && contract.Wordless(service)
		})
		if !told {
			covered = min(covered, placeOf(service).port-1)
		}
	}
	if uint32(covered) < b.job.GetBlock().GetStartPort() {
		covered = 0
	}
	return covered, false
}

// knownSigns finds ports that show whether the device is there for a block without a first phase, among those that the job
// knows. Those of machines are out by now, see knownForNone, and to one that's an SSH server, only a connection is made.
// One that's refused now is no sign, see lostAll.
func (b *blockScan) knownSigns(ctx context.Context) (g signs) {
	var known []*enrichv1.Service
	for _, k := range b.job.GetKnownPorts() {
		service := &enrichv1.Service{Transport: k.GetTransport(), Port: k.GetPort(), Protocol: k.GetProtocol()}
		if knownAt(k, b.on) && !b.inPlace(service) {
			known = append(known, service)
		}
	}
	slices.SortStableFunc(known, func(x, y *enrichv1.Service) int { return badSign(x) - badSign(y) })
	ctx = context.WithValue(ctx, signOfLife{}, true)
	var open []*enrichv1.Service
	for _, service := range known {
		if len(open) >= 2 || len(open) == 1 && (isSSH(service) || isSSH(open[0])) || ctx.Err() != nil {
			break
		}
		if isSSH(service) {
			b.askedSSH()
		}
		if conn, err := b.dialer.TCP(ctx, netip.AddrPortFrom(b.ip, placeOf(service).port)); err == nil {
			_ = conn.Close()
			open = append(open, service)
		}
	}
	return signsAmong(open)
}
