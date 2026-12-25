package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	// echoWait is how long an address has to answer an echo request before the next probe. An
	// answer that comes later, while other probes are running, still counts.
	echoWait = time.Second
	// echoAttempts and the second SYN of a connect are the retry that every address gets
	// before its silence counts as a miss.
	echoAttempts = 2
	// anchorAttempts is how often the anchor is probed before the path counts as broken.
	anchorAttempts = 2

	// sweepWorkers is how many addresses one sweep probes at the same time. A silent address
	// takes 13 seconds, and a /16 has to fit in half an hour.
	sweepWorkers = 1024
	// maxConnects is how many connects all sweeps together have open. Each takes a file
	// descriptor.
	maxConnects = 1024
)

// ipSweep looks for hosts in a routed range: an ICMP echo request to each address, and if
// that gets no reply, TCP connects until one is answered.
func (e *Engine) ipSweep(ctx context.Context, r *run) error {
	egress, err := e.checkRoute(r.host, r.rng)
	if err != nil {
		return err
	}
	r.egress = egress
	r.noteContainers(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE)
	p, err := e.openProber(e.clk)
	if err != nil {
		return err
	}
	s := &sweep{e: e, r: r, prober: p}
	err = s.run(ctx)
	lost, lostErr := p.lost()
	closeErr := p.close()

	rows := r.snapshot.GetIpSweep()
	rows.Rows = s.rows
	slices.SortFunc(rows.Rows, func(a, b *envelopev1.IpSweepRow) int { return bytes.Compare(a.Ip, b.Ip) })
	r.ipSweep.BlanketResponder = blanketResponder(r.rng.Prefix, s.probed, rows.Rows)
	switch {
	case err != nil:
	case lost > 0:
		// Any of them may have been an answer.
		err = fmt.Errorf("the host dropped %d ICMP messages that weren't read in time", lost)
	case s.unsent > 0:
		err = &runError{
			code:    envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE,
			msg:     fmt.Sprintf("the host couldn't send to %d addresses: %v", s.unsent, s.unsentWhy),
			subject: s.unsentTo.String(),
		}
	default:
		err = errors.Join(lostErr, closeErr)
	}
	if err != nil && e.known.wasBlanket(r.rng.ID) {
		// Too little may have been probed to tell. Until a whole sweep says otherwise, whoever
		// answered for the range last time still does.
		r.ipSweep.BlanketResponder = true
	}
	for _, row := range rows.Rows {
		// What a firewall says for the whole range doesn't show that there's a host to name.
		if row.TcpPort != nil && r.ipSweep.BlanketResponder {
			continue
		}
		ip, _ := netip.AddrFromSlice(row.Ip)
		e.names.found(routedPlace(r.rng.AddressSpaceID), ip, macAddr{}, row.AnsweredAt.AsTime())
	}
	if err != nil {
		return err
	}
	answered := s.answered()
	if r.ipSweep.BlanketResponder {
		// They say nothing about which hosts there are. If the firewall stops doing that, most of
		// them fall silent, and the path is fine.
		answered = nil
	}
	e.known.swept(r.rng.ID, answered, r.ipSweep.BlanketResponder, e.clk.Now())
	return nil
}

// A sweep is an IP sweep in progress.
type sweep struct {
	e      *Engine
	r      *run
	prober prober

	mu     sync.Mutex
	rows   []*envelopev1.IpSweepRow
	probed int
	// Addresses that a probe couldn't be sent to, because of the host and not the network.
	unsent    int
	unsentTo  netip.Addr // the first one
	unsentWhy error
}

// An unsentError is a probe that never left the host.
type unsentError struct{ err error }

func (e *unsentError) Error() string { return e.err.Error() }
func (e *unsentError) Unwrap() error { return e.err }

func pathError(format string, args ...any) error {
	return &runError{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_PATH, msg: fmt.Sprintf(format, args...)}
}

func (s *sweep) run(ctx context.Context) error {
	check := s.r.ipSweep.PathCheck
	var err error
	if check.AnsweredAtStart, err = s.anchorAnswers(ctx); err != nil {
		return err
	}
	if !check.AnsweredAtStart {
		return pathError("%v didn't answer before the sweep, so the range wasn't swept", s.r.rng.Anchor)
	}
	if err := s.probeAll(ctx); err != nil {
		return err
	}
	if check.AnsweredAtEnd, err = s.anchorAnswers(ctx); err != nil {
		return err
	}
	if !check.AnsweredAtEnd {
		return pathError("%v didn't answer after the sweep", s.r.rng.Anchor)
	}
	return s.collapsed()
}

func (s *sweep) anchorAnswers(ctx context.Context) (bool, error) {
	for range anchorAttempts {
		row, err := s.probe(ctx, s.r.rng.Anchor)
		if unsent := (*unsentError)(nil); errors.As(err, &unsent) {
			return false, &runError{
				code:    envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE,
				msg:     fmt.Sprintf("the host can't send to the anchor: %v", err),
				subject: s.r.rng.Anchor.String(),
			}
		}
		if errors.Is(err, errExcluded) {
			return false, fmt.Errorf("the anchor %v: %w", s.r.rng.Anchor, err)
		}
		if row != nil || err != nil {
			return row != nil, err
		}
	}
	return false, nil
}

// probeAll probes every address of the range that isn't excluded.
func (s *sweep) probeAll(ctx context.Context) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	next := make(chan netip.Addr)
	var workers sync.WaitGroup
	started := 0
	for ip := range hosts(s.r.rng.Prefix) {
		if s.r.gate.excluded.contains(ip) {
			continue
		}
		if started < sweepWorkers {
			started++
			workers.Go(func() {
				for ip := range next {
					if err := s.probeOne(ctx, ip); err != nil {
						cancel(err)
					}
				}
			})
		}
		select {
		case next <- ip:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(next)
	workers.Wait()
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return nil
}

func (s *sweep) probeOne(ctx context.Context, ip netip.Addr) error {
	row, err := s.probe(ctx, ip)
	unsent := (*unsentError)(nil)
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case errors.As(err, &unsent):
		if s.unsent++; s.unsent == 1 {
			s.unsentTo, s.unsentWhy = ip, unsent.err
		}
		return nil
	case err != nil:
		return err
	}
	s.probed++
	if row != nil {
		s.rows = append(s.rows, row)
	}
	return nil
}

// probe returns the first answer that an address gives, or nil if it gives none.
func (s *sweep) probe(ctx context.Context, ip netip.Addr) (*envelopev1.IpSweepRow, error) {
	gate, clk := s.r.gate, s.e.clk
	replies, done := s.prober.replies(ip)
	defer done()
	var sent [echoAttempts]time.Time
	echoed := func(r echoReply) *envelopev1.IpSweepRow {
		return sweepRow(ip, envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_ICMP_ECHO_REPLY, 0, sent[r.seq%echoAttempts], r.at)
	}
	for i := range uint16(echoAttempts) {
		if err := gate.clearEcho(ctx, ip); err != nil {
			return nil, err
		}
		sent[i] = clk.Now()
		if err := s.prober.echo(ip, i); err != nil {
			return nil, &unsentError{err}
		}
		over, stop := after(clk, echoWait)
		select {
		case r := <-replies:
			stop()
			return echoed(r), nil
		case <-over:
		case <-ctx.Done():
			stop()
			return nil, context.Cause(ctx)
		}
	}
	for _, port := range s.r.rng.TCPPorts {
		answer, at, err := s.connect(ctx, netip.AddrPortFrom(ip, port))
		select {
		case r := <-replies: // it's only slow
			return echoed(r), nil
		default:
		}
		if err != nil {
			return nil, err
		}
		if answer != noAnswer {
			return sweepRow(ip, answer, port, at, clk.Now()), nil
		}
	}
	return nil, nil
}

func (s *sweep) connect(ctx context.Context, to netip.AddrPort) (answer envelopev1.IpSweepAnswer, sent time.Time, err error) {
	select {
	case s.e.connects <- struct{}{}:
		defer func() { <-s.e.connects }()
	case <-ctx.Done():
		return noAnswer, sent, context.Cause(ctx)
	}
	if err := s.r.gate.clearConnect(ctx, to.Addr()); err != nil {
		return noAnswer, sent, err
	}
	sent = s.e.clk.Now()
	answer, err = s.prober.connect(ctx, to)
	if err != nil && ctx.Err() == nil {
		err = &unsentError{err}
	}
	return answer, sent, err
}

func sweepRow(ip netip.Addr, answer envelopev1.IpSweepAnswer, port uint16, sent, answered time.Time) *envelopev1.IpSweepRow {
	row := &envelopev1.IpSweepRow{
		Ip: ip.AsSlice(), Answer: answer,
		AnsweredAt: timestamppb.New(answered), RoundTrip: durationpb.New(max(answered.Sub(sent), 0)),
	}
	if port != 0 {
		row.TcpPort = new(uint32(port))
	}
	return row
}

func (s *sweep) answered() []netip.Addr {
	var all []netip.Addr
	for _, r := range s.rows {
		ip, _ := netip.AddrFromSlice(r.Ip)
		all = append(all, ip)
	}
	return all
}

const (
	// minCollapse is how many addresses have to have answered last time before the share that
	// still does says anything about the path.
	minCollapse = 8
	// collapseShare is the share that still answers when the path is fine. Below it, it's more
	// likely that the path is broken for most of the range than that so many hosts have left.
	collapseShare = 0.25
	// collapseMemory is how long the last whole sweep is compared with. If the range has
	// looked different for so long, that's what it looks like now.
	collapseMemory = 24 * time.Hour
)

// collapsed fails if far fewer of the addresses that answered last time did so now.
func (s *sweep) collapsed() error {
	last, at := s.e.known.lastSweep(s.r.rng.ID)
	last = slices.DeleteFunc(last, func(ip netip.Addr) bool {
		return !s.r.rng.Prefix.Contains(ip) || s.r.gate.excluded.contains(ip)
	})
	if len(last) < minCollapse || s.e.clk.Now().Sub(at) > collapseMemory {
		return nil
	}
	now := map[netip.Addr]bool{}
	for _, ip := range s.answered() {
		now[ip] = true
	}
	still := 0
	for _, ip := range last {
		if now[ip] {
			still++
		}
	}
	if float64(still) < collapseShare*float64(len(last)) {
		return pathError("only %d of the %d addresses that answered last time did", still, len(last))
	}
	return nil
}

// blanketResponder is whether the answers look like a firewall or a proxy speaking for the
// range: nearly every address answers, or most do and all in the same way over TCP. On a
// small range, that's normal.
func blanketResponder(p netip.Prefix, probed int, rows []*envelopev1.IpSweepRow) bool {
	const minProbed = 8
	if p.Bits() > 28 || probed < minProbed {
		return false
	}
	share := float64(len(rows)) / float64(probed)
	if share >= 0.9 {
		return true
	}
	if share < 0.75 || rows[0].TcpPort == nil {
		return false
	}
	return !slices.ContainsFunc(rows, func(r *envelopev1.IpSweepRow) bool {
		return r.Answer != rows[0].Answer || r.TcpPort == nil || *r.TcpPort != *rows[0].TcpPort
	})
}
