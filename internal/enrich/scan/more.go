package scan

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

const (
	// maxSilent is how many ports of a device get further questions in one scan, and silentAtOnce how many at a time. The
	// others have their turn at the next ones.
	maxSilent    = 16
	silentAtOnce = 4
)

// questionsFor returns what the job has for a TCP port on top of the usual, if that belongs to this address.
func (s *scanner) questionsFor(port uint16) (questions []enrichv1.Question, protocol string) {
	for _, k := range s.job.GetKnownPorts() {
		if k.GetTransport() == enrichv1.Transport_TRANSPORT_TCP && k.GetPort() == uint32(port) {
			if len(k.GetAt()) > 0 && !slices.ContainsFunc(k.GetAt(), func(ip []byte) bool { return bytes.Equal(ip, s.on.GetIp()) }) {
				return nil, ""
			}
			return k.GetQuestions(), k.GetProtocol()
		}
	}
	return nil, ""
}

// last returns the question that a port answered the last time, if it's one that nobody would ask there otherwise. In the
// first pass, such a port is only listened to, or a database would get a web request every day. Its own question comes in
// the second one, once it's known that nothing about the device speaks against that.
func (s *scanner) last(port uint16) enrichv1.Question {
	questions, protocol := s.questionsFor(port)
	q := contract.QuestionFor(protocol)
	if q == enrichv1.Question_QUESTION_UNSPECIFIED || !slices.Contains(questions, q) || dial.ReadOnly(port) || s.prober.Usual(port, q) {
		return enrichv1.Question_QUESTION_UNSPECIFIED
	}
	return q
}

// onlyListens reports whether nothing is sent to a port in the first pass.
func (s *scanner) onlyListens(port uint16) bool {
	return s.listens != nil && s.listens(port) || s.last(port) != enrichv1.Question_QUESTION_UNSPECIFIED
}

// identify returns how an open port is asked in the first pass.
func (s *scanner) identify(p Prober) func(context.Context, net.Conn, netip.AddrPort) *enrichv1.Service {
	return func(ctx context.Context, conn net.Conn, to netip.AddrPort) *enrichv1.Service {
		if s.onlyListens(to.Port()) {
			return p.Listen(ctx, conn, to)
		}
		return p.TCP(ctx, conn, to)
	}
}

// isSilent reports whether a port took the connection, and said nothing to anything, and the job has more for it.
func (s *scanner) isSilent(service *enrichv1.Service) bool {
	if service.GetTransport() != enrichv1.Transport_TRANSPORT_TCP || !contract.Wordless(service) || service.GetUnfinished() || !s.job.GetProfile().GetIdentify() {
		return false
	}
	port := placeOf(service).port
	questions, _ := s.questionsFor(port)
	return len(questions) > 0 && !dial.ReadOnly(port)
}

func (s *scanner) hasSilent(found *enrichv1.TargetResult) bool {
	return slices.ContainsFunc(found.GetServices(), s.isSilent)
}

// unasked marks the ports that have only been listened to, and that nobody has asked after all. What's known of them stays.
func (s *scanner) unasked(found *enrichv1.TargetResult) {
	for _, service := range found.GetServices() {
		if s.isSilent(service) && len(service.GetSettled()) == 0 && s.last(placeOf(service).port) != enrichv1.Question_QUESTION_UNSPECIFIED {
			service.Unfinished = true
		}
	}
}

// askSilent asks the ports of a device that have said nothing what the job has for them. It has to come after every port
// of every address was tried, and only if none is a machine's. What a port was the last time is asked at each address
// where it was that. Any other one that's silent at several addresses is asked at one of them, and at the others just what
// got an answer there.
func askSilent(ctx context.Context, found map[*scanner]*enrichv1.TargetResult) {
	type at struct {
		*scanner
		service *enrichv1.Service
	}
	ports := map[uint16][]at{}
	for s, target := range found {
		for _, service := range target.GetServices() {
			if s.isSilent(service) {
				port := placeOf(service).port
				ports[port] = append(ports[port], at{s, service})
			}
		}
	}
	var known, others []uint16
	for port, where := range ports {
		slices.SortFunc(where, func(a, b at) int { return bytes.Compare(a.on.GetIp(), b.on.GetIp()) })
		if where[0].last(port) != enrichv1.Question_QUESTION_UNSPECIFIED {
			known = append(known, port)
		} else {
			others = append(others, port)
		}
	}
	slices.Sort(known)
	slices.Sort(others)
	slots := make(chan struct{}, silentAtOnce)
	var wg sync.WaitGroup
	for _, port := range slices.Concat(known, others[:min(len(others), maxSilent)]) {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			questions, _ := ports[port][0].questionsFor(port)
			for _, a := range ports[port] {
				if ctx.Err() != nil || len(questions) == 0 {
					return
				}
				last := a.last(port) != enrichv1.Question_QUESTION_UNSPECIFIED
				var by enrichv1.Question
				a.guard("further questions", func() { by = a.askMore(ctx, found[a.scanner], a.service, questions, last) })
				if last {
					continue
				}
				if questions = nil; by != enrichv1.Question_QUESTION_UNSPECIFIED {
					questions = []enrichv1.Question{by}
				}
			}
		})
	}
	wg.Wait()
}

// askMore asks a silent port, and fills in what that says. last says that it's the port's own question from the last time.
// Then it hasn't been asked anything else, and if it says nothing at all, it gets the usual now. It returns the question
// that got an answer from the target.
func (s *scanner) askMore(ctx context.Context, found *enrichv1.TargetResult, service *enrichv1.Service, questions []enrichv1.Question, last bool) enrichv1.Question {
	ip, _ := contract.Addr(s.on.GetIp())
	to := netip.AddrPortFrom(ip, placeOf(service).port)
	more := s.askAt(ctx, s.prober, to, questions)
	if ctx.Err() != nil || s.dialer.Check(ip) != nil {
		return enrichv1.Question_QUESTION_UNSPECIFIED // it may have been excluded meanwhile
	}
	key := question{space: s.job.GetAddressSpaceId(), place: placeOf(service), identify: true, more: more.By}
	again := func(ctx context.Context, to netip.AddrPort) *enrichv1.Service {
		return s.askAt(ctx, s.controls.Prober, to, []enrichv1.Question{more.By}).Service
	}
	if last && more.By == enrichv1.Question_QUESTION_UNSPECIFIED && len(more.Settled) > 0 {
		usually := func(ctx context.Context, d Dialer, p Prober, to netip.AddrPort) *enrichv1.Service {
			s.busy <- struct{}{}
			defer func() { <-s.busy }()
			conn, err := d.TCP(ctx, to)
			if err != nil {
				return nil
			}
			defer func() { _ = conn.Close() }()
			return p.TCP(ctx, conn, to)
		}
		if more.Service = usually(ctx, s.dialer, s.prober, to); more.Service != nil && contract.Wordless(more.Service) {
			more.Service = nil
		}
		again = func(ctx context.Context, to netip.AddrPort) *enrichv1.Service {
			return usually(ctx, s.controls.Dialer, s.controls.Prober, to)
		}
	}
	if more.Service != nil {
		switch s.itsOwn(ctx, to, key, more.Service, again) {
		case nobodyKnows:
			return enrichv1.Question_QUESTION_UNSPECIFIED // so it's asked again next time
		case somebodyElses:
			s.standsIn(found, service, more.Service)
			return enrichv1.Question_QUESTION_UNSPECIFIED
		}
		more.Service.Port, more.Service.Transport, more.Service.ObservedAt, more.Service.Compared = service.GetPort(), service.GetTransport(), service.GetObservedAt(), service.GetCompared()
		proto.Reset(service)
		proto.Merge(service, more.Service)
	}
	service.Settled = more.Settled
	if more.Service == nil {
		return enrichv1.Question_QUESTION_UNSPECIFIED
	}
	return more.By
}

func (s *scanner) askAt(ctx context.Context, p Prober, to netip.AddrPort, questions []enrichv1.Question) contract.More {
	s.busy <- struct{}{}
	defer func() { <-s.busy }()
	return p.More(ctx, to, questions)
}

// standsIn takes a port out of what was found at a target, because something else has answered there in its place.
func (s *scanner) standsIn(found *enrichv1.TargetResult, service, answer *enrichv1.Service) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ip, _ := contract.Addr(s.on.GetIp())
	found.Services = slices.DeleteFunc(slices.Clone(found.GetServices()), func(one *enrichv1.Service) bool { return one == service })
	s.tcp.attempted.Remove(placeOf(service).port)
	found.Tcp.Attempted = s.tcp.attempted.Ranges()
	found.Responded = len(found.GetServices())+len(s.tcp.closed.List())+len(s.udp.closed.List()) > 0
	found.StandIns = append(found.StandIns, &enrichv1.StandIn{
		Transport: service.GetTransport(), Port: service.GetPort(), ObservedAt: service.GetObservedAt(), Answer: contract.Likeness(answer, ip), Protocol: answer.GetProtocol(),
	})
}

type verdict int

const (
	nobodyKnows verdict = iota
	targets
	somebodyElses
)

// itsOwn finds out whose an answer is, by asking the controls the same. Whatever answers there as well isn't the target.
//
// Somebody can have taken a control's address since it was last swept, and nobody knows what that is. So they only get the
// question if every one of them takes a connection on the port: something that answers for everybody does so at each of them,
// and a single host only at its own. An address that no host can have is asked alone.
func (s *scanner) itsOwn(ctx context.Context, to netip.AddrPort, key question, answer *enrichv1.Service, ask func(context.Context, netip.AddrPort) *enrichv1.Service) verdict {
	if s.controls == nil || len(s.on.GetControls()) == 0 {
		return targets
	}
	usable, enough := s.usable(ctx, s.on, false)
	if slices.ContainsFunc(usable, func(c control) bool { return c.alone }) {
		usable = slices.DeleteFunc(usable, func(c control) bool { return !c.alone })
	}
	if ctx.Err() != nil {
		return nobodyKnows
	}
	if !enough || slices.ContainsFunc(usable, func(c control) bool { return !s.takes(ctx, netip.AddrPortFrom(c.ip, to.Port())) }) {
		return targets
	}
	want := contract.Likeness(answer, to.Addr())
	for _, c := range usable {
		key.ip = c.ip
		r := s.controls.Memory.once(ctx, key, false, func() reply {
			r := reply{at: time.Now()}
			s.guard("a further question to compare", func() {
				r.service = ask(ctx, netip.AddrPortFrom(c.ip, to.Port()))
				if r.state = silent; r.service != nil {
					r.state = open
				}
			})
			if ctx.Err() != nil {
				return reply{}
			}
			return r
		})
		if ctx.Err() != nil || r.state == unknown {
			return nobodyKnows
		}
		if r.state != open || !bytes.Equal(contract.Likeness(r.service, c.ip), want) {
			return targets
		}
	}
	return somebodyElses
}

// takes reports whether a control takes a connection on a port. It sends nothing.
func (s *scanner) takes(ctx context.Context, to netip.AddrPort) bool {
	if s.controls.Dialer.Check(to.Addr()) != nil {
		return false
	}
	s.busy <- struct{}{}
	defer func() { <-s.busy }()
	conn, err := s.controls.Dialer.TCP(ctx, to)
	if err == nil {
		_ = conn.Close()
	}
	return err == nil || errors.Is(err, dial.ErrReset)
}
