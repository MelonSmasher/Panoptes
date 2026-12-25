package scan

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

// Some small devices hang after a few hundred connections. And some security systems have enough of a worker after as many,
// and drop or refuse everything from then on in the devices' names. In both cases, going on does harm, and what comes
// out is wrong. So after every few ports, one has to answer that has answered before.

// pieceSize is how many ports are tried between two of those questions.
const pieceSize = 250

// patience is how long to wait before asking again if there's no answer. A host can be busy for a moment, with what
// was asked just now.
var patience = []time.Duration{10 * time.Second, time.Minute}

// signs are ports that show whether the host is there: those that were open, two at most, or else one that was refused.
type signs struct {
	open   []uint16
	closed uint16
	// ssh says that the one that's open is an SSH server's, and that there's no better one. Programs such as fail2ban shut out whoever
	// connects to those often and never signs in. So it's only asked now and then, see askSSH, and in between the one that was refused, if there
	// is one. That one shows that the host hasn't hung, but not that it's the host who answers.
	ssh bool
}

const (
	// sshMost is how often an SSH server is asked in sshWithin at most, and sshEvery how long it's left alone if it answers.
	sshMost   = 3
	sshWithin = 10 * time.Minute
	sshEvery  = sshWithin / sshMost
)

func (g signs) any() bool { return len(g.open) > 0 || g.closed > 0 }

// signOfLife marks the context of a connection that's only for that, so that tests can tell.
type signOfLife struct{}

// badSign says how little a port is good for: the more, the later it's taken. Logins over SSH that end early can get a worker
// banned, and on some ports other machines answer in place of the host, or a printer listens.
func badSign(service *enrichv1.Service) int {
	port := uint16(service.GetPort()) //nolint:gosec // it's a port
	switch {
	case dial.ReadOnly(port):
		return 3
	case service.GetProtocol() == "ssh" || port == 22:
		return 2
	case slices.Contains(contract.Usual(enrichv1.Transport_TRANSPORT_TCP), port):
		return 1
	}
	return 0
}

// inPlace reports whether the job knows that something else answers on a TCP port. Then it says nothing about this host.
func (s *scanner) inPlace(service *enrichv1.Service) bool {
	own, err := contract.PortsIn(s.on.GetOwnTcp())
	if err != nil {
		own = &contract.PortSet{} // CheckJob should have
	}
	return !own.Has(uint16(service.GetPort())) && slices.ContainsFunc(s.on.GetInPlace(), func(p *enrichv1.InPlace) bool { //nolint:gosec // it's a port
		return p.GetTransport() == enrichv1.Transport_TRANSPORT_TCP && len(p.GetAnswers()) > 0 &&
			(p.GetPort() == service.GetPort() || p.GetPort() == 0 && contract.Wordless(service))
	})
}

// signs picks them.
func (s *scanner) signs() (g signs) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var open []*enrichv1.Service
	for _, service := range s.services {
		if service.GetTransport() == enrichv1.Transport_TRANSPORT_TCP && !s.inPlace(service) {
			open = append(open, service)
		}
	}
	slices.SortStableFunc(open, func(a, b *enrichv1.Service) int { return badSign(a) - badSign(b) })
	g = signsAmong(open)
	if closed := s.tcp.closed.List(); (len(open) == 0 || g.ssh) && len(closed) > 0 {
		g.closed = closed[0]
	}
	return g
}

// isSSH reports whether a service is an SSH server's, going by what it said, or by its port if that's all there is.
func isSSH(service *enrichv1.Service) bool { return badSign(service) == 2 }

// signsAmong picks two of these open ports, the best first. An SSH server is only among them if there's nothing else.
func signsAmong(open []*enrichv1.Service) (g signs) {
	if i := slices.IndexFunc(open, isSSH); i == 0 {
		return signs{open: []uint16{placeOf(open[0]).port}, ssh: true}
	} else if i > 0 {
		open = open[:i] // what comes after it is no better
	}
	for _, service := range open[:min(len(open), 2)] {
		g.open = append(g.open, placeOf(service).port)
	}
	return g
}

// askedSSH notes that an SSH server gets a connection now.
func (s *scanner) askedSSH() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sshAsked = append(s.sshAsked, time.Now())
}

// sshWait returns how long to wait until an SSH server may be asked again: as long as it takes for there to have been fewer than most within
// sshWithin.
func (s *scanner) sshWait(most int) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sshAsked) < most {
		return 0
	}
	return max(0, time.Until(s.sshAsked[len(s.sshAsked)-most].Add(sshWithin)))
}

// askSSH asks an SSH server, after waiting until it may.
func (s *scanner) askSSH(ctx context.Context, ip netip.Addr, port uint16) (said sign, missed bool) {
	select {
	case <-ctx.Done():
		return cantTell, false
	case <-time.After(s.sshWait(sshMost)):
	}
	s.askedSSH()
	return s.asks(ctx, ip, signs{open: []uint16{port}})
}

// patiently asks, and again after a while if there's no answer.
func patiently(ctx context.Context, ask func() (sign, bool)) (said sign, missed bool) {
	said, missed = ask()
	for _, wait := range patience {
		if said != noSign {
			break
		}
		select {
		case <-ctx.Done():
			said = cantTell
		case <-time.After(wait):
			var again bool
			said, again = ask()
			missed = said != aSign && (missed || again)
		}
	}
	return said, missed
}

// watch looks after the host while a scan goes on.
type watch struct {
	s *scanner

	mu sync.Mutex
	// count is how many ports have been tried, and checked how many had been at the last question.
	count, checked int
	good           tally // what was known at the last sign of life
	owes           int   // how many ports of those checked wait for an SSH server's answer
	// pause is there while somebody asks for one. Until there's an answer, nothing new is tried. It's closed then.
	pause chan struct{}
	over  bool // the host doesn't answer any more
	// unsure says that the scan ended before there was an answer.
	unsure bool
}

// newWatch starts with what was tried before. Nothing of that has been confirmed yet.
func (s *scanner) newWatch() *watch { return &watch{s: s, count: len(s.first.List())} }

// goesOn reports whether the next thing may be tried. While somebody asks for a sign of life, it waits.
func (w *watch) goesOn(ctx context.Context) bool {
	for {
		w.mu.Lock()
		pause, over := w.pause, w.over || w.unsure
		w.mu.Unlock()
		if pause == nil || over {
			return !over
		}
		select {
		case <-pause:
		case <-ctx.Done():
			return true // whatever it is, it ends at once
		}
	}
}

// tried counts a port, or a question over UDP, and asks for a sign of life once there have been enough since the last one.
func (w *watch) tried(ctx context.Context, ip netip.Addr) {
	w.mu.Lock()
	w.count++
	due := w.count-w.checked >= pieceSize && w.pause == nil && !w.over
	if due {
		w.pause = make(chan struct{})
	}
	w.mu.Unlock()
	if due {
		w.look(ctx, ip, false)
	}
}

// look asks for a sign of life. The caller has made the pause. last says that nothing comes after it.
func (w *watch) look(ctx context.Context, ip netip.Addr, last bool) {
	s := w.s
	// Before asking: what's still on its way may come in after the host's last answer.
	w.mu.Lock()
	count := w.count
	w.mu.Unlock()
	so, g := s.soFar(), s.signs()
	// If it has never answered, there's no telling, and nothing that could be harmed.
	alive, sure := true, true
	ask := func() (sign, bool) { return s.asks(ctx, ip, g) }
	switch {
	case !g.any():
	case !g.ssh:
	case last:
		ask = func() (sign, bool) { return s.askSSH(ctx, ip, g.open[0]) }
	case g.closed > 0:
		sure, ask = false, func() (sign, bool) { return s.asks(ctx, ip, signs{closed: g.closed}) }
	case s.sshWait(sshMost-1) > 0: // the last time is for the end
		sure, ask = false, nil
	default:
		ask = func() (sign, bool) { return s.askSSH(ctx, ip, g.open[0]) }
	}
	if g.any() && ask != nil {
		// If it couldn't be asked, that says nothing about it.
		said, _ := patiently(ctx, ask)
		alive = said != noSign
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case ctx.Err() != nil:
		w.unsure = true // somebody has stopped the scan, and nobody knows whether the host would have answered
	case alive && !sure:
		w.owes += count - w.checked
		w.checked = count // it goes on, and what came of it counts once the open port has answered
	case alive:
		w.good, w.checked, w.owes = so, count, 0
	default:
		w.over = true
	}
	close(w.pause)
	w.pause = nil
}

// end asks for the last time, now that everything has been tried or the scan has been stopped. What was found out since
// the last sign of life doesn't count, except for ports that were open: if the host has stopped answering, it's wrong,
// and if the scan was stopped, nobody knows.
func (w *watch) end(ctx context.Context, ip netip.Addr) {
	if !w.over && !w.unsure && (w.count > w.checked || w.owes > 0) {
		w.pause = make(chan struct{})
		w.look(ctx, ip, true)
	}
	if w.over || w.unsure {
		w.s.backTo(w.good)
	}
	if w.over {
		w.s.stopped = true
		w.s.log.Warn("a host has stopped answering in the middle of a scan, so that ends here", "job", w.s.job.GetJobId(), "target", ip)
	}
}

// sign is what came of asking whether a host is there.
type sign int

const (
	noSign   sign = iota
	aSign         // the host itself has answered
	cantTell      // it couldn't be asked, such as if it has been excluded meanwhile
)

// asks asks the ports once. One that was open and is refused now is no sign of life: a security system refuses in the
// host's name. A refused one only counts if none was ever open. missed says that a port has left the question unanswered, and
// none has answered it since, even if there was no time for the other one.
func (s *scanner) asks(ctx context.Context, ip netip.Addr, g signs) (said sign, missed bool) {
	try := func(port uint16) error {
		s.busy <- struct{}{}
		defer func() { <-s.busy }()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		conn, err := s.dialer.TCP(context.WithValue(ctx, signOfLife{}, true), netip.AddrPortFrom(ip, port))
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	ports := g.open
	if len(ports) == 0 && g.closed > 0 {
		ports = []uint16{g.closed}
	}
	for _, port := range ports {
		switch err := try(port); {
		case ctx.Err() != nil:
			return cantTell, missed
		case err == nil, errors.Is(err, dial.ErrReset), errors.Is(err, dial.ErrClosed) && len(g.open) == 0:
			return aSign, false
		case !errors.Is(err, dial.ErrSilent) && !errors.Is(err, dial.ErrClosed):
			return cantTell, missed
		}
		missed = true
	}
	return noSign, true
}

// tally is what was known of the ports at some time.
type tally struct{ tcp, udp ports }

func (s *scanner) soFar() tally {
	s.mu.Lock()
	defer s.mu.Unlock()
	return tally{s.tcp, s.udp}
}

// backTo forgets which ports were refused or silent since then. The ones that were open stay: that was a sign of life.
func (s *scanner) backTo(t tally) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tcp, s.udp = t.tcp, t.udp
	for _, service := range s.services {
		p := &s.tcp
		if service.GetTransport() == enrichv1.Transport_TRANSPORT_UDP {
			p = &s.udp
		}
		p.attempted.Add(uint16(service.GetPort())) //nolint:gosec // this package set it
	}
}
