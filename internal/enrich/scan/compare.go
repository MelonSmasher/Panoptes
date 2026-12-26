package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

// Some routers and firewalls answer in place of the devices behind them. To find that out, a scan asks addresses
// in the same network that nobody has, the target's controls, for some of what it found open. There are three
// verdicts on a port:
//
//   - The controls answer the same. Then it isn't the target's.
//   - None of them has the port open, twice, and the target still answers in between. Then it is. Silence alone
//     proves nothing: a router that has had enough of the worker's questions is silent for everybody, and one that
//     answers a few of them each second is silent now and then.
//   - It can't be told, such as when one of two didn't answer, or they answer something else. Then it counts as the
//     target's, unless it's what something in between is remembered to answer.
//
// Uniform networks are why the controls are needed. If every machine runs the same service, it looks the same
// everywhere, but not at an address that nobody has.

// Controls is how a scan asks a job's controls. Its Dialer connects to them, and to nothing else.
type Controls struct {
	Dialer Dialer
	Prober Prober
	// WorkerID is the worker's own. What another one has found out doesn't count.
	WorkerID string
	Memory   *Memory
}

const (
	// maxCompared is how many of a target's ports are compared.
	maxCompared = 16
	// compareFor is how much of a job's time is kept for that, at most.
	compareFor = time.Minute
	// answersKept is how long an answer of a control is good for other scans, so that a control doesn't get the same
	// question from each device of its network. silenceKept is the same for no answer. It's short,
	// because once something starts to answer in place of others, the next scan has to notice.
	answersKept = 10 * time.Minute
	silenceKept = time.Minute
	// maxMemory is how many answers are kept at most.
	maxMemory = 10000
)

// Memory is what controls have answered lately, for all jobs of a worker. Its zero value is empty.
type Memory struct {
	mu   sync.Mutex
	said map[question]reply
	// asking are the questions that a control is being asked now.
	asking map[question]*asking
}

// asking is a question on its way. reply is there once done is closed.
type asking struct {
	done  chan struct{}
	reply reply
}

type question struct {
	space string
	ip    netip.Addr
	place
	identify bool // without it, an open port has nothing to say
	// more is a question of its own. Another one can have another answer, and so can a port that's only listened to.
	more    enrichv1.Question
	listens bool
	// name is what a web server was asked by, or empty for its address.
	name string
}

type place struct {
	transport enrichv1.Transport
	port      uint16 // zero for one that nobody uses
}

// reply is what a control said about a port.
type reply struct {
	state   state
	service *enrichv1.Service // if it's open
	at      time.Time
}

type state int

const (
	unknown state = iota // it couldn't be asked
	silent
	closed
	open
)

// once returns what a control has said lately, or asks it. Whoever wants to know the same meanwhile waits for that
// answer: many questions at once are what makes a router stop answering. fresh doesn't take silence from before.
func (m *Memory) once(ctx context.Context, q question, fresh bool, ask func() reply) reply {
	for {
		m.mu.Lock()
		if r, ok := m.get(q); ok && (!fresh || r.state != silent) {
			m.mu.Unlock()
			return r
		}
		a := m.asking[q]
		if a == nil {
			a = &asking{done: make(chan struct{})}
			if m.asking == nil {
				m.asking = map[question]*asking{}
			}
			m.asking[q] = a
			m.mu.Unlock()
			return m.ask(q, a, ask)
		}
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return reply{}
		case <-a.done:
		}
		if a.reply.whole() {
			return a.reply
		}
		// That was another job's, and it had to stop.
	}
}

// ask asks a question that others may be waiting for. Whatever happens, they don't wait for longer than that.
func (m *Memory) ask(q question, a *asking, ask func() reply) reply {
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.asking, q)
		if a.reply.whole() {
			m.put(q, a.reply)
		}
		close(a.done)
	}()
	a.reply = ask()
	return a.reply
}

// whole reports whether a control was heard to the end. If not, it may say something else next time.
func (r reply) whole() bool { return r.state != unknown && !r.service.GetUnfinished() }

func (m *Memory) get(q question) (reply, bool) {
	r, ok := m.said[q]
	kept := answersKept
	if r.state == silent {
		kept = silenceKept
	}
	return r, ok && time.Since(r.at) < kept
}

func (m *Memory) put(q question, r reply) {
	if m.said == nil {
		m.said = map[question]reply{}
	}
	if len(m.said) >= maxMemory {
		for q, r := range m.said {
			if time.Since(r.at) >= answersKept {
				delete(m.said, q)
			}
		}
		if len(m.said) >= maxMemory {
			clear(m.said)
		}
	}
	m.said[q] = r
}

// control is one that can be used.
type control struct {
	ip     netip.Addr
	alone  bool // its word is enough
	unused state
}

// known is what a job knows about a target's ports.
type known struct {
	own map[enrichv1.Transport]*contract.PortSet
	// remembered are the answers of something else, and wanted the ports that are compared.
	remembered map[place][][]byte
	wanted     map[place]bool
}

func (s *scanner) known(t *enrichv1.Target) (k known, err error) {
	k = known{map[enrichv1.Transport]*contract.PortSet{}, map[place][][]byte{}, map[place]bool{}}
	for transport, ranges := range map[enrichv1.Transport][]*enrichv1.PortRange{
		enrichv1.Transport_TRANSPORT_TCP: t.GetOwnTcp(), enrichv1.Transport_TRANSPORT_UDP: t.GetOwnUdp(),
	} {
		if k.own[transport], err = contract.PortsIn(ranges); err != nil {
			return k, err
		}
	}
	for _, p := range t.GetInPlace() {
		at := place{p.GetTransport(), uint16(p.GetPort())} //nolint:gosec // it has been checked
		k.wanted[at] = true
		if p.GetWorkerId() == s.controls.WorkerID {
			k.remembered[at] = append(k.remembered[at], p.GetAnswers()...)
		}
	}
	for _, transport := range []enrichv1.Transport{enrichv1.Transport_TRANSPORT_TCP, enrichv1.Transport_TRANSPORT_UDP} {
		for _, port := range contract.Usual(transport) {
			k.wanted[place{transport, port}] = true
		}
	}
	return k, nil
}

// likelyOwn returns those of the services that can be told before the scan is over: the target's own, as far as
// can be told by now. compare has the last word on all of them, and the controls aren't asked twice.
func (s *scanner) likelyOwn(ctx context.Context, services []*enrichv1.Service) []*enrichv1.Service {
	if len(services) == 0 || s.controls == nil || len(s.on.GetControls())+len(s.on.GetInPlace()) == 0 {
		return services
	}
	k, err := s.known(s.on)
	if err != nil {
		return nil // compare says so
	}
	var compared []*enrichv1.Service
	list := slices.DeleteFunc(slices.Clone(services), func(service *enrichv1.Service) bool {
		at := placeOf(service)
		switch {
		case k.own[at.transport].Has(at.port):
			return false
		case len(k.remembered[at]) > 0, contract.Wordless(service):
			return true
		case k.wanted[at]:
			compared = append(compared, service)
			return true
		}
		return false
	})
	if len(compared) == 0 || len(compared) > maxCompared {
		return list
	}
	usable, _ := s.usable(ctx, s.on, false)
	if len(usable) < contract.MaxControls {
		return list
	}
	quiet := make([]bool, len(compared))
	var wg sync.WaitGroup
	for i, service := range compared {
		wg.Go(func() {
			quiet[i] = !slices.ContainsFunc(usable, func(c control) bool {
				r := s.ask(ctx, c.ip, placeOf(service), false)
				return r.state != silent && r.state != closed
			})
		})
	}
	wg.Wait()
	for i, service := range compared {
		if quiet[i] {
			list = append(list, service)
		}
	}
	return list
}

// compare takes out of what a scan has found what isn't the target's. It reports whether there was time for that.
func (s *scanner) compare(ctx context.Context, ip netip.Addr, t *enrichv1.Target) (whole bool, err error) {
	if s.controls == nil || len(t.GetControls())+len(t.GetInPlace()) == 0 {
		return true, nil
	}
	known, err := s.known(t)
	if err != nil {
		return false, err
	}
	own, remembered, wanted := known.own, known.remembered, known.wanted

	var silentOnes, compared []*enrichv1.Service
	for _, service := range s.services {
		at := placeOf(service)
		switch {
		case own[at.transport].Has(at.port):
		case len(remembered[at]) > 0: // even if it says nothing this time
			compared = append(compared, service)
		case at.transport == enrichv1.Transport_TRANSPORT_TCP && contract.Wordless(service):
			silentOnes = append(silentOnes, service)
		case wanted[at]:
			compared = append(compared, service)
		}
	}
	if len(silentOnes)+len(compared) == 0 {
		return true, nil
	}
	// The usual ones first, then what's remembered. What's over isn't compared.
	usual := func(service *enrichv1.Service) int {
		at := placeOf(service)
		if i := slices.Index(contract.Usual(at.transport), at.port); i >= 0 {
			return i
		}
		if len(remembered[at]) > 0 {
			return maxCompared
		}
		return maxCompared + 1
	}
	slices.SortStableFunc(compared, func(a, b *enrichv1.Service) int { return usual(a) - usual(b) })

	everywhere := place{transport: enrichv1.Transport_TRANSPORT_TCP} // what a port that nobody uses stands for
	usable, enough := s.usable(ctx, t, len(remembered[everywhere]) > 0)
	drop := map[*enrichv1.Service]bool{}
	whole = true
	// An address that no host can have is enough to tell that something else answers, but not that nothing does: some
	// routers drop what's sent there before they look at anything else.
	both := len(usable) == contract.MaxControls && !slices.ContainsFunc(usable, func(c control) bool { return c.alone })

	// If a port that nobody uses takes connections as well, one more that says nothing is no sign of anything.
	var takes *enrichv1.StandIn
	if len(silentOnes) > 0 {
		everything := enough && !slices.ContainsFunc(usable, func(c control) bool { return c.unused != open })
		nothing := both && !slices.ContainsFunc(usable, func(c control) bool { return c.unused == open })
		known := !everything && !nothing && len(remembered[everywhere]) > 0
		switch {
		case everything || known:
			for _, service := range silentOnes {
				drop[service] = true
			}
			takes = &enrichv1.StandIn{Transport: enrichv1.Transport_TRANSPORT_TCP, ObservedAt: timestamppb.Now(), Remembered: known, Answer: contract.Silent()}
			s.standIns = append(s.standIns, takes)
		case ctx.Err() != nil && len(t.GetControls()) > 0:
			for _, service := range silentOnes {
				drop[service] = true
			}
			whole = false
		case nothing:
			// They're the target's own. The usual ones can be redirected without a word, so those stay open. If one
			// of them still takes connections, the others weren't silent because the worker is locked out.
			mine := slices.DeleteFunc(slices.Clone(silentOnes), func(service *enrichv1.Service) bool { return usual(service) < maxCompared })
			if len(mine) > 0 && s.again(ctx, ip, mine[0]) && s.stillShut(ctx, usable, everywhere) {
				for _, service := range mine {
					service.Compared = true
				}
			}
		}
	}

	replies := make([][]reply, len(compared))
	var wg sync.WaitGroup
	for i, service := range compared[:min(len(compared), maxCompared)] {
		replies[i] = make([]reply, len(usable))
		for n, c := range usable {
			at := placeOf(service)
			wg.Go(func() { replies[i][n] = s.ask(ctx, c.ip, at, len(remembered[at]) > 0) })
		}
	}
	wg.Wait()
	still := make([]bool, len(compared)) // whether it's the target's own, going by the controls and by asking it again
	for i, service := range compared {
		if both && len(replies[i]) > 0 && !slices.ContainsFunc(replies[i], func(r reply) bool { return r.state != silent && r.state != closed }) {
			wg.Go(func() { still[i] = s.again(ctx, ip, service) && s.stillShut(ctx, usable, placeOf(service)) })
		}
	}
	wg.Wait()
	// Whatever answers a port in place of the target over UDP most likely does so over TCP as well, and the other way
	// around. Then the silence of the controls there is an accident.
	theirs, sames := map[uint16]bool{}, make([]int, len(compared))
	for i, service := range compared {
		at, answer, same := placeOf(service), contract.Likeness(service, ip), 0
		for n, r := range replies[i] {
			if r.state == open && !r.service.GetUnfinished() && !service.GetUnfinished() && bytes.Equal(contract.Likeness(r.service, usable[n].ip), answer) {
				same++
			}
		}
		if enough && same == len(usable) && !contract.Wordless(service) {
			theirs[at.port] = true
		}
		sames[i] = same
	}
	for i, service := range compared {
		at, answer, same := placeOf(service), contract.Likeness(service, ip), sames[i]
		mute := at.transport == enrichv1.Transport_TRANSPORT_TCP && contract.Wordless(service)
		remembers := slices.ContainsFunc(remembered[at], func(a []byte) bool { return bytes.Equal(a, answer) })
		switch {
		case still[i]:
			// If the other transport is theirs, this isn't certain. But it's no reason to leave the port out either, even if
			// the answer is remembered: some routers only redirect DNS over UDP.
			service.Compared = !theirs[at.port]
		case enough && same == len(usable) && !mute:
			drop[service] = true
			s.standIns = append(s.standIns, standIn(service, answer, false))
		case remembers || mute:
			// One that says nothing this time most likely is what it was before.
			if !remembers {
				answer = remembered[at][0]
			}
			drop[service] = true
			s.standIns = append(s.standIns, standIn(service, answer, true))
		case ctx.Err() != nil && len(t.GetControls()) > 0:
			// Nobody knows whose it is, and there's another scan soon.
			drop[service] = true
			whole = false
		}
	}
	if takes != nil {
		takes.Except = s.openBut(drop)
	}
	if len(drop) == 0 {
		return whole, nil
	}
	s.services = slices.DeleteFunc(s.services, func(service *enrichv1.Service) bool { return drop[service] })
	for service := range drop {
		at := placeOf(service)
		p := &s.tcp
		if at.transport == enrichv1.Transport_TRANSPORT_UDP {
			p = &s.udp
		}
		p.attempted.Remove(at.port)
	}
	// What answered may have been something else all the time, and the target asleep.
	s.responded = len(s.services)+len(s.tcp.closed.List())+len(s.udp.closed.List()) > 0
	return whole, nil
}

// openBut returns the TCP ports that are open, without those that are dropped because they said nothing. One that
// there was no time to hear out hasn't said nothing: nobody knows. It isn't reported, and what's known of it stays.
func (s *scanner) openBut(drop map[*enrichv1.Service]bool) []*enrichv1.PortRange {
	open := &contract.PortSet{}
	for _, service := range s.services {
		if at := placeOf(service); at.transport == enrichv1.Transport_TRANSPORT_TCP && (!drop[service] || !contract.Wordless(service) || service.GetUnfinished()) {
			open.Add(at.port)
		}
	}
	return open.Ranges()
}

func placeOf(s *enrichv1.Service) place { return place{s.GetTransport(), uint16(s.GetPort())} } //nolint:gosec // this package set it

func standIn(s *enrichv1.Service, answer []byte, remembered bool) *enrichv1.StandIn {
	return &enrichv1.StandIn{
		Transport: s.GetTransport(), Port: s.GetPort(), ObservedAt: s.GetObservedAt(), Remembered: remembered, Answer: answer, Protocol: s.GetProtocol(),
	}
}

// usable returns the controls where nobody is, and whether they're enough to tell. If a host has taken one of the
// addresses, it refuses a port that nobody uses. A firewall can do that too, and then it can't be told apart,
// except at an address that no host can have. fresh is as with ask.
func (s *scanner) usable(ctx context.Context, t *enrichv1.Target, fresh bool) (list []control, enough bool) {
	all := make([]control, len(t.GetControls()))
	var wg sync.WaitGroup
	for i, c := range t.GetControls() {
		ip, _ := contract.Addr(c.GetIp()) // it has been checked
		wg.Go(func() {
			all[i] = control{ip: ip, alone: c.GetNobodyCanHave(), unused: s.ask(ctx, ip, place{transport: enrichv1.Transport_TRANSPORT_TCP}, fresh).state}
		})
	}
	wg.Wait()
	for _, c := range all {
		if c.unused == unknown || c.unused == closed && !c.alone {
			continue
		}
		list, enough = append(list, c), enough || c.alone
	}
	return list, enough || len(list) == contract.MaxControls
}

// ask finds out what a control says about a port. fresh is for when it matters that it's silent right now.
func (s *scanner) ask(ctx context.Context, ip netip.Addr, at place, fresh bool) reply {
	if s.controls.Dialer.Check(ip) != nil {
		return reply{} // it has been excluded, and what it said before doesn't count any more
	}
	q := question{space: s.job.GetAddressSpaceId(), ip: ip, place: at, identify: at.port > 0 && s.job.GetProfile().GetIdentify()}
	if at.transport == enrichv1.Transport_TRANSPORT_TCP {
		q.listens = s.onlyListens(at.port)
	}
	return s.controls.Memory.once(ctx, q, fresh, func() reply {
		return s.question(ctx, s.controls.Dialer, s.controls.Prober, ip, at)
	})
}

// again reports whether the target still answers on a port as it did before. If it said nothing, it's enough that the
// port still takes connections.
func (s *scanner) again(ctx context.Context, ip netip.Addr, service *enrichv1.Service) bool {
	at := placeOf(service)
	if at.transport == enrichv1.Transport_TRANSPORT_TCP && contract.Wordless(service) {
		s.busy <- struct{}{}
		defer func() { <-s.busy }()
		if ctx.Err() != nil {
			return false
		}
		conn, err := s.dialer.TCP(ctx, netip.AddrPortFrom(ip, at.port))
		if err == nil {
			_ = conn.Close()
		}
		return err == nil || errors.Is(err, dial.ErrReset)
	}
	r := s.question(ctx, s.dialer, s.prober, ip, at)
	return r.state == open && !r.service.GetUnfinished() && bytes.Equal(contract.Likeness(r.service, ip), contract.Likeness(service, ip))
}

// stillShut reports whether none of the controls has a port open now, whatever they said before.
func (s *scanner) stillShut(ctx context.Context, controls []control, at place) bool {
	shut := make([]bool, len(controls))
	var wg sync.WaitGroup
	for i, c := range controls {
		wg.Go(func() {
			r := s.ask(ctx, c.ip, at, true)
			shut[i] = r.state == silent || r.state == closed
		})
	}
	wg.Wait()
	return !slices.Contains(shut, false)
}

// question asks an address about a port.
func (s *scanner) question(ctx context.Context, d Dialer, p Prober, ip netip.Addr, at place) reply {
	s.busy <- struct{}{}
	defer func() { <-s.busy }()
	if ctx.Err() != nil {
		return reply{}
	}
	r := reply{at: time.Now()}
	var err error
	if at.transport == enrichv1.Transport_TRANSPORT_UDP {
		probe := enrichv1.UdpProbe_UDP_PROBE_UNSPECIFIED
		for _, u := range contract.UDPProbes() {
			if contract.UDPPort(u) == at.port {
				probe = u
			}
		}
		err = errors.New("the probe failed")
		s.guard(probe.String()+" to compare", func() { r.service, err = p.UDP(ctx, ip, probe) })
	} else {
		r.service, err = s.askTCP(ctx, d, p, ip, at.port)
	}
	switch {
	case ctx.Err() != nil || d.Check(ip) != nil: // it may have been excluded meanwhile, which cuts connections
		return reply{}
	case errors.Is(err, dial.ErrClosed):
		r.state = closed
	case errors.Is(err, dial.ErrSilent):
		r.state = silent
	case err != nil:
		s.log.Debug("couldn't ask an address to compare", "job", s.job.GetJobId(), "port", at.port, "error", err)
		return reply{}
	default:
		if r.state = open; r.service == nil {
			r.service = &enrichv1.Service{}
		}
		r.service.Port, r.service.Transport, r.service.ObservedAt = uint32(at.port), at.transport, timestamppb.New(r.at)
		s.fit(r.service)
	}
	return r
}

func (s *scanner) askTCP(ctx context.Context, d Dialer, p Prober, ip netip.Addr, port uint16) (service *enrichv1.Service, err error) {
	identify := s.job.GetProfile().GetIdentify() && port > 0
	if port == 0 {
		port = unused()
	}
	to := netip.AddrPortFrom(ip, port)
	conn, err := d.TCP(ctx, to)
	if errors.Is(err, dial.ErrReset) {
		return &enrichv1.Service{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if identify {
		err = errors.New("the probe failed")
		s.guard(fmt.Sprintf("port %d to compare", port), func() { service, err = s.identify(p)(ctx, conn, to), nil })
	}
	return service, err
}

// unused returns a port that no service is usually on. It's another one each time, in case one is.
func unused() uint16 { return uint16(41000 + rand.IntN(3000)) } //nolint:gosec // a port
