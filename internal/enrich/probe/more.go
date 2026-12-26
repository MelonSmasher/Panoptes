package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

// moreWait is how long each further question gets, with all the connections that it takes. A service that's meant answers
// at once.
const moreWait = 2 * time.Second

type furtherAsk struct {
	question enrichv1.Question
	ask      ask
}

// further are the questions that aren't asked on every port, in their order. It was found with real servers: one that gets
// another's question first may answer that with an error, and then it's left alone. Redis does so with RTSP's, and
// PostgreSQL with SMB's. Neither says anything to those that come before its own here. RDP is the last, because a Siemens
// controller takes the same for the beginning of a session.
var further = []furtherAsk{
	{enrichv1.Question_QUESTION_POSTGRESQL, ask{"postgresql", askPostgres}},
	{enrichv1.Question_QUESTION_REDIS, ask{"redis", askRedis}},
	{enrichv1.Question_QUESTION_RTSP, ask{"rtsp", askRTSP}},
	{enrichv1.Question_QUESTION_SMB, ask{"smb", askSMB}},
	{enrichv1.Question_QUESTION_RDP, ask{"rdp", askRDP}},
}

// More implements scan.Prober. It stops at the first question that gets any answer, whether or not that's the right one:
// nothing more is sent to a service that has said something that nobody knows.
func (p *Prober) More(ctx context.Context, to netip.AddrPort, questions []enrichv1.Question) (out contract.More) {
	if dial.ReadOnly(to.Port()) {
		return out
	}
	for _, f := range further {
		if !slices.Contains(questions, f.question) {
			continue
		}
		if !p.Usual(to.Port(), f.question) { // or it has been asked
			service, became := p.further(ctx, to, f.ask)
			switch {
			case ctx.Err() != nil || became == noConnection || became == cutShort:
				return out
			case became == resets:
				return contract.More{Settled: questions}
			case service != nil || became == saidSomething:
				return contract.More{Service: service, By: f.question, Settled: questions}
			}
		}
		out.Settled = append(out.Settled, f.question)
	}
	return out
}

// outcome is what became of a question.
type outcome int

const (
	saidNothing   outcome = iota
	saidSomething         // whatever that was
	noConnection          // so nothing was asked
	cutShort              // it had begun to answer when its time was up, so it may be what was asked for
	resets                // it takes connections and resets them at once, so it never hears a question
)

// further asks one question.
func (p *Prober) further(ctx context.Context, to netip.AddrPort, a ask) (*enrichv1.Service, outcome) {
	conn, err := p.dialer.TCP(ctx, to) // its time only begins once there's one, as in Questioner.ask
	if errors.Is(err, dial.ErrReset) {
		return nil, resets
	}
	if err != nil {
		return nil, noConnection
	}
	ctx, cancel := context.WithTimeout(ctx, moreWait)
	defer cancel()
	h := &hearing{Dialer: p.dialer}
	s := &session{Prober: &Prober{h}, to: to, conn: guarded(ctx, &heard{conn, h})}
	defer s.hangUp()
	service := a.f(ctx, s)
	if service == nil {
		service = s.saysNoSession(&enrichv1.Service{Data: printable(h.start())})
	}
	switch {
	case service != nil:
		// Without an answer to SMB 1's question in time, what SMB 2 has said is all there.
		service.Unfinished = ctx.Err() != nil && service.GetProtocol() != "smb"
		return service, saidSomething
	case len(h.start()) == 0:
		return nil, saidNothing
	case ctx.Err() != nil:
		return nil, cutShort
	}
	return nil, saidSomething
}

// Usual implements scan.Prober.
func (p *Prober) Usual(port uint16, question enrichv1.Question) bool {
	return slices.ContainsFunc(further, func(f furtherAsk) bool {
		return f.question == question && slices.ContainsFunc(asksFor(port), func(a ask) bool { return a.what == f.ask.what })
	})
}

// Listen implements scan.Prober. A service that says what it is gets asked for more all the same, unless nothing may be written
// to the connection.
func (p *Prober) Listen(ctx context.Context, conn net.Conn, to netip.AddrPort) *enrichv1.Service {
	only, ok := conn.(interface{ ReadOnly() bool })
	s := &session{Prober: p, to: to, conn: guarded(ctx, conn), mute: ok && only.ReadOnly()}
	defer s.hangUp()
	service := askNothing(ctx, s, greetingWait)
	if service == nil {
		service = &enrichv1.Service{}
	}
	service.Unfinished = ctx.Err() != nil
	return service
}

// hearing is a Dialer that knows what has come over its connections first.
type hearing struct {
	Dialer
	mu   sync.Mutex
	said []byte
}

func (h *hearing) start() []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.said
}

func (h *hearing) TCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	conn, err := h.Dialer.TCP(ctx, to)
	if err != nil {
		return nil, err
	}
	return &heard{conn, h}, nil
}

type heard struct {
	net.Conn
	by *hearing
}

func (h *heard) Read(b []byte) (int, error) {
	n, err := h.Conn.Read(b)
	h.by.mu.Lock()
	defer h.by.mu.Unlock()
	h.by.said = append(h.by.said, b[:min(n, maxGreeting-len(h.by.said))]...)
	return n, err
}
