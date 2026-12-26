package probe

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enrich/ipp"
	"github.com/melonsmasher/panoptes/internal/enrich/onvif"
)

const (
	// questionWait is how long one gets, with the connection and TLS, and questionsWait how long all of a device's do.
	questionWait  = 2 * time.Second
	questionsWait = 10 * time.Second
	// maxSilent is how many may go without an answer. A device that doesn't answer two has enough to do.
	maxSilent = 2
)

// protocols are those that there's code for in here.
var protocols = []string{"ipp", "onvif", "airplay", "cast", "winrm", "esxi"}

// Questioner asks a job's device what internal/enrich/about has questions for. Each is sent once for the whole device,
// however many addresses it has. It's safe for use by several targets at a time.
//
// See comes first, for every address, and Ask after that: a port at one address can say that the whole device is one that
// nobody should bother.
type Questioner struct {
	dialer    Dialer
	may       []about.Question
	heard     []string
	skip      map[string][]uint16 // by question: ports that already answered as something else
	requested bool

	mu      sync.Mutex // one question at a time
	machine bool
	until   time.Time
	silent  int
	said    map[said]*answered
}

// said is a question, and the name that it was asked by. By another name, there can be another program.
type said struct{ question, as string }

type answered struct {
	outcome enrichv1.AskedOutcome
	about   *enrichv1.About // or nil
}

// Questions returns what asks the questions of a job, or nil if there are none.
func Questions(d Dialer, job *enrichv1.Job) *Questioner {
	q := &Questioner{
		dialer:    d,
		heard:     job.GetHeard(),
		skip:      map[string][]uint16{},
		requested: job.GetReason() == enrichv1.JobReason_JOB_REASON_REQUESTED,
		said:      map[said]*answered{},
	}
	for _, sp := range job.GetSkippedPorts() {
		if set, err := contract.PortsIn(sp.GetPorts()); err == nil {
			q.skip[sp.GetQuestion()] = set.List()
		}
	}
	for _, one := range about.Default().Questions() {
		if one.Code != "" && !slices.Contains(protocols, one.Code) {
			continue // the rules know a protocol that isn't in here
		}
		if slices.Contains(job.GetQuestions(), one.ID) {
			q.may = append(q.may, one)
		}
	}
	if len(q.may) == 0 {
		return nil
	}
	return q
}

// See looks at what a scan has found at an address, and says whether there's something to ask there.
func (q *Questioner) See(services []*enrichv1.Service) bool {
	for _, s := range services {
		if s.GetTransport() == enrichv1.Transport_TRANSPORT_TCP && dial.Machine(uint16(s.GetPort())) { //nolint:gosec // the scan has set it
			q.mu.Lock()
			defer q.mu.Unlock()
			q.machine = true
			return false
		}
	}
	_, ports := q.candidates(services)
	return slices.ContainsFunc(q.may, func(one about.Question) bool { return q.where(&one, ports) >= 0 })
}

func (q *Questioner) where(one *about.Question, ports []about.Port) int {
	if at := one.Where(q.heard, ports, q.skip[one.ID]...); at >= 0 || !q.requested {
		return at
	}
	return one.Where(q.heard, ports)
}

// candidates are the web servers among the services, together with any other identified TCP services so questions can
// check sibling protocols (such as RTSP on a camera). Where only ever returns an HTTP service's index.
func (q *Questioner) candidates(services []*enrichv1.Service) (on []*enrichv1.Service, ports []about.Port) {
	for _, s := range services {
		port := uint16(s.GetPort()) //nolint:gosec // the scan has set it
		if s.GetTransport() != enrichv1.Transport_TRANSPORT_TCP || s.GetProtocol() == "" || s.GetUnfinished() || dial.ReadOnly(port) {
			continue
		}
		if s.GetProtocol() == "http" {
			on, ports = append(on, s), append(ports, about.Port{Number: port, Protocol: "http", Page: about.PageOf(s), ByName: byName(s)})
			continue
		}
		on, ports = append(on, s), append(ports, about.Port{Number: port, Protocol: s.GetProtocol()})
	}
	return on, ports
}

// byName reports whether a page was only reached by a name that a redirect gave, and that isn't the one it's asked by. A
// question goes to the port as it was asked, and there, a proxy can have another site.
func byName(s *enrichv1.Service) bool {
	return slices.ContainsFunc(s.GetHttp().GetRedirects(), func(to string) bool {
		u, err := url.Parse(to)
		return err != nil || u.Host != "" && name(u) != s.GetAskedAs()
	})
}

// Ask asks what fits the services that a scan has found at an address, and adds the answers to them. Whoever calls it has
// left out by then what something else answered in place of the device, so no answer of that gets in here.
func (q *Questioner) Ask(ctx context.Context, ip netip.Addr, services []*enrichv1.Service) {
	on, ports := q.candidates(services)
	for i := range q.may {
		one := &q.may[i]
		at := q.where(one, ports)
		if at < 0 {
			continue
		}
		a, here := q.once(ctx, one, netip.AddrPortFrom(ip, ports[at].Number), on[at].GetAskedAs(), on[at].GetSsl() != nil)
		if a == nil || !here && a.outcome != enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED && a.outcome != enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED {
			continue // that nothing came of it at another address says nothing about this one
		}
		on[at].Asked = append(on[at].Asked, &enrichv1.Asked{Rule: one.ID, Outcome: a.outcome})
		if a.about != nil {
			on[at].About = append(on[at].About, proto.CloneOf(a.about))
		}
	}
}

// once asks a question, or returns what has become of it at another of the device's addresses. here says which of the two.
// It returns nil if there's no time for it.
func (q *Questioner) once(ctx context.Context, one *about.Question, to netip.AddrPort, as string, secure bool) (a *answered, here bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.machine {
		return nil, false
	}
	if a := q.said[said{one.ID, as}]; a != nil {
		return a, false
	}
	if q.until.IsZero() {
		q.until = time.Now().Add(questionsWait)
	}
	if ctx.Err() != nil || q.silent >= maxSilent || !time.Now().Before(q.until) {
		return nil, false
	}
	a = q.ask(ctx, one, to, as, secure)
	if a == nil {
		if ctx.Err() == nil && time.Now().Before(q.until) {
			q.silent++ // it was the device that didn't take the connection
		}
		return nil, false
	}
	if a.outcome == enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER {
		if ctx.Err() != nil {
			return nil, false // the job is over, and that's nothing about the device
		}
		q.silent++
	}
	q.said[said{one.ID, as}] = a
	return a, true
}

// ask returns nil if there was no connection. Then nothing was asked.
func (q *Questioner) ask(ctx context.Context, one *about.Question, to netip.AddrPort, as string, secure bool) *answered {
	// Its time only begins once there's a connection: the job's limits can keep it waiting for one, and that isn't the
	// device's silence.
	waiting, stop := context.WithDeadline(ctx, q.until)
	defer stop()
	conn, err := q.dialer.TCP(waiting, to)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(waiting, questionWait)
	defer cancel()
	s := &session{Prober: &Prober{q.dialer}, to: to, conn: guarded(ctx, conn), as: as}
	defer s.hangUp()
	web := &site{scheme: "http", to: to, as: as}
	send := func(conn net.Conn) (*page, error) {
		switch one.Code {
		case "ipp":
			return post(conn, web.hostFor(as), ipp.Path, ipp.Type, ipp.Question(to, secure), about.MaxAnswer+1)
		case "onvif":
			return postAccept(conn, web.hostFor(as), onvif.Path, onvif.Accept, onvif.Type, onvif.Question(), about.MaxAnswer+1)
		case "airplay":
			return askAirPlay(conn, web.hostFor(as))
		case "cast":
			return fetch(conn, web.hostFor(as), castPath, about.MaxAnswer+1)
		case "winrm":
			return askWinRM(conn, web.hostFor(as))
		case "esxi":
			return askESXi(conn, web.hostFor(as))
		default:
			return fetch(conn, web.hostFor(as), one.Path, about.MaxAnswer+1)
		}
	}
	open := func() (*page, error) {
		if !secure {
			conn, err := s.connect(ctx)
			if err != nil {
				return nil, err
			}
			return send(conn)
		}
		web.scheme = "https"
		c := s.secure(ctx, as, "http/1.1")
		if c.err != nil {
			return nil, c.err
		}
		return send(c.Conn)
	}
	p, err := open()
	if err != nil {
		return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER}
	}
	// SOAP 1.1 and 1.2 return faults (auth, unsupported action, Sender/Client, Receiver/Server) on HTTP 400 or 500 as
	// well as 401/403. Classify SOAP faults before falling back to the generic >= 500 NO_ANSWER check.
	if one.Code == "onvif" && !p.broken && (p.status == http.StatusBadRequest || p.status == http.StatusInternalServerError) && len(p.body) <= about.MaxAnswer {
		if _, err := onvif.Read(p.body); errors.Is(err, onvif.ErrLogin) {
			return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED}
		} else if errors.Is(err, onvif.ErrUnsupported) {
			return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE}
		} else if errors.Is(err, onvif.ErrLater) {
			return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER}
		}
	}
	if one.Code == "winrm" { // the challenge comes with a 401
		if a := ofWinRM(one, p.header); a != nil {
			a.ObservedAt = timestamppb.Now()
			return &answered{enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED, a}
		}
		if p.status == http.StatusUnauthorized || p.status == http.StatusForbidden {
			// Every WinRM says that. What wants a login is never asked again, and this is after some weeks.
			return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE}
		}
	}
	switch {
	case p.status >= http.StatusInternalServerError:
		return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER}
	case p.status == http.StatusUnauthorized || p.status == http.StatusForbidden:
		return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED}
	case p.broken || p.status == http.StatusRequestTimeout || p.status == http.StatusTooManyRequests:
		return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER} // half an answer, or not now
	case one.Code != "" && p.status == http.StatusOK && len(p.body) > about.MaxAnswer:
		// A device that sends all that it has, whatever it's asked for. It says nothing about what was known.
		return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER}
	case p.status != http.StatusOK || len(p.body) > about.MaxAnswer:
		return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE}
	}
	a := one.Understand(p.body)
	switch one.Code {
	case "ipp":
		printer, err := ipp.Read(p.body)
		switch {
		case errors.Is(err, ipp.ErrLogin):
			return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED}
		case errors.Is(err, ipp.ErrLater):
			return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER}
		}
		if err == nil {
			a = ofPrinter(one, printer)
		}
	case "onvif":
		camera, err := onvif.Read(p.body)
		switch {
		case errors.Is(err, onvif.ErrLogin):
			return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED}
		case errors.Is(err, onvif.ErrUnsupported):
			return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE}
		case errors.Is(err, onvif.ErrLater):
			return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER}
		}
		if err == nil {
			a = ofCamera(one, camera)
		}
	case "airplay":
		a = ofAirPlay(one, p.body)
	case "cast":
		a = ofCast(one, p.body)
	case "esxi":
		a = ofESXi(one, p.body)
	}
	if a == nil {
		return &answered{outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE}
	}
	a.ObservedAt = timestamppb.Now()
	return &answered{enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED, a}
}

// ofCamera puts what an ONVIF camera says of itself into the form that every device's answer has. It returns nil if
// nothing readable is left after sanitization.
func ofCamera(one *about.Question, c *onvif.Camera) *enrichv1.About {
	a := one.New()
	a.Maker, a.Model, a.SerialNumber, a.Firmware = about.Plain(c.Maker), about.Plain(c.Model), about.Plain(c.Serial), about.Plain(c.Firmware)
	if a.Maker == "" && a.Model == "" && a.SerialNumber == "" && a.Firmware == "" {
		return nil
	}
	return a
}

// ofPrinter puts what a printer says of itself into the form that every device's answer has. It returns nil if nothing is left
// of the model that anybody could read.
func ofPrinter(one *about.Question, p *ipp.Printer) *enrichv1.About {
	a := one.New()
	a.Maker, a.Model, a.SerialNumber, a.Firmware = about.Plain(p.Maker), about.Plain(p.Model), about.Plain(p.Serial), about.Plain(p.Firmware)
	if a.Model == "" {
		return nil
	}
	if p.Pages != nil {
		a.Readings = append(a.Readings, &enrichv1.Reading{Kind: enrichv1.ReadingKind_READING_KIND_PAGES_PRINTED, Value: p.Pages})
	}
	for _, s := range p.Supplies {
		kind := enrichv1.ReadingKind_READING_KIND_SUPPLY_LEFT
		if s.Fills {
			kind = enrichv1.ReadingKind_READING_KIND_WASTE_FULL
		}
		a.Readings = append(a.Readings, &enrichv1.Reading{Kind: kind, Name: about.Label(s.Name), Value: s.Percent, SomeLeft: s.Some})
	}
	return a
}
