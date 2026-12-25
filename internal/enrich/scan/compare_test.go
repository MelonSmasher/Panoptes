package scan

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

var (
	free1 = netip.MustParseAddr("192.0.2.201")
	free2 = netip.MustParseAddr("192.0.2.202")
	zero  = netip.MustParseAddr("192.0.2.0")
)

// speaks is a host where these ports are open. Zero is for a port that nobody uses.
type speaks map[place]*enrichv1.Service

func at(t enrichv1.Transport, port uint16) place { return place{t, port} }

// others says what a port does that isn't in the list.
func (s speaks) host(others error) *host {
	h := &host{ports: map[uint16]error{}, udp: map[uint16]error{}, identify: func(port uint16) *enrichv1.Service {
		for _, t := range []enrichv1.Transport{tcp, udp} {
			if a := s[at(t, port)]; a != nil {
				return &enrichv1.Service{Protocol: a.GetProtocol(), Data: a.GetData(), Http: proto.CloneOf(a.GetHttp()), Unfinished: a.GetUnfinished()} // the scanner tidies up what it gets
			}
		}
		return &enrichv1.Service{}
	}}
	for port := range uint16(1000) {
		h.ports[port], h.udp[port] = others, others
	}
	h.udp[1900], h.udp[5353] = others, others
	for port := uint16(41000); port < 44000; port++ {
		h.ports[port] = others
		if _, ok := s[at(tcp, 0)]; ok {
			h.ports[port] = nil
		}
	}
	for p := range s {
		if p.port > 0 {
			map[enrichv1.Transport]map[uint16]error{tcp: h.ports, udp: h.udp}[p.transport][p.port] = nil
		}
	}
	return h
}

// answersDNS is what a router says for everybody.
var answersDNS = &enrichv1.Service{Protocol: "dns", Data: "DNS server\nversion.bind: REFUSED"}

func page(status uint32, title string) *enrichv1.Service {
	return &enrichv1.Service{Protocol: "http", Data: fmt.Sprintf("HTTP/1.1 %d", status), Http: &enrichv1.Http{Status: status, Title: &title}}
}

func compareJob(controls ...netip.Addr) *enrichv1.Job {
	j := job(600, one)
	for _, c := range controls {
		j.Targets[0].Controls = append(j.Targets[0].Controls, &enrichv1.Control{Ip: c.AsSlice(), NobodyCanHave: c == zero})
	}
	return j
}

// verdicts does a job with controls, and says of each port what became of it.
// What it says early on about the ports that come first must hold until the end.
func verdicts(t *testing.T, ctx context.Context, j *enrichv1.Job, n *network, m *Memory) (got []string, responded bool, outcome enrichv1.JobOutcome) {
	t.Helper()
	var early []string
	// No further question goes to a port that something else answers.
	var asked []string
	ask := asker(func(_ context.Context, _ netip.Addr, services []*enrichv1.Service) {
		for _, s := range services {
			asked = append(asked, fmt.Sprintf("%s %d", strings.ToLower(strings.TrimPrefix(s.GetTransport().String(), "TRANSPORT_")), s.GetPort()))
		}
	})
	if err := contract.CheckJob(j); err != nil {
		t.Fatal(err)
	}
	err := Run(ctx, j, n, prober{n}, &Controls{n, prober{n}, "w1", m}, ask, nil, slog.New(slog.DiscardHandler), func(r *enrichv1.Result) error {
		if err := contract.CheckResult(r); err != nil {
			t.Error(err)
		}
		if err := contract.CheckAnswers(j, r); err != nil {
			t.Error(err)
		}
		for _, target := range r.GetTargets() {
			if len(j.GetProfile().GetFirstTcpPorts()) > 0 {
				early, got = got, nil // the last one about it has everything
			}
			responded = target.GetResponded()
			name := func(tr enrichv1.Transport, port uint32) string {
				return fmt.Sprintf("%s %d", strings.ToLower(strings.TrimPrefix(tr.String(), "TRANSPORT_")), port)
			}
			for _, s := range target.GetServices() {
				what := " counts"
				if s.GetCompared() {
					what = " is its own"
				}
				got = append(got, name(s.GetTransport(), s.GetPort())+what)
			}
			for _, s := range target.GetStandIns() {
				what := " isn't its own"
				if s.GetRemembered() {
					what = " is remembered"
				}
				got = append(got, name(s.GetTransport(), s.GetPort())+what)
				if s.GetPort() == 0 { // it names each open port that it isn't about
					but, _ := contract.PortsIn(s.GetExcept())
					open := &contract.PortSet{}
					for _, s := range target.GetServices() {
						if s.GetTransport() == tcp {
							open.Add(uint16(s.GetPort()))
						}
					}
					if !slices.Equal(but.List(), open.List()) {
						t.Errorf("the ports %v are open, and it leaves out %v", open.List(), but.List())
					}
				}
			}
		}
		outcome = max(outcome, r.GetOutcome())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	for _, port := range asked {
		if !slices.Contains(got, port+" counts") && !slices.Contains(got, port+" is its own") {
			t.Errorf("%s was asked more, and in the end it's %v", port, got)
		}
	}
	for _, line := range early {
		port, _ := strings.CutSuffix(line, " counts")
		if !slices.Contains(got, line) && !slices.Contains(got, port+" is its own") {
			t.Errorf("early on, it says %q, and in the end %q", early, got)
		}
	}
	return got, responded, outcome
}

// What's open among the ports that come first is sent early, unless it may be something else's.
func TestWhatIsSentEarly(t *testing.T) {
	t.Parallel()
	ssh, wordless := &enrichv1.Service{Protocol: "ssh", Data: "SSH-2.0-Example"}, &enrichv1.Service{}
	dns := speaks{at(tcp, 53): answersDNS}
	n := &network{hosts: map[netip.Addr]*host{
		one:   speaks{at(tcp, 22): ssh, at(tcp, 53): answersDNS, at(tcp, 80): page(200, "Printer"), at(tcp, 110): wordless, at(tcp, 500): ssh}.host(dial.ErrClosed),
		free1: dns.host(dial.ErrSilent), free2: dns.host(dial.ErrSilent),
	}}
	j := compareJob(free1, free2)
	j.Profile.FirstTcpPorts = contract.Ports(22, 53, 80, 110).Ranges()
	var parts []*contract.PortSet
	if err := Run(t.Context(), j, n, prober{n}, &Controls{n, prober{n}, "w1", &Memory{}}, nil, nil, slog.New(slog.DiscardHandler), func(r *enrichv1.Result) error {
		for _, target := range r.GetTargets() {
			set := &contract.PortSet{}
			for _, s := range target.GetServices() {
				set.Add(uint16(s.GetPort()))
			}
			parts = append(parts, set)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(parts) != 2 || !slices.Equal(parts[0].List(), []uint16{22, 80}) || !slices.Equal(parts[1].List(), []uint16{22, 80, 110, 500}) {
		t.Errorf("it sends %v", parts)
	}
}

func TestWhoseAPortIs(t *testing.T) {
	t.Parallel()
	ssh, wordless := &enrichv1.Service{Protocol: "ssh", Data: "SSH-2.0-Example"}, &enrichv1.Service{}
	dns := speaks{at(udp, 53): answersDNS, at(tcp, 53): answersDNS}
	with := func(more speaks) speaks {
		all := speaks{}
		for _, s := range []speaks{dns, more} {
			for p, a := range s {
				all[p] = a
			}
		}
		return all
	}
	remembers := func(worker string, transport enrichv1.Transport, port uint32, s *enrichv1.Service) *enrichv1.InPlace {
		return &enrichv1.InPlace{WorkerId: worker, Transport: transport, Port: port, Answers: [][]byte{contract.Likeness(s, one)}}
	}
	notItsOwn := []string{"tcp 53 isn't its own", "udp 53 isn't its own"}
	for name, c := range map[string]struct {
		device, control1, control2 speaks
		rest, controlRest          error // what every other port does; silent if it isn't said
		controls                   []netip.Addr
		tired                      bool // the router has had enough of questions once the scan is over
		change                     func(*enrichv1.Target)
		want                       []string
	}{
		"DNS is redirected":                   {device: with(speaks{at(tcp, 22): ssh}), control1: dns, control2: dns, rest: dial.ErrClosed, want: append([]string{"tcp 22 counts"}, notItsOwn...)},
		"DNS is redirected, and it's asleep":  {device: dns, control1: dns, control2: dns, want: notItsOwn},
		"every machine runs a DNS server":     {device: dns, want: []string{"tcp 53 is its own", "udp 53 is its own"}},
		"it answers something else":           {device: dns, control1: speaks{at(udp, 53): ssh}, control2: speaks{at(udp, 53): ssh}, want: []string{"tcp 53 is its own", "udp 53 counts"}},
		"the network's own address is enough": {device: dns, control1: dns, controls: []netip.Addr{zero}, want: notItsOwn},
		"and where a firewall refuses for it": {device: dns, control1: dns, controls: []netip.Addr{zero}, controlRest: dial.ErrClosed, want: notItsOwn},
		"but not if it's silent":              {device: dns, controls: []netip.Addr{zero}, want: []string{"tcp 53 counts", "udp 53 counts"}},
		"silence after too many questions":    {device: dns, tired: true, want: []string{"tcp 53 counts", "udp 53 counts"}},
		"silence, and it's remembered": {device: dns, tired: true,
			change: func(t *enrichv1.Target) {
				t.InPlace = []*enrichv1.InPlace{remembers("w1", tcp, 53, answersDNS), remembers("w1", udp, 53, answersDNS)}
			}, want: []string{"tcp 53 is remembered", "udp 53 is remembered"}},
		"two servers behind one redirect": {device: dns, control1: speaks{at(udp, 53): ssh}, control2: speaks{at(udp, 53): ssh},
			change: func(t *enrichv1.Target) { t.InPlace = []*enrichv1.InPlace{remembers("w1", udp, 53, answersDNS)} }, want: []string{"tcp 53 is its own", "udp 53 is remembered"}},
		"remembered, and says nothing this time": {device: speaks{at(tcp, 80): wordless}, control1: speaks{at(tcp, 80): wordless},
			change: func(t *enrichv1.Target) {
				t.InPlace = []*enrichv1.InPlace{remembers("w1", tcp, 80, page(504, "Error"))}
			}, want: []string{"tcp 80 is remembered"}},
		"remembered, says nothing, and is over": {device: speaks{at(tcp, 80): wordless},
			change: func(t *enrichv1.Target) {
				t.InPlace = []*enrichv1.InPlace{remembers("w1", tcp, 80, page(504, "Error"))}
			}, want: []string{"tcp 80 is its own"}},
		"a printer":                                     {device: speaks{at(tcp, 80): wordless, at(tcp, 515): wordless}, want: []string{"tcp 515 is its own", "tcp 80 counts"}},
		"a printer, and too many questions":             {device: speaks{at(tcp, 515): wordless}, tired: true, want: []string{"tcp 515 counts"}},
		"a printer, and only the network's own address": {device: speaks{at(tcp, 515): wordless}, controls: []netip.Addr{zero}, want: []string{"tcp 515 counts"}},
		"one free address isn't":                        {device: dns, control1: dns, controls: []netip.Addr{free1}, want: []string{"tcp 53 counts", "udp 53 counts"}},
		"somebody has taken the free addresses":         {device: dns, control1: dns, control2: dns, controlRest: dial.ErrClosed, want: []string{"tcp 53 counts", "udp 53 counts"}},
		"an answer got lost":                            {device: dns, control1: dns, control2: speaks{at(tcp, 53): answersDNS}, want: []string{"tcp 53 isn't its own", "udp 53 counts"}},
		"an answer got lost that's remembered": {device: dns, control1: dns, control2: speaks{at(tcp, 53): answersDNS},
			change: func(t *enrichv1.Target) { t.InPlace = []*enrichv1.InPlace{remembers("w1", udp, 53, answersDNS)} }, want: []string{"tcp 53 isn't its own", "udp 53 is remembered"}},
		"another worker remembers it": {device: dns, control1: dns, control2: speaks{at(tcp, 53): answersDNS},
			change: func(t *enrichv1.Target) { t.InPlace = []*enrichv1.InPlace{remembers("w2", udp, 53, answersDNS)} }, want: []string{"tcp 53 isn't its own", "udp 53 counts"}},
		"something else is remembered": {device: dns, control1: dns, control2: speaks{at(tcp, 53): answersDNS},
			change: func(t *enrichv1.Target) { t.InPlace = []*enrichv1.InPlace{remembers("w1", udp, 53, ssh)} }, want: []string{"tcp 53 isn't its own", "udp 53 counts"}},
		"remembered, and over": {device: dns,
			change: func(t *enrichv1.Target) { t.InPlace = []*enrichv1.InPlace{remembers("w1", udp, 53, answersDNS)} }, want: []string{"tcp 53 is its own", "udp 53 is its own"}},
		"no controls, but it's remembered": {device: dns, controls: []netip.Addr{},
			change: func(t *enrichv1.Target) { t.InPlace = []*enrichv1.InPlace{remembers("w1", udp, 53, answersDNS)} }, want: []string{"tcp 53 counts", "udp 53 is remembered"}},
		"it's the network's DNS server": {device: with(speaks{at(tcp, 80): page(504, "Error")}), control1: with(speaks{at(tcp, 80): page(504, "Error")}), control2: with(speaks{at(tcp, 80): page(504, "Error")}),
			change: func(t *enrichv1.Target) {
				t.OwnTcp, t.OwnUdp = contract.Ports(53).Ranges(), contract.Ports(53).Ranges()
			}, want: []string{"tcp 53 counts", "tcp 80 isn't its own", "udp 53 counts"}},
		"a proxy passes its page on": {device: speaks{at(tcp, 80): page(200, "Printer")}, control1: speaks{at(tcp, 80): page(504, "Error")}, control2: speaks{at(tcp, 80): page(504, "Error")}, want: []string{"tcp 80 counts"}},
		"every connection is taken, and one was answered before": {device: speaks{at(tcp, 0): wordless, at(tcp, 22): ssh, at(tcp, 80): wordless, at(tcp, 110): wordless}, control1: speaks{at(tcp, 0): wordless, at(tcp, 80): wordless}, control2: speaks{at(tcp, 0): wordless, at(tcp, 80): wordless},
			change: func(t *enrichv1.Target) {
				t.InPlace = []*enrichv1.InPlace{remembers("w1", tcp, 80, page(504, "Error"))}
			}, want: []string{"tcp 0 isn't its own", "tcp 22 counts", "tcp 80 is remembered"}},
		"every connection is taken": {device: speaks{at(tcp, 0): wordless, at(tcp, 22): ssh, at(tcp, 110): wordless, at(tcp, 80): wordless},
			control1: speaks{at(tcp, 0): wordless}, control2: speaks{at(tcp, 0): wordless}, want: []string{"tcp 0 isn't its own", "tcp 22 counts"}},
		"every connection is taken at one of them": {device: speaks{at(tcp, 110): wordless}, control1: speaks{at(tcp, 0): wordless}, want: []string{"tcp 110 counts"}},
		"it says nothing, and controls neither":    {device: speaks{at(tcp, 80): wordless}, control1: speaks{at(tcp, 80): wordless}, control2: speaks{at(tcp, 80): wordless}, want: []string{"tcp 80 counts"}},
		"no time to hear it out":                   {device: speaks{at(tcp, 80): {Protocol: "http", Unfinished: true}}, control1: speaks{at(tcp, 80): {Protocol: "http", Unfinished: true}}, control2: speaks{at(tcp, 80): {Protocol: "http", Unfinished: true}}, want: []string{"tcp 80 counts"}},
		"a port that isn't a usual one": {device: speaks{at(tcp, 443): ssh, at(tcp, 500): ssh, at(tcp, 501): ssh}, control1: speaks{at(tcp, 500): ssh, at(tcp, 501): ssh}, control2: speaks{at(tcp, 500): ssh, at(tcp, 501): ssh},
			change: func(t *enrichv1.Target) { t.InPlace = []*enrichv1.InPlace{{Transport: tcp, Port: 500}} }, want: []string{"tcp 443 is its own", "tcp 500 isn't its own", "tcp 501 counts"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			quiet := func(err error) error {
				if err == nil {
					return dial.ErrSilent
				}
				return err
			}
			if c.controls == nil {
				c.controls = []netip.Addr{free1, free2}
			}
			for _, first := range [][]uint16{nil, {22, 25, 53, 80, 110, 443, 500, 515}} {
				n := &network{hosts: map[netip.Addr]*host{one: c.device.host(quiet(c.rest)), free2: c.control2.host(quiet(c.controlRest))}}
				n.hosts[one].tired = c.tired
				for _, ip := range []netip.Addr{free1, zero} {
					n.hosts[ip] = c.control1.host(quiet(c.controlRest))
				}
				j := compareJob(c.controls...)
				j.Profile.FirstTcpPorts = contract.Ports(first...).Ranges()
				if c.change != nil {
					c.change(j.Targets[0])
				}
				got, responded, outcome := verdicts(t, t.Context(), j, n, &Memory{})
				slices.Sort(c.want)
				if !slices.Equal(got, c.want) {
					t.Errorf("with %v first:\ngot  %q\nwant %q", first, got, c.want)
				}
				// If all of its ports are something else's, and nothing was refused, it may be asleep.
				awake := errors.Is(c.rest, dial.ErrClosed) || slices.ContainsFunc(c.want, func(line string) bool {
					return strings.HasSuffix(line, " counts") || strings.HasSuffix(line, " is its own")
				})
				if responded != awake {
					t.Errorf("it responded: %v, want %v", responded, awake)
				}
				if outcome != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
					t.Errorf("the outcome is %v", outcome)
				}
			}
		})
	}
}

// What's the same for the comparison, although a machine never says it twice in the same way.
func TestLikeness(t *testing.T) {
	t.Parallel()
	portal := func(ip string, length int, token string) *enrichv1.Service {
		s := page(302, "Sign in")
		s.Data = fmt.Sprintf("HTTP/1.1 302 Found\nServer: portal\nContent-Length: %d\nLocation: http://portal.example/?from=%s", length, ip)
		where := "http://portal.example/?from=" + ip
		s.Http.Location, s.Http.Html = &where, `<input value="`+token+`"> You wanted `+ip
		return s
	}
	mail := func(at string) *enrichv1.Service {
		return &enrichv1.Service{Protocol: "smtp", Data: "220 mx.example ESMTP " + at}
	}
	cert := func(name, issuer string) *enrichv1.Service {
		return &enrichv1.Service{Protocol: "ssl", Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{Subject: name, Issuer: issuer}}}
	}
	key := func(k string) *enrichv1.Service {
		return &enrichv1.Service{Protocol: "ssh", Data: "SSH-2.0-OpenSSH_9.6", Ssh: &enrichv1.Ssh{Fingerprint: k}}
	}
	for name, c := range map[string]struct {
		a, b *enrichv1.Service
		same bool
	}{
		"a portal that names the address":   {portal("192.0.2.10", 13, "k3Jx92LmQp0aZ81bbTq7eW"), portal("192.0.2.201", 14, "zz81PlQ09sTTbX2mN4c5aa"), true},
		"a proxy that has two reasons":      {page(502, "Bad Gateway"), page(504, "Gateway Time-out"), true},
		"certificates of one company":       {cert("CN=mail.example", "CN=Company"), cert("CN=dns.example", "CN=Company"), false},
		"another portal":                    {portal("192.0.2.10", 13, "x"), page(302, "Sign in"), false},
		"a mail proxy that says the time":   {mail("Tue, 23 Dec 2026 10:00:01"), mail("Tue, 23 Dec 2026 10:04:59"), true},
		"certificates made for the address": {cert("CN=192.0.2.10", "CN=Inspection"), cert("CN=192.0.2.201", "CN=Inspection"), true},
		"certificates of two makers":        {cert("CN=a", "CN=a"), cert("CN=a", "CN=b"), false},
		"the same SSH server with two keys": {key("SHA256:a"), key("SHA256:b"), false},
		"two pages":                         {page(200, "Printer"), page(200, "Camera"), false},
	} {
		if same := string(contract.Likeness(c.a, one)) == string(contract.Likeness(c.b, free1)); same != c.same {
			t.Errorf("%s: the same: %v, want %v", name, same, c.same)
		}
	}
}

// A scan that runs out of time still finds out whose the ports are. One that has to stop leaves out what it can't tell.
func TestComparingNeedsTime(t *testing.T) {
	t.Parallel()
	dns := speaks{at(udp, 53): answersDNS, at(tcp, 53): answersDNS}
	hosts := func() map[netip.Addr]*host {
		return map[netip.Addr]*host{one: dns.host(dial.ErrSilent), free1: dns.host(dial.ErrSilent), free2: dns.host(dial.ErrSilent)}
	}
	synctest.Test(t, func(t *testing.T) {
		n := &network{hosts: hosts(), delay: 2100 * time.Millisecond}
		j := compareJob(free1, free2)
		j.Profile.TcpPorts, j.Profile.Concurrency = contract.Ports(append([]uint16{53}, many(599)...)...).Ranges(), 20 // that takes a bit more than a minute
		got, _, outcome := verdicts(t, t.Context(), j, n, &Memory{})
		for _, line := range got {
			if !strings.HasSuffix(line, "isn't its own") {
				t.Errorf("a scan that ran out of time says %q", line)
			}
		}
		if outcome != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT {
			t.Errorf("the outcome is %v", outcome)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		n := &network{hosts: hosts()}
		for _, ip := range []netip.Addr{free1, free2} {
			n.hosts[ip].identify = func(uint16) *enrichv1.Service { cancel(); return answersDNS }
		}
		got, _, outcome := verdicts(t, ctx, compareJob(free1, free2), n, &Memory{})
		if len(got) != 0 || outcome != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT {
			t.Errorf("a worker that was stopped says %q, and %v", got, outcome)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		n := &network{hosts: hosts(), delay: time.Second}
		n.hosts[one] = speaks{at(tcp, 0): {}, at(tcp, 515): {}}.host(dial.ErrSilent)
		j := compareJob(free1, free2)
		j.Profile.TcpPorts, j.Profile.UdpProbes = contract.Ports(515).Ranges(), nil
		time.AfterFunc(1500*time.Millisecond, cancel) // while the controls are asked
		if got, _, outcome := verdicts(t, ctx, j, n, &Memory{}); len(got) != 0 || outcome != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT {
			t.Errorf("a worker that was stopped says %q of a port without words, and %v", got, outcome)
		}
	})
}

func many(n uint16) (list []uint16) {
	for p := range n {
		list = append(list, p+1)
	}
	return list
}

// Several devices of a network are scanned at once. Their questions to a control are asked once.
func TestControlsAreAskedOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dns := speaks{at(tcp, 53): answersDNS}
		n := &network{hosts: map[netip.Addr]*host{free1: dns.host(dial.ErrSilent), free2: dns.host(dial.ErrSilent)}, delay: time.Second}
		m := &Memory{}
		var wg sync.WaitGroup
		devices := []netip.Addr{one, three, netip.MustParseAddr("192.0.2.12"), netip.MustParseAddr("192.0.2.13")}
		for _, ip := range devices {
			n.hosts[ip] = dns.host(dial.ErrSilent)
		}
		for _, ip := range devices {
			j := compareJob(free1, free2)
			j.Targets[0].Ip, j.Profile.TcpPorts, j.Profile.UdpProbes = ip.AsSlice(), contract.Ports(53).Ranges(), nil
			wg.Go(func() {
				if got, _, _ := verdicts(t, t.Context(), j, n, m); !slices.Equal(got, []string{"tcp 53 isn't its own"}) {
					t.Errorf("got %q", got)
				}
			})
		}
		wg.Wait()
		if asked := n.dials.Load() - 4; asked != 4 { // port 53, and one that nobody uses, at both
			t.Errorf("the controls were asked %d times, want 4", asked)
		}
	})
}

// What a control says only counts for others if it was heard to the end.
func TestWhatIsKeptOfAControl(t *testing.T) {
	t.Parallel()
	for name, identify := range map[string]func(n *network) *enrichv1.Service{
		"unfinished": func(*network) *enrichv1.Service {
			return &enrichv1.Service{Protocol: "dns", Data: "half", Unfinished: true}
		},
		"a crash": func(*network) *enrichv1.Service { panic("a mistake in a probe") },
		"excluded meanwhile": func(n *network) *enrichv1.Service {
			n.excluded.Store(true)
			return &enrichv1.Service{Protocol: "dns", Data: "half"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dns := speaks{at(tcp, 53): answersDNS}
			n := &network{hosts: map[netip.Addr]*host{one: dns.host(dial.ErrSilent), free1: dns.host(dial.ErrSilent), free2: dns.host(dial.ErrSilent)}, excludes: free1}
			n.hosts[free1].identify = func(uint16) *enrichv1.Service { return identify(n) }
			m := &Memory{}
			j := compareJob(free1, free2)
			j.Profile.TcpPorts, j.Profile.UdpProbes = contract.Ports(53).Ranges(), nil
			if got, _, _ := verdicts(t, t.Context(), j, n, m); !slices.Equal(got, []string{"tcp 53 counts"}) {
				t.Errorf("got %q", got)
			}
			if r, ok := m.said[question{space: "hq", ip: free1, place: at(tcp, 53), identify: true}]; ok {
				t.Errorf("it's kept as %v %v", r.state, r.service)
			}
			n.excluded.Store(false)
			n.hosts[free1].identify = n.hosts[free2].identify
			if got, _, _ := verdicts(t, t.Context(), j, n, m); !slices.Equal(got, []string{"tcp 53 isn't its own"}) {
				t.Errorf("the next scan says %q", got)
			}
		})
	}
}

// Whoever waits for an answer that another job has asked for doesn't get half of one, and doesn't wait for ever.
func TestWaitingForAnothersQuestion(t *testing.T) {
	t.Parallel()
	good := reply{state: open, service: &enrichv1.Service{Protocol: "dns"}}
	for name, first := range map[string]func() reply{
		"cut short":  func() reply { return reply{} },
		"unfinished": func() reply { return reply{state: open, service: &enrichv1.Service{Unfinished: true}} },
		"a crash":    func() reply { panic("a mistake") },
	} {
		synctest.Test(t, func(t *testing.T) {
			m := &Memory{}
			go func() {
				defer func() { _ = recover() }()
				m.once(t.Context(), question{}, false, func() reply { time.Sleep(time.Second); return first() })
			}()
			synctest.Wait()
			start := time.Now()
			got := m.once(t.Context(), question{}, false, func() reply { return good })
			if got.service != good.service || time.Since(start) != time.Second {
				t.Errorf("%s: got %v after %v", name, got, time.Since(start))
			}
		})
	}
}

// There was no time to hear out a port. It isn't reported, since something takes every connection, but nobody may
// conclude that it said nothing.
func TestCutOffIsntSilence(t *testing.T) {
	t.Parallel()
	everything := speaks{at(tcp, 0): {}}
	device := speaks{at(tcp, 0): {}, at(tcp, 110): {}, at(tcp, 111): {Unfinished: true}}
	n := &network{hosts: map[netip.Addr]*host{one: device.host(dial.ErrSilent), free1: everything.host(dial.ErrSilent), free2: everything.host(dial.ErrSilent)}}
	j := compareJob(free1, free2)
	j.Profile.UdpProbes = nil
	err := Run(t.Context(), j, n, prober{n}, &Controls{n, prober{n}, "w1", &Memory{}}, nil, nil, slog.New(slog.DiscardHandler), func(r *enrichv1.Result) error {
		for _, target := range r.GetTargets() {
			if len(target.GetServices()) != 0 || len(target.GetStandIns()) != 1 {
				t.Fatalf("got %v", target)
			}
			if but, _ := contract.PortsIn(target.GetStandIns()[0].GetExcept()); !slices.Equal(but.List(), []uint16{111}) {
				t.Errorf("it leaves out %v, want 111", but.List())
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A job that doesn't identify services learns only that a port is open. That's no answer for one that does.
func TestAnswersWithoutWords(t *testing.T) {
	t.Parallel()
	dns := speaks{at(tcp, 53): answersDNS}
	n := &network{hosts: map[netip.Addr]*host{one: dns.host(dial.ErrSilent), free1: dns.host(dial.ErrSilent), free2: dns.host(dial.ErrSilent)}}
	m := &Memory{}
	j := compareJob(free1, free2)
	j.Profile.TcpPorts, j.Profile.UdpProbes, j.Profile.Identify = contract.Ports(53).Ranges(), nil, false
	j.Targets[0].InPlace = []*enrichv1.InPlace{{WorkerId: "w1", Transport: tcp, Port: 53, Answers: [][]byte{contract.Likeness(answersDNS, one)}}}
	verdicts(t, t.Context(), j, n, m)
	j.Profile.Identify = true
	if got, _, _ := verdicts(t, t.Context(), j, n, m); !slices.Equal(got, []string{"tcp 53 isn't its own"}) {
		t.Errorf("got %q", got)
	}
}

// A router that lets through only some questions is silent now and then. That's no proof that the device answers.
func TestSilenceNowAndThen(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		later, udp bool // what the controls answer: only when asked a second time, and only over UDP
		remembered bool
		want       []string
	}{
		"at first":      {later: true, want: []string{"tcp 53 counts"}},
		"only over TCP": {udp: true, want: []string{"tcp 53 counts", "udp 53 isn't its own"}},
		// It may be the device's own, and must not be left out.
		"only over TCP, and it's remembered": {udp: true, remembered: true, want: []string{"tcp 53 counts", "udp 53 isn't its own"}},
		"at first, and it's remembered":      {later: true, remembered: true, want: []string{"tcp 53 is remembered"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dns := speaks{at(tcp, 53): answersDNS}
			if c.udp {
				dns[at(udp, 53)] = answersDNS
			}
			n := &network{hosts: map[netip.Addr]*host{one: dns.host(dial.ErrSilent), free1: dns.host(dial.ErrSilent), free2: dns.host(dial.ErrSilent)}}
			for _, ip := range []netip.Addr{free1, free2} {
				n.hosts[ip].wakesUp = c.later
				if c.udp {
					n.hosts[ip].ports[53] = dial.ErrSilent
				}
			}
			j := compareJob(free1, free2)
			j.Profile.TcpPorts = contract.Ports(53).Ranges()
			if c.remembered {
				j.Targets[0].InPlace = []*enrichv1.InPlace{{WorkerId: "w1", Transport: tcp, Port: 53, Answers: [][]byte{contract.Likeness(answersDNS, one)}}}
			}
			if got, _, _ := verdicts(t, t.Context(), j, n, &Memory{}); !slices.Equal(got, c.want) {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// If it's remembered that something takes every connection, silence from before is no proof that it's over.
func TestSilenceFromBeforeAndEveryConnection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		device := speaks{at(tcp, 0): {}, at(tcp, 515): {}, at(tcp, 22): {Protocol: "ssh"}}
		n := &network{hosts: map[netip.Addr]*host{one: device.host(dial.ErrSilent), free1: speaks{}.host(dial.ErrSilent), free2: speaks{}.host(dial.ErrSilent)}}
		m := &Memory{}
		j := compareJob(free1, free2)
		j.Profile.TcpPorts, j.Profile.UdpProbes = contract.Ports(22, 515).Ranges(), nil
		if got, _, _ := verdicts(t, t.Context(), j, n, m); !slices.Equal(got, []string{"tcp 22 counts", "tcp 515 is its own"}) {
			t.Errorf("got %q", got)
		}
		n.hosts[free1], n.hosts[free2] = speaks{at(tcp, 0): {}}.host(dial.ErrSilent), speaks{at(tcp, 0): {}}.host(dial.ErrSilent)
		j.Targets[0].InPlace = []*enrichv1.InPlace{{WorkerId: "w1", Transport: tcp, Answers: [][]byte{contract.Silent()}}}
		if got, _, _ := verdicts(t, t.Context(), j, n, m); !slices.Equal(got, []string{"tcp 0 isn't its own", "tcp 22 counts"}) {
			t.Errorf("got %q", got)
		}
	})
}

// What's remembered comes before what only looks alike, and counts for the ports that there's no room to compare as well.
func TestMoreThanCanBeCompared(t *testing.T) {
	t.Parallel()
	agent := &enrichv1.Service{Protocol: "agent", Data: "agent"}
	device, control := speaks{}, speaks{}
	j := compareJob(free1, free2)
	for p := uint16(200); p < 220; p++ { // these are only alike, and really the device's
		device[at(tcp, p)] = agent
		j.Targets[0].InPlace = append(j.Targets[0].InPlace, &enrichv1.InPlace{Transport: tcp, Port: uint32(p)})
	}
	for p := uint16(300); p < 320; p++ {
		device[at(tcp, p)], control[at(tcp, p)] = agent, agent
		j.Targets[0].InPlace = append(j.Targets[0].InPlace, &enrichv1.InPlace{WorkerId: "w1", Transport: tcp, Port: uint32(p), Answers: [][]byte{contract.Likeness(agent, one)}})
	}
	n := &network{hosts: map[netip.Addr]*host{one: device.host(dial.ErrSilent), free1: control.host(dial.ErrSilent), free2: control.host(dial.ErrSilent)}}
	got, _, _ := verdicts(t, t.Context(), j, n, &Memory{})
	count := map[string]int{}
	for _, line := range got {
		_, what, _ := strings.Cut(line[len("tcp "):], " ")
		count[what]++
	}
	if want := map[string]int{"counts": 20, "isn't its own": maxCompared, "is remembered": 20 - maxCompared}; !maps.Equal(count, want) {
		t.Errorf("got %v, want %v", count, want)
	}
}

// Each part of a result is applied by itself, so each says which ports aren't the target's.
func TestPartsKnowWhatIsntTheTargets(t *testing.T) {
	t.Parallel()
	r := &enrichv1.TargetResult{Tcp: &enrichv1.Attempts{}, Udp: &enrichv1.Attempts{}, StandIns: []*enrichv1.StandIn{{Transport: tcp, Port: 53}}, Screens: []*enrichv1.ScreenLook{{Port: 5900}}}
	for p := range uint32(40) {
		r.Services = append(r.Services, &enrichv1.Service{Transport: tcp, Port: 1000 + p, Data: strings.Repeat("x", partSize/10)})
	}
	parts := split(r)
	if len(parts) < 3 {
		t.Fatalf("there are %d parts", len(parts))
	}
	for i, p := range parts {
		if len(p.GetStandIns()) != 1 || len(p.GetScreens()) != 1 {
			t.Errorf("part %d has %d", i, len(p.GetStandIns()))
		}
	}
}

// A control isn't asked the same by each device of its network. But silence doesn't count for long.
func TestControlsAreRemembered(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dns := speaks{at(tcp, 53): answersDNS}
		n := &network{hosts: map[netip.Addr]*host{one: dns.host(dial.ErrClosed), free1: speaks{}.host(dial.ErrSilent), free2: speaks{}.host(dial.ErrSilent)}}
		m := &Memory{}
		j := compareJob(free1, free2)
		j.Profile.UdpProbes = nil
		look := func(want string, asked int32) {
			t.Helper()
			before := n.dials.Load()
			got, _, _ := verdicts(t, t.Context(), j, n, m)
			if !slices.Equal(got, []string{"tcp 53 " + want}) {
				t.Errorf("got %q, want %q", got, want)
			}
			again := int32(0)
			if want == "is its own" { // then the device is asked once more, and both controls after that
				again = 3
			}
			if n := n.dials.Load() - before - 600 - again; n != asked {
				t.Errorf("the controls were asked %d times, want %d", n, asked)
			}
		}
		look("is its own", 4) // port 53, and one that nobody uses
		look("is its own", 0)
		n.hosts[free1], n.hosts[free2] = dns.host(dial.ErrSilent), dns.host(dial.ErrSilent)
		time.Sleep(silenceKept)
		look("isn't its own", 4)
		time.Sleep(silenceKept)
		look("isn't its own", 2) // the answers are good for longer
		time.Sleep(answersKept)
		look("isn't its own", 4)
		// If something is remembered, its end takes more than silence from before.
		n.hosts[free1], n.hosts[free2] = speaks{}.host(dial.ErrSilent), speaks{}.host(dial.ErrSilent)
		time.Sleep(answersKept)
		look("is its own", 4)
		j.Targets[0].InPlace = []*enrichv1.InPlace{{WorkerId: "w1", Transport: tcp, Port: 53, Answers: [][]byte{contract.Likeness(answersDNS, one)}}}
		look("is its own", 2)
	})
}

// A firewall that takes every connection hides what a machine has, and the comparison takes it out. Nobody is asked then.
func TestNoQuestionsWhereAPortIsHidden(t *testing.T) {
	t.Parallel()
	wordless, ssh := &enrichv1.Service{}, &enrichv1.Service{Protocol: "ssh", Data: "SSH-2.0-Example"}
	lamp := page(200, "Lamp")
	// takes is a firewall that takes every connection to these ports, and to those that nobody uses.
	takes := func(ports ...uint16) speaks {
		s := speaks{at(tcp, 0): wordless}
		for _, p := range ports {
			s[at(tcp, p)] = wordless
		}
		return s
	}
	with := func(s speaks, port uint16, what *enrichv1.Service) speaks {
		s[at(tcp, port)] = what
		return s
	}
	// None of these is a machine's. With as many pages, some are among those that are found before there are too many.
	few, most := append(portsFrom(200, 40), 80), portsFrom(200, maxOpen+20)
	busy := takes(append(most, 502)...)
	for _, p := range most[:40] {
		busy[at(tcp, p)] = lamp
	}
	for name, tt := range map[string]struct {
		device, control speaks
		first, ports    []uint16
		want            string
	}{
		"nothing is hidden":                   {speaks{at(tcp, 80): lamp}, speaks{}, []uint16{80}, []uint16{80, 443, 502}, "ask"},
		"something else answers another port": {speaks{at(tcp, 80): lamp, at(tcp, 443): ssh}, speaks{at(tcp, 443): ssh}, []uint16{80}, []uint16{80, 443, 502}, "ask"},
		"a firewall, and 502 was found":       {with(takes(append(few, 502)...), 80, lamp), takes(append(few, 502)...), []uint16{80}, append(few, 502), ""},
		"a firewall, and 502 wasn't tried":    {busy, takes(append(most, 502)...), most, append(most, 502), ""},
		"a firewall, and 502 is closed":       {with(takes(few...), 80, lamp), takes(few...), []uint16{80}, append(few, 502), ""},
		"something else answers 502":          {speaks{at(tcp, 80): lamp, at(tcp, 502): ssh}, speaks{at(tcp, 502): ssh}, []uint16{80}, []uint16{80, 443, 502}, ""},
	} {
		n := &network{hosts: map[netip.Addr]*host{one: tt.device.host(dial.ErrClosed), free1: tt.control.host(dial.ErrSilent), free2: tt.control.host(dial.ErrSilent)}}
		j := compareJob(free1, free2)
		j.Profile.TcpPorts, j.Profile.UdpProbes = contract.Ports(tt.ports...).Ranges(), nil
		j.Profile.FirstTcpPorts = contract.Ports(tt.first...).Ranges()          // somebody waits for it, so the page is found first
		j.Targets[0].InPlace = []*enrichv1.InPlace{{Transport: tcp, Port: 502}} // so that it's compared, whatever it says
		asked := ""
		left := 0
		ask := asker(func(context.Context, netip.Addr, []*enrichv1.Service) { asked = "ask" })
		if err := Run(t.Context(), j, n, prober{n}, &Controls{n, prober{n}, "w1", &Memory{}}, ask, nil, slog.New(slog.DiscardHandler), func(r *enrichv1.Result) error {
			for _, target := range r.GetTargets() {
				left = len(target.GetServices())
			}
			return contract.CheckAnswers(j, r)
		}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if asked != tt.want {
			t.Errorf("%s: %q, want %q", name, asked, tt.want)
		}
		if left == 0 || left > 40 {
			t.Errorf("%s: %d ports are left after the comparison, so it isn't what this is about", name, left)
		}
	}
}

func portsFrom(first uint16, n int) (list []uint16) {
	for i := range n {
		list = append(list, first+uint16(i)) //nolint:gosec // it's small
	}
	return list
}
