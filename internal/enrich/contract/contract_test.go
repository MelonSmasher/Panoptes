package contract

import (
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/nats-io/nats.go"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

var (
	worker = Worker{OrgID: "acme", AddressSpaceID: "hq", WorkerID: "w1"}
	noon   = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
)

func ip(s string) []byte { return AddrBytes(netip.MustParseAddr(s)) }

func job() *enrichv1.Job {
	return &enrichv1.Job{
		JobId: "j1", OrgId: "acme", AddressSpaceId: "hq", DeviceId: "d1",
		Reason:   enrichv1.JobReason_JOB_REASON_NEW_DEVICE,
		IssuedAt: timestamppb.New(noon), StartBefore: timestamppb.New(noon.Add(time.Hour)),
		Targets:    []*enrichv1.Target{{Ip: ip("192.0.2.10"), Generation: 3}, {Ip: ip("2001:db8::10"), Generation: 1}},
		Exclusions: []*enrichv1.Prefix{Prefix(netip.MustParsePrefix("192.0.2.128/25"))},
		Profile: &enrichv1.Profile{
			Name: "default", Identify: true, Rate: 100, Concurrency: 20,
			TcpPorts:       []*enrichv1.PortRange{{First: 1, Last: 1024}, {First: 8080, Last: 8080}},
			UdpProbes:      []enrichv1.UdpProbe{enrichv1.UdpProbe_UDP_PROBE_DNS, enrichv1.UdpProbe_UDP_PROBE_SNMP},
			ConnectTimeout: durationpb.New(2 * time.Second), TimeLimit: durationpb.New(10 * time.Minute),
		},
	}
}

func result() *enrichv1.Result {
	return &enrichv1.Result{
		JobId: "j1", DeviceId: "d1", Outcome: enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE,
		Targets: []*enrichv1.TargetResult{
			{
				Ip: ip("192.0.2.10"), Generation: 3, Responded: true,
				StartedAt: timestamppb.New(noon), FinishedAt: timestamppb.New(noon.Add(time.Minute)),
				Tcp: &enrichv1.Attempts{
					Attempted: []*enrichv1.PortRange{{First: 1, Last: 1024}},
					Closed:    []*enrichv1.PortRange{{First: 1, Last: 21}, {First: 23, Last: 442}, {First: 444, Last: 1000}},
				},
				Udp: &enrichv1.Attempts{Attempted: []*enrichv1.PortRange{{First: 53, Last: 53}}},
				Services: []*enrichv1.Service{
					{Port: 22, Transport: enrichv1.Transport_TRANSPORT_TCP, ObservedAt: timestamppb.New(noon), Protocol: "ssh", Data: "SSH-2.0-Example\nkey"},
					{Port: 443, Transport: enrichv1.Transport_TRANSPORT_TCP, ObservedAt: timestamppb.New(noon), Protocol: "http",
						Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{NotBefore: timestamppb.New(noon), NotAfter: timestamppb.New(noon), Sha1: make([]byte, 20), Sha256: make([]byte, 32)}}},
					{Port: 53, Transport: enrichv1.Transport_TRANSPORT_UDP, ObservedAt: timestamppb.New(noon), Protocol: "dns"},
				},
			},
			{Ip: ip("2001:db8::10"), Generation: 1, Refusal: enrichv1.TargetRefusal_TARGET_REFUSAL_EXCLUDED},
		},
	}
}

func TestAJobTravelsOnTheBus(t *testing.T) {
	t.Parallel()
	subject := wire.EnrichSubject("acme", "hq", "d1")
	name, err := wire.Check(subject, job())
	if err != nil {
		t.Fatal(err)
	}
	c, err := wire.NewConsumer(wire.EnrichJobs, "acme", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	data, err := proto.Marshal(job())
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Decode(subject, nats.Header{wire.TypeHeader: {name}}, data)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(got.Body, job()) {
		t.Errorf("got %v", got.Body)
	}
	for _, other := range []string{wire.EnrichSubject("acme", "hq", "d2"), wire.EnrichSubject("acme", "branch", "d1"), wire.EnrichSubject("other", "hq", "d1")} {
		if _, err := wire.Check(other, job()); !errors.Is(err, wire.ErrWrongSubject) {
			t.Errorf("on %s: %v", other, err)
		}
	}
}

func known(t enrichv1.Transport, port uint32, questions ...enrichv1.Question) *enrichv1.KnownPort {
	return &enrichv1.KnownPort{Transport: t, Port: port, Protocol: "ssh", Questions: questions}
}

// A worker takes a job from a newer server, with questions that it has never heard of.
func TestAJobWithNewQuestions(t *testing.T) {
	t.Parallel()
	j := job()
	j.KnownPorts, j.Heard = []*enrichv1.KnownPort{known(1, 22), known(1, 80, 999), known(2, 53)}, []string{"_hue._tcp", "_ipp._tcp"}
	if err := CheckJob(j); err != nil {
		t.Error(err)
	}
}

func TestJobsAreChecked(t *testing.T) {
	t.Parallel()
	if err := CheckJob(job()); err != nil {
		t.Fatal(err)
	}
	near := &enrichv1.Target{Ip: netip.MustParseAddr("2001:db8:1::99").AsSlice(), Generation: 1}
	for name, change := range map[string]func(*enrichv1.Job){
		"no ID":                            func(j *enrichv1.Job) { j.JobId = "" },
		"a wildcard for a device":          func(j *enrichv1.Job) { j.DeviceId = "*" },
		"no issue time":                    func(j *enrichv1.Job) { j.IssuedAt = nil },
		"no start limit":                   func(j *enrichv1.Job) { j.StartBefore = nil },
		"no targets":                       func(j *enrichv1.Job) { j.Targets = nil },
		"a target twice":                   func(j *enrichv1.Job) { j.Targets[1].Ip = j.Targets[0].Ip },
		"a known port twice":               func(j *enrichv1.Job) { j.KnownPorts = []*enrichv1.KnownPort{known(1, 22), known(1, 22)} },
		"known ports out of order":         func(j *enrichv1.Job) { j.KnownPorts = []*enrichv1.KnownPort{known(1, 80), known(1, 22)} },
		"known UDP before TCP":             func(j *enrichv1.Job) { j.KnownPorts = []*enrichv1.KnownPort{known(2, 53), known(1, 80)} },
		"a known port that's none":         func(j *enrichv1.Job) { j.KnownPorts = []*enrichv1.KnownPort{known(1, 0)} },
		"a known port that's too high":     func(j *enrichv1.Job) { j.KnownPorts = []*enrichv1.KnownPort{known(1, 65536)} },
		"a known port without a transport": func(j *enrichv1.Job) { j.KnownPorts = []*enrichv1.KnownPort{known(0, 22)} },
		"a protocol with an escape": func(j *enrichv1.Job) {
			j.KnownPorts = []*enrichv1.KnownPort{known(1, 22)}
			j.KnownPorts[0].Protocol = "\x1b"
		},
		"no question":      func(j *enrichv1.Job) { j.KnownPorts = []*enrichv1.KnownPort{known(1, 22, 0)} },
		"a question twice": func(j *enrichv1.Job) { j.KnownPorts = []*enrichv1.KnownPort{known(1, 22, 9, 9)} },
		"too many known ports": func(j *enrichv1.Job) {
			for p := range uint32(MaxKnownPorts + 1) {
				j.KnownPorts = append(j.KnownPorts, known(1, p+1))
			}
		},
		"something heard that's no kind": func(j *enrichv1.Job) { j.Heard = []string{"_ipp._tcp.local"} },
		"what was heard out of order":    func(j *enrichv1.Job) { j.Heard = []string{"_ipp._tcp", "_hue._tcp"} },
		"a target that's no address":     func(j *enrichv1.Job) { j.Targets[0].Ip = []byte{192, 0, 2} },
		"a mapped address":               func(j *enrichv1.Job) { j.Targets[0].Ip = netip.MustParseAddr("::ffff:192.0.2.10").AsSlice() },
		"a near target twice":            func(j *enrichv1.Job) { j.NearTargets = []*enrichv1.Target{near, near} },
		"a target that's near as well":   func(j *enrichv1.Job) { j.Targets, j.NearTargets = append(j.Targets, near), []*enrichv1.Target{near} },
		"a near target with IPv4": func(j *enrichv1.Job) {
			j.NearTargets = []*enrichv1.Target{{Ip: netip.MustParseAddr("198.51.100.99").AsSlice(), Generation: 1}}
		},
		"no generation":                            func(j *enrichv1.Job) { j.Targets[0].Generation = 0 },
		"an exclusion that's empty":                func(j *enrichv1.Job) { j.Exclusions[0].Ip = nil },
		"an exclusion that's too big":              func(j *enrichv1.Job) { j.Exclusions[0].Bits = 33 },
		"an exclusion with host bits":              func(j *enrichv1.Job) { j.Exclusions[0].Bits = 8 },
		"no profile":                               func(j *enrichv1.Job) { j.Profile = nil },
		"nothing to try":                           func(j *enrichv1.Job) { j.Profile.TcpPorts, j.Profile.UdpProbes = nil, nil },
		"port 0":                                   func(j *enrichv1.Job) { j.Profile.TcpPorts[0].First = 0 },
		"a port that's too high":                   func(j *enrichv1.Job) { j.Profile.TcpPorts[1].Last = 65536 },
		"ports out of order":                       func(j *enrichv1.Job) { slices.Reverse(j.Profile.TcpPorts) },
		"ports that overlap":                       func(j *enrichv1.Job) { j.Profile.TcpPorts[1].First = 1024 },
		"ports that touch":                         func(j *enrichv1.Job) { j.Profile.TcpPorts[1].First = 1025 },
		"a range backwards":                        func(j *enrichv1.Job) { j.Profile.TcpPorts[1].Last = 8000 },
		"a port to try first that it doesn't have": func(j *enrichv1.Job) { j.Profile.FirstTcpPorts = Ports(22, 65000).Ranges() },
		"ports to try first out of order": func(j *enrichv1.Job) {
			j.Profile.FirstTcpPorts = []*enrichv1.PortRange{{First: 80, Last: 80}, {First: 22, Last: 22}}
		},
		"a probe twice":        func(j *enrichv1.Job) { j.Profile.UdpProbes[1] = j.Profile.UdpProbes[0] },
		"no rate":              func(j *enrichv1.Job) { j.Profile.Rate = 0 },
		"a flood":              func(j *enrichv1.Job) { j.Profile.Rate = MaxRate + 1 },
		"no concurrency":       func(j *enrichv1.Job) { j.Profile.Concurrency = 0 },
		"too much concurrency": func(j *enrichv1.Job) { j.Profile.Concurrency = MaxConcurrency + 1 },
		"no timeout":           func(j *enrichv1.Job) { j.Profile.ConnectTimeout = nil },
		"a long timeout":       func(j *enrichv1.Job) { j.Profile.ConnectTimeout = durationpb.New(time.Hour) },
		"no time limit":        func(j *enrichv1.Job) { j.Profile.TimeLimit = durationpb.New(0) },
		"a long time limit":    func(j *enrichv1.Job) { j.Profile.TimeLimit = durationpb.New(24 * time.Hour) },
	} {
		j := job()
		change(j)
		if err := CheckJob(j); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	j := job()
	j.Profile.FirstTcpPorts = Ports(22, 80).Ranges()
	if err := CheckJob(j); err != nil {
		t.Errorf("some ports first: %v", err)
	}
	j.Targets, j.NearTargets = nil, []*enrichv1.Target{near}
	if err := CheckJob(j); err != nil || len(Targets(j)) != 1 {
		t.Errorf("only a near target: %v", err)
	}
	// A probe from a newer program is for the worker to skip.
	j = job()
	j.Profile.UdpProbes = append(j.Profile.UdpProbes, 1000)
	if err := CheckJob(j); err != nil {
		t.Error(err)
	}
}

func TestAResultArrivesAsItWasSent(t *testing.T) {
	t.Parallel()
	id, data, err := worker.Wrap(result())
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenResult(worker.ResultSubject(), data)
	if err != nil {
		t.Fatal(err)
	}
	if got.Worker != worker || got.MessageID != id || !proto.Equal(got.Result, result()) {
		t.Errorf("got %+v", got)
	}
	if d := time.Since(got.SentAt); d < 0 || d > time.Minute {
		t.Errorf("it says it was sent %v ago", d)
	}
	if err := CheckAnswers(job(), got.Result); err != nil {
		t.Error(err)
	}
}

func TestAResultThatIsTooBigIsNotSent(t *testing.T) {
	t.Parallel()
	r := result()
	r.Targets[0].Services[0].Data = strings.Repeat("x", MaxMessage)
	if _, _, err := worker.Wrap(r); err == nil {
		t.Error("it was wrapped")
	}
}

func TestBadEnvelopesAreRefused(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		subject string
		change  func(*envelopev1.Envelope)
		want    error
	}{
		"another worker":       {"results.acme.hq.w2", nil, ErrNotFromWorker},
		"another organization": {"results.other.hq.w1", nil, ErrNotFromWorker},
		"another subject":      {"hb.acme.w1", nil, ErrMalformed},
		"an eye":               {"", func(e *envelopev1.Envelope) { e.Producer.Type = envelopev1.ProducerType_PRODUCER_TYPE_EYE }, ErrNotFromWorker},
		"no version":           {"", func(e *envelopev1.Envelope) { e.SchemaVersion = 0 }, ErrMalformed},
		"a newer version":      {"", func(e *envelopev1.Envelope) { e.SchemaVersion = 2 }, ErrNewer},
		"no ID":                {"", func(e *envelopev1.Envelope) { e.MessageId = "" }, ErrMalformed},
		"no time":              {"", func(e *envelopev1.Envelope) { e.CreatedAt = nil }, ErrMalformed},
		"another kind":         {"", func(e *envelopev1.Envelope) { e.Kind = envelopev1.Kind_KIND_GAP }, ErrMalformed},
		"nothing inside":       {"", func(e *envelopev1.Envelope) { e.Payload = nil }, ErrMalformed},
		"something else inside": {"", func(e *envelopev1.Envelope) {
			e.GetAreaMessage().TypeUrl = "type.googleapis.com/panoptes.enrich.v2.Result"
		}, ErrNewer},
		"garbage inside": {"", func(e *envelopev1.Envelope) { e.GetAreaMessage().Value = []byte{0xff} }, ErrMalformed},
	} {
		_, data, err := worker.Wrap(result())
		if err != nil {
			t.Fatal(err)
		}
		env := &envelopev1.Envelope{}
		if err := proto.Unmarshal(data, env); err != nil {
			t.Fatal(err)
		}
		if c.change != nil {
			c.change(env)
		}
		if data, err = proto.Marshal(env); err != nil {
			t.Fatal(err)
		}
		if c.subject == "" {
			c.subject = worker.ResultSubject()
		}
		if _, err := OpenResult(c.subject, data); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if _, err := OpenResult(worker.ResultSubject(), []byte("hello")); !errors.Is(err, ErrMalformed) {
		t.Errorf("garbage: %v", err)
	}
}

func TestResultsAreChecked(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*enrichv1.TargetResult){
		"no address":                 func(r *enrichv1.TargetResult) { r.Ip = nil },
		"the other target's address": func(r *enrichv1.TargetResult) { r.Ip = ip("2001:db8::10") },
		"no generation":              func(r *enrichv1.TargetResult) { r.Generation = 0 },
		"no start":                   func(r *enrichv1.TargetResult) { r.StartedAt = nil },
		"an end before the start":    func(r *enrichv1.TargetResult) { r.FinishedAt = timestamppb.New(noon.Add(-time.Second)) },
		"refused, with findings":     func(r *enrichv1.TargetResult) { r.Refusal = enrichv1.TargetRefusal_TARGET_REFUSAL_FORBIDDEN },
		"closed without an attempt":  func(r *enrichv1.TargetResult) { r.Tcp.Closed[2].Last = 1025 },
		"open without an attempt":    func(r *enrichv1.TargetResult) { r.Services[0].Port = 2222 },
		"open and closed":            func(r *enrichv1.TargetResult) { r.Services[0].Port = 80 },
		"open twice":                 func(r *enrichv1.TargetResult) { r.Services[0].Port = 443 },
		"a port that wraps around":   func(r *enrichv1.TargetResult) { r.Services[0].Port = 65536 + 22 },
		"no transport":               func(r *enrichv1.TargetResult) { r.Services[0].Transport = 0 },
		"the wrong transport":        func(r *enrichv1.TargetResult) { r.Services[0].Transport = enrichv1.Transport_TRANSPORT_UDP },
		"findings without an answer": func(r *enrichv1.TargetResult) { r.Responded = false },
		"services without an answer": func(r *enrichv1.TargetResult) { r.Responded, r.Tcp.Closed = false, nil },
		"a service without a time":   func(r *enrichv1.TargetResult) { r.Services[0].ObservedAt = nil },
		"a certificate's impossible day": func(r *enrichv1.TargetResult) {
			r.Services[1].Ssl.Cert.NotAfter = &timestamppb.Timestamp{Seconds: -1 << 40}
		},
		"a certificate without a hash":  func(r *enrichv1.TargetResult) { r.Services[1].Ssl.Cert.Sha256 = nil },
		"a long banner":                 func(r *enrichv1.TargetResult) { r.Services[0].Data = strings.Repeat("x", MaxData+1) },
		"a banner with an escape":       func(r *enrichv1.TargetResult) { r.Services[0].Data = "\x1b[2J" },
		"a long product":                func(r *enrichv1.TargetResult) { r.Services[0].Product = strings.Repeat("x", MaxText+1) },
		"a control character in a list": func(r *enrichv1.TargetResult) { r.Services[0].Cpes = []string{"a", "\x00"} },
		"a long list":                   func(r *enrichv1.TargetResult) { r.Services[0].Cpes = make([]string, MaxItems+1) },
		"an application without a name": func(r *enrichv1.TargetResult) {
			r.Services[1].About = []*enrichv1.About{{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION, Rule: "lab", Revision: 1, ObservedAt: timestamppb.New(noon)}}
		},
		"a rule without a revision": func(r *enrichv1.TargetResult) {
			r.Services[1].About = []*enrichv1.About{{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION, Rule: "lab", Name: "Lab", ObservedAt: timestamppb.New(noon)}}
		},
		"a rule that can't be one": func(r *enrichv1.TargetResult) {
			r.Services[1].About = []*enrichv1.About{{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION, Rule: "../lab", Revision: 1, Name: "Lab", ObservedAt: timestamppb.New(noon)}}
		},
		"a version that can't be one": func(r *enrichv1.TargetResult) {
			r.Services[1].About = []*enrichv1.About{{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION, Rule: "lab", Revision: 1, Name: "Lab", Version: "<b>", ObservedAt: timestamppb.New(noon)}}
		},
		"nobody knows what it's about": func(r *enrichv1.TargetResult) {
			r.Services[1].About = []*enrichv1.About{{Rule: "lab", Revision: 1, Name: "Lab", ObservedAt: timestamppb.New(noon)}}
		},
		"a bad text further in": func(r *enrichv1.TargetResult) { r.Services[1].Ssl.Cert.SubjectCn = "a\rb" },
	} {
		r := result()
		change(r.Targets[0])
		if err := CheckResult(r); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(*enrichv1.Result){
		"no job":          func(r *enrichv1.Result) { r.JobId = "" },
		"a bad run":       func(r *enrichv1.Result) { r.RunId = "a.b" },
		"a part too many": func(r *enrichv1.Result) { r.Part = MaxParts + 1 },
		"given too often": func(r *enrichv1.Result) { r.Delivery = MaxDelivery + 1 },
		"no device":       func(r *enrichv1.Result) { r.DeviceId = "" },
	} {
		r := result()
		change(r)
		if err := CheckResult(r); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestResultsHaveToAnswerTheirJob(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*enrichv1.Result){
		"another job":        func(r *enrichv1.Result) { r.JobId = "j2" },
		"another device":     func(r *enrichv1.Result) { r.DeviceId = "d2" },
		"another address":    func(r *enrichv1.Result) { r.Targets[0].Ip = ip("192.0.2.11") },
		"another generation": func(r *enrichv1.Result) { r.Targets[0].Generation++ },
		"other TCP ports":    func(r *enrichv1.Result) { r.Targets[0].Tcp.Attempted[0].Last = 1025 },
		"other UDP ports":    func(r *enrichv1.Result) { r.Targets[0].Udp.Attempted[0] = &enrichv1.PortRange{First: 123, Last: 123} },
	} {
		r := result()
		change(r)
		if err := CheckAnswers(job(), r); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPortSets(t *testing.T) {
	t.Parallel()
	s := Ports(0, 80, 22, 81, 65535, 63, 64, 22)
	want := []*enrichv1.PortRange{{First: 22, Last: 22}, {First: 63, Last: 64}, {First: 80, Last: 81}, {First: 65535, Last: 65535}}
	got := s.Ranges()
	if !slices.EqualFunc(got, want, func(a, b *enrichv1.PortRange) bool { return proto.Equal(a, b) }) {
		t.Errorf("got %v", got)
	}
	back, err := PortsIn(got)
	if err != nil || *back != *s {
		t.Errorf("got %v and %v", back.List(), err)
	}
	if s.Has(0) || !s.Has(65535) || s.Has(23) {
		t.Error("it has the wrong ports")
	}
	if !Ports(22).Within(s) || s.Within(Ports(22)) || !Ports().Within(Ports()) {
		t.Error("Within is wrong")
	}
	all, err := PortsIn([]*enrichv1.PortRange{{First: 1, Last: 65535}})
	if err != nil || len(all.List()) != 65535 {
		t.Errorf("%d ports and %v", len(all.List()), err)
	}
}

func TestEveryProbeHasAPort(t *testing.T) {
	t.Parallel()
	if got, want := len(UDPProbes()), len(enrichv1.UdpProbe_name)-1; got != want {
		t.Errorf("%d probes have a port, want %d", got, want)
	}
}

func TestText(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		in    string
		limit int
		want  string
	}{
		{"hello\r\nthere\t!\n", 100, "hello\nthere\t!\n"},
		{"a\x00b\x1b[31mc\x7f\u009bd", 100, "ab[31mcd"},
		{"caf\xe9", 100, "caf\uFFFD"},
		{"café", 4, "caf"}, // é takes two bytes
		{"日本", 5, "日"},
		{"\xff\xfe\xfd\xfc", 4, "\uFFFD"},
		{"", 10, ""},
	} {
		if got := Text(c.in, c.limit); got != c.want {
			t.Errorf("Text(%q, %d) = %q, want %q", c.in, c.limit, got, c.want)
		}
	}
}

func TestTidyMakesAnythingFitToSend(t *testing.T) {
	t.Parallel()
	r := result()
	s := r.Targets[0].Services[1]
	long := strings.Repeat("\x00é\xff", 60<<10)
	s.Data, s.Product, s.Cpes = long, long, slices.Repeat([]string{long}, 200)
	s.Ssl.Cert.SubjectAltNames = []string{long}
	s.Http = &enrichv1.Http{Html: long, Title: proto.String(long), Components: slices.Repeat([]*enrichv1.HttpComponent{{Name: long}}, 200)}
	Tidy(s)
	if err := CheckResult(r); err != nil {
		t.Error(err)
	}
	if len(s.Data) < MaxData-8 || len(s.Http.Html) < MaxHTML-8 || len(s.Cpes) != MaxItems || len(s.Http.Components) != MaxItems {
		t.Error("it cut off more than it had to")
	}
}

func FuzzText(f *testing.F) {
	f.Add("caf\xe9\r\r\n\x00", 5)
	f.Add("\uFFFD\xf0\x9f\x98", 6)
	f.Fuzz(func(t *testing.T, s string, limit int) {
		if limit < 0 || limit > 1<<16 {
			return
		}
		got := Text(s, limit)
		if len(got) > limit || !utf8.ValidString(got) || strings.ContainsAny(got, "\x00\r\x1b\x7f") {
			t.Errorf("Text(%q, %d) = %q", s, limit, got)
		}
		if again := Text(got, limit); again != got {
			t.Errorf("Text(%q, %d) = %q, and once more it's %q", s, limit, got, again)
		}
	})
}

// A result can say anything at all. OpenResult either refuses it, or what it returns holds
// together.
func FuzzOpenResult(f *testing.F) {
	_, data, err := worker.Wrap(result())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxMessage {
			return
		}
		r, err := OpenResult(worker.ResultSubject(), data)
		r2, err2 := OpenResult(worker.ResultSubject(), data)
		if (err == nil) != (err2 == nil) {
			t.Fatalf("nondeterministic OpenResult: %v vs %v", err, err2)
		}
		if err != nil {
			return
		}
		if !proto.Equal(r.Result, r2.Result) {
			t.Fatal("nondeterministic Result")
		}
		for _, target := range r.GetTargets() {
			open := map[uint32]int{}
			for _, s := range target.GetServices() {
				open[s.GetPort()]++
				if s.GetPort() == 0 || s.GetPort() > 65535 || open[s.GetPort()] > 2 {
					t.Errorf("a service on port %d", s.GetPort())
				}
			}
			if !target.GetResponded() && len(target.GetTcp().GetClosed())+len(target.GetServices()) > 0 {
				t.Error("a host that didn't respond has ports")
			}
		}
		// Round-trip: Wrap -> OpenResult must preserve the result.
		if _, wrapped, err := worker.Wrap(r.Result); err == nil {
			back, err := OpenResult(worker.ResultSubject(), wrapped)
			if err != nil || !proto.Equal(back.Result, r.Result) {
				t.Fatalf("Wrap/OpenResult round-trip failed: %v", err)
			}
		}
	})
}

func FuzzCheckJob(f *testing.F) {
	raw, err := proto.Marshal(job())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxMessage {
			return
		}
		var j enrichv1.Job
		if proto.Unmarshal(data, &j) != nil {
			return
		}
		err1 := CheckJob(&j)
		err2 := CheckJob(&j)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("nondeterministic CheckJob: %v vs %v", err1, err2)
		}
		if err1 != nil {
			return
		}
		// Round-trip proto marshal -> unmarshal -> CheckJob.
		re, err := proto.Marshal(&j)
		if err != nil {
			t.Fatal(err)
		}
		var back enrichv1.Job
		if err := proto.Unmarshal(re, &back); err != nil || CheckJob(&back) != nil {
			t.Fatalf("round-trip failed: %v", err)
		}
		// PortSet round-trip on TCP ports.
		ps, err := PortsIn(j.GetProfile().GetTcpPorts())
		if err != nil {
			t.Fatalf("valid job has invalid TCP ports: %v", err)
		}
		if ps2, err := PortsIn(ps.Ranges()); err != nil || !ps.Within(ps2) || !ps2.Within(ps) {
			t.Fatalf("PortSet round-trip failed: %v", err)
		}
	})
}

// Random changes to a good result, which reach further in than random bytes. The environment
// can set the seed and the number of rounds.
func TestRandomResults(t *testing.T) {
	t.Parallel()
	number := func(name string, def uint64) uint64 {
		if n, err := strconv.ParseUint(os.Getenv(name), 10, 64); err == nil {
			return n
		}
		return def
	}
	seed, rounds := number("PANOPTES_TEST_SEED", 0), number("PANOPTES_TEST_ROUNDS", 300)
	for i := range rounds {
		rng := rand.New(rand.NewPCG(seed+i, 1))
		attempted, closed, open := &PortSet{}, &PortSet{}, &PortSet{}
		for range rng.IntN(200) {
			p := uint16(rng.IntN(300))
			attempted.Add(p)
			switch rng.IntN(3) {
			case 0:
				if !open.Has(p) {
					closed.Add(p)
				}
			case 1:
				if !closed.Has(p) {
					open.Add(p)
				}
			}
		}
		target := &enrichv1.TargetResult{
			Ip: ip("192.0.2.10"), Generation: 1 + rng.Int64N(9), Responded: true, StartedAt: timestamppb.New(noon), FinishedAt: timestamppb.New(noon),
			Tcp: &enrichv1.Attempts{Attempted: attempted.Ranges(), Closed: closed.Ranges()},
		}
		for _, p := range open.List() {
			target.Services = append(target.Services, &enrichv1.Service{Port: uint32(p), Transport: enrichv1.Transport_TRANSPORT_TCP, ObservedAt: timestamppb.New(noon)})
		}
		r := &enrichv1.Result{JobId: "j1", DeviceId: "d1", Targets: []*enrichv1.TargetResult{target}}
		if err := CheckResult(r); err != nil {
			t.Fatalf("seed %d: %v", seed+i, err)
		}
		// One port that's closed, open or both without having been attempted spoils it.
		stray := uint16(301 + rng.IntN(1000))
		if rng.IntN(2) == 0 {
			closed.Add(stray)
			target.Tcp.Closed = closed.Ranges()
		} else {
			target.Services = append(target.Services, &enrichv1.Service{Port: uint32(stray), Transport: enrichv1.Transport_TRANSPORT_TCP, ObservedAt: timestamppb.New(noon)})
		}
		if err := CheckResult(r); !errors.Is(err, ErrMalformed) {
			t.Fatalf("seed %d, with port %d added: %v", seed+i, stray, err)
		}
	}
}

func TestScreenshots(t *testing.T) {
	t.Parallel()
	with := func(uploads ...*enrichv1.Upload) *enrichv1.Job {
		j := job()
		j.Uploads = uploads
		return j
	}
	a, b := &enrichv1.Upload{UploadId: "a", Secret: "x", MaxBytes: 100}, &enrichv1.Upload{UploadId: "b", Secret: "y", MaxBytes: 100}
	if err := CheckJob(with(a, b)); err != nil {
		t.Error(err)
	}
	for what, j := range map[string]*enrichv1.Job{
		"the same twice": with(a, a), "no ID": with(&enrichv1.Upload{MaxBytes: 1}), "a path": with(&enrichv1.Upload{UploadId: "../a", MaxBytes: 1}),
		"no size": with(&enrichv1.Upload{UploadId: "a"}), "a huge one": with(&enrichv1.Upload{UploadId: "a", MaxBytes: MaxUploadBytes + 1}),
	} {
		if err := CheckJob(j); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", what, err)
		}
	}
	shot := func(ids ...string) *enrichv1.Result {
		r := result()
		for i, id := range ids {
			r.Targets[0].Services[i].Protocol = "http"
			r.Targets[0].Services[i].Http = &enrichv1.Http{Status: 200}
			r.Targets[0].Services[i].Screenshot = &enrichv1.Screenshot{UploadId: id, TakenAt: timestamppb.New(noon), OcrText: "Sign in\nPassword"}
		}
		return r
	}
	if err := errors.Join(CheckResult(shot("a", "b")), CheckAnswers(with(a, b), shot("a", "b"))); err != nil {
		t.Error(err)
	}
	if err := CheckAnswers(with(a), shot("a", "b")); !errors.Is(err, ErrMalformed) {
		t.Errorf("one that nobody asked for: %v", err)
	}
	long, late := shot("a"), shot("a")
	long.Targets[0].Services[0].Screenshot.OcrText = strings.Repeat("x", MaxOCR+1)
	late.Targets[0].Services[0].Screenshot.TakenAt = nil
	for what, r := range map[string]*enrichv1.Result{"the same twice": shot("a", "a"), "a path": shot("../a"), "a long text": long, "no time": late} {
		if err := CheckResult(r); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", what, err)
		}
	}
	Tidy(long.Targets[0].Services[0])
	if err := CheckResult(long); err != nil {
		t.Errorf("after tidying up: %v", err)
	}
}

// What's cut off isn't kept in memory for as long as the rest.
func TestTextLetsGo(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 1<<20)
	if s := Text(long, 10); s != "aaaaaaaaaa" || unsafe.StringData(s) == unsafe.StringData(long) {
		t.Errorf("%q is a part of the long text", s)
	}
}

func TestAnSNMPEngineIsOne(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		engine *enrichv1.SnmpEngine
		ok     bool
	}{
		"as short as it can be":          {&enrichv1.SnmpEngine{Id: make([]byte, 5), Boots: 3, StartedAt: timestamppb.New(noon)}, true},
		"it doesn't say when it began":   {&enrichv1.SnmpEngine{Id: make([]byte, 32)}, true},
		"too short":                      {&enrichv1.SnmpEngine{Id: make([]byte, 4)}, false},
		"too long":                       {&enrichv1.SnmpEngine{Id: make([]byte, 33)}, false},
		"it began at an impossible time": {&enrichv1.SnmpEngine{Id: make([]byte, 5), StartedAt: &timestamppb.Timestamp{Nanos: -1}}, false},
	} {
		if err := CheckService(&enrichv1.Service{ObservedAt: timestamppb.New(noon), SnmpEngine: tt.engine}); (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestWhatBecameOfQuestions(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		asked []*enrichv1.Asked
		about []*enrichv1.About
		ok    bool
	}{
		"answered":        {[]*enrichv1.Asked{{Rule: "lamp", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED}}, []*enrichv1.About{{Subject: 1, Rule: "lamp", Revision: 1, Name: "Lamp", Model: "L 1", ObservedAt: timestamppb.New(noon)}}, true},
		"no outcome":      {[]*enrichv1.Asked{{Rule: "lamp"}}, nil, false},
		"an unknown one":  {[]*enrichv1.Asked{{Rule: "lamp", Outcome: 99}}, nil, false},
		"twice":           {[]*enrichv1.Asked{{Rule: "lamp", Outcome: 3}, {Rule: "lamp", Outcome: 3}}, nil, false},
		"a path":          {[]*enrichv1.Asked{{Rule: "../lamp", Outcome: 3}}, nil, false},
		"a hostile model": {nil, []*enrichv1.About{{Subject: 1, Rule: "lamp", Revision: 1, Name: "Lamp", Model: "<b>", ObservedAt: timestamppb.New(noon)}}, false},
		"an app's serial": {nil, []*enrichv1.About{{Subject: 3, Rule: "lamp", Revision: 1, Name: "Lamp", SerialNumber: "7", ObservedAt: timestamppb.New(noon)}}, false},
	} {
		s := &enrichv1.Service{ObservedAt: timestamppb.New(noon), Asked: tt.asked, About: tt.about}
		if err := CheckService(s); (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, list := range map[string][]string{"twice": {"a", "a"}, "empty": {""}, "an escape": {"\x1b"}, "too many": make([]string, MaxQuestions+1)} {
		j := job()
		if j.Questions = list; CheckJob(j) == nil {
			t.Errorf("a job with questions %s is taken", name)
		}
	}
}

// A worker only says what became of its job's questions, and only has the answers that came.
func TestAnswersToTheJobsQuestions(t *testing.T) {
	t.Parallel()
	const answered, silent = enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED, enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER
	bridge := []*enrichv1.About{{Subject: 1, Rule: "hue-bridge", Revision: 1, Name: "Hue Bridge", ObservedAt: timestamppb.New(noon)}}
	page := []*enrichv1.About{{Subject: 3, Rule: "from-a-page", Revision: 1, Name: "App", ObservedAt: timestamppb.New(noon)}}
	for name, tt := range map[string]struct {
		questions []string
		asked     []*enrichv1.Asked
		about     []*enrichv1.About
		ok        bool
	}{
		"an answer":                       {[]string{"hue-bridge"}, []*enrichv1.Asked{{Rule: "hue-bridge", Outcome: answered}}, bridge, true},
		"silence":                         {[]string{"hue-bridge"}, []*enrichv1.Asked{{Rule: "hue-bridge", Outcome: silent}}, nil, true},
		"what a page tells":               {nil, nil, page, true},
		"another question":                {[]string{"roku"}, []*enrichv1.Asked{{Rule: "hue-bridge", Outcome: silent}}, nil, false},
		"another question's answer":       {[]string{"roku"}, []*enrichv1.Asked{{Rule: "roku", Outcome: answered}}, bridge, false},
		"an answer to nothing":            {[]string{"hue-bridge"}, nil, bridge, false},
		"an answer from somebody silent":  {[]string{"hue-bridge"}, []*enrichv1.Asked{{Rule: "hue-bridge", Outcome: silent}}, bridge, false},
		"a job from before the questions": {nil, []*enrichv1.Asked{{Rule: "hue-bridge", Outcome: answered}}, bridge, false},
	} {
		j := job()
		j.Questions = tt.questions
		target := Targets(j)[0]
		r := &enrichv1.Result{JobId: j.GetJobId(), DeviceId: j.GetDeviceId(), Targets: []*enrichv1.TargetResult{{
			Ip: target.GetIp(), Generation: target.GetGeneration(), Services: []*enrichv1.Service{{Asked: tt.asked, About: tt.about}},
		}}}
		if err := CheckAnswers(j, r); (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A worker only settles questions that the job had for the port, and an old server's job has none.
func TestSettledQuestions(t *testing.T) {
	t.Parallel()
	const redis, rdp = enrichv1.Question_QUESTION_REDIS, enrichv1.Question_QUESTION_RDP
	for name, tt := range map[string]struct {
		known   []*enrichv1.KnownPort
		settled []enrichv1.Question
		ok      bool
	}{
		"one of two":         {[]*enrichv1.KnownPort{{Transport: 1, Port: 22, Questions: []enrichv1.Question{redis, rdp}}}, []enrichv1.Question{rdp}, true},
		"none":               {nil, nil, true},
		"another question":   {[]*enrichv1.KnownPort{{Transport: 1, Port: 22, Questions: []enrichv1.Question{redis}}}, []enrichv1.Question{rdp}, false},
		"another port's":     {[]*enrichv1.KnownPort{{Transport: 1, Port: 23, Questions: []enrichv1.Question{redis}}}, []enrichv1.Question{redis}, false},
		"an old server's":    {nil, []enrichv1.Question{redis}, false},
		"twice":              {[]*enrichv1.KnownPort{{Transport: 1, Port: 22, Questions: []enrichv1.Question{redis}}}, []enrichv1.Question{redis, redis}, false},
		"one that isn't one": {[]*enrichv1.KnownPort{{Transport: 1, Port: 22, Questions: []enrichv1.Question{redis}}}, []enrichv1.Question{0}, false},
	} {
		j := job()
		j.KnownPorts = tt.known
		target := Targets(j)[0]
		s := &enrichv1.Service{Transport: 1, Port: 22, ObservedAt: timestamppb.New(noon), Settled: tt.settled}
		r := &enrichv1.Result{JobId: j.GetJobId(), DeviceId: j.GetDeviceId(), Targets: []*enrichv1.TargetResult{{Ip: target.GetIp(), Generation: target.GetGeneration(), Services: []*enrichv1.Service{s}}}}
		if err := errors.Join(CheckService(s), CheckAnswers(j, r)); (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLooksAreChecked(t *testing.T) {
	t.Parallel()
	with := func(change func(*enrichv1.Result)) *enrichv1.Result {
		r := result()
		r.Outcome, r.Looks = enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE, &enrichv1.Looks{}
		change(r)
		return r
	}
	if err := CheckResult(with(func(*enrichv1.Result) {})); err != nil {
		t.Errorf("no looks: %v", err)
	}
	for name, change := range map[string]func(*enrichv1.Result){
		"port 0":           func(r *enrichv1.Result) { r.Looks.Screens = []uint32{0} },
		"a port too high":  func(r *enrichv1.Result) { r.Looks.Cameras = []uint32{1 << 31} },
		"too many":         func(r *enrichv1.Result) { r.Looks.Screens = make([]uint32, MaxScreens+1) },
		"before the end":   func(r *enrichv1.Result) { r.Outcome = 0 },
		"in a whole block": func(r *enrichv1.Result) { r.Block = true },
	} {
		if err := CheckResult(with(change)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	j := job()
	j.Screens = []*enrichv1.Screen{{Port: 5900}}
	for port, fine := range map[uint32]bool{5900: true, 5901: false} {
		if err := CheckAnswers(j, with(func(r *enrichv1.Result) { r.Looks.Screens = []uint32{port} })); (err == nil) != fine {
			t.Errorf("a look at port %d: %v", port, err)
		}
	}
}
