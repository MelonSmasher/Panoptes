package contract

import (
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

const tcp, udp = enrichv1.Transport_TRANSPORT_TCP, enrichv1.Transport_TRANSPORT_UDP

func TestControlsAreChecked(t *testing.T) {
	t.Parallel()
	good := func() *enrichv1.Job {
		j := job()
		j.Targets[0].Controls = []*enrichv1.Control{{Ip: ip("192.0.2.200")}, {Ip: ip("192.0.0.0"), NobodyCanHave: true}}
		j.Targets[0].InPlace = []*enrichv1.InPlace{{WorkerId: "w1", Transport: udp, Port: 53, Answers: [][]byte{Silent()}}, {Transport: tcp, Port: 9100}}
		j.Targets[0].OwnTcp = Ports(53).Ranges()
		j.Targets[1].Controls = []*enrichv1.Control{{Ip: ip("2001:db8::77")}}
		return j
	}
	if err := CheckJob(good()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*enrichv1.Target){
		"in another network":           func(t *enrichv1.Target) { t.Controls[0].Ip = ip("192.0.3.200") },
		"a target":                     func(t *enrichv1.Target) { t.Controls[0].Ip = t.GetIp() },
		"twice":                        func(t *enrichv1.Target) { t.Controls[1] = t.GetControls()[0] },
		"three":                        func(t *enrichv1.Target) { t.Controls = append(t.Controls, &enrichv1.Control{Ip: ip("192.0.2.201")}) },
		"no address":                   func(t *enrichv1.Target) { t.Controls[0].Ip = []byte{1} },
		"IPv6 for IPv4":                func(t *enrichv1.Target) { t.Controls[0].Ip = ip("2001:db8::77") },
		"answers without a worker":     func(t *enrichv1.Target) { t.InPlace[0].WorkerId = "" },
		"a worker without answers":     func(t *enrichv1.Target) { t.InPlace[0].Answers = nil },
		"an answer of the wrong size":  func(t *enrichv1.Target) { t.InPlace[0].Answers = [][]byte{{1}} },
		"all UDP ports":                func(t *enrichv1.Target) { t.InPlace[0].Port = 0 },
		"a port that there isn't":      func(t *enrichv1.Target) { t.InPlace[1].Port = 70000 },
		"own ports that make no sense": func(t *enrichv1.Target) { t.OwnTcp = []*enrichv1.PortRange{{First: 9, Last: 2}} },
	} {
		j := good()
		if change(j.GetTargets()[0]); CheckJob(j) == nil {
			t.Errorf("%s: the job is fine", name)
		}
	}
	j := good()
	if j.Targets[1].Controls[0].NobodyCanHave = true; CheckJob(j) == nil {
		t.Error("nobody can have an IPv6 address")
	}
	j = good()
	if j.NearTargets, j.Targets = j.Targets[1:], j.Targets[:1]; CheckJob(j) == nil {
		t.Error("a near target has controls")
	}
}

func TestStandInsAreChecked(t *testing.T) {
	t.Parallel()
	j := job()
	j.Targets[0].Controls = []*enrichv1.Control{{Ip: ip("192.0.2.200")}}
	j.Targets[0].InPlace = []*enrichv1.InPlace{{WorkerId: "w1", Transport: udp, Port: 161, Answers: [][]byte{Silent()}}}
	good := func() *enrichv1.Result {
		r := result()
		r.Targets[0].StandIns = []*enrichv1.StandIn{
			{Transport: udp, Port: 161, ObservedAt: timestamppb.New(noon), Answer: Silent(), Remembered: true},
			{Transport: tcp, Port: 0, ObservedAt: timestamppb.New(noon), Answer: Silent()},
		}
		r.Targets[0].Services[0].Compared = true
		return r
	}
	check := func(j *enrichv1.Job, r *enrichv1.Result) error {
		if err := CheckResult(r); err != nil {
			return err
		}
		return CheckAnswers(j, r)
	}
	if err := check(j, good()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*enrichv1.TargetResult){
		"a port that's the target's too": func(t *enrichv1.TargetResult) { t.StandIns[0].Port = 53 },
		"twice":                          func(t *enrichv1.TargetResult) { t.StandIns[1] = t.GetStandIns()[0] },
		"no answer":                      func(t *enrichv1.TargetResult) { t.StandIns[0].Answer = nil },
		"no time":                        func(t *enrichv1.TargetResult) { t.StandIns[0].ObservedAt = nil },
		"silent ports that speak":        func(t *enrichv1.TargetResult) { t.StandIns[1].Answer = make([]byte, 32) },
		"a port nobody asked for":        func(t *enrichv1.TargetResult) { t.StandIns[0].Port = 123 },
		"another memory than the job's":  func(t *enrichv1.TargetResult) { t.StandIns[0].Answer = make([]byte, 32) },
		"a protocol with a bell":         func(t *enrichv1.TargetResult) { t.StandIns[0].Protocol = "dns\a" },
	} {
		r := good()
		if change(r.GetTargets()[0]); check(j, r) == nil {
			t.Errorf("%s: the result is fine", name)
		}
	}
	plain := job()
	for name, change := range map[string]func(*enrichv1.TargetResult){
		"stand-ins":  func(t *enrichv1.TargetResult) { t.Services[0].Compared = false },
		"comparison": func(t *enrichv1.TargetResult) { t.StandIns = nil },
	} {
		r := good()
		if change(r.GetTargets()[0]); check(plain, r) == nil {
			t.Errorf("%s without anything to compare with: the result is fine", name)
		}
	}
	refused := proto.CloneOf(good())
	refused.Targets[1].StandIns = refused.GetTargets()[0].GetStandIns()
	if check(j, refused) == nil {
		t.Error("a target that was refused has stand-ins")
	}
}
