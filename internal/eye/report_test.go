package eye

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
)

const mdns = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS

func find(t *testing.T, list []*eyev1.CollectorStatus, c collector) *eyev1.CollectorStatus {
	t.Helper()
	for _, s := range list {
		if s.GetMethod() == c.method && s.GetProtocol() == c.protocol && s.GetTarget() == c.rng+c.iface+c.device && s.GetOnRange() == (c.rng != "") && s.GetOnDevice() == (c.device != "") {
			return s
		}
	}
	t.Fatalf("nothing is said about %+v", c)
	return nil
}

func TestTheStatusOfEachCollector(t *testing.T) {
	t.Parallel()
	sweep, refresh := collector{method: arpSweep, rng: "office"}, collector{method: arpRefresh, rng: "office"}
	listen, names := collector{protocol: mdns, iface: "vlan30"}, collector{method: reverseDNS, rng: "office"}
	broken, port := collector{method: ipSweep, rng: "tunnel"}, collector{protocol: lldp, iface: "eno2"}
	p := plan{
		collect: collect.Config{Interfaces: []collect.Interface{{Name: "vlan30", AddressSpaceID: "home", Listen: []envelopev1.PassiveProtocol{mdns}}}},
		tasks:   []task{{collector: sweep, every: time.Hour, names: 6 * time.Hour}, {collector: collector{iface: "vlan30"}, every: time.Hour}},
		off:     []collector{refresh},
		failed:  map[collector]string{broken: "wg0 isn't guarded"},
		deaf:    map[collector]string{port: "add eno2"},
	}
	var r reporter
	var h collect.Health
	h.Listeners = []collect.ListenHealth{{Interface: "vlan30", Listening: true}}
	got := r.collectors(p, h, nil, t0)
	if len(got) != 6 {
		t.Errorf("it says something about %d collectors: %v", len(got), got)
	}
	for c, want := range map[collector]eyev1.CollectorState{sweep: stateOK, names: stateOK, listen: stateOK, refresh: stateDisabled, broken: stateError, port: stateWarning} {
		if s := find(t, got, c); s.GetState() != want || !s.GetSince().AsTime().Equal(t0) {
			t.Errorf("%+v: %v", c, s)
		}
	}
	if s := find(t, got, names); s.GetInterval().AsDuration() != 6*time.Hour {
		t.Errorf("for names, it says %v", s)
	}
	if s := find(t, got, sweep); s.GetInterval().AsDuration() != time.Hour || s.GetLastFinishedAt() != nil {
		t.Errorf("before the first run: %v", s)
	}

	// It fails, stays that way, and recovers. since only changes with the state.
	job := collect.JobHealth{Job: sweep.job(), Started: t0, Finished: t0.Add(time.Second), Errors: []*envelopev1.SnapshotError{{Message: "interface vlan30 is down"}}}
	h.Jobs = []collect.JobHealth{job}
	h.Listeners[0] = collect.ListenHealth{Interface: "vlan30", Err: errors.New("interface vlan30 is down")}
	for _, now := range []time.Time{t0.Add(time.Minute), t0.Add(time.Hour)} {
		got = r.collectors(p, h, nil, now)
		for _, c := range []collector{sweep, listen} {
			if s := find(t, got, c); s.GetState() != stateError || s.GetMessage() != "interface vlan30 is down" || !s.GetSince().AsTime().Equal(t0.Add(time.Minute)) {
				t.Errorf("%v: %+v: %v", now, c, s)
			}
		}
	}
	h.Jobs[0].Complete = true // but there's still something to say
	h.Jobs[0].Egress = "eno1"
	if s := find(t, r.collectors(p, h, nil, t0.Add(2*time.Hour)), sweep); s.GetState() != stateWarning || s.GetEgressInterface() != "eno1" {
		t.Errorf("complete with a note: %v", s)
	}
	h.Jobs[0].Errors = nil
	if s := find(t, r.collectors(p, h, nil, t0.Add(3*time.Hour)), sweep); s.GetState() != stateOK || s.GetMessage() != "" || !s.GetSince().AsTime().Equal(t0.Add(3*time.Hour)) {
		t.Errorf("once it works again: %v", s)
	}
	h.Jobs[0].BlanketResponder = true
	if s := find(t, r.collectors(p, h, nil, t0), sweep); s.GetState() != stateWarning || !strings.Contains(s.GetMessage(), "answers for nearly every address") {
		t.Errorf("with a blanket responder: %v", s)
	}
}

// An eye that can't listen on the port below its VLANs still finds every host.
func TestAPortThatCannotBeListenedOnIsAWarning(t *testing.T) {
	t.Parallel()
	p := plan{collect: collect.Config{Interfaces: []collect.Interface{
		{Name: "eno2", Listen: []envelopev1.PassiveProtocol{lldp, cdp}}, {Name: "vlan30", AddressSpaceID: "home", Listen: []envelopev1.PassiveProtocol{mdns}},
	}}}
	broken := errors.New("interface eno2 leads to containers on this host")
	var r reporter
	got := r.collectors(p, collect.Health{Listeners: []collect.ListenHealth{{Interface: "eno2", Err: broken}, {Interface: "vlan30", Err: broken}}}, nil, t0)
	for c, want := range map[collector]eyev1.CollectorState{
		{protocol: lldp, iface: "eno2"}: stateWarning, {protocol: cdp, iface: "eno2"}: stateWarning, {protocol: mdns, iface: "vlan30"}: stateError,
	} {
		if s := find(t, got, c); s.GetState() != want || !strings.Contains(s.GetMessage(), broken.Error()) {
			t.Errorf("%+v: %v", c, s)
		}
	}
}

func TestLostFramesAreAWarningForAWhile(t *testing.T) {
	t.Parallel()
	var r reporter
	at := func(now time.Time, dropped uint64) eyev1.CollectorState {
		state, _ := r.listenerState(collect.ListenHealth{Interface: "vlan30", Listening: true, Dropped: dropped}, now)
		return state
	}
	for i, step := range []struct {
		after   time.Duration
		dropped uint64
		want    eyev1.CollectorState
	}{
		{0, 0, stateOK}, {time.Minute, 5, stateWarning}, {2 * time.Minute, 5, stateWarning}, {10 * time.Minute, 5, stateOK},
		{11 * time.Minute, 0, stateOK}, // a new config
		{12 * time.Minute, 1, stateWarning}, {20 * time.Minute, 1, stateOK},
	} {
		if got := at(t0.Add(step.after), step.dropped); got != step.want {
			t.Errorf("step %d: %v, want %v", i, got, step.want)
		}
	}
}

func TestALoudDeviceIsNamed(t *testing.T) {
	t.Parallel()
	var r reporter
	l := collect.ListenHealth{Interface: "vlan30", Listening: true}
	r.listenerState(l, t0)
	l.TooLoud, l.Loudest, l.LoudestLost = 7, "00:00:5e:00:53:09", 5
	state, message := r.listenerState(l, t0.Add(time.Minute))
	if state != stateWarning || !strings.Contains(message, "00:00:5e:00:53:09") || !strings.Contains(message, "7 events") || strings.Contains(message, "frames") {
		t.Errorf("%v: %s", state, message)
	}
	l.Dropped = 3
	if _, message := r.listenerState(l, t0.Add(time.Minute)); !strings.Contains(message, "3 frames") || !strings.Contains(message, "00:00:5e:00:53:09") {
		t.Errorf("with both, it says %s", message)
	}
}

func TestServicesThatAreNotFollowedAreAWarning(t *testing.T) {
	t.Parallel()
	var r reporter
	l := collect.ListenHealth{Interface: "vlan30", Listening: true, Untracked: 3, UntrackedOf: "00:00:5e:00:53:07"}
	if state, message := r.listenerState(l, t0); state != stateWarning || !strings.Contains(message, "00:00:5e:00:53:07") || strings.Contains(message, "traffic") {
		t.Errorf("%v: %s", state, message)
	}
	if state, message := r.listenerState(l, t0.Add(2*lossMatters)); state != stateOK || message != "" {
		t.Errorf("later: %v: %s", state, message)
	}
	l.Untracked, l.Dropped = 4, 1
	if _, message := r.listenerState(l, t0.Add(3*lossMatters)); !strings.Contains(message, "00:00:5e:00:53:07") || !strings.Contains(message, "1 frames") {
		t.Errorf("with lost frames, it says %s", message)
	}
}

func TestLongMessagesAreCut(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"", "short", strings.Repeat("ü", 1000), "bad \xff bytes" + strings.Repeat("\xff", 1000)} {
		if got := limited(s); !utf8.ValidString(got) || len(got) > maxMessage+3 {
			t.Errorf("%d bytes became %q", len(s), got)
		}
	}
}

func TestOnlyWhatMattersIsNews(t *testing.T) {
	t.Parallel()
	h := func(change func(*eyev1.Heartbeat)) string {
		h := &eyev1.Heartbeat{
			Activity: eyev1.Activity_ACTIVITY_COLLECTING, Guard: &eyev1.GuardStatus{State: eyev1.GuardState_GUARD_STATE_OK}, Outbox: &eyev1.OutboxStatus{},
			Collectors: []*eyev1.CollectorStatus{{Target: "office", State: stateOK}},
		}
		if change != nil {
			change(h)
		}
		return gist(h)
	}
	for name, c := range map[string]struct {
		change func(*eyev1.Heartbeat)
		news   bool
	}{
		"a run":         {func(h *eyev1.Heartbeat) { h.Collectors[0].Running = true }, false},
		"a message":     {func(h *eyev1.Heartbeat) { h.Collectors[0].Message = "lost 7 frames" }, false},
		"the outbox":    {func(h *eyev1.Heartbeat) { h.Outbox.Messages = 7 }, false},
		"another route": {func(h *eyev1.Heartbeat) { h.Collectors[0].EgressInterface = proto.String("eno1") }, true},
		"a state":       {func(h *eyev1.Heartbeat) { h.Collectors[0].State = stateError }, true},
		"the guard":     {func(h *eyev1.Heartbeat) { h.Guard.State = eyev1.GuardState_GUARD_STATE_STALE }, true},
		"the activity":  {func(h *eyev1.Heartbeat) { h.Activity = eyev1.Activity_ACTIVITY_WAITING_FOR_GUARD }, true},
		"a full disk":   {func(h *eyev1.Heartbeat) { h.Outbox.Problem = "no space left" }, true},
		"a new problem": {func(h *eyev1.Heartbeat) { h.ConfigProblems = []*eyev1.ConfigProblem{{Message: "x"}} }, true},
	} {
		if news := h(c.change) != h(nil); news != c.news {
			t.Errorf("%s is news: %v", name, news)
		}
	}
}

func TestAHeartbeatAlwaysFits(t *testing.T) {
	t.Parallel()
	for _, n := range []int{10, 5000, 50_000} {
		h := &eyev1.Heartbeat{Activity: eyev1.Activity_ACTIVITY_COLLECTING}
		for i := range n {
			c := &eyev1.CollectorStatus{Target: fmt.Sprintf("range-%d", i), State: stateOK, Since: timestamppb.New(t0), LastStartedAt: timestamppb.New(t0), LastFinishedAt: timestamppb.New(t0)}
			if i%100 == 99 {
				c.State, c.Message = stateError, strings.Repeat("ü", maxMessage/2)
			}
			h.Collectors = append(h.Collectors, c)
			h.ConfigProblems = append(h.ConfigProblems, &eyev1.ConfigProblem{Message: strings.Repeat("x", maxMessage)})
		}
		got := small(h)
		if size := proto.Size(got); size > maxHeartbeat {
			t.Errorf("%d collectors: %d bytes", n, size)
		}
		if n == 10 && got != h {
			t.Error("a small one was changed")
		}
		failing := 0
		for _, c := range got.GetCollectors() {
			if c.GetState() == stateError {
				failing++
			}
		}
		if failing != n/100 || len(h.Collectors) != n {
			t.Errorf("%d collectors: %d of the %d that fail are left", n, failing, n/100)
		}
		if _, err := (bus.Eye{OrgID: "acme", SiteID: "hq", EyeID: "east"}).Wrap(got, 1); err != nil {
			t.Error(err)
		}
	}
}
