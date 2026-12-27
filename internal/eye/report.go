package eye

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/snmp"
)

const (
	stateOK       = eyev1.CollectorState_COLLECTOR_STATE_OK
	stateWarning  = eyev1.CollectorState_COLLECTOR_STATE_WARNING
	stateError    = eyev1.CollectorState_COLLECTOR_STATE_ERROR
	stateDisabled = eyev1.CollectorState_COLLECTOR_STATE_DISABLED
)

const (
	// lossMatters is how long after the eye has missed something it still says so.
	lossMatters = 5 * time.Minute
	// maxMessage keeps a heartbeat small, whatever an error says.
	maxMessage = 500
	// maxHeartbeat is how large a heartbeat gets. The bus takes a megabyte.
	maxHeartbeat = 768 << 10
)

// reporter makes the collectors' status for the heartbeats. It remembers when each of them got
// into its state.
type reporter struct {
	states map[collector]state
	losses map[string]missing // by interface
}

type state struct {
	state eyev1.CollectorState
	since time.Time
}

// missing is how much an interface has lost, and when that last went up.
type missing struct {
	frames, records tally
}

type tally struct {
	n  uint64
	at time.Time
}

// is notes what a count is at now, and returns whether it went up lately. It counts from zero again
// under a new config.
func (c *tally) is(n uint64, now time.Time) bool {
	if n > c.n {
		c.at = now
	}
	c.n = n
	return !c.at.IsZero() && now.Sub(c.at) < lossMatters
}

// collectors says how everything in a plan is doing, going by the engine and by the poller.
func (r *reporter) collectors(p plan, h collect.Health, devices []snmp.DeviceHealth, now time.Time) []*eyev1.CollectorStatus {
	all := map[collector]*eyev1.CollectorStatus{}
	add := func(c collector, state eyev1.CollectorState, message string) *eyev1.CollectorStatus {
		s := &eyev1.CollectorStatus{
			Target: cmp.Or(c.rng, c.iface, c.device), OnRange: c.rng != "", OnDevice: c.device != "", State: state, Message: limited(message),
		}
		if c.method != 0 {
			s.Collector = &eyev1.CollectorStatus_Method{Method: c.method}
		} else {
			s.Collector = &eyev1.CollectorStatus_Protocol{Protocol: c.protocol}
		}
		all[c] = s
		return s
	}

	ran := map[collect.Job]collect.JobHealth{}
	for _, j := range h.Jobs {
		ran[j.Job] = j
	}
	method := func(c collector, every time.Duration) {
		j := ran[c.job()]
		state, message := jobState(j)
		s := add(c, state, message)
		s.Interval, s.Running = durationpb.New(every), j.Running
		if !j.Finished.IsZero() {
			s.LastFinishedAt = timestamppb.New(j.Finished)
			if !j.Running { // while it runs, this is when that run started
				s.LastStartedAt = timestamppb.New(j.Started)
			}
		}
		if j.Egress != "" {
			s.EgressInterface = proto.String(j.Egress)
		}
	}
	for _, t := range p.tasks {
		if t.asks() {
			continue
		}
		if t.method != reverseDNS {
			method(t.collector, t.every)
		}
		if t.names > 0 {
			names := t.collector
			names.method = reverseDNS
			method(names, t.names)
		}
	}
	for _, l := range h.Listeners {
		state, message := r.listenerState(l, now)
		i := slices.IndexFunc(p.collect.Interfaces, func(i collect.Interface) bool { return i.Name == l.Interface })
		if i < 0 {
			continue // it's from the plan before
		}
		if state == stateError && p.collect.Interfaces[i].AddressSpaceID == "" {
			// It's a port that only LLDP and CDP come in on. The eye does all of its work without.
			state, message = stateWarning, "the eye can't listen for LLDP and CDP here: "+message
		}
		for _, protocol := range p.collect.Interfaces[i].Listen {
			add(collector{protocol: protocol, iface: l.Interface}, state, message)
		}
	}
	deviceStatus(p, devices, add)
	for _, c := range p.off {
		add(c, stateDisabled, "")
	}
	for c, why := range p.failed {
		add(c, stateError, why)
	}
	for c, why := range p.deaf {
		add(c, stateWarning, why)
	}

	states := make(map[collector]state, len(all))
	out := make([]*eyev1.CollectorStatus, 0, len(all))
	for _, c := range slices.SortedFunc(maps.Keys(all), collector.compare) {
		s := all[c]
		states[c] = state{s.State, now}
		if before, ok := r.states[c]; ok && before.state == s.State {
			states[c] = before
		}
		s.Since = timestamppb.New(states[c].since)
		out = append(out, s)
	}
	r.states = states
	return out
}

func jobState(j collect.JobHealth) (eyev1.CollectorState, string) {
	var messages []string
	for _, e := range j.Errors {
		messages = append(messages, e.GetMessage())
	}
	if j.BlanketResponder {
		messages = append(messages, "something answers for nearly every address in the range, so TCP answers don't count as hosts")
	}
	message := strings.Join(messages, "; ")
	switch {
	case !j.Finished.IsZero() && !j.Complete:
		return stateError, message
	case message != "":
		return stateWarning, message
	}
	return stateOK, ""
}

func (r *reporter) listenerState(l collect.ListenHealth, now time.Time) (eyev1.CollectorState, string) {
	if r.losses == nil {
		r.losses = map[string]missing{}
	}
	lost := r.losses[l.Interface]
	loses, untracked := lost.frames.is(l.Dropped+l.OverLimit+l.TooLoud, now), lost.records.is(l.Untracked, now)
	r.losses[l.Interface] = lost
	if !l.Listening && l.Err != nil {
		return stateError, l.Err.Error()
	}
	var messages []string
	if loses {
		if l.Dropped+l.OverLimit > 0 {
			messages = append(messages, fmt.Sprintf("there's more traffic than the eye can take in: it has lost %d frames and left out %d events", l.Dropped, l.OverLimit))
		}
		if l.TooLoud > 0 {
			messages = append(messages, fmt.Sprintf("some devices say more than the eye takes from one, so it has left out %d events; the loudest is %s", l.TooLoud, l.Loudest))
		}
	}
	if untracked {
		messages = append(messages, fmt.Sprintf("more mDNS services are announced than the eye can follow, so it won't notice when some of them go; the last one was from %s, which can be a device that passes on what others say", l.UntrackedOf))
	}
	if len(messages) > 0 {
		return stateWarning, strings.Join(messages, "; ")
	}
	return stateOK, ""
}

func limited(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= maxMessage {
		return s
	}
	return strings.ToValidUTF8(s[:maxMessage], "") + "..."
}

// configProblems puts a plan's problems in the contract's terms.
func configProblems(problems []problem) []*eyev1.ConfigProblem {
	var out []*eyev1.ConfigProblem
	for _, p := range problems {
		c := &eyev1.ConfigProblem{Message: limited(p.message)}
		if p.rng != "" {
			c.RangeId = proto.String(p.rng)
		}
		if p.iface != "" {
			c.Interface = proto.String(p.iface)
		}
		if p.device != "" {
			c.InfrastructureDeviceId = proto.String(p.device)
		}
		out = append(out, c)
	}
	return out
}

// small makes sure that a heartbeat can be sent, however many ranges an eye has. An eye that
// says too much would look as if it were gone. What works says less then, and if that's not
// enough, it isn't mentioned.
func small(h *eyev1.Heartbeat) *eyev1.Heartbeat {
	if proto.Size(h) <= maxHeartbeat {
		return h
	}
	h = proto.CloneOf(h)
	h.ConfigProblems = h.ConfigProblems[:min(len(h.ConfigProblems), 100)]
	h.SingleDeviceProblems = h.SingleDeviceProblems[:min(len(h.SingleDeviceProblems), 100)]
	for _, c := range h.Collectors {
		if c.State == stateOK {
			c.LastStartedAt, c.LastFinishedAt, c.Interval = nil, nil, nil
		}
		if len(c.Message) > 80 {
			c.Message = strings.ToValidUTF8(c.Message[:80], "") + "..."
		}
	}
	if proto.Size(h) <= maxHeartbeat {
		return h
	}
	// The worst comes first.
	rank := func(c *eyev1.CollectorStatus) int {
		return slices.Index([]eyev1.CollectorState{stateError, stateWarning, stateDisabled, stateOK}, c.GetState())
	}
	slices.SortStableFunc(h.Collectors, func(a, b *eyev1.CollectorStatus) int { return cmp.Compare(rank(a), rank(b)) })
	for proto.Size(h) > maxHeartbeat {
		h.Collectors = h.Collectors[:len(h.Collectors)*3/4]
	}
	return h
}

// gist is what's worth telling right away when it changes.
func gist(h *eyev1.Heartbeat) string {
	var b strings.Builder
	fmt.Fprintln(&b, h.GetActivity(), h.GetAppliedConfig().GetVersion(), h.GetGuard().GetState(), h.GetOutbox().GetProblem() != "")
	for _, p := range h.GetConfigProblems() {
		fmt.Fprintln(&b, p.GetRangeId(), p.GetInterface(), p.GetInfrastructureDeviceId(), p.GetMessage())
	}
	for _, p := range h.GetSingleDeviceProblems() {
		fmt.Fprintln(&b, p.GetDeviceId(), p.GetMessage())
	}
	for _, c := range h.GetCollectors() {
		fmt.Fprintln(&b, c.GetMethod(), c.GetProtocol(), c.GetTarget(), c.GetState(), c.GetEgressInterface(), c.GetMacMismatch(), c.GetAnsweringMacs())
	}
	for _, c := range h.GetLoginChanges() {
		fmt.Fprintln(&b, c.GetInfrastructureDeviceId(), c.GetChangeId(), c.GetWorked())
	}
	for _, n := range h.GetNetworks() {
		fmt.Fprintln(&b, n.GetNetworkId(), n.GetInterface(), n.GetState(), n.GetGateways())
	}
	fmt.Fprintln(&b, h.GetServerInterface())
	// A login mustn't go to an address that the host has got just now.
	for _, a := range h.GetHostAddresses() {
		fmt.Fprintf(&b, "%s %x %d %v\n", a.GetInterface(), a.GetIp(), a.GetPrefixLength(), a.GetUp())
	}
	return b.String()
}
