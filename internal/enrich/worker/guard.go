package worker

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

// guardEvery is how often it looks whether hostguard's rules are in place. hostguard itself checks as often.
const guardEvery = status.Interval

// On a host with hostguard, its rules decide which networks the worker reaches, and it's up to them alone: the
// worker's container can't tell which bridge it's on. If they're missing, it goes on, because what's excluded
// still holds, and so does everything else that it keeps to. But people have to know.

// guardProblem says why hostguard's rules don't hold, although this host has it, or nothing if they do. Without
// hostguard there's no file, and the installer takes it away along with the rules. It says
// the same at every look until something changes, so there's nothing in it about how long ago something was.
func guardProblem(s status.Status, err error) string {
	switch {
	case err == nil, errors.Is(err, status.ErrMissing):
		return ""
	case errors.Is(err, status.ErrFailed):
		return "hostguard's rules aren't in place: " + s.Problem
	case errors.Is(err, status.ErrStale):
		return "hostguard has stopped checking its rules; see if panoptes-hostguard is running on the host"
	}
	return "hostguard's status can't be read: " + err.Error()
}

// lookAtGuard finds out whether hostguard's rules are in place, and logs it if that has changed.
func (r *runner) lookAtGuard(ctx context.Context, dir string) {
	s, err := status.Read(dir)
	problem := guardProblem(s, err)
	hasGuard := !errors.Is(err, status.ErrMissing)
	if err != nil {
		s = status.Status{} // it says nothing about what's so right now
	}
	var connected []netip.Prefix
	for _, n := range s.Connected {
		if n.Network.IsValid() && n.Network.Bits() > 0 && !n.Network.IsSingleIP() {
			connected = append(connected, n.Network.Masked())
		}
	}
	var own []netip.Prefix
	if !hasGuard && r.opts.NearHops <= 1 {
		own = dial.OwnNets()
	}
	r.mu.Lock()
	before := r.unguarded
	r.unguarded, r.reach, r.allows, r.host, r.hasGuard, r.connected, r.ownNets = problem, s.Reach, s.Allows, s.Host, hasGuard, connected, own
	awaits := r.awaitsLocked()
	r.mu.Unlock()
	if awaits != "" {
		r.limits.Forget() // nothing new begins, and what's open ends
	}
	switch {
	case problem == before:
	case problem != "":
		r.log.WarnContext(ctx, "this worker may reach every network that its host does", "because", problem)
	default:
		r.log.InfoContext(ctx, "hostguard's rules are in place again")
	}
}

// watchGuard keeps looking until ctx is cancelled.
func (r *runner) watchGuard(ctx context.Context, dir string) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(guardEvery):
			r.lookAtGuard(ctx, dir)
		}
	}
}

var errNeedsGuard = errors.New("the firewall guard on this host doesn't say where the worker may go, and it's set to wait for that")

// awaits says why the worker scans nothing until hostguard limits it, or nothing if it needn't wait for that.
func (r *runner) awaits() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.awaitsLocked()
}

func (r *runner) awaitsLocked() string {
	switch {
	case !r.opts.NeedsGuard:
		return ""
	case r.unguarded != "":
		return r.unguarded
	case !r.hasGuard:
		return "hostguard isn't installed there"
	case r.reach == nil || !r.reach.Only:
		return "hostguard's settings have no section [worker]"
	}
	return ""
}

// report is what the worker says about itself whenever it asks what's excluded.
func (r *runner) report() client.Report {
	r.mu.Lock()
	defer r.mu.Unlock()
	problem, awaits := r.unguarded, r.awaitsLocked()
	if awaits != "" {
		problem = "" // it reaches nothing
	}
	return client.Report{Version: r.opts.Version, Jobs: r.working, Places: cap(r.slots), GuardProblem: problem, WaitsForGuard: awaits, Host: r.host, Reach: r.reach, GuardAllows: r.allows, WholeBlocks: true}
}

// lets reports whether hostguard lets the worker through to an address, as far as the worker knows. It's no fence:
// the rules on the host are. But without it, a device that's never reached looks like one that's asleep.
func (r *runner) lets(ip netip.Addr) bool {
	r.mu.Lock()
	reach, awaits := r.reach, r.awaitsLocked()
	r.mu.Unlock()
	return awaits == "" && reach.Lets(ip.Unmap())
}

// nets returns the networks that the worker's host is directly attached to. When hostguard is present,
// only its fresh, verified networks count (and a failed or stale guard yields none). Without hostguard,
// a containerized worker (NearHops > 1) cannot tell the host's networks from its container bridge and
// returns none; a worker on the host itself uses its own verified interface networks.
func (r *runner) nets() []netip.Prefix {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hasGuard {
		return r.connected
	}
	if r.opts.NearHops > 1 {
		return nil
	}
	return r.ownNets
}
