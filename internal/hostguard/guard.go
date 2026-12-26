// Package hostguard keeps the host firewall guard's nftables table in place. The rules
// themselves come from package rules.
//
// The guard puts the table in place, then compares what's in the kernel with it whenever
// the rule set changes, and on a short timer besides. Other tools change the rule set all
// the time: Docker, a firewall that reloads, someone who flushes it. Whatever happened,
// the table goes back the way it was configured. After each check the guard writes its
// status for the eye, which refuses to collect without a fresh, good one.
package hostguard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

const (
	// retryInterval is how soon a failed check is repeated.
	retryInterval = time.Second
	// minGap is the shortest time from the end of one check to the start of the next,
	// however fast the rule set changes.
	minGap = 50 * time.Millisecond
)

// Guard keeps one table in place.
type Guard struct {
	Table Table
	// VLANs are the interfaces the table guards as VLAN interfaces.
	VLANs []string
	// Management are the host's management interfaces. The guard does nothing about them but
	// put them into the status, for the eye.
	Management []string
	// WorkerBridge is the bridge whose traffic the table limits, if there's to be a worker. It only goes
	// into the status.
	WorkerBridge string
	// Worker is what the table lets a worker into, or nil if the configuration has nothing about one. It only goes
	// into the status.
	Worker *rules.Worker
	// LeaveLimits keeps the guard from raising the kernel's limits for neighbors, which hold for the whole host.
	LeaveLimits bool
	// Configuration is the SHA-256 of the configuration's file, in hexadecimal. It only goes into the status.
	Configuration string
	// Unused is why the configuration's file isn't what this guard goes by. It only goes into the status.
	Unused string
	// StatusDir is where the status goes. It has to exist.
	StatusDir string
	Log       *slog.Logger
	// Ready, if it isn't nil, is called once, when the table is in place for the first
	// time.
	Ready func()

	want    string // the listing of a table that's in place
	problem string // the last check's problem, to log each one once
	started bool   // the table has been in place

	neighbors  []status.Limit // the limits for neighbors at the last check
	limits     string         // why they're too low, if they are
	unknown    string         // why it isn't known where a worker gets to, to log each reason once
	unknownNet string         // why it isn't known which networks are directly attached, to log each reason once
}

// Run keeps the table in place until ctx ends, and returns nil then. It returns an error
// if it can't put the table in place to begin with, or can't watch for changes. Later
// failures end up in the status and are tried again.
//
// The table stays in the kernel when Run returns: rules that nobody watches are better
// than none. The status says the guard has stopped, so the eye stops collecting.
func (g *Guard) Run(ctx context.Context) error {
	err := g.run(ctx)
	why := "the guard has stopped"
	if err != nil {
		why += ": " + err.Error()
	}
	if moment, mErr := status.Now(); mErr != nil {
		err = errors.Join(err, mErr)
	} else {
		err = errors.Join(err, g.report(moment, errors.New(why)))
	}
	return err
}

func (g *Guard) run(ctx context.Context) error {
	// Watch first, so that nothing changes unseen between the first check and the rest.
	watching, stop := context.WithCancel(ctx)
	defer stop()
	changed, broken, err := watch(watching)
	if err != nil {
		return err
	}
	if g.want, err = g.Table.expected(ctx); err != nil {
		return err
	}
	if err := g.check(ctx); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	g.started = true
	if g.Ready != nil {
		g.Ready()
	}
	g.Log.Info("the table is in place", "table", g.Table.Name, "rule_set", g.ruleSet(), "vlan_interfaces", g.VLANs)

	timer := time.NewTimer(status.Interval)
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-broken:
			return err
		case <-changed:
		case <-timer.C:
		}
		next := status.Interval
		if err := g.check(ctx); err != nil {
			next = retryInterval
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(minGap):
		}
		timer.Reset(next)
	}
}

// check puts right whatever is wrong, and reports the result.
func (g *Guard) check(ctx context.Context) error {
	// The moment before looking, not after: a check says nothing about later.
	moment, err := status.Now()
	if err != nil {
		return err
	}
	err = g.enforce(ctx)
	if ctx.Err() != nil {
		return ctx.Err() // it was cut short, and Run is about to report that
	}
	g.limitNeighbors()
	switch {
	case err == nil && g.problem != "":
		g.Log.Info("the guard is in place again")
		g.problem = ""
	case err != nil && g.problem != err.Error():
		g.Log.Error("the guard isn't in place", "error", err)
		g.problem = err.Error()
	}
	if rErr := g.report(moment, err); rErr != nil {
		g.Log.Error("can't write the status", "error", rErr)
		return errors.Join(err, rErr)
	}
	return err
}

func (g *Guard) enforce(ctx context.Context) error {
	changed, err := g.Table.ensure(ctx, &g.want)
	if changed && err == nil && g.started {
		g.Log.Warn("the table wasn't in place; it is now", "table", g.Table.Name)
	}
	errs := []error{err}
	host := interfaces{proc: "/proc", sys: "/sys"}
	for _, name := range g.VLANs {
		changed, err := host.ensure(name)
		if changed {
			g.Log.Info("set the ARP settings", "interface", name)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// limitNeighbors keeps the devices on a VLAN from filling up the host's table of neighbors, unless
// it's told not to. The rules are in place without that too, so it's no reason for the eye to stop.
func (g *Guard) limitNeighbors() {
	g.neighbors = nil
	l := limits{proc: "/proc", dir: g.StatusDir}
	if len(g.VLANs) == 0 || g.LeaveLimits {
		// It may have raised them with the configuration from before.
		if back, err := l.putBack(); err != nil {
			g.Log.Warn("can't put back the limits for the kernel's table of neighbors", "error", err)
		} else if len(back) > 0 {
			g.Log.Info("put back the limits for the kernel's table of neighbors", "limits", back)
		}
	}
	if len(g.VLANs) == 0 {
		g.limits = ""
		return
	}
	var err error
	why := "raise_neighbor_limits is off"
	if !g.LeaveLimits {
		var changed bool
		if changed, err = l.raise(); err != nil {
			why = "can't raise them: " + err.Error()
		} else if changed {
			g.Log.Info("raised the limits for the kernel's table of neighbors, for the whole host")
		}
	}
	now, low, readErr := l.now()
	if readErr != nil {
		why = "can't read them: " + readErr.Error()
	}
	tooLow := ""
	if low || err != nil || readErr != nil {
		tooLow = why
	}
	if tooLow != "" && tooLow != g.limits {
		g.Log.Warn("a device on a VLAN could fill up the kernel's table of neighbors", "limits", tooLow)
	}
	g.neighbors, g.limits = now, tooLow
}

// report writes the status, with the problem if there is one.
func (g *Guard) report(moment status.Moment, problem error) error {
	s := status.Status{
		State: status.OK, RuleSet: g.ruleSet(), Configuration: g.Configuration, Unused: g.Unused, Allows: true, VLANs: g.VLANs, Management: g.Management,
		WorkerBridge: g.WorkerBridge, Reach: g.reach(), Connected: g.connected(), NeighborLimits: g.neighbors, LimitsTooLow: g.limits, Checked: moment,
	}
	s.Host, _ = os.Hostname() // it's only for people
	if problem != nil {
		s.State = status.Failed
		s.Problem = problem.Error()
	}
	if err := status.Write(g.StatusDir, s); err != nil {
		return fmt.Errorf("writing the status: %w", err)
	}
	return nil
}

// reach says where a worker gets to. The rules hold without that, so if it can't be found out, nothing else
// changes.
func (g *Guard) reach() *status.Reach {
	if len(g.VLANs) == 0 && g.Worker == nil {
		return nil
	}
	routes, err := readRoutes()
	why := ""
	if err != nil {
		why = err.Error()
	}
	if why != "" && why != g.unknown {
		g.Log.Warn("can't tell the worker which networks it gets into", "error", err)
	}
	if g.unknown = why; err != nil {
		return nil
	}
	return reach(g.VLANs, g.Worker, routes)
}

// connected returns the networks that this host is directly attached to, or nil if that can't be proved.
func (g *Guard) connected() []status.Network {
	if len(g.VLANs) == 0 && len(g.Management) == 0 {
		return nil
	}
	snap, err := readHostNetwork()
	why := ""
	if err != nil {
		why = err.Error()
	}
	if why != "" && why != g.unknownNet {
		g.Log.Warn("can't tell the worker which networks are directly attached", "error", err)
	}
	if g.unknownNet = why; err != nil {
		return nil
	}
	return connected(g.VLANs, g.Management, g.WorkerBridge, snap)
}

func (g *Guard) ruleSet() string {
	sum := sha256.Sum256([]byte(g.Table.Text))
	return hex.EncodeToString(sum[:])
}
