// Package status is the file the host firewall guard reports through. The guard writes it
// after every check, and the eye reads it before it collects anything.
//
// The guard runs on the host and the eye in a container, so the file's directory is
// mounted into the container, read-only. It has to be the directory: each write replaces
// the file, and a mount of the file itself would keep showing the first one.
package status

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// DefaultDir is where the guard writes on a normal installation. A restart has to
	// leave the directory itself in place, or the eye keeps looking at the old one.
	DefaultDir = "/var/lib/panoptes-hostguard"
	// FileName is the file's name inside the directory.
	FileName = "status.json"
	// LimitsFile is next to it. It's how the guard remembers what the kernel's limits for neighbors were before it
	// raised them, so that it can put them back even after a restart. Nobody else needs it.
	LimitsFile = "limits-before.json"
	// PassedFile has the SHA-256 of the configurations that have passed a check on this host, the last one first. GoodFile is the last
	// configuration that was in place.
	PassedFile = "configurations-passed"
	GoodFile   = "last-good.toml"
	// Interval is how often the guard checks when nothing changes.
	Interval = 10 * time.Second
	// MaxAge is how long a check counts. It leaves room for a late check or two, and
	// it's the longest a stopped guard can go unnoticed.
	MaxAge = 30 * time.Second
)

// State is the result of a check.
type State string

const (
	// OK means the table was in place, exactly as configured, and the kernel settings
	// were right.
	OK State = "ok"
	// Failed means something wasn't, and couldn't be put right, or that the guard has
	// stopped.
	Failed State = "failed"
)

// Status is what the guard found at its last check.
type Status struct {
	State State `json:"state"`
	// Problem says what's wrong, for people. It's empty if the state is OK.
	Problem string `json:"problem,omitempty"`
	// RuleSet is the SHA-256 of the configured table's text, in hexadecimal.
	RuleSet string `json:"rule_set,omitempty"`
	// Configuration is the SHA-256 of the configuration's file, in hexadecimal.
	Configuration string `json:"configuration,omitempty"`
	// Unused says why the configuration's file isn't what's in place. Then that's the last good one.
	Unused string `json:"configuration_unused,omitempty"`
	// Allows is whether this guard has the command allow. One from before it doesn't say.
	Allows bool `json:"allows,omitempty"`
	// VLANs are the interfaces guarded as VLAN interfaces. An interface that's neither
	// here nor the host's management interface isn't guarded, however good the state is.
	VLANs []string `json:"vlan_interfaces"`
	// Management are the host's management interfaces. The guard leaves them open. It's empty
	// if the guard is from before it said so.
	Management []string `json:"management_interfaces,omitempty"`
	// WorkerBridge is the only bridge on which a worker is limited to what the configuration says. It's
	// empty if there's to be no worker on this host.
	WorkerBridge string `json:"worker_bridge,omitempty"`
	// Host is the host's name, for people. A worker in a container doesn't know it.
	Host string `json:"host,omitempty"`
	// Reach is which networks a worker on this host gets into. It's nil if the rules don't limit that, if it
	// couldn't be found out, or if the guard is from before it said so.
	Reach *Reach `json:"worker_reach,omitempty"`
	// Connected are the networks that this host is directly attached to, with no router in between, as far as
	// the host's own interfaces, routes and rules can prove. It's empty if nothing is certain, or if the guard is
	// from before it said so.
	Connected []Network `json:"connected_networks,omitempty"`
	// NeighborLimits are the kernel's limits for its table of neighbors, which hold for the whole host. They're
	// only here if there are VLAN interfaces.
	NeighborLimits []Limit `json:"neighbor_limits,omitempty"`
	// LimitsTooLow says why a device on a VLAN could fill up that table, if one could. The guard is in place
	// all the same.
	LimitsTooLow string `json:"neighbor_limits_too_low,omitempty"`
	// Checked is when the check began.
	Checked Moment `json:"checked"`
}

// Limit is one of the kernel's settings for the whole host.
type Limit struct {
	Name  string `json:"name"` // as sysctl calls it
	Value int    `json:"value"`
	// Before is what it was before the guard raised it, or 0 if it hasn't.
	Before int `json:"before,omitempty"`
}

// Reach is which networks the rules let a worker into. It's only for telling people, and for not calling a
// device silent that the worker never gets to: what a worker reaches, the rules decide.
type Reach struct {
	// Only means that nothing is let through but Open. Without it, the configuration has no section for a worker,
	// and everything is let through but Closed.
	Only bool      `json:"only"`
	Open []Network `json:"open,omitempty"`
	// Closed are the VLANs that no worker gets into, for the name of their interfaces.
	Closed []Network `json:"closed,omitempty"`
}

// Network is a network, and the host's interface that leads there.
type Network struct {
	Network   netip.Prefix `json:"network"`
	Interface string       `json:"interface"`
}

// Lets reports whether a worker may get to an address. If it isn't certain that it can't, the answer is yes.
func (r *Reach) Lets(ip netip.Addr) bool {
	if r == nil {
		return true
	}
	in := func(list []Network) bool {
		return slices.ContainsFunc(list, func(n Network) bool { return n.Network.Contains(ip) })
	}
	if r.Only {
		return in(r.Open)
	}
	return !in(r.Closed)
}

// Guards reports whether name is one of the guarded VLAN interfaces.
func (s Status) Guards(name string) bool { return slices.Contains(s.VLANs, name) }

// Moment is a point in time that a clock change can't move. Containers share the host's
// boot ID and uptime, so the eye can compare its own.
type Moment struct {
	// Time is for people. Nothing is decided by it.
	Time time.Time `json:"time"`
	// Boot is the kernel's random ID for this boot, and Uptime the time since then,
	// including time spent suspended.
	Boot   string        `json:"boot_id"`
	Uptime time.Duration `json:"uptime_ns"`
}

// Now returns the current moment.
func Now() (Moment, error) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return Moment{}, err
	}
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return Moment{}, fmt.Errorf("reading the uptime: %w", err)
	}
	return Moment{
		Time:   time.Now().UTC(),
		Boot:   strings.TrimSpace(string(boot)),
		Uptime: time.Duration(ts.Nano()),
	}, nil
}

// Write replaces the status in dir. A reader sees either the old one or the new one.
func Write(dir string, s Status) error {
	if s.VLANs == nil {
		s.VLANs = []string{}
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+FileName+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // fails once it's been renamed
	_, err = f.Write(append(b, '\n'))
	// The eye doesn't run as root, and there's nothing secret in it.
	err = errors.Join(err, f.Chmod(0o644), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, FileName))
}

// The reasons not to collect. Read's errors wrap one of them.
var (
	ErrMissing = errors.New("there's no host firewall guard status")
	ErrStale   = errors.New("the host firewall guard has stopped checking")
	ErrFailed  = errors.New("the host firewall guard isn't in place")
)

// Read returns the status in dir if the guard is in place right now. Anything else is an
// error: no file, one that makes no sense, a failed check, or a check that's too old.
// With ErrStale and ErrFailed the status is returned too.
//
// It's cheap. Call it before every collection run, not just at startup.
func Read(dir string) (Status, error) {
	now, err := Now()
	if err != nil {
		return Status{}, err
	}
	return read(dir, now)
}

func read(dir string, now Moment) (Status, error) {
	path := filepath.Join(dir, FileName)
	b, err := os.ReadFile(path) //nolint:gosec // the administrator chose the directory
	if errors.Is(err, fs.ErrNotExist) {
		var at unix.Stat_t
		if unix.Stat(dir, &at) == nil && at.Nlink == 0 {
			// The guard may be there and well. But it writes to a new directory by now.
			return Status{}, fmt.Errorf("%w in %s: the directory on the host was deleted, and this container still has the old one. Restart the eye", ErrMissing, dir)
		}
		return Status{}, fmt.Errorf("%w in %s", ErrMissing, dir)
	} else if err != nil {
		return Status{}, err
	}
	var s Status
	if err := json.Unmarshal(b, &s); err != nil {
		return Status{}, fmt.Errorf("%s: %w", path, err)
	}
	switch s.State {
	case OK, Failed:
	default:
		return Status{}, fmt.Errorf("%s: unknown state %q", path, s.State)
	}
	if s.State == Failed {
		return s, fmt.Errorf("%w: %s", ErrFailed, s.Problem)
	}
	if s.Checked.Boot == "" || s.Checked.Boot != now.Boot {
		return s, fmt.Errorf("%w: the last check was before this host started", ErrStale)
	}
	switch age := now.Uptime - s.Checked.Uptime; {
	case age < 0:
		return s, fmt.Errorf("%w: the last check claims to be %s in the future", ErrStale, -age)
	case age > MaxAge:
		return s, fmt.Errorf("%w: the last check was %s ago", ErrStale, age.Round(time.Second))
	}
	return s, nil
}
