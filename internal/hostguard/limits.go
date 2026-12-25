package hostguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

// neighborLimits are how many neighbors the kernel remembers, for the whole host and its containers together.
// Whoever asks for the host's address becomes one, and a device on a VLAN can ask in the name of any number
// of others. With the usual limit of 1024, five hundred a second are enough to keep the host from finding
// anybody on its own network. The kernel forgets one after five seconds at the earliest, so this is
// enough for more than ten thousand a second. docs/install.md says how much memory they can take.
var neighborLimits = []struct {
	name string
	most int
}{
	{"net.ipv4.neigh.default.gc_thresh3", 65536}, // the first one, because the other one has to stay below it
	{"net.ipv4.neigh.default.gc_thresh2", 32768},
	{"net.ipv6.neigh.default.gc_thresh3", 65536},
	{"net.ipv6.neigh.default.gc_thresh2", 32768},
}

// limits looks after the kernel's limits for neighbors, through /proc.
type limits struct {
	proc string // normally "/proc"
	dir  string // where it remembers what they were
}

// raisedLimits are the limits that hostguard has raised, by name.
type raisedLimits struct {
	// Boot is the kernel's ID for the boot that they were raised in. The next one starts with its own limits.
	Boot   string                 `json:"boot_id"`
	Raised map[string]raisedLimit `json:"raised"`
}

type raisedLimit struct {
	Before int `json:"before"`
	Now    int `json:"now"`
}

func (l limits) path(name string) string {
	return filepath.Join(l.proc, "sys", strings.ReplaceAll(name, ".", "/"))
}

// read returns a limit, or 0 if this host doesn't have it, such as one without IPv6.
func (l limits) read(name string) (int, error) {
	b, err := os.ReadFile(l.path(name))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return n, nil
}

func (l limits) write(name string, n int) error {
	return os.WriteFile(l.path(name), []byte(strconv.Itoa(n)+"\n"), 0o600)
}

// raised returns what hostguard has raised and nobody has changed since. The rest isn't its to put back.
func (l limits) raised() (raisedLimits, error) {
	boot, err := os.ReadFile(filepath.Join(l.proc, "sys/kernel/random/boot_id"))
	if err != nil {
		return raisedLimits{}, err
	}
	r := raisedLimits{Boot: strings.TrimSpace(string(boot)), Raised: map[string]raisedLimit{}}
	b, err := os.ReadFile(filepath.Join(l.dir, status.LimitsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil
	} else if err != nil {
		return raisedLimits{}, err
	}
	var was raisedLimits
	_ = json.Unmarshal(b, &was) // a file that makes no sense isn't from this boot either
	if was.Boot != r.Boot {
		return r, nil
	}
	for _, limit := range neighborLimits {
		n, err := l.read(limit.name)
		if err != nil {
			return raisedLimits{}, err
		}
		if old, ok := was.Raised[limit.name]; ok && old.Now == n {
			r.Raised[limit.name] = old
		}
	}
	return r, nil
}

func (l limits) remember(r raisedLimits) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	path := filepath.Join(l.dir, status.LimitsFile)
	if err := os.WriteFile(path+".new", append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

// raise raises the limits that are lower than they should be, and reports whether there were any.
func (l limits) raise() (changed bool, err error) {
	r, err := l.raised()
	if err != nil {
		return false, err
	}
	for _, limit := range neighborLimits {
		n, err := l.read(limit.name)
		if err != nil {
			return changed, err
		}
		if n == 0 || n >= limit.most {
			continue
		}
		// It remembers first. If it's killed in between, the limit isn't what it remembers, and that's
		// the same as if somebody had changed it since.
		r.Raised[limit.name] = raisedLimit{Before: n, Now: limit.most}
		if err := l.remember(r); err != nil {
			return changed, err
		}
		if err := l.write(limit.name, limit.most); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

// putBack undoes raise, except for what somebody else has changed since. It returns what it has put back.
func (l limits) putBack() (back []status.Limit, err error) {
	if _, err := os.Stat(filepath.Join(l.dir, status.LimitsFile)); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	r, err := l.raised()
	if err != nil {
		return nil, err
	}
	for _, limit := range slices.Backward(neighborLimits) {
		old, ok := r.Raised[limit.name]
		if !ok {
			continue
		}
		if err := l.write(limit.name, old.Before); err != nil {
			return back, err
		}
		back = append(back, status.Limit{Name: limit.name, Value: old.Before})
	}
	return back, os.Remove(filepath.Join(l.dir, status.LimitsFile))
}

// now returns the limits that this host has, and whether a device on a VLAN could fill up the kernel's
// table of neighbors.
func (l limits) now() (list []status.Limit, low bool, err error) {
	r, err := l.raised()
	if err != nil {
		return nil, false, err
	}
	for _, limit := range neighborLimits {
		n, err := l.read(limit.name)
		if err != nil {
			return nil, false, err
		}
		if n > 0 {
			list = append(list, status.Limit{Name: limit.name, Value: n, Before: r.Raised[limit.name].Before})
			low = low || n < limit.most
		}
	}
	return list, low, nil
}

// PutLimitsBack gives the kernel's table of neighbors the limits that it had before the guard raised them, except
// for those that somebody else has changed since. dir is where the guard's status goes.
func PutLimitsBack(dir string) ([]status.Limit, error) {
	return limits{proc: "/proc", dir: dir}.putBack()
}
