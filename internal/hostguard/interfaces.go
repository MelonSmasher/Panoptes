package hostguard

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// arpSettings keep a VLAN from learning about the host's other addresses:
//   - arp_ignore=1: answer ARP only for addresses on the interface that was asked
//   - arp_announce=2: ask with an address from the interface's own subnet
//
// They're set on each VLAN interface, not on all interfaces, so nothing changes on the
// management interface.
var arpSettings = []struct{ name, value string }{
	{"arp_ignore", "1"},
	{"arp_announce", "2"},
}

// interfaces looks after the settings of the VLAN interfaces, through /proc and /sys.
type interfaces struct {
	proc, sys string // normally "/proc" and "/sys"
}

// ensure sets the ARP settings on a VLAN interface, and reports whether it had to. An
// interface that doesn't exist is fine: the rules go by name, so they're ready for it,
// and the guard checks again as soon as it appears.
func (i interfaces) ensure(name string) (changed bool, err error) {
	// The rules see a packet on the interface that has the address. A VLAN interface
	// that's a port of a bridge or a bond never matches them.
	master, err := os.Readlink(filepath.Join(i.sys, "class/net", name, "master"))
	if err == nil {
		m := filepath.Base(master)
		return false, fmt.Errorf("%s is part of %s, so the rules for it don't match its traffic; configure %s as the VLAN interface instead", name, m, m)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	for _, s := range arpSettings {
		path := filepath.Join(i.proc, "sys/net/ipv4/conf", name, s.name)
		old, err := os.ReadFile(path) //nolint:gosec // the name can't have a slash in it
		if errors.Is(err, fs.ErrNotExist) {
			return changed, nil
		} else if err != nil {
			return changed, err
		}
		if strings.TrimSpace(string(old)) == s.value {
			continue
		}
		if err := os.WriteFile(path, []byte(s.value+"\n"), 0o600); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return changed, nil // it went away in between
			}
			return changed, err
		}
		changed = true
	}
	return changed, nil
}
