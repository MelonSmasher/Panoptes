package hostguard

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
)

func addrs(list ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range list {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// theMachine is a host that suits theHost.
func theMachine() machine {
	return machine{
		links: map[string]link{
			"lo":     {addresses: addrs("127.0.0.1", "::1")},
			"eno1":   {addresses: addrs("192.0.2.10")},
			"vlan10": {addresses: addrs("198.51.100.1", "2001:db8:10::1")},
			"br-w":   {addresses: addrs("203.0.113.1")},
		},
		defaults: []string{"eno1"},
		sessions: addrs("192.0.2.10"),
	}
}

func theHost() rules.Host {
	return rules.Host{
		Management: []string{"eno1"},
		VLANs:      []string{"vlan10"},
		Worker:     &rules.Worker{Bridge: "br-w"},
	}
}

func TestMachineProblems(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(*machine, *rules.Host)
		want   string // part of the only problem, or empty if there's none
	}{
		"nothing wrong":           {func(*machine, *rules.Host) {}, ""},
		"no SSH session":          {func(m *machine, _ *rules.Host) { m.sessions = nil }, ""},
		"no default route at all": {func(m *machine, _ *rules.Host) { m.defaults = nil }, ""},
		// Docker makes the bridge later.
		"no worker bridge yet": {func(m *machine, _ *rules.Host) { delete(m.links, "br-w") }, ""},
		"no worker":            {func(_ *machine, h *rules.Host) { h.Worker = nil }, ""},
		"no management interface": {
			func(m *machine, _ *rules.Host) { delete(m.links, "eno1") }, "no management interface eno1",
		},
		"no VLAN interface": {
			func(m *machine, _ *rules.Host) { delete(m.links, "vlan10") }, "no VLAN interface vlan10",
		},
		"VLAN interface in a bridge": {
			func(m *machine, _ *rules.Host) { m.links["vlan10"] = link{master: "br10"} }, "configure br10 instead",
		},
		"VLAN interface without an address": {
			func(m *machine, _ *rules.Host) { m.links["vlan10"] = link{} }, "vlan10 has no address",
		},
		"default route on a VLAN": {
			func(m *machine, _ *rules.Host) { m.defaults = append(m.defaults, "vlan10") }, "vlan10 has a default route",
		},
		"SSH to a VLAN address": {
			func(m *machine, _ *rules.Host) { m.sessions = addrs("198.51.100.1") }, "would cut you off",
		},
		"SSH to a VLAN address over IPv6": {
			func(m *machine, _ *rules.Host) { m.sessions = addrs("2001:db8:10::1") }, "would cut you off",
		},
		"SSH to a link-local address on a VLAN": {
			func(m *machine, _ *rules.Host) { m.sessions = addrs("fe80::1%vlan10") }, "would cut you off",
		},
		"SSH to a link-local address on the management interface": {
			func(m *machine, _ *rules.Host) { m.sessions = addrs("fe80::1%eno1") }, "",
		},
		"SSH from the worker's network": {
			func(m *machine, _ *rules.Host) { m.sessions = addrs("203.0.113.1") }, "would cut you off",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m, h := theMachine(), theHost()
			tc.change(&m, &h)
			errs := m.problems(h)
			switch {
			case tc.want == "" && len(errs) > 0:
				t.Errorf("problems: %v, want none", errs)
			case tc.want != "" && (len(errs) != 1 || !strings.Contains(errs[0].Error(), tc.want)):
				t.Errorf("problems: %v, want one with %q", errs, tc.want)
			}
		})
	}
}

// TestSSHSessions: a shell under sshd, sudo, a script that sudo started with a clean
// environment, and this program.
func TestSSHSessions(t *testing.T) {
	t.Parallel()
	proc := t.TempDir()
	process := func(pid, parent int, env ...string) {
		dir := filepath.Join(proc, strconv.Itoa(pid))
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string]string{
			"environ": strings.Join(env, "\x00") + "\x00",
			"status":  "Name:\tx\nPPid:\t" + strconv.Itoa(parent) + "\nUid:\t0\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	process(1, 0, "SSH_CONNECTION=192.0.2.99 1 192.0.2.98 22") // init isn't in any session
	process(100, 1, "PATH=/bin")
	process(200, 100, "HOME=/", "SSH_CONNECTION=192.0.2.7 50000 192.0.2.10 22", "SSH_TTY=/dev/pts/0")
	process(300, 200, "SSH_CONNECTION=192.0.2.7 50000 192.0.2.10 22")
	process(400, 300, "SUDO_USER=someone")
	process(500, 400, "SUDO_USER=someone", "SSH_CONNECTION=broken")
	process(600, 1, "SSH_CONNECTION=fe80::2%vlan10 50000 fe80::1%vlan10 22")

	for pid, want := range map[int][]netip.Addr{
		500: addrs("192.0.2.10"),
		600: addrs("fe80::1%vlan10"),
		100: nil,
		999: nil, // no such process
	} {
		got, err := sshSessions(proc, pid)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, got, cmpopts.EquateComparable(netip.Addr{}), cmpopts.EquateEmpty()); diff != "" {
			t.Errorf("sessions above %d (-want +got):\n%s", pid, diff)
		}
	}
}
