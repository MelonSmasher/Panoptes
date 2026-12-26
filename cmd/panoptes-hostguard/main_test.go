package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/deploy/install"
	"github.com/melonsmasher/panoptes/internal/hostguard"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

func command(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut strings.Builder
	code = run(t.Context(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestUsage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		args []string
		code int
	}{
		{nil, 2},
		{[]string{"help"}, 0},
		{[]string{"--help"}, 0},
		{[]string{"status", "--help"}, 0},
		{[]string{"nonsense"}, 2},
		{[]string{"rules", "--nonsense"}, 2},
		{[]string{"rules", "extra"}, 2},
	} {
		code, stdout, stderr := command(t, tc.args...)
		if code != tc.code {
			t.Errorf("%q: exit code %d, want %d", tc.args, code, tc.code)
		}
		if !strings.Contains(stdout+stderr, "usage:") {
			t.Errorf("%q doesn't show the usage", tc.args)
		}
	}
}

// The eye goes by what the guard says about the interfaces.
func TestTheGuardKnowsTheInterfaces(t *testing.T) {
	t.Parallel()
	example, err := install.Files.ReadFile("hostguard.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "hostguard.toml")
	if err := os.WriteFile(path, example, 0o600); err != nil {
		t.Fatal(err)
	}
	h, table, err := load(path)
	if err != nil {
		t.Fatal(err)
	}
	g := newGuard(h, table, t.TempDir(), slog.New(slog.DiscardHandler))
	if !slices.Equal(g.Management, []string{"eno1"}) || !slices.Equal(g.VLANs, []string{"vlan10", "vlan20"}) || g.WorkerBridge != "panoptes-worker" {
		t.Errorf("the management interfaces are %v, the VLAN interfaces %v, and the worker's bridge %q", g.Management, g.VLANs, g.WorkerBridge)
	}
}

func TestRules(t *testing.T) {
	t.Parallel()
	example, err := install.Files.ReadFile("hostguard.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "hostguard.toml")
	if err := os.WriteFile(path, example, 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := command(t, "rules", "--config", path)
	if code != 0 || !strings.HasPrefix(stdout, "table inet panoptes_hostguard {") {
		t.Errorf("exit code %d, output:\n%s%s", code, stdout, stderr)
	}
}

// TestRunWithABadConfiguration: the status can't stay good from before.
func TestRunWithABadConfiguration(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "hostguard.toml")
	if err := os.WriteFile(path, []byte("vlan_interfaces = []"), 0o600); err != nil {
		t.Fatal(err)
	}
	now, err := status.Now()
	if err != nil {
		t.Fatal(err)
	}
	if err := status.Write(dir, status.Status{State: status.OK, Checked: now}); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := command(t, "status", "--status-dir", dir); code != 0 {
		t.Fatalf("status exits with %d before: %s", code, stderr)
	}
	if code, _, stderr := command(t, "run", "--config", path, "--status-dir", dir); code != 1 || !strings.Contains(stderr, "management interfaces") {
		t.Errorf("run: exit code %d and %q, want 1 and the reason", code, stderr)
	}
	if _, err := status.Read(dir); !errors.Is(err, status.ErrFailed) {
		t.Errorf("status: %v, want ErrFailed", err)
	}
	if code, _, stderr := command(t, "status", "--status-dir", dir); code != 1 || !strings.Contains(stderr, "management interfaces") {
		t.Errorf("status: exit code %d and %q, want 1 and the reason", code, stderr)
	}
}

// A configuration that nobody has looked at can close the host at the next start. So it isn't used before check has passed it.
func TestWhichConfigurationCounts(t *testing.T) {
	t.Parallel()
	const good, other, broken = "management_interfaces = ['eno1']\nvlan_interfaces = ['vlan10']\n", "management_interfaces = ['eno1']\nvlan_interfaces = ['vlan10', 'vlan20']\n", "vlan_interfaces = []\n"
	for name, tt := range map[string]struct {
		file, good string // the last good one, if there is one
		passed     []string
		want       string // what counts, or nothing for an error
		unused     string
	}{
		"the first one":                 {file: good, want: good},
		"the first one, and it's wrong": {file: broken},
		"the same as before":            {file: good, good: good, want: good},
		"one that has passed":           {file: other, good: good, passed: []string{other}, want: other},
		"one that hasn't":               {file: other, good: good, passed: []string{good}, want: good, unused: "it hasn't been checked"},
		"one that's wrong":              {file: broken, good: good, want: good, unused: "management interfaces"},
		"one from some time ago":        {file: good, good: other, passed: []string{good, other, "1", "2"}, want: good},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "hostguard.toml")
			if err := os.WriteFile(path, []byte(tt.file), 0o600); err != nil {
				t.Fatal(err)
			}
			if tt.good != "" {
				if err := hostguard.KeepGood(dir, tt.good); err != nil {
					t.Fatal(err)
				}
			}
			for _, text := range tt.passed {
				if err := hostguard.Passed(dir, fmt.Sprintf("%x", sha256.Sum256([]byte(text)))); err != nil {
					t.Fatal(err)
				}
			}
			c, table, unused, err := choose(path, dir)
			if (err != nil) != (tt.want == "") {
				t.Fatalf("error %v", err)
			}
			if err == nil && (c.Text != tt.want || !strings.Contains(table.Text, "table inet")) {
				t.Errorf("it goes by\n%s", c.Text)
			}
			if !strings.Contains(unused, tt.unused) || (unused == "") != (tt.unused == "") {
				t.Errorf("it says %q, want %q", unused, tt.unused)
			}
		})
	}
}

// A worker on any other bridge isn't limited, and nothing else would say so.
func TestStatusOfTheWorkersBridge(t *testing.T) {
	t.Parallel()
	for bridge, want := range map[string]string{"": "", "lo": "worker's bridge: lo\n", "panoptes-none": "worker's bridge: panoptes-none, which isn't there."} {
		dir := t.TempDir()
		now, err := status.Now()
		if err != nil {
			t.Fatal(err)
		}
		if err := status.Write(dir, status.Status{State: status.OK, WorkerBridge: bridge, Checked: now}); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := command(t, "status", "--status-dir", dir)
		if code != 0 || !strings.Contains(stdout, want) || strings.Contains(stdout, "worker") != (want != "") {
			t.Errorf("with the bridge %q: exit code %d, and\n%s%s", bridge, code, stdout, stderr)
		}
	}
}

func TestStatusOfWhereTheWorkerGets(t *testing.T) {
	t.Parallel()
	network := func(p, name string) []status.Network {
		return []status.Network{{Network: netip.MustParsePrefix(p), Interface: name}}
	}
	for name, tc := range map[string]struct {
		reach *status.Reach
		want  string
	}{
		"nothing is limited": {nil, ""},
		"with a section [worker]": {&status.Reach{Only: true, Open: network("192.0.2.0/24", "vlan10"), Closed: network("198.51.100.0/24", "vlan20")},
			"networks that the worker gets into: 192.0.2.0/24 (vlan10)\nVLANs that no worker gets into: 198.51.100.0/24 (vlan20)\n"},
		"without": {&status.Reach{Closed: network("198.51.100.0/24", "vlan20")}, "VLANs that no worker gets into: 198.51.100.0/24 (vlan20)\n"},
	} {
		dir := t.TempDir()
		now, err := status.Now()
		if err != nil {
			t.Fatal(err)
		}
		if err := status.Write(dir, status.Status{State: status.OK, Reach: tc.reach, Checked: now}); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := command(t, "status", "--status-dir", dir)
		if code != 0 || !strings.Contains(stdout, tc.want) || strings.Contains(stdout, "gets into") != (tc.want != "") {
			t.Errorf("%s: exit code %d, and\n%s%s", name, code, stdout, stderr)
		}
	}
}

func TestStatusOfTheLimits(t *testing.T) {
	t.Parallel()
	raised := []status.Limit{{Name: "net.ipv4.neigh.default.gc_thresh3", Value: 65536, Before: 1024}, {Name: "net.ipv6.neigh.default.gc_thresh3", Value: 200000}}
	usual := []status.Limit{{Name: "net.ipv4.neigh.default.gc_thresh3", Value: 1024}}
	for name, tc := range map[string]struct {
		s          status.Status
		want, none []string
	}{
		"no VLANs": {status.Status{}, nil, []string{"limits"}},
		"raised": {status.Status{NeighborLimits: raised},
			[]string{"the whole host and its containers", "gc_thresh3 = 65536, and it was 1024 before", "gc_thresh3 = 200000\n"}, []string{"too low"}},
		"left alone": {status.Status{NeighborLimits: usual, LimitsTooLow: "raise_neighbor_limits is off"},
			[]string{"gc_thresh3 = 1024\n", "too low: raise_neighbor_limits is off. A device on a VLAN can"}, []string{"it was"}},
	} {
		dir := t.TempDir()
		now, err := status.Now()
		if err != nil {
			t.Fatal(err)
		}
		tc.s.State, tc.s.Checked = status.OK, now
		if err := status.Write(dir, tc.s); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := command(t, "status", "--status-dir", dir)
		if code != 0 {
			t.Errorf("%s: exit code %d: %s", name, code, stderr)
		}
		for _, want := range tc.want {
			if !strings.Contains(stdout, want) {
				t.Errorf("%s: it doesn't say %q:\n%s", name, want, stdout)
			}
		}
		for _, none := range tc.none {
			if strings.Contains(stdout, none) {
				t.Errorf("%s: it says %q:\n%s", name, none, stdout)
			}
		}
	}
}

func TestOnlyAStopIsForGood(t *testing.T) {
	t.Parallel()
	for jobs, want := range map[string]bool{
		"":                                      false,
		"No jobs running.\n":                    false,
		"412 " + service + " stop running":      true,
		"412 " + service + " restart running\n": false,
		"411 docker.service stop running\n412 " + service + " start waiting\n":          false,
		"  411 docker.service restart waiting\n  412 " + service + "   stop  running\n": true,
	} {
		if got := stopJob(jobs); got != want {
			t.Errorf("%q: %t, want %t", jobs, got, want)
		}
	}
}

func TestNotifySystemd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify")
	l, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	t.Setenv("NOTIFY_SOCKET", path)
	if err := notifySystemd("READY=1"); err != nil {
		t.Fatal(err)
	}
	if err := l.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 64)
	n, err := l.Read(b)
	if err != nil || string(b[:n]) != "READY=1" {
		t.Errorf("received %q, %v", b[:n], err)
	}

	t.Setenv("NOTIFY_SOCKET", "")
	if err := notifySystemd("READY=1"); err != nil {
		t.Errorf("without systemd: %v", err)
	}
}
