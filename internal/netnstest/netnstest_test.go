//go:build netns

package netnstest

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

// TestNetnsVethAndNftables proves the train container can run namespace tests: root
// inside the namespace, a veth pair, an address, and an nftables table read back.
func TestNetnsVethAndNftables(t *testing.T) {
	if !Enter(t) {
		return
	}
	if os.Getuid() != 0 {
		t.Fatalf("uid %d inside the namespace, want 0", os.Getuid())
	}
	if links := run(t, "ip", "-br", "link"); strings.Count(links, "\n") != 1 {
		t.Fatalf("expected only loopback in a new namespace, got:\n%s", links)
	}
	run(t, "ip", "link", "set", "lo", "up")
	run(t, "ip", "link", "add", "pt0", "type", "veth", "peer", "name", "pt1")
	run(t, "ip", "addr", "add", "192.0.2.1/24", "dev", "pt0")
	run(t, "ip", "link", "set", "pt0", "up")
	run(t, "ip", "link", "set", "pt1", "up")
	if addrs := run(t, "ip", "-br", "addr", "show", "pt0"); !strings.Contains(addrs, "192.0.2.1/24") {
		t.Fatalf("address missing:\n%s", addrs)
	}
	run(t, "nft", "add", "table", "inet", "panoptes_test")
	run(t, "nft", "add", "chain", "inet", "panoptes_test", "out", "{ type filter hook output priority 0; policy accept; }")
	run(t, "nft", "add", "rule", "inet", "panoptes_test", "out", "ip", "daddr", "198.51.100.0/24", "drop")
	if rules := run(t, "nft", "list", "table", "inet", "panoptes_test"); !strings.Contains(rules, "198.51.100.0/24") {
		t.Fatalf("rule missing:\n%s", rules)
	}
}

// TestNetnsJoinedNamespaces builds the smallest network, over IPv4 and IPv6: two
// namespaces and a cable.
func TestNetnsJoinedNamespaces(t *testing.T) {
	if !Enter(t) {
		return
	}
	here, there := Current(t), New(t)
	Join(t, here, "near", there, "far")
	here.AddAddr(t, "near", "192.0.2.1/24")
	here.AddAddr(t, "near", "2001:db8::1/64")
	there.AddAddr(t, "far", "192.0.2.2/24")
	there.AddAddr(t, "far", "2001:db8::2/64")

	if links := run(t, "ip", "-br", "link"); strings.Contains(links, "far") || !strings.Contains(links, "near") {
		t.Errorf("the test's own namespace has the wrong interfaces:\n%s", links)
	}
	if links := there.Run(t, "ip", "-br", "link"); strings.Contains(links, "near") || !strings.Contains(links, "far") {
		t.Errorf("the other namespace has the wrong interfaces:\n%s", links)
	}

	for _, address := range []string{"192.0.2.2:80", "[2001:db8::2]:80"} {
		var l net.Listener
		var err error
		there.Do(t, func() { l, err = new(net.ListenConfig).Listen(t.Context(), "tcp", address) })
		if err != nil {
			t.Fatal(err)
		}
		conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(t.Context(), "tcp", address)
		if err != nil {
			t.Fatalf("connecting to %s: %v", address, err)
		}
		_, _ = conn.Close(), l.Close()
	}
}

// TestNetnsOfAProcess: a process that another namespace started leads back to it.
func TestNetnsOfAProcess(t *testing.T) {
	if !Enter(t) {
		return
	}
	there := New(t)
	there.Run(t, "ip", "link", "add", "mark", "type", "dummy")
	sleep := exec.CommandContext(t.Context(), "sleep", "60")
	var err error
	there.Do(t, func() { err = sleep.Start() })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = sleep.Process.Kill(), sleep.Wait() }()
	if links := Of(t, sleep.Process.Pid).Run(t, "ip", "-br", "link"); !strings.Contains(links, "mark") {
		t.Errorf("not the process's namespace:\n%s", links)
	}
}
