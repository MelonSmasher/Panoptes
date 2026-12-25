//go:build vm

package hostguard

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/netnstest"
	"github.com/melonsmasher/panoptes/internal/vmtest"
)

// startDocker runs a Docker daemon for the rest of the test. It has no networks but the
// ones the test makes.
func startDocker(t *testing.T, args ...string) {
	t.Helper()
	// On tmpfs, because Docker can't put its layers on the VM's own overlay.
	dir, err := os.MkdirTemp("/run", "docker-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ctx, cancel := context.WithCancel(context.Background())
	daemon := exec.CommandContext(ctx, "dockerd", append([]string{
		"--data-root", dir + "/data", "--exec-root", dir + "/exec", "--pidfile", dir + "/pid", "--bridge", "none",
	}, args...)...)
	daemon.Cancel = func() error { return daemon.Process.Signal(os.Interrupt) }
	daemon.WaitDelay = 30 * time.Second
	var log bytes.Buffer
	daemon.Stdout, daemon.Stderr = &log, &log
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = daemon.Wait()
		if t.Failed() {
			t.Logf("the Docker daemon's log:\n%s", log.String())
		}
	})
	within(t, time.Minute, "the Docker daemon to start", func() bool {
		return exec.CommandContext(t.Context(), "docker", "version").Run() == nil
	})
	docker(t, "import", "/usr/local/share/panoptes-vm/busybox.tar", "lab")
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	return strings.TrimSpace(netnstest.Run(t, "docker", args...))
}

// container starts a container on a network of its own, and returns its namespace. The
// lab's servers run in there. The container itself only sleeps.
func (l *lab) container(t *testing.T, bridge string, subnets, at place, args ...string) *netnstest.NS {
	t.Helper()
	docker(t, "network", "create", "--ipv6", "--subnet", subnets.v4, "--subnet", subnets.v6,
		"--opt", "com.docker.network.bridge.name="+bridge, bridge)
	cleanUp(t, "docker", "network", "rm", bridge)
	docker(t, append(append([]string{"run", "--detach", "--name", "in-" + bridge,
		"--network", bridge, "--ip", at.v4, "--ip6", at.v6}, args...), "lab", "/bin/busybox", "sleep", "3600")...)
	cleanUp(t, "docker", "rm", "--force", "in-"+bridge)
	pid, err := strconv.Atoi(docker(t, "inspect", "--format", "{{.State.Pid}}", "in-"+bridge))
	if err != nil {
		t.Fatal(err)
	}
	ns := netnstest.Of(t, pid)
	l.serve(t, ns, at, ssh, dns, nats, agent)
	return ns
}

// TestVMDockerNetworks has a real Docker daemon make the networks and publish the ports,
// both ways that it can: through its userland proxy, and with address translation alone.
func TestVMDockerNetworks(t *testing.T) {
	vmtest.RequireGuest(t)
	for _, proxy := range []string{"true", "false"} {
		t.Run("userland-proxy="+proxy, func(t *testing.T) { dockerNetworks(t, proxy) })
	}
}

func dockerNetworks(t *testing.T, proxy string) {
	l := newWiredLab(t)
	startDocker(t, "--userland-proxy="+proxy)
	var publish []string
	for _, a := range hostMgmt.addrs() {
		for _, port := range []string{":8444:8444", ":5432:22"} {
			publish = append(publish, "--publish", strings.TrimSuffix(netip.AddrPortFrom(a, 0).String(), ":0")+port)
		}
	}
	l.other = l.container(t, "lab-other", place{"198.51.100.128/26", "2001:db8:30::/64"}, atOther, publish...)
	l.worker = l.container(t, "panoptes-worker", place{"198.51.100.192/26", "2001:db8:40::/64"}, atWorker)
	families := l.forwarding(t, true)

	h := theLabsHost()
	h.Worker.Agent = nil
	for _, a := range hostMgmt.addrs() {
		h.Worker.NATS = append(h.Worker.NATS, netip.AddrPortFrom(a, nats))
		h.Worker.Agent = append(h.Worker.Agent, netip.AddrPortFrom(a, agent))
	}

	// Docker itself blocks what it isn't asked to let through, such as traffic between
	// VLANs. So these are only attempts that work with Docker alone.
	flows := []flow{
		{"from a VLAN to a published port", l.dev10, "tcp", hostMgmt, agent, false},
		{"from a VLAN to another published port", l.dev10, "tcp", hostMgmt, database, false},
		{"from the management LAN to a published port", l.lan, "tcp", hostMgmt, agent, true},
		{"from a VLAN to the host", l.dev10, "tcp", hostMgmt, ssh, false},
		{"from the management LAN to the host", l.lan, "tcp", hostMgmt, ssh, true},

		{"from another Docker network to a VLAN", l.other, "tcp", atDev10, ssh, false},
		{"from another Docker network to a VLAN", l.other, "udp", atDev10, ssh, false},
		{"from another Docker network to a closed VLAN", l.other, "tcp", atDev20, ssh, false},
		{"from another Docker network to the management LAN", l.other, "tcp", atLAN, ssh, true},

		{"from the worker to its VLAN", l.worker, "tcp", atDev10, ssh, true},
		{"from the worker to its VLAN", l.worker, "udp", atDev10, ssh, true},
		{"from the worker to a closed VLAN", l.worker, "tcp", atDev20, ssh, false},
		{"from the worker to its routed range", l.worker, "tcp", atRemote, ssh, true},
		{"from the worker to a range that isn't listed", l.worker, "tcp", atLAN, ssh, false},
		{"from the worker to the database server", l.worker, "tcp", atDatabase, ssh, false},
		{"from the worker to NATS elsewhere", l.worker, "tcp", atCentral, nats, true},
		{"from the worker to NATS on the host", l.worker, "tcp", hostMgmt, nats, true},
		{"from the worker to the host", l.worker, "tcp", hostMgmt, ssh, false},
		{"from the worker to the published agent endpoint", l.worker, "tcp", hostMgmt, agent, true},
		{"from the worker to a published database", l.worker, "tcp", hostMgmt, database, false},
	}
	l.try(t, families, flows, always)
	if t.Failed() {
		t.Fatal("the lab doesn't work without the table, so it can't say anything about the table")
	}

	g := &Guard{Table: tableFor(t, h), VLANs: h.VLANs}
	startGuard(t, g)
	l.try(t, families, flows, withTheTable)

	// Docker rewrites its rules for every network. The guard's have to survive that.
	docker(t, "network", "create", "--ipv6", "--opt", "com.docker.network.bridge.name=lab-late", "lab-late")
	cleanUp(t, "docker", "network", "rm", "lab-late")
	l.try(t, families, flows, withTheTable)
	if _, err := status.Read(g.StatusDir); err != nil {
		t.Errorf("status: %v", err)
	}
}

// TestVMOthersAreLeftAlone: on a host that only collects its management network, with no worker,
// the guard has nothing to keep apart. Then it mustn't make any difference to anything else on the
// host: not to its traffic, and not to anybody's rules.
func TestVMOthersAreLeftAlone(t *testing.T) {
	vmtest.RequireGuest(t)
	l := newWiredLab(t)
	startDocker(t)
	var publish []string
	for _, a := range hostMgmt.addrs() {
		publish = append(publish, "--publish", strings.TrimSuffix(netip.AddrPortFrom(a, 0).String(), ":0")+":5432:22")
	}
	l.other = l.container(t, "lab-other", place{"198.51.100.128/26", "2001:db8:30::/64"}, atOther, publish...)
	another := place{"198.51.100.202", "2001:db8:40::10"}
	third := l.container(t, "lab-another", place{"198.51.100.192/26", "2001:db8:40::/64"}, another)
	families := l.forwarding(t, true)

	works := []flow{
		{name: "from the outside to a published port", from: l.lan, proto: "tcp", to: hostMgmt, port: database},
		{name: "from a container to the outside", from: l.other, proto: "tcp", to: atRemote, port: ssh},
		{name: "from a container to the outside", from: l.other, proto: "udp", to: atRemote, port: ssh},
		{name: "from a container to the outside", from: third, proto: "ping", to: atRemote},
		{name: "from a container to another's published port", from: third, proto: "tcp", to: hostMgmt, port: database},
		{name: "from the outside to the host", from: l.lan, proto: "tcp", to: hostMgmt, port: ssh},
		{name: "from the host to the outside", from: l.host, proto: "udp", to: atLAN, port: ssh},
		{name: "from another network to the host", from: l.dev10, proto: "tcp", to: hostVLAN10, port: ssh},
	}
	// Docker keeps these out, and nothing that the guard accepts may let them in.
	blocked := []flow{
		{name: "from one Docker network to another", from: third, proto: "tcp", to: atOther, port: ssh},
		{name: "from the outside to a port that isn't published", from: l.lan, proto: "tcp", to: atOther, port: dns},
	}
	never := func(flow) bool { return false }
	check := func(when string) {
		t.Helper()
		l.try(t, families, works, always)
		l.try(t, families, blocked, never)
		if t.Failed() {
			t.Fatalf("that was %s", when)
		}
	}
	// theirs is every rule on the host but the guard's own.
	theirs := func() string {
		t.Helper()
		var b strings.Builder
		for _, line := range strings.Split(mustNFT(t, "list", "tables"), "\n") {
			if name, ok := strings.CutPrefix(line, "table "); ok && name != "inet "+rules.TableName {
				b.WriteString(mustNFT(t, append([]string{"--stateless", "list", "table"}, strings.Fields(name)...)...))
			}
		}
		return b.String()
	}
	check("before the guard")
	before := theirs()
	session, err := dial(t, l.lan, "tcp", netip.AddrPortFrom(hostMgmt.addrs()[0], database), patience)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = session.Close() }()

	g := &Guard{Table: tableFor(t, rules.Host{Management: []string{"eno1"}}), Management: []string{"eno1"}}
	stop := startGuard(t, g)
	check("with the guard")
	mustNFT(t, "delete", "table", "inet", rules.TableName)
	eventually(t, "the table to be back", func() bool {
		_, err := g.Table.listing(t.Context())
		return err == nil
	})
	check("after the guard has put its table back")
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	mustNFT(t, "delete", "table", "inet", rules.TableName)
	check("without the guard again")

	if after := theirs(); after != before {
		t.Errorf("somebody else's rules aren't what they were. Before:\n%s\nafter:\n%s", before, after)
	}
	if err := echo(session, patience); err != nil {
		t.Errorf("a connection from before the guard broke: %v", err)
	}
}
