//go:build vm

package collect

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"golang.org/x/sys/unix"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/netnstest"
	"github.com/melonsmasher/panoptes/internal/vmtest"
)

// An empty /16 that swallows every probe, swept from a host whose connection tracking table
// is small. All the time, others have to reach the host's own ports and those that Docker
// publishes, and the eye's connection to the bus has to hold. It needs a VM, because only a host's
// own namespace can set the size of the table.
//
// The sweep would take hours with a table like that, so this watches it for a while. With
// PANOPTES_WHOLE_SWEEP=1, the table has the size that it has on most hosts, and this watches the sweep to
// its end, which takes about 20 minutes.
func TestVMSweepingABlackHoleKeepsTheHostReachable(t *testing.T) {
	vmtest.RequireGuest(t)
	const smallTable = 4096
	tableSize, whole := smallTable, os.Getenv("PANOPTES_WHOLE_SWEEP") == "1"
	if whole {
		tableSize = 1 << 18
	}

	host, far, lan := netnstest.Current(t), netnstest.New(t), netnstest.New(t)
	netnstest.Join(t, host, "eye0", far, "far0")
	netnstest.Join(t, host, "lan0", lan, "user0")
	host.AddAddr(t, "eye0", "192.0.2.2/24")
	host.AddAddr(t, "lan0", "203.0.113.1/24")
	far.AddAddr(t, "far0", "192.0.2.1/24")
	far.AddAddr(t, "lo", "198.18.0.1/32") // the anchor
	lan.AddAddr(t, "user0", "203.0.113.9/24")
	host.Run(t, "ip", "route", "add", "198.18.0.0/15", "via", "192.0.2.1")
	far.Run(t, "nft", "add table ip hole; "+
		"add chain ip hole in { type filter hook prerouting priority 0; }; "+
		"add rule ip hole in ip daddr 198.18.0.0/15 ip daddr != 198.18.0.1 drop")
	// The host tracks connections, as the guard and Docker make it.
	host.Run(t, "nft", "add table inet track; "+
		"add chain inet track in { type filter hook input priority 0; }; "+
		"add rule inet track in ct state new accept; "+
		"add chain inet track out { type filter hook output priority 0; }; "+
		"add rule inet track out ct state new accept")
	// This test leaves the table full, and other tests in this guest need to connect too.
	const limit = "/proc/sys/net/netfilter/nf_conntrack_max"
	before, err := os.ReadFile(limit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(limit, before, 0o600); err != nil {
			t.Error(err)
		}
	})
	setLimit := func(n int) {
		t.Helper()
		if err := os.WriteFile(limit, []byte(strconv.Itoa(n)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	setLimit(tableSize)

	const own, published = "203.0.113.1:22", "203.0.113.1:4222"
	port, err := new(net.ListenConfig).Listen(t.Context(), "tcp", own)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = port.Close() }()
	go func() {
		for {
			c, err := port.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "hello\n")
			_ = c.Close()
		}
	}()
	publishNATS(t, published)
	// reach connects to a port from the other side of the LAN, and waits for the server's first line.
	reach := func(address string) (err error) {
		lan.Do(t, func() {
			var c net.Conn
			d := net.Dialer{Timeout: time.Second}
			if c, err = d.DialContext(t.Context(), "tcp", address); err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			if err = c.SetDeadline(time.Now().Add(time.Second)); err == nil {
				_, err = bufio.NewReader(c).ReadString('\n')
			}
		})
		return err
	}
	for _, address := range []string{own, published} {
		if err := reach(address); err != nil {
			t.Fatalf("%s isn't reachable to begin with: %v", address, err)
		}
	}
	// The eye's connection to the bus. It would notice a break within four seconds.
	var breaks atomic.Int32
	bus, err := nats.Connect("nats://"+published, nats.PingInterval(time.Second), nats.MaxPingsOutstanding(3), nats.MaxReconnects(-1), nats.ReconnectWait(100*time.Millisecond),
		nats.DisconnectErrHandler(func(*nats.Conn, error) { breaks.Add(1) }))
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()

	cfg := routedConfig("198.18.0.0/16", DefaultTCPPorts()...)
	e, err := New(Options{Guard: func() error { return nil }, AllowContainerInterfaces: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Apply(cfg); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		res, err := e.Run(t.Context(), ipSweepJob)
		if err != nil {
			t.Error(err)
			return
		}
		switch h := res.Snapshot.Header; {
		case whole && !h.Complete:
			t.Errorf("the sweep didn't get to its end: %v", h)
		case !whole && (h.Complete || h.Errors[0].Code != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED):
			t.Errorf("the sweep ended by itself: %v", h)
		}
	}()
	began := time.Now()
	tried, most, slowest := 0, 0, time.Duration(0)
	failed := map[string]int{}
	for going := true; going; {
		tried++
		for _, address := range []string{own, published} {
			if err := reach(address); err != nil {
				failed[address]++
			}
		}
		asked := time.Now()
		if err := bus.FlushTimeout(2 * time.Second); err != nil {
			failed["the bus"]++
		}
		slowest = max(slowest, time.Since(asked))
		table, err := readConntrack()
		if err != nil {
			t.Fatal(err)
		}
		most = max(most, table.now)
		select {
		case <-ended:
			going = false
		case <-time.After(200 * time.Millisecond): // each try leaves entries in the table as well
			going = whole || time.Since(began) < 40*time.Second
		}
	}
	took := time.Since(began).Round(time.Second)
	e.Stop()
	<-ended
	t.Logf("in %s, there were %d tries: these failed: %v; the bus took %s at most to answer; up to %d of %d entries were in the table", took, tried, failed, slowest.Round(time.Millisecond), most, tableSize)
	if len(failed) > 0 || tried < 100 {
		t.Errorf("of %d tries during the sweep, these failed: %v", tried, failed)
	}
	if n := breaks.Load(); n > 0 {
		t.Errorf("the connection to the bus broke %d times during the sweep", n)
	}
	if !whole && (most < tableSize/8 || most > tableSize/2) {
		t.Errorf("there were up to %d entries in a table of %d", most, tableSize)
	}

	// Without the budget, the same probes do cut the host off. So the checks above mean
	// something.
	// The sweep's own entries have to time out first. The kernel would drop those to make room.
	for end := time.Now().Add(4 * time.Minute); ; time.Sleep(time.Second) {
		table, err := readConntrack()
		if err != nil {
			t.Fatal(err)
		}
		if table.now < smallTable/2 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("there are still %d entries in the table", table.now)
		}
	}
	setLimit(smallTable)
	left := 2 * smallTable
	for a := range hosts(cidr("198.19.0.0/16")) {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = unix.Connect(fd, &unix.SockaddrInet4{Port: 22, Addr: a.As4()})
		_ = unix.Close(fd)
		if left--; left == 0 {
			break
		}
	}
	for _, address := range []string{own, published} {
		broken := 0
		for range 10 {
			if reach(address) != nil {
				broken++
			}
		}
		if broken == 0 {
			t.Errorf("filling the table doesn't keep anyone from reaching %s, so this test shows nothing", address)
		}
	}
	// A connection that's there already isn't cut by that. But if something else did, it would be noticed.
	t.Logf("with a full table, the connection to the bus broke %d times", breaks.Load())
	was := breaks.Load()
	host.Run(t, "nft", "add table ip cut; add chain ip cut out { type filter hook output priority -400; }; add rule ip cut out ip daddr 203.0.113.1 tcp dport 4222 drop")
	time.Sleep(6 * time.Second)
	if breaks.Load() == was {
		t.Error("nothing gets through to the bus for six seconds, and nobody noticed, so this test shows nothing about that")
	}
}

// publishNATS starts a NATS server whose port a real Docker daemon publishes at an address. It's in this
// process, with a socket that was opened in the container.
func publishNATS(t *testing.T, address string) {
	t.Helper()
	// On tmpfs, because Docker can't put its layers on the VM's own overlay.
	dir, err := os.MkdirTemp("/run", "docker-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ctx, cancel := context.WithCancel(context.Background())
	daemon := exec.CommandContext(ctx, "dockerd", "--data-root", dir+"/data", "--exec-root", dir+"/exec", "--pidfile", dir+"/pid", "--bridge", "none")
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
	for end := time.Now().Add(time.Minute); exec.CommandContext(t.Context(), "docker", "version").Run() != nil; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the Docker daemon doesn't start")
		}
	}
	docker := func(args ...string) string { return strings.TrimSpace(netnstest.Run(t, "docker", args...)) }
	docker("import", "/usr/local/share/panoptes-vm/busybox.tar", "lab")
	docker("network", "create", "--subnet", "198.51.100.0/24", "bus")
	id := docker("run", "--detach", "--network", "bus", "--ip", "198.51.100.2", "--publish", address+":4222", "lab", "/bin/busybox", "sleep", "36000")
	t.Cleanup(func() { // the test's own context is over by then
		if out, err := exec.CommandContext(context.Background(), "docker", "rm", "--force", id).CombinedOutput(); err != nil {
			t.Errorf("removing the container: %v: %s", err, out)
		}
	})
	pid, err := strconv.Atoi(docker("inspect", "--format", "{{.State.Pid}}", id))
	if err != nil {
		t.Fatal(err)
	}

	srv, err := server.NewServer(&server.Options{DontListen: true, NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	t.Cleanup(srv.Shutdown)
	if !srv.ReadyForConnections(20 * time.Second) {
		t.Fatal("the embedded NATS server didn't start")
	}
	var ln net.Listener
	netnstest.Of(t, pid).Do(t, func() { ln, err = new(net.ListenConfig).Listen(t.Context(), "tcp", "198.51.100.2:4222") })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			in, err := srv.InProcessConn() // which takes no room in the host's table
			if err != nil {
				_ = c.Close()
				continue
			}
			var once sync.Once
			end := func() { _, _ = c.Close(), in.Close() }
			go func() { _, _ = io.Copy(in, c); once.Do(end) }()
			go func() { _, _ = io.Copy(c, in); once.Do(end) }()
		}
	}()
}
