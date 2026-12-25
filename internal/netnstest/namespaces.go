package netnstest

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// NS is a network namespace that a test builds a network with. Make them after Enter, or
// as root inside the VM.
type NS struct{ file *os.File }

const threadNS = "/proc/thread-self/ns/net"

func open(t testing.TB, path string) *NS {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // the callers below choose it, under /proc
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return &NS{f}
}

// Current returns the namespace the test is in.
func Current(t testing.TB) *NS {
	t.Helper()
	return open(t, threadNS)
}

// Of returns the namespace of a running process, such as one in a container.
func Of(t testing.TB, pid int) *NS {
	t.Helper()
	return open(t, fmt.Sprintf("/proc/%d/ns/net", pid))
}

// New returns a new namespace with only loopback in it, up. It lasts as long as the test.
func New(t testing.TB) *NS {
	t.Helper()
	runtime.LockOSThread()
	back := open(t, threadNS)
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Fatalf("new network namespace: %v", err)
	}
	defer back.enter(t, runtime.UnlockOSThread)
	ns := open(t, threadNS)
	Run(t, "ip", "link", "set", "lo", "up")
	return ns
}

// enter moves the calling thread, which has to be locked, and then calls then. If it
// can't move, the thread is of no use to anyone else, so it stays locked.
func (ns *NS) enter(t testing.TB, then func()) {
	t.Helper()
	if err := unix.Setns(int(ns.file.Fd()), unix.CLONE_NEWNET); err != nil {
		t.Fatalf("entering a network namespace: %v", err)
	}
	then()
}

// Do runs f in the namespace, on the calling goroutine. Sockets that f opens and commands
// that it starts belong to the namespace for good. Goroutines that it starts don't, so
// open the socket first and then hand it to one.
func (ns *NS) Do(t testing.TB, f func()) {
	t.Helper()
	runtime.LockOSThread()
	back := open(t, threadNS)
	defer func() {
		back.enter(t, runtime.UnlockOSThread)
		_ = back.file.Close() // a test can call this thousands of times
	}()
	ns.enter(t, func() {})
	f()
}

// Run runs a command in the namespace. See the function Run.
func (ns *NS) Run(t testing.TB, name string, args ...string) (out string) {
	t.Helper()
	ns.Do(t, func() { out = Run(t, name, args...) })
	return out
}

// Join connects two namespaces with a cable: an interface in each, both up.
func Join(t testing.TB, a *NS, aName string, b *NS, bName string) {
	t.Helper()
	other := fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), b.file.Fd())
	a.Run(t, "ip", "link", "add", aName, "type", "veth", "peer", "name", bName, "netns", other)
	a.Run(t, "ip", "link", "set", aName, "up")
	b.Run(t, "ip", "link", "set", bName, "up")
}

// AddAddr gives an interface an address, such as 192.0.2.1/24. An IPv6 address works right
// away, without waiting for duplicate address detection.
func (ns *NS) AddAddr(t testing.TB, iface, cidr string) {
	t.Helper()
	args := []string{"addr", "add", cidr, "dev", iface}
	if strings.Contains(cidr, ":") {
		args = append(args, "nodad")
	}
	ns.Run(t, "ip", args...)
}

// Run runs a command and returns its standard output. If the command fails, so does the
// test, with what the command said.
func Run(t testing.TB, name string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), name, args...) //nolint:gosec // tests choose their own commands
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, stderr.String())
	}
	return string(out)
}
