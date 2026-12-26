//go:build vm

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/deploy/install"
	"github.com/melonsmasher/panoptes/internal/hostguard/config"
	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/netnstest"
	"github.com/melonsmasher/panoptes/internal/vmtest"
)

// TestMain lets the test binary stand in for the program, because there's no compiler in
// the VM: a copy of it called panoptes-hostguard is one.
func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "panoptes-hostguard" {
		main()
	}
	os.Exit(m.Run())
}

const (
	hostAddr = "192.0.2.10" // on eno1, the management interface
	vlanAddr = "198.51.100.1"
	program  = "/usr/local/sbin/panoptes-hostguard"
	unit     = "panoptes-hostguard.service"
)

// systemd is a service manager that shares the VM's network and files, but not its
// processes.
type systemd struct{ pid int }

func startSystemd(t *testing.T) systemd {
	t.Helper()
	cmd := exec.CommandContext(context.Background(), "bash", "-c", `
		mount --make-rprivate / && mount -t proc proc /proc &&
		exec env -i container=other PATH="$PATH" /usr/lib/systemd/systemd --unit=multi-user.target --show-status=0`)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWPID | syscall.CLONE_NEWNS | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS | syscall.CLONE_NEWCGROUP,
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = cmd.Process.Kill(), cmd.Wait() }) // and everything it started
	s := systemd{cmd.Process.Pid}
	deadline := time.Now().Add(time.Minute)
	for {
		out, _ := s.command(t, nil, "systemctl", "is-system-running").Output()
		switch state := strings.TrimSpace(string(out)); state {
		case "running", "degraded":
			return s
		default:
			if time.Now().After(deadline) {
				t.Fatalf("systemd is still %q after a minute", state)
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// command runs something where systemd is.
func (s systemd) command(t *testing.T, env []string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "nsenter", append([]string{
		"--target", strconv.Itoa(s.pid), "--mount", "--pid", "--cgroup", "--ipc", "--uts", "--",
	}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	return cmd
}

func (s systemd) show(t *testing.T, property string) string {
	t.Helper()
	out, err := s.command(t, nil, "systemctl", "show", "--value", "--property", property, unit).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// installer runs install.sh from a directory with everything it needs.
type installer struct {
	systemd
	dir string
}

func (i installer) run(t *testing.T, env []string, args ...string) (output string, err error) {
	t.Helper()
	out, err := i.command(t, env, append([]string{filepath.Join(i.dir, "install.sh")}, args...)...).CombinedOutput()
	t.Logf("install.sh %s: %v\n%s", strings.Join(args, " "), err, out)
	return string(out), err
}

func newInstaller(t *testing.T) installer {
	t.Helper()
	// systemd has a /tmp of its own.
	dir, err := os.MkdirTemp("/opt", "panoptes-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	err = fs.WalkDir(install.Files, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := install.Files.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, path), b, 0o755)
	})
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	netnstest.Run(t, "cp", self, filepath.Join(dir, "panoptes-hostguard"))
	return installer{startSystemd(t), dir}
}

// neighbors are the namespaces around the host: the management LAN and a device on vlan10.
type neighbors struct{ lan, device *netnstest.NS }

func newNeighbors(t *testing.T) neighbors {
	t.Helper()
	host := netnstest.Current(t)
	n := neighbors{netnstest.New(t), netnstest.New(t)}
	netnstest.Join(t, host, "eno1", n.lan, "eth0")
	netnstest.Join(t, host, "vlan10", n.device, "eth0")
	netnstest.Run(t, "ip", "link", "add", "vlan20", "type", "dummy")
	netnstest.Run(t, "ip", "link", "set", "vlan20", "up")
	t.Cleanup(func() {
		for _, name := range []string{"eno1", "vlan10", "vlan20"} {
			_ = exec.CommandContext(context.Background(), "ip", "link", "del", name).Run()
		}
		_ = exec.CommandContext(context.Background(), "nft", "flush", "ruleset").Run()
	})
	host.AddAddr(t, "eno1", hostAddr+"/24")
	host.AddAddr(t, "vlan10", vlanAddr+"/26")
	host.AddAddr(t, "vlan20", "198.51.100.65/26")
	n.lan.AddAddr(t, "eth0", "192.0.2.1/24")
	n.device.AddAddr(t, "eth0", "198.51.100.10/26")
	netnstest.Run(t, "ip", "route", "add", "default", "via", "192.0.2.1")

	// The host's SSH server, more or less.
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", ":22")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(conn, conn) }()
		}
	}()
	return n
}

// connect opens a connection to the host's port 22, and returns it once it has answered.
func connect(t *testing.T, from *netnstest.NS, address string, wait time.Duration) (net.Conn, error) {
	t.Helper()
	var conn net.Conn
	var err error
	from.Do(t, func() {
		conn, err = (&net.Dialer{Timeout: wait}).DialContext(t.Context(), "tcp", net.JoinHostPort(address, "22"))
	})
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, answers(conn, wait)
}

func answers(conn net.Conn, wait time.Duration) error {
	if err := conn.SetDeadline(time.Now().Add(wait)); err != nil {
		return err
	}
	if _, err := conn.Write([]byte("x")); err != nil {
		return err
	}
	_, err := io.ReadFull(conn, make([]byte, 1))
	return err
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func tableLoaded(t *testing.T) bool {
	t.Helper()
	return exec.CommandContext(t.Context(), "nft", "list", "table", "inet", rules.TableName).Run() == nil
}

func contents(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// eventually waits as long as systemd needs to restart the service, and then some.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
	}
}

func inPlace() bool {
	_, err := status.Read(status.DefaultDir)
	return err == nil
}

// TestVMInstaller goes through the life of an installation, with an SSH session open on
// the management interface the whole time.
func TestVMInstaller(t *testing.T) {
	vmtest.RequireGuest(t)
	n := newNeighbors(t)
	i := newInstaller(t)

	session, err := connect(t, n.lan, hostAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reachable := func(when string) {
		t.Helper()
		if err := answers(session, 5*time.Second); err != nil {
			t.Fatalf("%s, the SSH session is dead: %v", when, err)
		}
		if _, err := connect(t, n.lan, hostAddr, 5*time.Second); err != nil {
			t.Fatalf("%s, nobody can log in on the management interface: %v", when, err)
		}
	}
	guarded := func(when string, want bool) {
		t.Helper()
		_, err := connect(t, n.device, vlanAddr, time.Second)
		if blocked := err != nil; blocked != want {
			t.Errorf("%s, blocked from the VLAN is %t, want %t (%v)", when, blocked, want, err)
		}
	}
	guarded("before", false)
	before := neighborLimits(t)
	raised := func(when string) {
		t.Helper()
		if now := neighborLimits(t); now[0] != 32768 || now[1] != 65536 {
			t.Errorf("%s, the limits for neighbors are %v", when, now)
		}
	}
	if before[1] >= 65536 {
		t.Fatalf("the limits for neighbors are %v to begin with, which shows nothing", before)
	}

	// Everything that would lock the operator out, or that isn't complete, stops before
	// anything has changed.
	for name, tc := range map[string]struct {
		env  []string
		args []string
		want string
	}{
		"nothing said":                   {nil, nil, "there's no configuration yet"},
		"only the management interface":  {nil, []string{"--management", "eno1"}, "name the VLAN interfaces too"},
		"management interface as a VLAN": {nil, []string{"--vlan", "eno1"}, "lock you out"},
		"default route on a VLAN":        {nil, []string{"--management", "vlan10", "--vlan", "eno1"}, "has a default route"},
		"SSH session on a VLAN":          {[]string{"SSH_CONNECTION=198.51.100.10 50000 " + vlanAddr + " 22"}, []string{"--vlan", "vlan10"}, "would cut you off"},
		"no such interface":              {nil, []string{"--vlan", "vlan99"}, "no VLAN interface vlan99"},
		"not an interface name":          {nil, []string{"--vlan", `x" ]`}, "isn't an interface name"},
		"no such program":                {nil, []string{"--vlan", "vlan10", "--binary", "/nowhere"}, "no program"},
		"unknown option":                 {nil, []string{"--nonsense"}, "unknown option"},
	} {
		out, err := i.run(t, tc.env, tc.args...)
		if err == nil || !strings.Contains(out, tc.want) {
			t.Errorf("%s: %v, want it refused with %q", name, err, tc.want)
		}
		if exists(program) || exists(config.DefaultPath) || exists("/etc/systemd/system/"+unit) || tableLoaded(t) {
			t.Fatalf("%s: something was installed", name)
		}
	}

	// The first installation.
	flags := []string{"--vlan", "vlan10", "--vlan", "vlan20"}
	out, err := i.run(t, nil, flags...)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("gc_thresh3 = 65536, and it was %d before", before[1]); !strings.Contains(out, want) {
		t.Errorf("the installer doesn't say %q", want)
	}
	raised("after installing")
	reachable("after installing")
	guarded("after installing", true)
	s, err := status.Read(status.DefaultDir)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Guards("vlan10") || !s.Guards("vlan20") || s.Guards("eno1") {
		t.Errorf("guarded interfaces: %v", s.VLANs)
	}
	if got := i.show(t, "UnitFileState"); got != "enabled" {
		t.Errorf("the service is %s, want it enabled", got)
	}
	// The network comes after it, and on some hosts what these two stand for comes after the network.
	// Then systemd would leave out other services when the host starts, to get out of the circle.
	for _, target := range strings.Fields(i.show(t, "After")) {
		if target == "sysinit.target" || target == "basic.target" {
			t.Errorf("the service waits for %s", target)
		}
	}
	written := contents(t, config.DefaultPath)
	if !strings.Contains(written, `management_interfaces = ["eno1"]`) {
		t.Errorf("the management interface isn't the one with the default route:\n%s", written)
	}

	// Again: with the same options, and with none.
	pid := i.show(t, "MainPID")
	for _, args := range [][]string{flags, nil} {
		if _, err := i.run(t, nil, args...); err != nil {
			t.Errorf("running it again: %v", err)
		}
	}
	if now := i.show(t, "MainPID"); now != pid {
		t.Error("running it again restarted the guard, although nothing had changed")
	}
	// What it has already is no reason to stop, and nothing is taken away.
	for _, args := range [][]string{{"--vlan", "vlan10"}, {"--no-vlans"}, {"--management", "eno1"}} {
		if _, err := i.run(t, nil, args...); err != nil {
			t.Errorf("with %q: %v", args, err)
		}
	}
	if contents(t, config.DefaultPath) != written {
		t.Error("running it again changed the configuration")
	}

	// The guard at work, as a service: someone flushes the rules, and then it's killed. The
	// eye has the status directory mounted, so that has to stay the same one.
	netnstest.Run(t, "nft", "flush", "ruleset")
	eventually(t, "the rules to be back after a flush", func() bool { return tableLoaded(t) && inPlace() })
	guarded("after a flush", true)
	directory := inode(t, status.DefaultDir)
	netnstest.Run(t, "kill", "-KILL", hostPID(t))
	guarded("while the guard is dead", true)
	eventually(t, "systemd to restart the guard", func() bool {
		now := i.show(t, "MainPID")
		return now != pid && now != "0" && inPlace()
	})
	if inode(t, status.DefaultDir) != directory {
		t.Error("the restart replaced the status directory")
	}
	reachable("after a restart")
	raised("after a crash")

	// A restart leaves the limits alone, or there'd be a gap. Stopping it puts them back.
	stop, lowest := make(chan struct{}), make(chan int)
	go func() {
		low := 65536
		for {
			select {
			case <-stop:
				lowest <- low
				return
			default:
				low = min(low, neighborLimits(t)[1])
			}
		}
	}()
	systemctl := func(command string) {
		t.Helper()
		if out, err := i.command(t, nil, "systemctl", command, unit).CombinedOutput(); err != nil {
			t.Fatalf("systemctl %s: %v\n%s", command, err, out)
		}
	}
	systemctl("restart")
	close(stop)
	if low := <-lowest; low != 65536 {
		t.Errorf("during a restart, the limit for neighbors was %d", low)
	}
	systemctl("stop")
	if now := neighborLimits(t); now != before {
		t.Errorf("after stopping it, the limits for neighbors are %v, want %v", now, before)
	}
	systemctl("start")
	raised("after starting it again")

	// Somebody doesn't want that. The rules are the same, and the script notices all the same.
	if err := os.WriteFile(config.DefaultPath, []byte(written+"raise_neighbor_limits = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := i.run(t, nil); err != nil || !strings.Contains(out, "too low: raise_neighbor_limits is off") {
		t.Errorf("without raising the limits: %v", err)
	}
	if now := neighborLimits(t); now != before {
		t.Errorf("without raising them, the limits for neighbors are %v, want %v", now, before)
	}
	if err := os.WriteFile(config.DefaultPath, []byte(written), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := i.run(t, nil); err != nil {
		t.Fatal(err)
	}
	raised("after changing one's mind")

	// Another configuration, with a worker. The old one is kept.
	next := filepath.Join(i.dir, "next.toml")
	err = os.WriteFile(next, []byte(`
management_interfaces = ["eno1"]
vlan_interfaces = ["vlan10"]
[worker]
bridge = "panoptes-worker"
nats = ["192.0.2.10:4222"]
agent_endpoint = ["192.0.2.10:8444"]
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.run(t, nil, "--config", next); err != nil {
		t.Fatal(err)
	}
	if contents(t, config.DefaultPath+".bak") != written {
		t.Error("the old configuration wasn't kept")
	}
	if now, err := status.Read(status.DefaultDir); err != nil || now.RuleSet == s.RuleSet {
		t.Errorf("the new configuration isn't in place: %v", err)
	}
	reachable("after a change")
	guarded("after a change", true)

	i.allows(t)

	// An edit by hand counts when the script runs again.
	if err := os.WriteFile(config.DefaultPath, []byte(written), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := i.run(t, nil); err != nil {
		t.Fatal(err)
	}
	if now, err := status.Read(status.DefaultDir); err != nil || now.RuleSet != s.RuleSet {
		t.Errorf("the edited configuration isn't in place: %v", err)
	}

	// Removing it, twice. Somebody has changed one of the limits since.
	netnstest.Run(t, "sysctl", "-w", "net.ipv4.neigh.default.gc_thresh3=100000")
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "sysctl", "-w", fmt.Sprintf("net.ipv4.neigh.default.gc_thresh3=%d", before[1])).Run()
	})
	for range 2 {
		if _, err := i.run(t, nil, "uninstall"); err != nil {
			t.Fatal(err)
		}
	}
	if tableLoaded(t) || exists(program) || exists("/etc/systemd/system/"+unit) {
		t.Error("uninstalling left something behind")
	}
	if _, err := status.Read(status.DefaultDir); !errors.Is(err, status.ErrMissing) {
		t.Errorf("status after uninstalling: %v, want ErrMissing", err)
	}
	if !exists(config.DefaultPath) {
		t.Error("uninstalling removed the configuration without --purge")
	}
	if now := neighborLimits(t); now != [4]int{before[0], 100000, before[2], before[3]} {
		t.Errorf("after uninstalling, the limits for neighbors are %v; before, they were %v", now, before)
	}
	guarded("after uninstalling", false)
	reachable("after uninstalling")
	// An eye that's still running has the directory mounted.
	same := inode(t, status.DefaultDir)
	eye := i.command(t, nil, "unshare", "--mount", "sh", "-c", "mount --bind "+status.DefaultDir+" "+status.DefaultDir+" && echo && read -r _")
	ready, err := eye.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	quit, err := eye.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := eye.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := ready.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	said, err := i.run(t, nil, "uninstall", "--purge")
	if err != nil || !strings.Contains(said, "kept the empty directory") {
		t.Errorf("uninstalling under a running eye: %v\n%s", err, said)
	}
	if exists(filepath.Dir(config.DefaultPath)) || !exists(status.DefaultDir) || inode(t, status.DefaultDir) != same {
		t.Error("the eye's directory isn't there any more, or the configuration still is")
	}
	_ = quit.Close()
	_ = eye.Wait()
	if _, err := i.run(t, nil, "uninstall", "--purge"); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Dir(config.DefaultPath)) || exists(status.DefaultDir) {
		t.Error("--purge left the configuration, or the directory for the status")
	}
}

// neighborLimits returns the kernel's, for IPv4 and then for IPv6: the soft one and the hard one.
// allows goes through the command that changes the configuration of a guard that's running, whose configuration is about vlan10 and a worker
// that gets into nothing.
func (i installer) allows(t *testing.T) {
	t.Helper()
	var said string
	allow := func(env []string, args ...string) error {
		out, err := i.command(t, env, append([]string{program, "allow"}, args...)...).CombinedOutput()
		said = string(out)
		t.Logf("allow %s: %v\n%s", strings.Join(args, " "), err, said)
		return err
	}
	files := func() string {
		return contents(t, config.DefaultPath) + "\n---\n" + contents(t, config.DefaultPath+".bak")
	}
	guards := func(want ...string) {
		t.Helper()
		if s, err := status.Read(status.DefaultDir); err != nil || !slices.Equal(s.VLANs, want) || s.Unused != "" {
			t.Errorf("it guards %v, want %v: %v %s", s.VLANs, want, err, s.Unused)
		}
	}
	// Whoever is connected through the interface itself would be cut off. The file stays as it is, or the next start would do it.
	before := files()
	session := []string{"SSH_CONNECTION=198.51.100.10 50000 203.0.113.1 22"}
	for _, args := range [][]string{{"link", "add", "link", "eno1", "name", "vlan30", "type", "vlan", "id", "30"}, {"addr", "add", "203.0.113.1/24", "dev", "vlan30"}, {"link", "set", "vlan30", "up"}} {
		netnstest.Run(t, "ip", args...)
	}
	if err := allow(session, "--interface", "vlan30"); err == nil || !strings.Contains(said, "would cut you off") || files() != before {
		t.Errorf("over SSH through vlan30: %v\n%s", err, files())
	}
	guards("vlan10")
	// Somebody writes it into the file all the same. Without a check, it doesn't count, whatever starts anew.
	if err := os.WriteFile(config.DefaultPath, []byte(strings.Replace(contents(t, config.DefaultPath), `"vlan10"]`, `"vlan10", "vlan30"]`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := i.command(t, nil, "systemctl", "restart", unit).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if s, err := status.Read(status.DefaultDir); err != nil || !slices.Equal(s.VLANs, []string{"vlan10"}) || !strings.Contains(s.Unused, "hasn't been checked") {
		t.Errorf("a configuration that nobody has checked: %v, it guards %v, and says %q", err, s.VLANs, s.Unused)
	}
	// It's in the file, so there's nothing to add. But now it's checked, and counts.
	if err := allow(nil, "--interface", "vlan30"); err != nil {
		t.Error(err)
	}
	guards("vlan10", "vlan30")
	before = files()
	if err := allow(nil, "--interface", "vlan30"); err != nil || !strings.Contains(said, "Nothing to change") || files() != before {
		t.Errorf("a second time: %v\n%s", err, files())
	}
	// Without an address, it's refused. With one, it's there once.
	netnstest.Run(t, "ip", "link", "add", "link", "eno1", "name", "vlan40", "type", "vlan", "id", "40")
	if err := allow(nil, "--interface", "vlan40"); err == nil || files() != before {
		t.Errorf("without an address: %v\n%s", err, files())
	}
	netnstest.Run(t, "ip", "addr", "add", "203.0.113.129/25", "dev", "vlan40")
	for range 2 {
		if err := allow(nil, "--interface", "vlan40"); err != nil {
			t.Error(err)
		}
	}
	if got := strings.Count(contents(t, config.DefaultPath), "vlan40"); got != 1 {
		t.Errorf("vlan40 is there %d times", got)
	}
	// The worker, through a VLAN and through the management interface.
	for network, want := range map[string]string{"198.51.100.0/24": "through vlan10", "192.0.2.0/24": "through eno1"} {
		if err := allow(nil, "--network", network); err != nil || !strings.Contains(said, want) {
			t.Errorf("%s: %v", network, err)
		}
	}
	if s, err := status.Read(status.DefaultDir); err != nil || s.Reach == nil || len(s.Reach.Open) != 2 {
		t.Errorf("the worker gets into %+v, %v", s.Reach, err)
	}
	// If the guard doesn't start with it, everything goes back.
	before = files()
	drop := "/etc/systemd/system/" + unit + ".d"
	if err := os.MkdirAll(drop, 0o755); err != nil { //nolint:gosec // systemd's own
		t.Fatal(err)
	}
	fails := "[Service]\nExecStartPre=/bin/sh -c '! grep -q 192.0.2.128 " + config.DefaultPath + "'\n"
	if err := os.WriteFile(filepath.Join(drop, "fails.conf"), []byte(fails), 0o600); err != nil {
		t.Fatal(err)
	}
	reload := func() {
		if out, err := i.command(t, nil, "systemctl", "daemon-reload").CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	reload()
	if err := allow(nil, "--only", "--network", "192.0.2.128/25"); err == nil || files() != before {
		t.Errorf("a guard that doesn't start: %v\n%s", err, files())
	}
	guards("vlan10", "vlan30", "vlan40")
	if err := os.RemoveAll(drop); err != nil {
		t.Fatal(err)
	}
	reload()
	for _, name := range []string{"vlan30", "vlan40"} {
		netnstest.Run(t, "ip", "link", "del", name)
	}
}

func neighborLimits(t *testing.T) (limits [4]int) {
	t.Helper()
	for i, name := range []string{"ipv4/neigh/default/gc_thresh2", "ipv4/neigh/default/gc_thresh3", "ipv6/neigh/default/gc_thresh2", "ipv6/neigh/default/gc_thresh3"} {
		b, err := os.ReadFile("/proc/sys/net/" + name)
		if err != nil {
			t.Error(err)
			return limits
		}
		if limits[i], err = strconv.Atoi(strings.TrimSpace(string(b))); err != nil {
			t.Error(err)
		}
	}
	return limits
}

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Sys().(*syscall.Stat_t).Ino
}

// hostPID returns the guard's process ID as the test sees it. systemd counts its own.
func hostPID(t *testing.T) string {
	t.Helper()
	return strings.TrimSpace(netnstest.Run(t, "pgrep", "--full", "^"+program+" run$"))
}
