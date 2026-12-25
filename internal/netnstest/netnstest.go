// Package netnstest runs a test inside new user and network namespaces, without root,
// CAP_SYS_ADMIN or --privileged. The test binary re-executes itself for just that test,
// under CLONE_NEWUSER|CLONE_NEWNET, mapped to root inside the namespace.
//
// Train containers allow this through the seccomp profile and AppArmor profile in
// deploy/dev. Tests that use it carry the netns build tag and are named TestNetns*.
// Cases that need Docker networks or IGMP/MLD run in the VM harness instead.
package netnstest

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

const envMarker = "PANOPTES_NETNS_CHILD"

// Enter moves the calling top-level test into fresh namespaces. Call it first, and
// return when it returns false:
//
//	if !netnstest.Enter(t) {
//		return
//	}
//
// In the parent process it runs the test in a child process inside the namespaces,
// reports the child's output and result, and returns false. In the child it returns
// true, and the test body runs as root in an empty network namespace.
//
// These tests mostly wait, and each has a namespace of its own, so they run side by side:
// Enter calls t.Parallel. A test that uses it must not call t.Parallel or t.Setenv first.
func Enter(t *testing.T) bool {
	t.Helper()
	if strings.Contains(t.Name(), "/") {
		t.Fatal("netnstest.Enter only works in top-level tests")
	}
	switch os.Getenv(envMarker) {
	case t.Name():
		return true
	case "":
	default:
		t.Skip("another test owns this namespace process")
	}
	t.Parallel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), envMarker+"="+t.Name())
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		// Setgroups stays denied, as the kernel requires for an unprivileged gid map.
		GidMappingsEnableSetgroups: false,
		Pdeathsig:                  syscall.SIGKILL,
	}
	out, err := cmd.CombinedOutput()
	t.Logf("namespace child output:\n%s", out)
	if err != nil {
		t.Fatalf("test failed inside the namespace: %v", err)
	}
	return false
}
