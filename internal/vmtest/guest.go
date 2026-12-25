package vmtest

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// guestMarker is the kernel argument deploy/vm/run-test.sh boots the VM with. A container
// shares its host's /proc/cmdline, so only the VM has it.
const guestMarker = "panoptes.vm=1"

// RequireGuest stops the test unless it runs in the VM that run-test.sh booted. Call it
// first in every VM test, so that none of them ever touches a real machine's network.
func RequireGuest(t testing.TB) {
	t.Helper()
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		t.Fatalf("reading kernel command line: %v", err)
	}
	if !slices.Contains(strings.Fields(string(cmdline)), guestMarker) {
		t.Fatalf("kernel command line lacks %s: not inside the VM; run this binary with deploy/vm/run-test.sh", guestMarker)
	}
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		t.Fatalf("reading kernel release: %v", err)
	}
	host := os.Getenv("PANOPTES_VM_HOST_KERNEL")
	if host == "" {
		t.Fatal("PANOPTES_VM_HOST_KERNEL is unset: run-test.sh did not pass its environment into the guest")
	}
	t.Logf("guest kernel %s, host kernel %s", strings.TrimSpace(string(release)), host)
}
