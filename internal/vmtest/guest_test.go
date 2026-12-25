package vmtest

import (
	"os"
	"strings"
	"testing"
)

// fatal records whether RequireGuest gave up, instead of ending the test.
type fatal struct {
	testing.TB
	said string
}

func (f *fatal) Helper()             {}
func (f *fatal) Logf(string, ...any) {}
func (f *fatal) Fatalf(format string, _ ...any) {
	f.said = format
	panic(f)
}

// TestRequireGuestOutsideTheVM: everywhere else, it stops the test.
func TestRequireGuestOutsideTheVM(t *testing.T) {
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cmdline), guestMarker) {
		t.Skip("this is the VM")
	}
	f := &fatal{TB: t}
	func() {
		defer func() { _ = recover() }()
		RequireGuest(f)
	}()
	if !strings.Contains(f.said, "not inside the VM") {
		t.Errorf("RequireGuest said %q", f.said)
	}
}
