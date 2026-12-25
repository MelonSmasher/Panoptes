//go:build vm

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vmtest"
)

// TestVMSystemdFindsNoCircle has systemd itself judge what TestNothingWaitsInACircle works out.
func TestVMSystemdFindsNoCircle(t *testing.T) {
	vmtest.RequireGuest(t)
	verify := func(units map[string]string) string {
		t.Helper()
		dir := t.TempDir()
		for name, unit := range units {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(unit), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, target := range setting(unit, "WantedBy") {
				wants := filepath.Join(dir, target+".wants")
				if err := os.MkdirAll(wants, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join("..", name), filepath.Join(wants, name)); err != nil {
					t.Fatal(err)
				}
			}
		}
		cmd := exec.CommandContext(t.Context(), "systemd-analyze", "--man=no", "verify", "multi-user.target")
		cmd.Env = append(os.Environ(), "SYSTEMD_UNIT_PATH="+dir)
		out, _ := cmd.CombinedOutput() // it also fails about programs that aren't there
		return string(out)
	}
	units := bootUnits(t)
	if out := verify(units); strings.Contains(out, "cycle") {
		t.Errorf("systemd finds a circle:\n%s", out)
	}
	units[serviceUnit] = strings.Replace(units[serviceUnit], "\nDefaultDependencies=no\n", "\n", 1)
	if out := verify(units); !strings.Contains(out, "ordering cycle") {
		t.Errorf("systemd doesn't find the circle that there was before:\n%s", out)
	}
}
