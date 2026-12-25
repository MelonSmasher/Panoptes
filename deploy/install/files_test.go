package install_test

import (
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/deploy/install"
	"github.com/melonsmasher/panoptes/internal/hostguard/config"
	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := install.Files.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestScriptAgreesWithTheProgram: the script has its own copy of a few names, because
// uninstalling has to work without the program.
func TestScriptAgreesWithTheProgram(t *testing.T) {
	t.Parallel()
	script := read(t, "install.sh")
	constant := func(name string) string {
		m := regexp.MustCompile(`(?m)^readonly ` + name + `=(\S+)$`).FindStringSubmatch(script)
		if m == nil {
			t.Fatalf("install.sh doesn't set %s", name)
		}
		return m[1]
	}
	for name, want := range map[string]string{
		"config":     config.DefaultPath,
		"status_dir": status.DefaultDir,
		"table":      rules.TableName,
	} {
		if got := constant(name); got != want {
			t.Errorf("install.sh has %s=%s, and the program uses %s", name, got, want)
		}
	}
	if !strings.Contains(script, `"$status_dir/`+status.FileName+`"`) {
		t.Errorf("uninstalling doesn't remove %s", status.FileName)
	}
	if got := constant("limits"); got != "$status_dir/"+status.LimitsFile {
		t.Errorf("install.sh looks for %s, and the program remembers the limits in %s", got, status.LimitsFile)
	}
	if unit := read(t, constant("unit")); !strings.Contains(unit, "\nExecStart="+constant("program")+" run\n") {
		t.Errorf("the service doesn't run %s", constant("program"))
	}
}

// TestTheServiceOnlyNeedsTheDisk: anything more could need the network, which waits for this service.
func TestTheServiceOnlyNeedsTheDisk(t *testing.T) {
	t.Parallel()
	unit := read(t, "panoptes-hostguard.service")
	for _, line := range []string{"DefaultDependencies=no", "After=local-fs.target", "Conflicts=shutdown.target", "Before=shutdown.target"} {
		if !strings.Contains(unit, "\n"+line+"\n") {
			t.Errorf("the service doesn't say %s", line)
		}
	}
}

// TestAGuardThatHangsHoldsNobodyUpForLong: the host's network and Docker start after the guard,
// so whatever it does, they can't wait for minutes. systemd's own limits are 90 seconds each.
func TestAGuardThatHangsHoldsNobodyUpForLong(t *testing.T) {
	t.Parallel()
	unit, total := read(t, "panoptes-hostguard.service"), 0
	for _, name := range []string{"TimeoutStartSec", "TimeoutStopSec"} {
		m := regexp.MustCompile(`(?m)^` + name + `=(\d+)$`).FindStringSubmatch(unit)
		if m == nil {
			t.Fatalf("the service doesn't set %s in seconds", name)
		}
		seconds, err := strconv.Atoi(m[1])
		if err != nil || seconds == 0 { // 0 is no limit at all
			t.Fatalf("%s=%s: %v", name, m[1], err)
		}
		total += seconds
	}
	if total > 30 {
		t.Errorf("a guard that hangs holds up the host for %d seconds, want at most 30", total)
	}
}

func TestScriptParses(t *testing.T) {
	t.Parallel()
	cmd := exec.CommandContext(t.Context(), "bash", "-n")
	cmd.Stdin = strings.NewReader(read(t, "install.sh"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("bash: %v\n%s", err, out)
	}
}
