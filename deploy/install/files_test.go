package install_test

import (
	"os"
	"os/exec"
	"path/filepath"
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

// Somebody's last setting may have no line end, and mustn't run into the one that's added.
func TestALineOfItsOwn(t *testing.T) {
	t.Parallel()
	script := read(t, "install.sh")
	from := strings.Index(script, "\nadd_line() {")
	if from < 0 {
		t.Fatal("install.sh has no add_line")
	}
	function := script[from : from+strings.Index(script[from:], "\n}\n")+3]
	for was, want := range map[string]string{"": "B=2\n", "A=1\n": "A=1\nB=2\n", "A=1": "A=1\nB=2\n", "# x\nA=1": "# x\nA=1\nB=2\n"} {
		path := filepath.Join(t.TempDir(), ".env")
		if was != "" {
			if err := os.WriteFile(path, []byte(was), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if out, err := exec.CommandContext(t.Context(), "bash", "-euo", "pipefail", "-c", function+` add_line "$1" "$2"`, "-", path, "B=2").CombinedOutput(); err != nil { //nolint:gosec // our own script
			t.Fatalf("%v\n%s", err, out)
		}
		got, err := os.ReadFile(path) //nolint:gosec // it's under the test's own directory
		if err != nil || string(got) != want {
			t.Errorf("%q becomes %q, want %q (%v)", was, got, want, err)
		}
	}
}

// A container that uses a GPU can lose it when systemd reads its settings anew. The installer names those, and nobody else hears of it.
func TestContainersWithAGPUAreNamed(t *testing.T) {
	t.Parallel()
	script := read(t, "install.sh")
	from := strings.Index(script, "\ngpu_containers() {")
	function := script[from : from+strings.Index(script[from:], "\n}\n")+3]
	for name, tt := range map[string]struct{ inspect, want string }{
		"none":             {"/web runc null\n/db runc []\n", ""},
		"by its request":   {"/web runc null\n" + `/ollama runc [{"Driver":"","Count":-1,"DeviceIDs":null,"Capabilities":[["gpu"]],"Options":{}}]` + "\n", "docker restart ollama"},
		"by its runtime":   {"/transcode nvidia null\n", "docker restart transcode"},
		"two of them":      {"/a nvidia null\n" + `/b runc [{"Driver":"nvidia","DeviceIDs":["nvidia.com/gpu=0"]}]` + "\n", "docker restart a b"},
		"nothing is there": {"", ""},
	} {
		cmd := exec.CommandContext(t.Context(), "bash", "-euo", "pipefail", "-c", `say() { printf '%s\n' "$*"; }; docker() { [[ $1 != ps ]] || echo id; }; xargs() { cat >/dev/null; printf '%s' "$INSPECT"; }; `+function+` gpu_containers`) //nolint:gosec // our own script
		cmd.Env = append(os.Environ(), "INSPECT="+tt.inspect)
		out, err := cmd.CombinedOutput()
		if got := strings.TrimSpace(string(out)); err != nil || !strings.HasSuffix(got, tt.want) || (got == "") != (tt.want == "") {
			t.Errorf("%s: %v, it says %q, want %q", name, err, got, tt.want)
		}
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
