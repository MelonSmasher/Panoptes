package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/eye"
)

// asEye makes the test binary behave like the real one, so that tests can start it as a
// process of its own.
const asEye = "PANOPTES_TEST_AS_EYE"

// vitalsFile is where the eye writes, every few seconds, how many goroutines and how much
// memory it has. Only its own process can tell.
const vitalsFile = "PANOPTES_TEST_VITALS"

const vitalsEvery = 5 * time.Second

// vitals are what must not grow for as long as an eye runs.
type vitals struct {
	Goroutines int
	// Heap is what's still in use after a garbage collection, in bytes.
	Heap uint64
}

func recordVitals(path string) {
	for ; ; time.Sleep(vitalsEvery) {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		b, err := json.Marshal(vitals{Goroutines: runtime.NumGoroutine(), Heap: m.HeapAlloc})
		if err == nil {
			err = os.WriteFile(path+".new", b, 0o600)
		}
		if err == nil {
			err = os.Rename(path+".new", path)
		}
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "recording the vitals:", err)
		}
	}
}

// atExit is what to do once all tests have ended.
var atExit = func() {}

func TestMain(m *testing.M) {
	if os.Getenv(asEye) != "" {
		if path := os.Getenv(vitalsFile); path != "" {
			go recordVitals(path)
		}
		main()
	}
	code := m.Run()
	atExit()
	os.Exit(code)
}

// command runs a command line in this process.
func command(t *testing.T, env map[string]string, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errs strings.Builder
	lookup := func(name string) (string, bool) { v, ok := env[name]; return v, ok }
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // whatever would go on is told to stop right away
	code = run(ctx, args, lookup, strings.NewReader(stdin), &out, &errs)
	return code, out.String(), errs.String()
}

func TestCommandLine(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := map[string]string{"PANOPTES_STATE_DIR": dir}
	for name, c := range map[string]struct {
		args []string
		env  map[string]string
		code int
		// says is part of what it prints.
		says string
	}{
		"nothing":                {nil, env, 2, "usage:"},
		"help":                   {[]string{"help"}, env, 0, "healthcheck"},
		"a command's help":       {[]string{"run", "--help"}, env, 0, "usage:"},
		"unknown command":        {[]string{"fly"}, env, 2, `unknown command "fly"`},
		"unknown flag":           {[]string{"run", "--fast"}, env, 2, "-fast"},
		"an argument too many":   {[]string{"run", "now"}, env, 2, `unexpected argument "now"`},
		"enroll with nothing":    {[]string{"enroll"}, env, 1, "--server and --token"},
		"enroll with a bad one":  {[]string{"enroll", "--server", "https://192.0.2.1", "--token", "x"}, env, 1, "token"},
		"healthcheck":            {[]string{"healthcheck"}, env, 1, "isn't running"},
		"a bad level":            {[]string{"run"}, map[string]string{"PANOPTES_LOG_LEVEL": "loud"}, 2, "PANOPTES_LOG_LEVEL"},
		"a bad size":             {[]string{"run"}, map[string]string{"PANOPTES_OUTBOX_MAX_MB": "-1"}, 2, "PANOPTES_OUTBOX_MAX_MB"},
		"a bad age":              {[]string{"run"}, map[string]string{"PANOPTES_OUTBOX_MAX_AGE": "long"}, 2, "PANOPTES_OUTBOX_MAX_AGE"},
		"a bad switch":           {[]string{"run"}, map[string]string{"PANOPTES_ALLOW_CONTAINER_INTERFACES": "maybe"}, 2, "PANOPTES_ALLOW_CONTAINER_INTERFACES"},
		"another bad switch":     {[]string{"run"}, map[string]string{"PANOPTES_ROUTERS_EVERY_MINUTE": "maybe"}, 2, "PANOPTES_ROUTERS_EVERY_MINUTE"},
		"no rows":                {[]string{"run"}, map[string]string{"PANOPTES_SWITCH_ROWS": "0"}, 2, "PANOPTES_SWITCH_ROWS has to be a number from 1 to 100"},
		"too many rows":          {[]string{"run"}, map[string]string{"PANOPTES_SWITCH_ROWS": "101"}, 2, "PANOPTES_SWITCH_ROWS"},
		"a timeout too short":    {[]string{"run"}, map[string]string{"PANOPTES_SWITCH_TIMEOUT": "4ms"}, 2, "PANOPTES_SWITCH_TIMEOUT has to be a time from 1s to 30s"},
		"a timeout with no unit": {[]string{"run"}, map[string]string{"PANOPTES_SWITCH_TIMEOUT": "4"}, 2, "PANOPTES_SWITCH_TIMEOUT"},
		"no switch at a time":    {[]string{"run"}, map[string]string{"PANOPTES_SWITCHES_AT_ONCE": "0"}, 2, "PANOPTES_SWITCHES_AT_ONCE has to be a number from 1 to 64"},
	} {
		code, stdout, stderr := command(t, c.env, "", c.args...)
		if code != c.code || !strings.Contains(stdout+stderr, c.says) {
			t.Errorf("%s: exit code %d, want %d, and it says\n%s%s", name, code, c.code, stdout, stderr)
		}
	}
}

func TestTheTokenIsReadFromStandardInput(t *testing.T) {
	t.Parallel()
	env := map[string]string{"PANOPTES_STATE_DIR": t.TempDir()}
	code, _, stderr := command(t, env, "not-a-token\n", "enroll", "--server", "https://192.0.2.1:8443", "--token", "-")
	if code != 1 || strings.Contains(stderr, "not-a-token") {
		t.Errorf("exit code %d, and it says %s", code, stderr)
	}
}

func TestEnrollingWhileTheEyeRuns(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "state")
	unlock, err := eye.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	code, _, stderr := command(t, map[string]string{"PANOPTES_STATE_DIR": dir}, "", "enroll", "--server", "https://192.0.2.1:8443", "--token", "x")
	if code != 1 || !strings.Contains(stderr, "stop it first") {
		t.Errorf("exit code %d, and it says %s", code, stderr)
	}
}

// Routers are read every minute unless somebody has turned that off. An empty setting, as the compose file has it, changes
// nothing.
func TestRoutersEveryMinuteByDefault(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{"unset": true, "": true, "1": true, "0": false} {
		o, err := options(func(name string) (string, bool) {
			return value, name == "PANOPTES_ROUTERS_EVERY_MINUTE" && value != "unset"
		}, io.Discard)
		if err != nil || o.RoutersEveryMinute != want {
			t.Errorf("with %q, it's %v, %v; want %v", value, o.RoutersEveryMinute, err, want)
		}
	}
}

func TestHowGentlySwitchesAreRead(t *testing.T) {
	t.Parallel()
	env := map[string]string{"PANOPTES_SWITCH_ROWS": "10", "PANOPTES_SWITCH_TIMEOUT": "4s", "PANOPTES_SWITCHES_AT_ONCE": "1"}
	o, err := options(func(name string) (string, bool) { v, ok := env[name]; return v, ok }, io.Discard)
	if err != nil || o.SwitchRows != 10 || o.SwitchTimeout != 4*time.Second || o.SwitchesAtOnce != 1 {
		t.Errorf("it's %d rows, %v and %d at once, %v", o.SwitchRows, o.SwitchTimeout, o.SwitchesAtOnce, err)
	}
	o, err = options(func(string) (string, bool) { return "", true }, io.Discard)
	if err != nil || o.SwitchRows != 0 || o.SwitchTimeout != 0 || o.SwitchesAtOnce != 0 {
		t.Errorf("with empty settings, it's %d rows, %v and %d at once, %v", o.SwitchRows, o.SwitchTimeout, o.SwitchesAtOnce, err)
	}
}
