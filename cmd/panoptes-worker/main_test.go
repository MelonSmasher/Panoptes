package main

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/enrich/worker"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

// command runs a command line in this process.
func command(t *testing.T, env map[string]string, stdin string, args ...string) (code int, output string) {
	t.Helper()
	var out strings.Builder
	lookup := func(name string) (string, bool) { v, ok := env[name]; return v, ok }
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // whatever would go on is told to stop right away
	code = run(ctx, args, lookup, strings.NewReader(stdin), &out, &out)
	return code, out.String()
}

func TestCommandLine(t *testing.T) {
	t.Parallel()
	env := map[string]string{"PANOPTES_STATE_DIR": t.TempDir()}
	for name, c := range map[string]struct {
		args []string
		env  map[string]string
		code int
		// says is part of what it prints.
		says string
	}{
		"nothing":               {nil, env, 2, "usage:"},
		"help":                  {[]string{"help"}, env, 0, "healthcheck"},
		"a command's help":      {[]string{"run", "--help"}, env, 0, "usage:"},
		"unknown command":       {[]string{"scan"}, env, 2, `unknown command "scan"`},
		"unknown flag":          {[]string{"run", "--fast"}, env, 2, "-fast"},
		"an argument too many":  {[]string{"run", "now"}, env, 2, `unexpected argument "now"`},
		"enroll with nothing":   {[]string{"enroll"}, env, 1, "--server and --token"},
		"enroll with a bad one": {[]string{"enroll", "--server", "https://192.0.2.1", "--token", "x"}, env, 1, "token"},
		"healthcheck":           {[]string{"healthcheck"}, env, 1, "isn't running"},
		"a bad level":           {[]string{"run"}, map[string]string{"PANOPTES_LOG_LEVEL": "loud"}, 2, "PANOPTES_LOG_LEVEL"},
		"a bad rate":            {[]string{"run"}, map[string]string{"PANOPTES_WORKER_RATE": "0"}, 2, "PANOPTES_WORKER_RATE"},
		"half a guard":          {[]string{"run"}, map[string]string{"PANOPTES_WORKER_NEEDS_GUARD": "yes"}, 2, "PANOPTES_WORKER_NEEDS_GUARD"},
		"a bad exclusion":       {[]string{"run"}, map[string]string{"PANOPTES_WORKER_NEVER": "192.0.2.1, printer"}, 2, "PANOPTES_WORKER_NEVER"},
	} {
		if code, output := command(t, c.env, "", c.args...); code != c.code || !strings.Contains(output, c.says) {
			t.Errorf("%s: exit code %d, want %d, and it says\n%s", name, code, c.code, output)
		}
	}
	if code, output := command(t, env, "not-a-token\n", "enroll", "--server", "https://192.0.2.1:8444", "--token", "-"); code != 1 || strings.Contains(output, "not-a-token") {
		t.Errorf("a token from standard input: exit code %d, and it says %s", code, output)
	}
}

// It's usual to start it before it has enrolled. It waits then, and says so.
func TestRunningWithoutEnrolling(t *testing.T) {
	t.Parallel()
	env := map[string]string{"PANOPTES_STATE_DIR": filepath.Join(t.TempDir(), "state")}
	if code, output := command(t, env, "", "run"); code != 0 || !strings.Contains(output, "hasn't enrolled yet") {
		t.Errorf("exit code %d, and it says %s", code, output)
	}
	if code, output := command(t, env, "", "healthcheck"); code != 1 || !strings.Contains(output, "hasn't enrolled yet") {
		t.Errorf("its health: exit code %d, and it says %s", code, output)
	}
}

func TestWhatItSaysOnceItHasEnrolled(t *testing.T) {
	t.Parallel()
	for spaces, want := range map[int]string{1: "enrolled as worker w1, for 1 address space", 2: "enrolled as worker w1, for 2 address spaces"} {
		if got := enrolled("w1", spaces); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestEnrollingWhileTheWorkerRuns(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	unlock, err := worker.Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"enroll", "--server", "https://192.0.2.1:8444", "--token", "x"}
	if code, output := command(t, map[string]string{"PANOPTES_STATE_DIR": dir}, "", args...); code != 1 || !strings.Contains(output, "stop it first") {
		t.Errorf("exit code %d, and it says %s", code, output)
	}
	unlock()
	if _, output := command(t, map[string]string{"PANOPTES_STATE_DIR": dir}, "", args...); strings.Contains(output, "stop it first") {
		t.Errorf("after the worker has stopped, it says %s", output)
	}
}

func TestSettings(t *testing.T) {
	t.Parallel()
	env := map[string]string{"PANOPTES_WORKER_JOBS": "2", "PANOPTES_WORKER_CONNECTIONS": "50", "PANOPTES_WORKER_NEEDS_GUARD": "true", "PANOPTES_WORKER_NEVER": "192.0.2.7, 198.51.100.77/24,2001:db8::1"}
	o, err := options(func(name string) (string, bool) { v, ok := env[name]; return v, ok }, &strings.Builder{})
	if err != nil {
		t.Fatal(err)
	}
	never := []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::1/128")}
	if o.Version == "" {
		t.Error("it doesn't know its version")
	}
	if !o.NeedsGuard || o.Jobs != 2 || o.Concurrency != 50 || o.Rate != 0 || o.StateDir != defaultStateDir || o.GuardDir != status.DefaultDir || !slices.Equal(o.Never, never) {
		t.Errorf("got %+v", o)
	}
}
