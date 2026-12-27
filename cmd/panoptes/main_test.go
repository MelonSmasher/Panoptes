package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"testing"
)

// panoptes runs the command line to its end and returns the exit code and the output.
func panoptes(t *testing.T, env map[string]string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errs bytes.Buffer
	code = run(t.Context(), args, lookupIn(env), strings.NewReader(""), &out, &errs)
	return code, out.String(), errs.String()
}

func lookupIn(env map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) { v, ok := env[name]; return v, ok }
}

func TestHelp(t *testing.T) {
	t.Parallel()
	code, out, _ := panoptes(t, nil, "help")
	if code != 0 {
		t.Errorf("exit code %d, want 0", code)
	}
	for _, role := range registry.All() {
		if role.Summary == "" {
			t.Errorf("role %s has no summary", role.Name)
		}
		if !strings.Contains(out, role.Name) || !strings.Contains(out, role.Summary) {
			t.Errorf("the help doesn't describe role %s", role.Name)
		}
	}
	if code, _, errs := panoptes(t, nil, "serve", "--help"); code != 0 || !strings.Contains(errs, "--roles") {
		t.Errorf("serve --help exits with %d and prints %q, want 0 and the usage", code, errs)
	}
}

func TestAddedCommands(t *testing.T) {
	// Not parallel: the commands are shared.
	before := commands
	t.Cleanup(func() { commands = before })
	var got string
	addCommand(command{
		name: "greet", summary: "Says hello.",
		setup: func(flags *flag.FlagSet) func(context.Context, console) error {
			loud := flags.Bool("loud", false, "say it loudly")
			return func(_ context.Context, c console) error {
				in, err := io.ReadAll(c.in)
				got = fmt.Sprint(*loud, " ", string(in), c.settings.String("NAME", "nobody"))
				if got == "false nobody" {
					return errors.New("nobody to greet")
				}
				return err
			}
		},
	})
	if code, _, errs := panoptes(t, map[string]string{"PANOPTES_NAME": "Ada"}, "greet", "--loud"); code != 0 || got != "true Ada" {
		t.Errorf("greet --loud exits with %d and got %q, want 0 and what it was given:\n%s", code, got, errs)
	}
	if code, _, errs := panoptes(t, nil, "greet"); code != 1 || !strings.Contains(errs, "nobody to greet") {
		t.Errorf("a command that fails exits with %d, want 1 and its error:\n%s", code, errs)
	}
	if code, _, errs := panoptes(t, nil, "greet", "--quiet"); code != 2 || !strings.Contains(errs, "loud") {
		t.Errorf("a flag it doesn't have: exit code %d, want 2 and the flags it has:\n%s", code, errs)
	}
	if code, _, errs := panoptes(t, nil, "greet", "--help"); code != 0 || !strings.Contains(errs, "Says hello.") {
		t.Errorf("greet --help exits with %d, want 0 and what it does:\n%s", code, errs)
	}
	if _, out, _ := panoptes(t, nil, "help"); !strings.Contains(out, "greet") || !strings.Contains(out, "Says hello.") {
		t.Errorf("the help doesn't have the command:\n%s", out)
	}
	for what, c := range map[string]command{
		"one that's there":   {name: "greet", summary: "Again.", setup: func(*flag.FlagSet) func(context.Context, console) error { return nil }},
		"one of main's":      {name: "serve", summary: "Mine.", setup: func(*flag.FlagSet) func(context.Context, console) error { return nil }},
		"one without a body": {name: "empty", summary: "Does nothing."},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("adding %s doesn't panic", what)
				}
			}()
			addCommand(c)
		}()
	}
}

func TestTheRelayIsARole(t *testing.T) {
	t.Parallel()
	selected, err := registry.Select([]string{"relay"})
	if err != nil || len(selected) != 1 || selected[0].OptIn {
		t.Errorf("Select(relay) = %v, %v; want a role that runs by default", selected, err)
	}
}

func TestMistakesOnTheCommandLine(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		args []string
		env  map[string]string
		code int
		says []string
	}{
		{args: []string{"frobnicate"}, code: 2, says: []string{"frobnicate", "usage:"}},
		{args: []string{"--rolls", "relay"}, code: 2, says: []string{"rolls", "usage:"}},
		{args: []string{"migrate", "--roles", "relay"}, code: 2, says: []string{"usage:"}},
		{args: []string{"serve", "relay"}, code: 2, says: []string{"relay", "usage:"}},
		{args: []string{"--roles", "relay,nope"}, code: 1, says: []string{"nope", "relay"}},
		{env: map[string]string{"PANOPTES_ROLES": "nope"}, code: 1, says: []string{"nope"}},
		{env: map[string]string{"PANOPTES_ROLES_FILE": "/nonexistent"}, code: 1, says: []string{"PANOPTES_ROLES"}},
		{env: map[string]string{"PANOPTES_LOG_LEVEL": "loud"}, code: 1, says: []string{"PANOPTES_LOG_LEVEL"}},
		{args: []string{"--roles", "relay"}, code: 1, says: []string{"role relay", "PANOPTES_DB_URL", "PANOPTES_NATS_URL"}},
		{args: []string{"migrate"}, code: 1, says: []string{"PANOPTES_DB_OWNER_URL"}},
		// The flag wins over the variable.
		{
			args: []string{"--roles", "relay"}, env: map[string]string{"PANOPTES_ROLES": "nope"},
			code: 1, says: []string{"PANOPTES_DB_URL"},
		},
		{
			args: []string{"healthcheck"}, env: map[string]string{"PANOPTES_HEALTH_ADDR": "8099"},
			code: 1, says: []string{"PANOPTES_HEALTH_ADDR"},
		},
		// Nothing listens on port 1.
		{
			args: []string{"healthcheck"}, env: map[string]string{"PANOPTES_HEALTH_ADDR": "127.0.0.1:1"},
			code: 1, says: []string{"127.0.0.1:1"},
		},
	} {
		code, _, errs := panoptes(t, tt.env, tt.args...)
		if code != tt.code {
			t.Errorf("panoptes %v with %v exits with %d, want %d", tt.args, tt.env, code, tt.code)
		}
		for _, want := range tt.says {
			if !strings.Contains(errs, want) {
				t.Errorf("panoptes %v with %v doesn't mention %q:\n%s", tt.args, tt.env, want, errs)
			}
		}
	}
}

func TestRestorePendingBlocksMigrate(t *testing.T) {
	for _, id := range []string{"", "another"} {
		env := map[string]string{"PANOPTES_DB_OWNER_URL": "invalid", "PANOPTES_RESTORE_PENDING": "this", "PANOPTES_REPLAY_ID": id}
		if id != "" {
			env["PANOPTES_RESTORE_FROM"] = "20261224T120000Z"
		}
		if code, _, said := panoptes(t, env, "migrate"); code == 0 || !strings.Contains(said, "restore pending") {
			t.Fatalf("migrate %q: %d %s", id, code, said)
		}
	}
}

func TestRestoreStaging(t *testing.T) {
	t.Parallel()
	const id = "00000000-0000-4000-9000-000000000322"
	// The script asks the image before stopping anything. No database or secrets are available yet.
	if code, out, said := panoptes(t, nil, "migrate", "--restore-staging"); code != 0 || out != "limits-v2\n" {
		t.Errorf("restore staging query returned %d, %q: %s", code, out, said)
	}
	for _, pending := range []string{"", id, "limits-v1-" + id, "limits-v2-" + id + "0"} {
		// Even with a matching UUID, the previous script stages a bare .limits.backup.
		env := map[string]string{"PANOPTES_DB_OWNER_URL": "invalid", "PANOPTES_RESTORE_PENDING": pending, "PANOPTES_REPLAY_ID": id, "PANOPTES_RESTORE_FROM": "20261224T120000Z"}
		if code, _, said := panoptes(t, env, "migrate"); code == 0 || !strings.Contains(said, "restore pending") {
			t.Errorf("pending %q should have stopped before connecting: %d %s", pending, code, said)
		}
	}
}
