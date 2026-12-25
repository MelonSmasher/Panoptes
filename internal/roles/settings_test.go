package roles

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func settingsFrom(env map[string]string) *Settings {
	return NewSettings(func(name string) (string, bool) { v, ok := env[name]; return v, ok })
}

func file(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "setting")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSettingsSources(t *testing.T) {
	t.Parallel()
	s := settingsFrom(map[string]string{
		"PANOPTES_PLAIN":       "from the environment",
		"PANOPTES_SECRET_FILE": file(t, "from a file\n"),
		"PANOPTES_BLANK":       "",
		"PANOPTES_HOLLOW_FILE": file(t, "\n"),
		"OTHER":                "not ours",
	})
	for name, want := range map[string]string{
		"PLAIN":  "from the environment",
		"SECRET": "from a file",
		"BLANK":  "default",
		"HOLLOW": "default",
		"OTHER":  "default",
		"UNSET":  "default",
	} {
		if got := s.String(name, "default"); got != want {
			t.Errorf("String(%s) = %q, want %q", name, got, want)
		}
	}
	if err := s.Err(); err != nil {
		t.Errorf("Err: %v", err)
	}
}

func TestSettingsReportEveryProblemWithoutValues(t *testing.T) {
	t.Parallel()
	s := settingsFrom(map[string]string{
		"PANOPTES_TWICE":      "hunter2",
		"PANOPTES_TWICE_FILE": file(t, "hunter2"),
		"PANOPTES_LOST_FILE":  filepath.Join(t.TempDir(), "missing"),
		"PANOPTES_COUNT":      "hunter2",
		"PANOPTES_NONE":       "0",
		"PANOPTES_WAIT":       "hunter2",
		"PANOPTES_BACK":       "-5s",
	})
	s.Required("TWICE")
	s.Required("LOST")
	s.Required("ABSENT")
	if got := s.Int("COUNT", 3) + s.Int("NONE", 4); got != 7 {
		t.Errorf("a malformed number should leave the defaults: got a sum of %d, want 7", got)
	}
	if got := s.Duration("WAIT", time.Second) + s.Duration("BACK", time.Minute); got != 61*time.Second {
		t.Errorf("a malformed duration should leave the defaults: got a sum of %v, want 1m1s", got)
	}

	err := s.Err()
	if err == nil {
		t.Fatal("Err found nothing wrong")
	}
	lines := strings.Split(err.Error(), "\n")
	if len(lines) != 7 {
		t.Errorf("there are %d problems, want one line for each of the 7:\n%v", len(lines), err)
	}
	for _, name := range []string{"TWICE", "LOST", "ABSENT", "COUNT", "NONE", "WAIT", "BACK"} {
		if !strings.Contains(err.Error(), "PANOPTES_"+name) {
			t.Errorf("the error doesn't name PANOPTES_%s", name)
		}
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Errorf("the error quotes a value, which may be a secret:\n%v", err)
	}
	if err := s.Err(); err != nil {
		t.Errorf("a second Err repeats the problems: %v", err)
	}
}

func TestSettingsParse(t *testing.T) {
	t.Parallel()
	s := settingsFrom(map[string]string{
		"PANOPTES_COUNT": "12", "PANOPTES_WAIT": "1m30s", "PANOPTES_ROLES": " api, relay ,,",
	})
	if got := s.Int("COUNT", 1); got != 12 {
		t.Errorf("Int = %d, want 12", got)
	}
	if got := s.Duration("WAIT", 0); got != 90*time.Second {
		t.Errorf("Duration = %v, want 1m30s", got)
	}
	if got := s.List("ROLES"); !slices.Equal(got, []string{"api", "relay"}) {
		t.Errorf("List = %q, want api and relay", got)
	}
	if got := s.List("UNSET"); len(got) != 0 {
		t.Errorf("List of an unset setting = %q, want nothing", got)
	}
	if err := s.Err(); err != nil {
		t.Errorf("Err: %v", err)
	}
}

func TestSwitches(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{"": false, "0": false, "1": true, "yes": false} {
		s := settingsFrom(map[string]string{"PANOPTES_PICTURES": value})
		if s.On("PICTURES") != want {
			t.Errorf("%q is %v", value, !want)
		}
		if err := s.Err(); (err != nil) != (value == "yes") {
			t.Errorf("%q: %v", value, err)
		}
	}
}

func TestSourceReadsAgain(t *testing.T) {
	t.Parallel()
	path := file(t, "old")
	read := settingsFrom(map[string]string{"PANOPTES_CREDS_FILE": path}).Source("CREDS")
	for _, want := range []string{"old", "new"} {
		if err := os.WriteFile(path, []byte(want), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := read(); err != nil || got != want {
			t.Errorf("the source gives %q (%v), want %q", got, err, want)
		}
	}
	if settingsFrom(nil).Source("CREDS") != nil {
		t.Error("an unset setting has a source")
	}
}
