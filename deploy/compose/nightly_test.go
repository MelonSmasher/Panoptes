package compose

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// tools puts programs into a directory that comes first in the PATH, and returns the environment for that.
func tools(t *testing.T, scripts map[string]string) []string {
	t.Helper()
	bin := t.TempDir()
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/usr/bin/env bash\n"+script+"\n"), 0o755); err != nil { //nolint:gosec // it has to run
			t.Fatal(err)
		}
	}
	return append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
}

func setupWith(t *testing.T, env []string, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "bash", append([]string{"setup.sh", "--dir", dir}, args...)...) //nolint:gosec // our own script
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("setup.sh %q: %v\n%s", args, err, out)
	}
	return string(out)
}

// setting is what .env has for a key.
func setting(t *testing.T, dir, key string) string {
	t.Helper()
	for line := range strings.Lines(read(t, dir, ".env")) {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			return strings.Trim(strings.TrimSpace(v), "'")
		}
	}
	return "(not there)"
}

func profiles(t *testing.T, dir string) []string {
	t.Helper()
	return slices.Sorted(strings.SplitSeq(setting(t, dir, "COMPOSE_PROFILES"), ","))
}

// Nobody has to know of a crontab: a new installation makes a backup every night, and says where, and how to see its key.
func TestSetupTurnsOnTheNightlyBackup(t *testing.T) {
	t.Parallel()
	none := tools(t, map[string]string{"systemctl": "exit 1", "crontab": "exit 1"})
	dir := t.TempDir()
	out := setupWith(t, none, dir, "--address", "192.0.2.10")
	usual := filepath.Join(dir, "backups")
	if !strings.Contains(out, "a backup goes to "+usual+" every night at 02:30.") || !strings.Contains(out, "backup.sh --dir "+dir+" --show-key") {
		t.Errorf("it says:\n%s", out)
	}
	if info, err := os.Stat(usual); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("%s: %v, %v; want it for its owner alone", usual, info, err)
	}
	elsewhere := filepath.Join(t.TempDir(), "a disk", "backups")
	for _, step := range []struct {
		args []string
		dir  string
		on   bool
	}{
		{nil, usual, true},
		{[]string{"--backups", elsewhere}, elsewhere, true},
		{nil, elsewhere, true},
		{[]string{"--no-backups"}, "", false},
		{nil, "", false}, // and it stays like that
		{[]string{"--backups", usual}, usual, true},
	} {
		setupWith(t, none, dir, step.args...)
		if got := setting(t, dir, "PANOPTES_BACKUP_DIR"); got != step.dir {
			t.Errorf("after %q, they go to %q, want %q", step.args, got, step.dir)
		}
		if got := profiles(t, dir); slices.Contains(got, "backup") != step.on || !slices.Contains(got, "search") {
			t.Errorf("after %q, the profiles are %q", step.args, got)
		}
	}
}

// A restore on another host brings the old one's settings, and an upgrade can come while a share is away. Neither may stop halfway for that.
func TestSetupWithoutTheDirectoryForBackups(t *testing.T) {
	t.Parallel()
	none := tools(t, map[string]string{"systemctl": "exit 1", "crontab": "exit 1"})
	dir := t.TempDir()
	setupWith(t, none, dir, "--address", "192.0.2.10")
	env := read(t, dir, ".env")
	gone := "/proc/nobody-can-make-this/backups"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(strings.Replace(env, "PANOPTES_BACKUP_DIR='"+dir, "PANOPTES_BACKUP_DIR='/proc/nobody-can-make-this", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := setting(t, dir, "PANOPTES_BACKUP_DIR"); got != gone {
		t.Fatalf("they go to %q, want %q", got, gone)
	}
	if out := setupWith(t, none, dir); !strings.Contains(out, "there's no "+gone+" here") {
		t.Errorf("it says:\n%s", out)
	}
	if got := setting(t, dir, "PANOPTES_BACKUP_DIR"); got != filepath.Join(dir, "backups") {
		t.Errorf("they go to %q now", got)
	}
	// Whoever asks for a directory that can't be hears of it.
	if out, err := setup(t, dir, "--backups", gone); err == nil || !strings.Contains(out, "can't make the directory "+gone) {
		t.Errorf("%v\n%s", err, out)
	}
	// The installation has moved, and its backups with it.
	moved := t.TempDir()
	if err := os.WriteFile(filepath.Join(moved, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	setupWith(t, none, moved)
	if got := setting(t, moved, "PANOPTES_BACKUP_DIR"); got != filepath.Join(moved, "backups") {
		t.Errorf("after moving, they go to %q", got)
	}
}

// At a larger place, somebody has made a job for that long ago. Two of them would only fill the disk.
func TestSetupLeavesBackupsToWhoeverMakesThem(t *testing.T) {
	t.Parallel()
	for who, fake := range map[string]map[string]string{
		"panoptes-backup.timer": {"systemctl": `[[ $* == "is-enabled --quiet panoptes-backup.timer" ]]`, "crontab": "exit 1"},
		"your crontab":          {"systemctl": "exit 1", "crontab": `echo "30 2 * * * cd /home/you/panoptes && deploy/compose/backup.sh --keep 14"`},
	} {
		t.Run(who, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			out := setupWith(t, tools(t, fake), dir, "--address", "192.0.2.10")
			if !strings.Contains(out, "backups are made by "+who+" already") || strings.Contains(out, "every night") {
				t.Errorf("it says:\n%s", out)
			}
			if got := profiles(t, dir); slices.Contains(got, "backup") {
				t.Errorf("the profiles are %q", got)
			}
			// Whoever asks for it gets it.
			setupWith(t, tools(t, fake), dir, "--backups", filepath.Join(dir, "mine"))
			if got := profiles(t, dir); !slices.Contains(got, "backup") {
				t.Errorf("once it's asked for, the profiles are %q", got)
			}
		})
	}
	dir := t.TempDir()
	commented := tools(t, map[string]string{"systemctl": "exit 1", "crontab": `echo "# 30 2 * * * deploy/compose/backup.sh"`})
	if out := setupWith(t, commented, dir, "--address", "192.0.2.10"); !strings.Contains(out, "every night") {
		t.Errorf("a line that's commented out makes no backups:\n%s", out)
	}
}

func TestSetupTurnsOnPictures(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if out, err := setup(t, dir, "--address", "192.0.2.10", "--screenshots"); err == nil || !strings.Contains(out, "there's no worker here") {
		t.Errorf("without a worker: %v\n%s", err, out)
	}
	mustSetup(t, dir, "--address", "192.0.2.10", "--vnc-pictures")
	if got := profiles(t, dir); slices.Contains(got, "screenshots") {
		t.Errorf("the worker is on another host, and the profiles here are %q", got)
	}
	mustSetup(t, dir, "--worker", "--camera-pictures")
	for key, want := range map[string]string{"PANOPTES_VNC_PICTURES": "1", "PANOPTES_CAMERA_PICTURES": "1"} {
		if got := setting(t, dir, key); got != want {
			t.Errorf("%s is %q, want %q", key, got, want)
		}
	}
	if got := profiles(t, dir); !slices.Contains(got, "screenshots") || !slices.Contains(got, "worker") {
		t.Errorf("pictures of cameras come with those of web pages, and the profiles are %q", got)
	}
	mustSetup(t, dir, "--no-camera-pictures", "--no-vnc-pictures", "--no-screenshots")
	if v, c := setting(t, dir, "PANOPTES_VNC_PICTURES"), setting(t, dir, "PANOPTES_CAMERA_PICTURES"); v != "0" || c != "0" {
		t.Errorf("turned off, they're %q and %q", v, c)
	}
	if got := profiles(t, dir); slices.Contains(got, "screenshots") || !slices.Contains(got, "worker") {
		t.Errorf("turned off, the profiles are %q", got)
	}
}

// The decoder is built here, and turned on where the worker is.
func TestSetupBuildsTheDecoder(t *testing.T) {
	t.Parallel()
	h := newHost(t)
	if out, said, err := h.run(t, "setup.sh", "--address", "192.0.2.10", "--camera-decoder"); err != nil || !strings.Contains(out, "docker save panoptes-decoder") {
		t.Fatalf("without a worker: %v\n%s%s", err, out, said)
	}
	if got := profiles(t, h.dir); slices.Contains(got, "decoder") {
		t.Errorf("without a worker, the profiles are %q", got)
	}
	if out, said, err := h.run(t, "setup.sh", "--worker", "--camera-decoder"); err != nil {
		t.Fatalf("%v\n%s%s", err, out, said)
	}
	if got := profiles(t, h.dir); !slices.Contains(got, "decoder") {
		t.Errorf("the profiles are %q", got)
	}
	h.write(t, "broken", "^build ")
	if _, said, err := h.run(t, "setup.sh", "--camera-decoder"); err == nil || !strings.Contains(said, "couldn't be built") {
		t.Errorf("a build that fails: %v\n%s", err, said)
	}
}

// OpenSearch doesn't start if the kernel allows it too few areas of memory.
func TestSetupMakesRoomForOpenSearch(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		has, sudo string
		says, not string
	}{
		"enough already":        {"262144", "exit 1", "", "max_map_count"},
		"sudo asks for nothing": {"65530", `[[ $1 != -n ]] || shift; [[ $1 != tee ]] || { cat >/dev/null; exit 0; }; "$@"`, "vm.max_map_count is 262144 now", "which takes this"},
		"sudo wants a password": {"65530", "exit 1", "echo vm.max_map_count=262144 | sudo tee /etc/sysctl.d/99-panoptes.conf && sudo sysctl -p", "is 262144 now"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			count := filepath.Join(t.TempDir(), "count")
			if err := os.WriteFile(count, []byte(tc.has+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			env := append(tools(t, map[string]string{
				"sysctl": `case $1 in -n) cat "$COUNT" ;; -qp) echo 262144 >"$COUNT" ;; esac`,
				"sudo":   tc.sudo,
			}), "COUNT="+count)
			dir := t.TempDir()
			out := setupWith(t, env, dir, "--address", "192.0.2.10")
			if !strings.Contains(out, tc.says) || strings.Contains(out, tc.not) {
				t.Errorf("it says:\n%s\nwant %q and not %q", out, tc.says, tc.not)
			}
			// Without OpenSearch, nobody needs it.
			if out := setupWith(t, env, t.TempDir(), "--address", "192.0.2.10", "--no-search"); strings.Contains(out, "max_map_count") {
				t.Errorf("without search, it says:\n%s", out)
			}
		})
	}
}

// Whoever has a strict umask has got files that only they can read, and NATS runs as somebody else.
func TestSetupLetsNATSReadItsSettings(t *testing.T) {
	t.Parallel()
	tree := t.TempDir()
	if out, err := exec.CommandContext(t.Context(), "cp", "-r", "setup.sh", "common.sh", "nats", tree).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "chmod", "-R", "go-rwx", tree).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "bash", filepath.Join(tree, "setup.sh"), "--dir", t.TempDir(), "--address", "192.0.2.10").CombinedOutput(); err != nil { //nolint:gosec // our own script
		t.Fatalf("%v\n%s", err, out)
	}
	for name, want := range map[string]os.FileMode{"nats": 0o055, "nats/nats-server.conf": 0o044, "nats/healthcheck.sh": 0o044} {
		if info, err := os.Stat(filepath.Join(tree, name)); err != nil || info.Mode().Perm()&want != want {
			t.Errorf("%s: %v, %v; want others to read it", name, info.Mode(), err)
		}
	}
}

// night runs nightly.sh with something in place of backup.sh, until that has run or some seconds are over, and returns how it was called.
func night(t *testing.T, at, zone string, there ...string) string {
	t.Helper()
	tree, dir, to := t.TempDir(), t.TempDir(), t.TempDir()
	script, err := os.ReadFile("nightly.sh")
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "log")
	for name, content := range map[string]string{
		"nightly.sh": string(script),
		"backup.sh":  "#!/usr/bin/env bash\necho \"$*\" >>" + log + "\nf=" + to + "/panoptes-$(date -u +%Y%m%dT%H%M%SZ).backup\ntouch $f\necho $f\n",
	} {
		if err := os.WriteFile(filepath.Join(tree, name), []byte(content), 0o755); err != nil { //nolint:gosec // it has to run
			t.Fatal(err)
		}
	}
	for _, name := range there {
		if err := os.WriteFile(filepath.Join(to, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "timeout", "3", "bash", filepath.Join(tree, "nightly.sh")) //nolint:gosec // our own script
	cmd.Env = append(os.Environ(), "PANOPTES_BACKUP_AT="+at, "PANOPTES_BACKUP_KEEP=14", "PANOPTES_BACKUP_DIR="+to, "PANOPTES_SECRETS_DIR="+filepath.Join(dir, "secrets"), "TZ="+zone)
	out, _ := cmd.CombinedOutput() // it goes on until it's stopped
	calls, err := os.ReadFile(log)
	if err != nil {
		return "nothing; it says " + string(out)
	}
	return strings.NewReplacer(dir, "DIR", to, "TO").Replace(string(calls))
}

func TestNightlyBackup(t *testing.T) {
	t.Parallel()
	const call = "--dir DIR --to TO --keep 14\n"
	name := func(ago time.Duration) string {
		return time.Now().Add(-ago).UTC().Format("panoptes-20060102T150405Z.backup")
	}
	justNow := time.Now().UTC().Add(-2 * time.Minute).Format("15:04")
	soon := time.Now().UTC().Add(30 * time.Minute).Format("15:04")
	for what, tc := range map[string]struct {
		at    string
		there []string
		want  bool
	}{
		"a new installation":                         {soon, nil, true},
		"it's time":                                  {justNow, []string{name(24 * time.Hour)}, true},
		"it has run already":                         {justNow, []string{name(time.Minute)}, false},
		"it isn't time yet":                          {soon, []string{name(20 * time.Hour)}, false},
		"the host was off last night":                {soon, []string{name(30 * time.Hour)}, true},
		"other files don't count":                    {justNow, []string{"panoptes-of-a-friend.backup", name(48 * time.Hour)}, true},
		"somebody has made one by hand this morning": {justNow, []string{name(48 * time.Hour), name(time.Second)}, false},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			got := night(t, tc.at, "UTC", tc.there...)
			if (got == call) != tc.want {
				t.Errorf("at %s with %q: %s", tc.at, tc.there, got)
			}
		})
	}
	if got := night(t, "half past two", "UTC"); !strings.Contains(got, "has to be a time such as 02:30") {
		t.Errorf("a time that isn't one: %s", got)
	}
}

// Next to Postgres's own tools, it's the same backup as on the host, and restore.sh opens it.
func TestBackupInItsService(t *testing.T) {
	t.Parallel()
	h := installed(t)
	out, said, err := backupInside(t, h, tarOf(t, map[string]string{"acme.limits": "excluded"}))
	if err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	if want := "backing up the settings, secrets and keys\nbacking up the database\nchecking it\ndone: "; !strings.HasPrefix(said, want) {
		t.Errorf("its log has something else than %q:\n%s", want, said)
	}
	// On the host, the key is there for whoever has the installation.
	if key, said, err := h.run(t, "backup.sh", "--show-key"); err != nil || key != "AGE-SECRET-KEY-PQ-1INSIDE" {
		t.Errorf("--show-key says %q, %v\n%s", key, err, said)
	}
	key := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(key, []byte("AGE-SECRET-KEY-PQ-1INSIDE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(map[string]string{"acme.limits": "excluded"}, files(t, part(t, out, "limits"))); diff != "" {
		t.Errorf("of what's excluded, the backup has (-want +got):\n%s", diff)
	}
	other := newHost(t)
	if _, said, err := other.run(t, "restore.sh", out, "--key-file", key); err != nil {
		t.Fatalf("restore.sh: %v\n%s", err, said)
	}
	if got := read(t, other.fake, "volume.postgres"); got != "the devices\n" {
		t.Errorf("the database is %q", got)
	}
}

// asLongAs64KiB is a tar whose two empty blocks end at 64 KiB, and that's filled up to a multiple of 10 KiB, as GNU tar does, or by so much more. age
// gives out what it opens in pieces of 64 KiB, so what fills it up comes later. tar waits for its 10 KiB, and only with -i for more than that.
func asLongAs64KiB(t *testing.T, says string, more int) (whole, content string) {
	t.Helper()
	content = says + strings.Repeat(" ", 64000-len(says))
	whole = tarOf(t, map[string]string{"acme.limits": content})
	if len(whole) != 64<<10 {
		t.Fatalf("it has %d bytes, so this shows nothing", len(whole))
	}
	return whole + strings.Repeat("\x00", 71680-len(whole)+more), content
}

// A list of any length is a good one.
func TestBackupWithALongListOfWhatIsExcluded(t *testing.T) {
	t.Parallel()
	for _, more := range []int{0, 1 << 20} {
		limits, _ := asLongAs64KiB(t, "excluded", more)
		out, said, err := backupInside(t, installed(t), limits)
		if err != nil {
			t.Errorf("with %d bytes after it: %v\n%s", more, err, said)
		} else if got := part(t, out, "limits"); got != limits {
			t.Errorf("the backup has %d bytes of it, want %d", len(got), len(limits))
		}
	}
}

// Whoever hands over what's excluded can't read it, or is stopped in the middle. That's no backup, and nobody may take it for one.
func TestBackupWithoutWhatIsExcluded(t *testing.T) {
	t.Parallel()
	whole := tarOf(t, map[string]string{"acme.limits": strings.Repeat("excluded ", 200)})
	for name, limits := range map[string]string{"nothing at all": "", "stopped in a file": whole[:1024], "stopped after a file": whole[:512*5], "something else": "what's that?\n"} {
		h := installed(t)
		if out, said, err := backupInside(t, h, limits); err == nil || !strings.Contains(said, "excluded or turned off can't be read") {
			t.Errorf("%s: it makes %q (%v), and says\n%s", name, out, err, said)
		}
		if got := entries(t, filepath.Join(h.dir, "backups")); len(got) != 0 {
			t.Errorf("%s: there's %q", name, got)
		}
	}
}

// tarOf is a tar with these files, as the service "backup-keys" hands it over.
func tarOf(t *testing.T, all map[string]string) string {
	t.Helper()
	var b strings.Builder
	w := tar.NewWriter(&b)
	for _, name := range slices.Sorted(maps.Keys(all)) {
		if err := errors.Join(w.WriteHeader(&tar.Header{Name: "./" + name, Mode: 0o600, Size: int64(len(all[name])), Typeflag: tar.TypeReg}), writeAll(w, all[name])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func writeAll(w io.Writer, content string) error {
	_, err := io.WriteString(w, content)
	return err
}

// backupInside runs backup.sh as the service "backup" does. limits is what comes out of the pipe with what's excluded.
func backupInside(t *testing.T, h host, limits string) (file, log string, err error) {
	t.Helper()
	inside := t.TempDir()
	for dir, files := range map[string]map[string]string{
		"keys": {"bus": "the bus's keys\n", "limits": limits},
		"program": {"app": `#!/usr/bin/env bash
case $1 in
version) echo 0123456789abcdef ;;
backup-key) echo AGE-SECRET-KEY-PQ-1INSIDE ;;
seal) echo "$PANOPTES_BACKUP_KEY"; base64 -w0; echo . ;;
unseal) read -r key; [[ $key == "$PANOPTES_BACKUP_KEY" ]] || exit 1; data=$(cat); base64 -d <<<"${data%.}" | { head -c 65536 && sleep 0.3 && cat; } ;;
esac`},
	} {
		if err := os.Mkdir(filepath.Join(inside, dir), 0o700); err != nil {
			t.Fatal(err)
		}
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(inside, dir, name), []byte(content), 0o755); err != nil { //nolint:gosec // it has to run
				t.Fatal(err)
			}
		}
	}
	postgres := `[[ $PGHOST == postgres && -n $PGPASSWORD ]] || { echo "who's that?" >&2; exit 1; }` + "\n"
	env := append(tools(t, map[string]string{
		"docker":     "echo 'there is no Docker in here' >&2; exit 1",
		"pg_isready": "[[ $PGHOST == postgres ]]",
		"psql":       postgres + `[[ $* != *goose_db_version* ]] || echo 20261222000000`,
		"pg_dump":    postgres + `echo "the devices"`,
		"pg_dumpall": postgres + `printf '%s\n' "CREATE ROLE panoptes_owner;" "CREATE ROLE panoptes_app;"`,
	}), "PANOPTES_INSIDE="+inside)
	to := filepath.Join(h.dir, "backups")
	cmd := exec.CommandContext(t.Context(), "bash", "backup.sh", "--dir", h.dir, "--to", to, "--keep", "14") //nolint:gosec // our own script
	cmd.Env = env
	var said strings.Builder
	cmd.Stderr = &said
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), said.String(), err
}

// The service that hands things over starts long before anybody has excluded anything, and it's read once a night.
func TestThePipesLookWhenSomebodyReads(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	script := strings.NewReplacer("/keys", at("keys"), "/deletions", at("deletions"), "/nats-auth", at("nats-auth"), "$$", "$").Replace(services(t)["backup-keys"].Entrypoint[2])
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(at(name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"keys", "deletions", "nats-auth"} {
		if err := os.Mkdir(at(name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write("nats-auth/seed", "the bus's key")
	ctx, stop := context.WithCancel(t.Context())
	cmd := exec.CommandContext(ctx, "setsid", "bash", "-c", script) //nolint:gosec // our own script
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stop(); _ = cmd.Wait() }()
	for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		if info, err := os.Stat(at("keys/limits")); err == nil && info.Mode()&os.ModeNamedPipe != 0 {
			break
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("there's no pipe")
		}
	}
	time.Sleep(200 * time.Millisecond) // so that it waits for somebody by now
	// If the machine is busy, whoever reads right after somebody else can get what was packed for that one a moment ago. Nobody does that but this test,
	// so it reads once more then.
	read := func(name string, right func(raw string) bool) (raw string) {
		t.Helper()
		for range 3 {
			out, err := exec.CommandContext(ctx, "timeout", "10", "cat", at("keys/"+name)).Output() //nolint:gosec // our own file
			if err != nil {
				t.Fatalf("reading %s: %v", name, err)
			}
			if raw = string(out); right(raw) {
				break
			}
		}
		return raw
	}
	look := func(name string, want map[string]string) {
		t.Helper()
		if diff := cmp.Diff(want, files(t, read(name, func(raw string) bool { return cmp.Equal(want, files(t, raw)) }))); diff != "" {
			t.Errorf("%s has (-want +got):\n%s", name, diff)
		}
	}
	nothing := func(when string) {
		t.Helper()
		if raw := read("limits", func(raw string) bool { return raw == "" }); raw != "" {
			t.Errorf("%s, there are %d bytes", when, len(raw))
		}
	}
	write("deletions/acme", "dev-1")
	write("deletions/acme.limits", "excluded")
	look("limits", map[string]string{"acme.limits": "excluded"})
	write("deletions/acme.limits", "more")
	look("limits", map[string]string{"acme.limits": "more"})
	look("bus", map[string]string{"": "", "seed": "the bus's key"})
	// One that can't be read isn't left out without a word.
	if err := os.Chmod(at("deletions/acme.limits"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(at("deletions/acme.limits")); err == nil {
		t.Log("root can read it all the same, so this shows nothing")
	} else {
		nothing("with a file that can't be read")
	}
	if err := os.Chmod(at("deletions/acme.limits"), 0o600); err != nil {
		t.Fatal(err)
	}
	// If the volume can't be read, it hands over nothing, and not a list without anything on it.
	if err := os.Rename(at("deletions"), at("away")); err != nil {
		t.Fatal(err)
	}
	nothing("without the volume")
	if err := os.Rename(at("away"), at("deletions")); err != nil {
		t.Fatal(err)
	}
	look("limits", map[string]string{"acme.limits": "more"})
}

// Whoever wants to write the key down before the first night gets one.
func TestShowKeyMakesOne(t *testing.T) {
	t.Parallel()
	h := installed(t)
	for range 2 {
		if key, said, err := h.run(t, "backup.sh", "--show-key"); err != nil || key != "AGE-SECRET-KEY-PQ-1FAKE" {
			t.Errorf("it says %q, %v\n%s", key, err, said)
		}
	}
	if n := strings.Count(read(t, h.fake, "log"), " backup-key"); n != 1 {
		t.Errorf("it made %d keys", n)
	}
}

// pg_dump mustn't be older than the server.
func TestTheBackupHasPostgressOwnTools(t *testing.T) {
	t.Parallel()
	all := services(t)
	if a, b := all["postgres"].Image, all["backup"].Image; a != b || a == "" {
		t.Errorf("Postgres is %q, and its backup is made with %q", a, b)
	}
}

// An installation from before gets the nightly backup with its next upgrade. A version from before doesn't know the service, so it goes
// on the way back.
func TestUpgradeTurnsOnTheNightlyBackup(t *testing.T) {
	t.Parallel()
	c := newCheckout(t)
	var before strings.Builder
	for line := range strings.Lines(read(t, c.dir, ".env")) {
		if !strings.HasPrefix(line, "PANOPTES_BACKUP_") {
			before.WriteString(strings.Replace(line, "search,backup", "search", 1))
		}
	}
	if err := os.WriteFile(filepath.Join(c.dir, ".env"), []byte(before.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := profiles(t, c.dir); !slices.Equal(got, []string{"search"}) {
		t.Fatalf("before, the profiles are %q", got)
	}
	said, err := c.upgrade(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	if got := profiles(t, c.dir); !slices.Contains(got, "backup") || !strings.Contains(said, "every night") {
		t.Errorf("the profiles are %q, and it says\n%s", got, said)
	}
	if said, err := c.upgrade(t, "--back"); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	if log := read(t, c.fake, "log"); !strings.Contains(log, " rm --stop --force backup\n") {
		t.Errorf("the service is left alone with a version that doesn't know it:\n%s", log)
	}
}

// The decoder for cameras isn't in the registry, so nothing else would bring it up to date. Without it, everything else still works.
func TestUpgradeBuildsTheDecoderAgain(t *testing.T) {
	t.Parallel()
	for _, broken := range []string{"", "^build "} {
		c := newCheckout(t)
		if out, said, err := c.run(t, "setup.sh", "--worker", "--camera-decoder"); err != nil {
			t.Fatalf("%v\n%s%s", err, out, said)
		}
		before := read(t, c.fake, "log")
		c.write(t, "broken", broken)
		said, err := c.upgrade(t)
		if err != nil {
			t.Fatalf("%v\n%s", err, said)
		}
		c.at(t, c.new)
		log := strings.TrimPrefix(read(t, c.fake, "log"), before)
		if build, up := strings.Index(log, "\nbuild --pull --no-cache "), strings.Index(log, " up --detach --wait"); build < 0 || build > up {
			t.Errorf("it isn't built before the start:\n%s", log)
		}
		if stays := strings.Contains(said, "the one from before stays"); stays != (broken != "") {
			t.Errorf("if %q is broken, it says\n%s", broken, said)
		}
	}
	c := newCheckout(t)
	if said, err := c.upgrade(t); err != nil || strings.Contains(read(t, c.fake, "log"), "\nbuild ") {
		t.Errorf("nobody has it here, and it's built: %v\n%s", err, said)
	}
}
