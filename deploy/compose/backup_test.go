package compose

import (
	"archive/tar"
	"encoding/base64"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// host is a host with an installation, and with testdata/docker in place of Docker. The real
// thing is tested by e2e/lifecycle.
type host struct {
	dir, fake string
	env       []string
}

func newHost(t *testing.T) host {
	t.Helper()
	h := host{dir: filepath.Join(t.TempDir(), "stack"), fake: t.TempDir()}
	bin := t.TempDir()
	stand, err := filepath.Abs("testdata/docker")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(stand, filepath.Join(bin, "docker")); err != nil {
		t.Fatal(err)
	}
	h.env = append(os.Environ(), "FAKE="+h.fake, "PATH="+bin+":"+os.Getenv("PATH"), "COMPOSE_FILE=")
	return h
}

// installed is a host whose installation is running.
func installed(t *testing.T) host {
	t.Helper()
	h := newHost(t)
	mustSetup(t, h.dir, "--address", "192.0.2.10")
	h.write(t, "volume.postgres", "the devices\n")
	h.write(t, "volume.deletions", "journal")
	h.write(t, "volume.nats-auth", "the bus's keys\n")
	return h
}

func (h host) write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(h.fake, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// path is the PATH that the scripts have.
func (h host) path(t *testing.T) string {
	t.Helper()
	for _, v := range slices.Backward(h.env) {
		if p, ok := strings.CutPrefix(v, "PATH="); ok {
			return p
		}
	}
	t.Fatal("there's no PATH")
	return ""
}

func (h host) has(t *testing.T, name string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(h.fake, name))
	return err == nil
}

// run runs one of the scripts, and returns what it printed, and what it said on the side.
func (h host) run(t *testing.T, script string, args ...string) (out, said string, err error) {
	t.Helper()
	var errs strings.Builder
	cmd := exec.CommandContext(t.Context(), "bash", append([]string{script, "--dir", h.dir}, args...)...)
	cmd.Env, cmd.Stderr = h.env, &errs
	b, err := cmd.Output()
	return strings.TrimSpace(string(b)), errs.String(), err
}

func (h host) backup(t *testing.T, args ...string) (file string) {
	t.Helper()
	file, said, err := h.run(t, "backup.sh", args...)
	if err != nil {
		t.Fatalf("backup.sh: %v\n%s", err, said)
	}
	return file
}

func entries(t *testing.T, dir string) (names []string) {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range list {
		names = append(names, e.Name())
	}
	return names
}

func TestBackupIsOneEncryptedFile(t *testing.T) {
	t.Parallel()
	h := installed(t)
	file, said, err := h.run(t, "backup.sh")
	if err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	key := strings.TrimSpace(read(t, h.dir, "secrets", "backup_key"))
	if !strings.Contains(said, key) || !strings.Contains(said, "Write it down") {
		t.Errorf("the first backup doesn't show its key:\n%s", said)
	}
	if got := entries(t, filepath.Join(h.dir, "backups")); !slices.Equal(got, []string{filepath.Base(file)}) {
		t.Errorf("there's more than the backup, or something else: %q", got)
	}
	for name, mode := range map[string]os.FileMode{file: 0o600, filepath.Join(h.dir, "secrets", "backup_key"): 0o400} {
		if info, err := os.Stat(name); err != nil || info.Mode().Perm() != mode {
			t.Errorf("%s: %v, %v, want the mode %o", name, info, err, mode)
		}
	}
	whole := read(t, file)
	for what, secret := range map[string]string{
		"the database's password": read(t, h.dir, "secrets", "postgres_owner_password"),
		"a private key":           "PRIVATE KEY", "the database": "the devices", "the keys of the bus": "the bus's keys",
	} {
		if strings.Contains(whole, strings.TrimSpace(secret)) {
			t.Errorf("%s is in the backup unencrypted", what)
		}
	}
	if log := read(t, h.fake, "log"); strings.Contains(log, key) {
		t.Errorf("the key was on a command line:\n%s", log)
	}

	// The next one has the same key, and doesn't show it again. This does.
	if _, said, err := h.run(t, "backup.sh"); err != nil || strings.Contains(said, key) {
		t.Errorf("the second backup: %v\n%s", err, said)
	}
	if out, _, err := h.run(t, "backup.sh", "--show-key"); err != nil || out != key {
		t.Errorf("--show-key says %q, %v", out, err)
	}
}

func TestBackupKeepsTheNewest(t *testing.T) {
	t.Parallel()
	h, to := installed(t), t.TempDir()
	for _, name := range []string{"panoptes-20260101T000000Z.backup", "panoptes-20260102T000000Z.backup", "panoptes-20260103T000000Z.backup", "holiday.backup"} {
		if err := os.WriteFile(filepath.Join(to, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file := h.backup(t, "--to", to, "--keep", "2")
	want := []string{"holiday.backup", "panoptes-20260103T000000Z.backup", filepath.Base(file)}
	if got := entries(t, to); !slices.Equal(got, want) {
		t.Errorf("what's left is %q, want %q", got, want)
	}

	// The way back from the last upgrade takes its backup, however old that is.
	last := filepath.Join(to, "panoptes-20260103T000000Z.backup")
	if err := os.WriteFile(filepath.Join(h.dir, ".previous"), []byte("from=0123\nbackup="+last+"\nup\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"panoptes-20260104T000000Z.backup", "panoptes-20260105T000000Z.backup"} {
		if err := os.WriteFile(filepath.Join(to, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	newest := h.backup(t, "--to", to, "--keep", "1")
	got := entries(t, to)
	for _, name := range []string{"holiday.backup", filepath.Base(last), filepath.Base(newest)} {
		if !slices.Contains(got, name) {
			t.Errorf("%s is gone, and there's %q", name, got)
		}
	}
	for _, name := range []string{"panoptes-20260104T000000Z.backup", "panoptes-20260105T000000Z.backup"} {
		if slices.Contains(got, name) {
			t.Errorf("%s is still there", name)
		}
	}
}

// Whoever has the nightly backups go to another disk finds all of them there.
func TestAllBackupsAreInOnePlace(t *testing.T) {
	t.Parallel()
	c, disk := newCheckout(t), t.TempDir()
	if out, said, err := c.run(t, "setup.sh", "--backups", disk); err != nil {
		t.Fatalf("%v\n%s%s", err, out, said)
	}
	if file := c.backup(t); filepath.Dir(file) != disk {
		t.Errorf("one by hand is %s, want it in %s", file, disk)
	}
	if said, err := c.upgrade(t); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	if previous := read(t, c.dir, ".previous"); !strings.Contains(previous, "\nbackup="+disk+"/panoptes-") {
		t.Errorf("the one from before the upgrade is another:\n%s", previous)
	}
	elsewhere := t.TempDir()
	if file := c.backup(t, "--to", elsewhere); filepath.Dir(file) != elsewhere {
		t.Errorf("--to %s puts it into %s", elsewhere, file)
	}
}

// A share that isn't mounted leaves an empty directory, on the disk that the backup is meant to survive.
func TestBackupToAShareThatIsNotMounted(t *testing.T) {
	t.Parallel()
	h, bin, share := installed(t), t.TempDir(), filepath.Join(t.TempDir(), "share")
	// It says which disk something is on: the share has one of its own as long as it's mounted.
	stand := "#!/bin/bash\n[[ ${!#} == " + filepath.Dir(share) + "* && -e $FAKE/mounted ]] && echo 2 || echo 1\n"
	if err := os.WriteFile(filepath.Join(bin, "stat"), []byte(stand), 0o755); err != nil {
		t.Fatal(err)
	}
	h.env = append(h.env, "PATH="+bin+":"+h.path(t))
	elsewhere := filepath.Join(t.TempDir(), "here")
	h.backup(t, "--to", elsewhere) // that's never been anywhere else
	h.backup(t, "--to", elsewhere)
	h.write(t, "mounted", "")
	h.backup(t, "--to", share)
	if err := errors.Join(os.Remove(filepath.Join(h.fake, "mounted")), os.RemoveAll(share)); err != nil {
		t.Fatal(err)
	}
	if _, said, err := h.run(t, "backup.sh", "--to", share); err == nil || !strings.Contains(said, share+" isn't mounted") {
		t.Errorf("without the share: %v\n%s", err, said)
	}
	if _, err := os.Stat(share); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("there's something in its place: %v", err)
	}
	h.write(t, "mounted", "")
	h.backup(t, "--to", share)
	if !strings.Contains(read(t, h.fake, "log"), "--exclude-table-data=public.signin_tries") {
		t.Error("the backup has what names were tried")
	}
	if n := strings.Count(read(t, h.fake, "log"), "INSERT INTO backups"); n != 4 {
		t.Errorf("%d backups are noted down, want 4", n)
	}
}

// Whatever goes wrong, there's no file that looks like a backup, and the old ones stay.
func TestBackupThatFails(t *testing.T) {
	t.Parallel()
	for name, broken := range map[string]string{
		"the dump": " pg_dump ", "the roles": " pg_dumpall ", "the bus": " cp nats-auth:", "encrypting": " seal$", "reading it back": " unseal$",
	} {
		h, to := installed(t), t.TempDir()
		old := filepath.Join(to, "panoptes-20260101T000000Z.backup")
		if err := os.WriteFile(old, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		h.write(t, "broken", broken)
		if out, said, err := h.run(t, "backup.sh", "--to", to, "--keep", "1"); err == nil || out != "" {
			t.Errorf("%s fails, and the backup is %q\n%s", name, out, said)
		}
		if got := entries(t, to); !slices.Equal(got, []string{filepath.Base(old)}) {
			t.Errorf("%s fails, and there's %q", name, got)
		}
	}
	h := installed(t)
	h.write(t, "down", "")
	if _, said, err := h.run(t, "backup.sh"); err == nil || !strings.Contains(said, "isn't running") {
		t.Errorf("a backup of a stopped installation: %v\n%s", err, said)
	}
	if _, said, err := newHost(t).run(t, "backup.sh"); err == nil || !strings.Contains(said, "no installation") {
		t.Errorf("a backup of nothing: %v\n%s", err, said)
	}
}

// keyOf puts a host's backup key into a file, as someone who wrote it down would.
func keyOf(t *testing.T, h host) string {
	t.Helper()
	key, _, err := h.run(t, "backup.sh", "--show-key")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// part returns what's in a part of a backup. The stand-in for Docker seals it as the key and base64.
func part(t *testing.T, file, name string) string {
	t.Helper()
	raw, err := exec.CommandContext(t.Context(), "tar", "-xOf", file, name).Output() //nolint:gosec // our own file
	if err != nil {
		t.Fatalf("%s has no part %s: %v", file, name, err)
	}
	_, sealed, _ := strings.Cut(string(raw), "\n")
	open, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimSpace(sealed), "."))
	if err != nil {
		t.Fatalf("the part %s: %v", name, err)
	}
	return string(open)
}

// files are those in a tar, with what's in them.
func files(t *testing.T, content string) map[string]string {
	t.Helper()
	all := map[string]string{}
	for r := tar.NewReader(strings.NewReader(content)); ; {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			return all
		} else if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		all[strings.TrimPrefix(h.Name, "./")] = string(raw)
	}
}

// inDeletions puts files next to the journal of deleted devices.
func (h host) inDeletions(t *testing.T, all map[string]string) {
	t.Helper()
	dir := filepath.Join(h.fake, "in-deletions")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range all {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// What people have excluded is in each backup, and which devices they've deleted isn't: on a new host, somebody can have one of those again.
func TestBackupHasWhatIsExcluded(t *testing.T) {
	t.Parallel()
	h := installed(t)
	if got := files(t, part(t, h.backup(t), "limits")); len(got) != 0 {
		t.Errorf("before anybody has written that down, there's %q", got)
	}
	h.inDeletions(t, map[string]string{"acme": "dev-1", "acme.gear": "sw-1", "acme.limits": "excluded", "acme.limits.damaged": "?", "acme.limits.backup": "another one", "other.limits": "too"})
	if diff := cmp.Diff(map[string]string{"acme.limits": "excluded", "other.limits": "too"}, files(t, part(t, h.backup(t), "limits"))); diff != "" {
		t.Errorf("what's in the backup (-want +got):\n%s", diff)
	}
	// Whether a host has that volume says whether it has had an installation. A backup makes none.
	if err := os.Remove(filepath.Join(h.fake, "volume.deletions")); err != nil {
		t.Fatal(err)
	}
	h.write(t, "log", "")
	if got := files(t, part(t, h.backup(t), "limits")); len(got) != 0 {
		t.Errorf("without the volume, there's %q", got)
	}
	if log := read(t, h.fake, "log"); strings.Contains(log, "/deletions") {
		t.Errorf("without the volume, something mounts it, and that makes one:\n%s", log)
	}
}

// If nobody can look what's excluded, there's no backup that seems to be whole.
func TestBackupThatCannotReadWhatIsExcluded(t *testing.T) {
	t.Parallel()
	h := installed(t)
	h.inDeletions(t, map[string]string{"acme.limits": "excluded"})
	bin, _, _ := strings.Cut(h.path(t), ":")
	real, err := exec.LookPath("find")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "find"), []byte("#!/usr/bin/env bash\n[[ $PWD != */in-deletions ]] || { echo 'find: Input/output error' >&2; exit 1; }\nexec "+real+" \"$@\"\n"), 0o755); err != nil { //nolint:gosec // it has to run
		t.Fatal(err)
	}
	if out, said, err := h.run(t, "backup.sh"); err == nil {
		t.Errorf("it makes %s, and says\n%s", out, said)
	}
	if got := entries(t, filepath.Join(h.dir, "backups")); len(got) != 0 {
		t.Errorf("there's %q", got)
	}
}

// On a new host, somebody restores a backup that isn't the newest one.
func TestRestoreLooksAtANewerBackup(t *testing.T) {
	t.Parallel()
	from, other := installed(t), installed(t)
	dir := t.TempDir()
	at := func(h host, name, says string) string {
		t.Helper()
		if says != "" {
			h.inDeletions(t, map[string]string{"acme.limits": says})
		}
		file := filepath.Join(dir, name)
		if err := os.Rename(h.backup(t), file); err != nil {
			t.Fatal(err)
		}
		return file
	}
	older, key := at(from, "panoptes-20200101T000000Z.backup", "older than all"), keyOf(t, from)
	file := at(from, "the one to restore", "at the backup") // whatever somebody calls it
	staged := func(h host, org, kind string) string {
		t.Helper()
		_, rest, ok := strings.Cut(read(t, h.fake, "log"), "PANOPTES_REPLAY_ID=")
		id, _, _ := strings.Cut(rest, " ")
		if !ok || len(id) != 36 {
			t.Fatal("missing restore ID")
		}
		return org + ".limits." + kind + "-" + id
	}
	put := func(when, want string) host {
		t.Helper()
		to := newHost(t)
		_, said, err := to.run(t, "restore.sh", file, "--key-file", key)
		if err != nil {
			t.Fatalf("%s: %v\n%s", when, err, said)
		}
		got := ""
		if raw, err := os.ReadFile(filepath.Join(to.fake, "put", staged(to, "acme", "backup"))); err == nil { //nolint:gosec // it's this test's own
			got = string(raw)
		}
		if got != want || strings.Contains(said, "excluded or turned off in") != (want != "") {
			t.Errorf("%s, it goes by %q, want %q:\n%s", when, got, want, said)
		}
		return to
	}
	selected := put("with only an older one", "")
	if got := read(t, selected.fake, "put", staged(selected, "acme", "selected")); got != "at the backup" {
		t.Errorf("the selected backup's restrictions are %q", got)
	}
	at(from, "panoptes-20400101T000000Z.backup", "newer")
	at(from, "panoptes-20410101T000000Z.backup", "the newest")
	if err := os.WriteFile(filepath.Join(other.dir, "secrets", "backup_key"), []byte("AGE-SECRET-KEY-PQ-1OTHER\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	at(other, "panoptes-20420101T000000Z.backup", "another installation")
	// A version from before this has no such part.
	if out, err := exec.CommandContext(t.Context(), "tar", "--delete", "-f", at(from, "panoptes-20430101T000000Z.backup", "no part"), "limits").CombinedOutput(); err != nil { //nolint:gosec // our own file
		t.Fatalf("%v: %s", err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "panoptes-20440101T000000Z.backup"), []byte("cut off"), 0o600); err != nil {
		t.Fatal(err)
	}
	// with has the part of a backup be something else.
	with := func(file, sealed string) {
		t.Helper()
		in := t.TempDir()
		if err := os.WriteFile(filepath.Join(in, "limits"), []byte(sealed), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"--delete", "-f", file, "limits"}, {"-C", in, "-rf", file, "limits"}} {
			if out, err := exec.CommandContext(t.Context(), "tar", args...).CombinedOutput(); err != nil { //nolint:gosec // our own file
				t.Fatalf("%v: %s", err, out)
			}
		}
	}
	secret := strings.TrimSpace(read(t, key))
	seal := func(content string) string {
		return secret + "\n" + base64.StdEncoding.EncodeToString([]byte(content)) + "\n.\n"
	}
	// The two organizations need not both have been present in the newer backup.
	// Neither source may overwrite an authoritative file on the host.
	with(file, seal(tarOf(t, map[string]string{"acme.limits": "at the backup", "other.limits": "only in this one"})))
	// Whatever was unpacked before the cut mustn't be mixed with what's in the next one.
	partly := seal(tarOf(t, map[string]string{"another.limits": "from a part that's cut off", "last.limits": strings.Repeat("x", 4096)}))
	with(at(from, "panoptes-20450101T000000Z.backup", "x"), partly[:len(partly)*2/3/4*4])
	// Somebody has had no file yet, on a copy, say. The one before still has one.
	with(at(from, "panoptes-20460101T000000Z.backup", "x"), seal(tarOf(t, nil)))
	with(at(from, "panoptes-20470101T000000Z.backup", "x"), seal(tarOf(t, map[string]string{"further/acme.limits": "in a directory", "acme.limits.damaged": "damaged", "acme": "dev-1"})))
	at(from, "panoptes-old-20480101T000000Z.backup", "renamed")
	to := put("with some newer ones", "the newest")
	fallback := staged(to, "other", "selected")
	if got := entries(t, filepath.Join(to.fake, "put")); !slices.Equal(got, []string{staged(to, "acme", "backup"), fallback}) {
		t.Errorf("the volume gets %q", got)
	}
	if got := read(t, to.fake, "put", fallback); got != "only in this one" {
		t.Errorf("the other organization's restrictions are %q", got)
	}
	for name, mode := range map[string]os.FileMode{"": 0o700, staged(to, "acme", "backup"): 0o600, fallback: 0o600} {
		if info, err := os.Stat(filepath.Join(to.fake, "put", name)); err != nil || info.Mode().Perm() != mode {
			t.Errorf("%q in the volume: %v, %v, want the mode %o", name, info, err, mode)
		}
	}
	log := read(t, to.fake, "log")
	if there, replay := strings.Index(log, "cp --archive - migrate:"), strings.Index(log, "PANOPTES_RESTORE_FROM="); there < 0 || replay < there {
		t.Errorf("it's there too late:\n%s", log)
	}
	if _, err := os.Stat(older); err != nil {
		t.Error(err)
	}
	for n, more := range []int{0, 1 << 20} {
		long, content := asLongAs64KiB(t, "a long list, the one with "+strconv.Itoa(more), more)
		with(at(from, "panoptes-2049010"+strconv.Itoa(n+1)+"T000000Z.backup", "x"), seal(long))
		put("with a long list, and "+strconv.Itoa(more)+" bytes after it", content)
	}
	with(file, seal("not an archive"))
	here := installed(t)
	if _, said, err := here.run(t, "restore.sh", file, "--key-file", key, "--replace"); err == nil ||
		!strings.Contains(said, "part limits") || strings.Contains(said, "removing what's here") {
		t.Errorf("a damaged part must stop a restore before replacement: %v\n%s", err, said)
	}
}

func TestRestoreHelpWarnsAboutAccess(t *testing.T) {
	t.Parallel()
	out, _, err := newHost(t).run(t, "restore.sh", "--help")
	if err != nil {
		t.Fatal(err)
	}
	checkAccessWarning(t, out)
}

func checkAccessWarning(t *testing.T, text string) {
	t.Helper()
	for _, part := range []string{"can reactivate accounts", "API keys", "notification channels", "removed since", "restore notice", "as soon as services start"} {
		if !strings.Contains(text, part) {
			t.Errorf("restore warning is missing %q", part)
		}
	}
}

func checkAccessReview(t *testing.T, said, before string) {
	t.Helper()
	start, _, found := strings.Cut(said, before)
	_, end, done := strings.Cut(said, "restored, as it was at")
	if !found || !done {
		t.Fatal("expected both the start and the completion of the restore")
	}
	checkAccessWarning(t, start)
	for _, page := range []string{"Settings > People", "API > Keys", "Monitor > Channels"} {
		if !strings.Contains(end, page) {
			t.Errorf("the final review omits %s", page)
		}
	}
}

func TestRestoreOnANewHost(t *testing.T) {
	t.Parallel()
	from, to := installed(t), newHost(t)
	file, key := from.backup(t), keyOf(t, from)
	before := tree(t, filepath.Join(from.dir, "secrets"))

	_, said, err := to.run(t, "restore.sh", file, "--key-file", key)
	if err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	checkAccessReview(t, said, "restoring the keys of the message bus")
	if !strings.Contains(said, "2 printers, battery backups or storage boxes aren't read over SNMP for now") {
		t.Errorf("it doesn't say that they pause:\n%s", said)
	}
	if got := changed(before, tree(t, filepath.Join(to.dir, "secrets"))); len(got) > 0 {
		t.Errorf("these secrets aren't as they were: %q", got)
	}
	// The containers run as other users, and have to be able to read them.
	if info, err := os.Stat(filepath.Join(to.dir, "secrets", "db_url")); err != nil || info.Mode().Perm() != 0o444 {
		t.Errorf("a secret's file is %v, %v", info, err)
	}
	if got := entries(t, to.dir); !slices.Equal(got, []string{".env", "backups", "secrets"}) {
		t.Errorf("the directory has %q", got)
	}
	env := read(t, to.dir, ".env")
	for _, want := range []string{"PANOPTES_SECRETS_DIR='" + filepath.Join(to.dir, "secrets") + "'", "PANOPTES_MGMT_ADDR='192.0.2.10'", "PANOPTES_SEARCH_REBUILD='restored "} {
		if !strings.Contains(env, want) {
			t.Errorf(".env doesn't have %s:\n%s", want, env)
		}
	}
	for name, want := range map[string]string{
		"volume.postgres": "the devices\n", "volume.nats-auth": "the bus's keys\n",
		// The owner is there already, and may not be made again.
		"roles": "CREATE ROLE panoptes_app;\n",
	} {
		if got := read(t, to.fake, name); got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
	// Nothing starts that could make keys of its own, or write to the database, before both are back. Nor
	// before Postgres has its statistics, which pg_restore leaves out: without them, one count over
	// 50,000 devices took minutes instead of seconds.
	log := read(t, to.fake, "log")
	keys, data, start := strings.Index(log, "cp --archive"), strings.Index(log, "pg_restore"), strings.LastIndex(log, "up --detach --wait\n")
	statistics := strings.Index(log, "ANALYZE")
	// And whoever was signed in back then isn't, before anybody can use that.
	ended := strings.Index(log, "'sessions'")
	if keys < 0 || data < keys || ended < data || statistics < ended || start < statistics {
		t.Errorf("that's the wrong order:\n%s", log)
	}
	// Servers don't send again what they had sent after the backup. That's noted before they can report anything new.
	if gap := strings.Index(log, "INSERT INTO public.signin_gaps"); gap < data || gap > start {
		t.Errorf("nothing says that sign-ins are missing, or at the wrong time:\n%s", log)
	}
	// Ingest deletes old devices within minutes after it starts, if the backup has that turned on. Somebody can have turned it off since.
	if off := strings.Index(log, "UPDATE deletion_settings SET by_age = false"); off < data || start < off {
		t.Errorf("old devices can be deleted by themselves before anybody has looked at what's back:\n%s", log)
	}
	// Somebody can have taken a login out of a management network since, or left something alone.
	if pause := strings.Index(log, "UPDATE management_networks SET reads_since = NULL"); pause < data || start < pause {
		t.Errorf("logins can go to new gear by themselves before anybody has looked at what's back:\n%s", log)
	}
	// This one-shot command includes the marker and finishes before any service starts.
	if told := strings.LastIndex(log, "PANOPTES_RESTORE_FROM="); told < statistics || told >= start {
		t.Errorf("nobody tells the notifier that this was a restore, or too early:\n%s", log)
	}
}

// A new host has the source and the backup, and nothing else.
func TestRestoreDownloadsTheImage(t *testing.T) {
	t.Parallel()
	from, to := installed(t), newHost(t)
	file, key := from.backup(t), keyOf(t, from)
	to.write(t, "no-image", "")
	if _, said, err := to.run(t, "restore.sh", file, "--key-file", key); err == nil || !strings.Contains(said, "can't be downloaded") {
		t.Errorf("without a registry: %v\n%s", err, said)
	}
	if got := entries(t, to.dir); len(got) > 0 {
		t.Errorf("it failed, and left %q", got)
	}
	to.write(t, "registry", "some version")
	if _, said, err := to.run(t, "restore.sh", file, "--key-file", key); err != nil {
		t.Errorf("%v\n%s", err, said)
	}
	if log := read(t, to.fake, "log"); !strings.Contains(log, "\npull --quiet registry.example.com/panoptes:dev\n") {
		t.Errorf("it doesn't download the image:\n%s", log)
	}
}

// A host can have images from another source already, or none. Docker would run those that have the right names, and get the newest of any others.
func TestRestoreTakesTheImagesOfItsSource(t *testing.T) {
	t.Parallel()
	const tag, older = "\ntag registry.example.com/", "an older version"
	for name, tt := range map[string]struct {
		here     func(checkout) string // what the images that are here say they're from
		missing  []string              // those that aren't here
		registry []string              // those of the source that the registry has
		fails    bool
		says     string
		tags     []string // those that get the right one
		rest     bool     // whether the worker starts
	}{
		"older ones":                  {here: func(checkout) string { return older }, registry: []string{"panoptes", "panoptes-worker"}, says: "restored, as it was at", tags: []string{"panoptes", "panoptes-worker"}, rest: true},
		"older ones, and no others":   {here: func(checkout) string { return older }, fails: true, says: "can't use the backup's database. Nothing has changed."},
		"ones that can do it as well": {here: func(c checkout) string { return c.new }, says: "so this goes on with those of ", rest: true},
		"its own":                     {here: func(c checkout) string { return c.old }, registry: []string{"panoptes", "panoptes-worker"}, says: "restored, as it was at", rest: true},
		"some that don't say":         {here: func(checkout) string { return "" }, registry: []string{"panoptes", "panoptes-worker"}, says: "restored, as it was at", rest: true},
		"no worker":                   {here: func(c checkout) string { return c.old }, missing: []string{"panoptes-worker"}, registry: []string{"panoptes", "panoptes-worker"}, says: "restored, as it was at", tags: []string{"panoptes", "panoptes-worker"}, rest: true},
		"no worker anywhere":          {here: func(c checkout) string { return c.old }, missing: []string{"panoptes-worker"}, registry: []string{"panoptes"}, says: "not started, because there are no images of this version: panoptes-worker"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			from, to, c := installed(t), newHost(t), newCheckout(t)
			env := filepath.Join(from.dir, ".env")
			if err := os.WriteFile(env, []byte(strings.Replace(read(t, env), "COMPOSE_PROFILES='search,backup'", "COMPOSE_PROFILES='search,worker'", 1)), 0o644); err != nil {
				t.Fatal(err)
			}
			file, key := from.backup(t), keyOf(t, from)
			git(t, c.top, "fetch", "--quiet")
			to.write(t, "made-from", tt.here(c))
			for _, name := range tt.missing {
				to.write(t, "missing."+name, "")
			}
			if len(tt.registry) > 0 {
				to.write(t, "registry", c.old)
				to.write(t, "registry-only", strings.Join(tt.registry, "\n")+"\n")
				to.write(t, "there", c.old[:12]+"\n")
			}
			_, said, err := to.run(t, filepath.Join(c.top, "deploy/compose/restore.sh"), file, "--key-file", key)
			if (err != nil) != tt.fails || !strings.Contains(said, tt.says) {
				t.Fatalf("%v\n%s", err, said)
			}
			log := read(t, to.fake, "log")
			if got := to.has(t, "volume.postgres"); got == tt.fails {
				t.Errorf("there's data here: %v", got)
			}
			if tt.fails {
				return
			}
			for _, image := range []string{"panoptes", "panoptes-worker"} {
				at := strings.Index(log, tag+image+":sha-"+c.old[:12]+" registry.example.com/"+image+":dev\n")
				if got, want := at >= 0 && at < strings.Index(log, " up "), slices.Contains(tt.tags, image); got != want {
					t.Errorf("%s of this source gets the name before anything starts: %v, want %v\n%s", image, got, want, log)
				}
			}
			if got := strings.Contains(log, " up --detach --quiet-pull\n"); got != tt.rest {
				t.Errorf("the worker starts: %v, want %v\n%s", got, tt.rest, said)
			}
		})
	}
}

// An older program can't use a newer database. So the source goes to a version that can, before anything is deleted, or nothing changes.
func TestRestoreOfANewerBackup(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		there   bool // whether the registry has that version
		unnamed bool // the backup is from before they said which version they're from
		change  bool // somebody has changed the source
		says    string
	}{
		"the registry has that version": {there: true, says: "The backup is from a newer version, so this goes to "},
		"it doesn't say which it is":    {there: true, unnamed: true, says: "The backup is from a newer version, so this goes to "},
		"the registry has none":         {says: "a version with the migration " + newSchema + ", and there are no images of one to download. Nothing has changed."},
		"there are changed files":       {there: true, change: true, says: "there are changed files in "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			from, c := installed(t), newCheckout(t)
			git(t, git(t, c.top, "remote", "get-url", "origin"), "tag", "--delete", "v1.4.0") // it's by its commit then
			from.write(t, "schema", newSchema)
			if !tt.unnamed {
				from.write(t, "revision", c.new)
			}
			file, key := from.backup(t), keyOf(t, from)
			c.write(t, "made-from", c.old)
			if tt.there {
				c.write(t, "registry", c.new)
				c.write(t, "there", c.new[:12]+"\n")
			}
			if tt.change {
				if err := os.WriteFile(filepath.Join(c.top, "deploy/compose/version"), []byte("mine"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			before := tree(t, c.dir)
			// It has an installation of the old version, with its data.
			_, said, err := c.run(t, filepath.Join(c.top, "deploy/compose/restore.sh"), file, "--key-file", key, "--replace")
			goes := tt.there && !tt.change
			if (err == nil) != goes || !strings.Contains(said, tt.says) {
				t.Fatalf("%v\n%s", err, said)
			}
			log := read(t, c.fake, "log")
			if !goes {
				c.at(t, c.old)
				if got := changed(before, tree(t, c.dir)); len(got) > 0 || strings.Contains(log, "volume rm ") || strings.Contains(log, "\nstop ") {
					t.Errorf("it stops, but these have changed: %q\n%s", got, log)
				}
				return
			}
			c.at(t, c.new)
			right, gone := strings.Index(log, "\ntag registry.example.com/panoptes:sha-"+c.new[:12]+" registry.example.com/panoptes:dev\n"), strings.Index(log, "volume rm ")
			if right < 0 || gone < right {
				t.Errorf("the right image is there at %d, and the data goes at %d:\n%s", right, gone, log)
			}
			for _, name := range entries(t, c.dir) {
				if strings.HasPrefix(name, ".restoring") {
					t.Errorf("what it opened is still there: %s", name)
				}
			}
			if strings.Contains(said, "backup's key:") || !strings.Contains(said, "restored, as it was at") {
				t.Errorf("it says:\n%s", said)
			}
		})
	}
}

func TestRestoreAtAnotherAddress(t *testing.T) {
	t.Parallel()
	from, to := installed(t), newHost(t)
	file, key := from.backup(t), keyOf(t, from)
	if _, said, err := to.run(t, "restore.sh", file, "--key-file", key, "--address", "198.51.100.7", "--name", "panoptes.example"); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	if err := certificate(t, to.dir, "secrets", "panoptes", "server.crt").VerifyHostname("198.51.100.7"); err != nil {
		t.Error(err)
	}
	if read(t, from.dir, "secrets", "ca", "ca.crt") != read(t, to.dir, "secrets", "ca", "ca.crt") {
		t.Error("it has another authority now, and no eye would trust it")
	}
}

// Nothing here changes until the backup has turned out to be good, and it's meant to.
// A worker's keys aren't in a backup, and its browser may need something that a new host doesn't have. Neither
// keeps the central services from being restored.
func TestRestoreWithAWorker(t *testing.T) {
	t.Parallel()
	old := installed(t)
	env := filepath.Join(old.dir, ".env")
	if err := os.WriteFile(env, []byte(strings.Replace(read(t, env), "COMPOSE_PROFILES='search,backup'", "COMPOSE_PROFILES='search,backup,worker,screenshots'", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	file, key := old.backup(t), filepath.Join(old.dir, "secrets", "backup_key")
	for name, broken := range map[string]string{"it starts": "", "the browser doesn't": " up --detach --quiet-pull$"} {
		h := newHost(t)
		h.write(t, "broken", broken)
		_, said, err := h.run(t, "restore.sh", file, "--key-file", key)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, said)
		}
		log := read(t, h.fake, "log")
		central, told, rest := strings.Index(log, "profiles=search compose "), strings.Index(log, "PANOPTES_RESTORE_FROM="), strings.Index(log, " up --detach --quiet-pull\n")
		if told < 0 || central < told || rest < central {
			t.Errorf("%s: the central services come up at %d, that's noted at %d, and the rest comes up at %d:\n%s", name, central, told, rest, log)
		}
		if !strings.Contains(said, "The worker needs new keys: Settings > Workers > Give it new keys.") {
			t.Errorf("%s, and it doesn't say that the worker has to enroll again:\n%s", name, said)
		}
		if got := strings.Contains(said, "Not all of the rest has started (backup,worker,screenshots)"); got != (broken != "") {
			t.Errorf("%s, and it says:\n%s", name, said)
		}
	}

	// On the same host, it still has them.
	old.write(t, "volume.worker", "its keys")
	if _, said, err := old.run(t, "restore.sh", file, "--key-file", key, "--replace"); err != nil || strings.Contains(said, "new keys") {
		t.Errorf("in place: %v\n%s", err, said)
	}
}

func TestRestoreIsCareful(t *testing.T) {
	t.Parallel()
	h := installed(t)
	file, key := h.backup(t), keyOf(t, h)
	scratch := t.TempDir()
	put := func(name, content string) string {
		path := filepath.Join(scratch, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	whole := read(t, file)
	before := tree(t, h.dir)
	for name, tt := range map[string]struct {
		args []string
		why  string
	}{
		"an installation in the way": {[]string{file, "--key-file", key}, "--replace deletes its data"},
		"another key":                {[]string{file, "--key-file", put("other", "AGE-SECRET-KEY-PQ-1OTHER"), "--replace"}, "can't open the backup"},
		"nobody to ask":              {[]string{file, "--replace"}, "Use --key-file"},
		"a file that's cut short":    {[]string{put("cut", whole[:len(whole)*2/3]), "--key-file", key, "--replace"}, "restore.sh:"},
		"something else":             {[]string{put("else", "hello"), "--key-file", key, "--replace"}, "isn't a backup"},
		"no file":                    {[]string{filepath.Join(scratch, "none"), "--key-file", key, "--replace"}, "can't read"},
	} {
		if _, said, err := h.run(t, "restore.sh", tt.args...); err == nil || !strings.Contains(said, tt.why) {
			t.Errorf("%s: %v, and it says:\n%s", name, err, said)
		}
		if got := changed(before, tree(t, h.dir)); len(got) > 0 || !h.has(t, "volume.postgres") {
			t.Fatalf("%s: these changed: %q", name, got)
		}
	}

	// Data without settings is somebody's too.
	lost := newHost(t)
	lost.write(t, "volume.postgres", "other devices")
	if _, said, err := lost.run(t, "restore.sh", file, "--key-file", key); err == nil || !strings.Contains(said, "has data") {
		t.Errorf("a host that only has data: %v\n%s", err, said)
	}
	if got := read(t, lost.fake, "volume.postgres"); got != "other devices" {
		t.Errorf("its data is %q", got)
	}
}

// stays are the volumes that restore.sh --replace leaves alone, and what they have. It promises to delete
// what the installation has collected, so everything else has to go.
var stays = map[string]string{
	// The backup can be from before that, and would bring them back.
	"deletions": "which devices people have deleted, so that they're deleted again",
	"eye":       "an eye's own keys, and what it hasn't sent yet",
	"worker":    "a worker's own keys",
	"browser":   "the way from the worker to its browser, in memory",
	"ocr":       "one picture at a time on its way from the worker to text recognition, in memory",
	"decoder":   "one picture at a time on its way from the worker to the decoder, in memory",
	"logos":     "nothing, or logos that somebody put there, and nothing that was collected",
}

// The real restore, which only runs at night, has the same list.
func TestLabKnowsWhatStays(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("../../e2e/lifecycle/restore.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := strings.Cut(string(script), "\nstays=\" ")
	list, _, _ = strings.Cut(list, " \"\n")
	if want := slices.Sorted(maps.Keys(stays)); !slices.Equal(strings.Fields(list), want) {
		t.Errorf("stays in e2e/lifecycle/restore.sh is %q, want %q", strings.Fields(list), want)
	}
}

func TestRestoreInPlace(t *testing.T) {
	t.Parallel()
	h := installed(t)
	file, key := h.backup(t), keyOf(t, h)
	// Every volume that Compose has, whatever the profile.
	const old = "from before"
	var volumes []string
	for _, f := range load(t) {
		for name := range f.Volumes {
			volumes = append(volumes, name)
			h.write(t, "volume."+name, old)
		}
	}
	_, said, err := h.run(t, "restore.sh", file, "--key-file", key, "--replace")
	if err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	checkAccessReview(t, said, "removing what's here")
	for _, name := range volumes {
		still := h.has(t, "volume."+name) && read(t, h.fake, "volume."+name) == old
		switch {
		case still && stays[name] == "":
			t.Errorf("the volume %s still has what was in it before. Add it to volumes() in restore.sh, or to stays with a reason", name)
		case !still && stays[name] != "":
			t.Errorf("the volume %s is gone, and it has %s", name, stays[name])
		}
	}
	for name := range stays {
		if !slices.Contains(volumes, name) {
			t.Errorf("Compose has no volume %s any more", name)
		}
	}
	if got := read(t, h.fake, "volume.postgres"); got != "the devices\n" {
		t.Errorf("the database has %q", got)
	}
	// c1 has the role results, and c4 is enrollment: both use pictures. c2 and c5 are an eye and a worker
	// on the same host, which carry on. c6 and c7 are the nightly backup.
	log := read(t, h.fake, "log")
	stop, rm, volume := strings.Index(log, "\nstop c1 c3 c4 c6 c7\n"), strings.Index(log, "\nrm c1 c3 c4 c6 c7\n"), strings.Index(log, "\nvolume rm ")
	if stop < 0 || rm < stop || volume < rm {
		t.Errorf("it didn't stop and remove just the central services before their volumes:\n%s", log)
	}
	// Whether reading goes on by itself depends on when the old one has stopped.
	if !strings.Contains(log, "PANOPTES_RESTORE_STOPPED=2026-01-02T03:04:05.678Z migrate\n") {
		t.Errorf("nobody says when the old installation has stopped:\n%s", log)
	}
	kept, err := filepath.Glob(filepath.Join(h.dir, "replaced-*", "secrets", "db_url"))
	if err != nil || len(kept) != 1 {
		t.Errorf("the old secrets are in %q, %v", kept, err)
	}

	// If it fails halfway, it says so, and the same command works later.
	h.write(t, "broken", " pg_restore ")
	if _, said, err := h.run(t, "restore.sh", file, "--key-file", key, "--replace"); err == nil || !strings.Contains(said, "incomplete now") {
		t.Errorf("a restore that fails: %v\n%s", err, said)
	}
	h.write(t, "broken", "")
	if _, said, err := h.run(t, "restore.sh", file, "--key-file", key, "--replace"); err != nil {
		t.Errorf("trying again: %v\n%s", err, said)
	}
}

// Between that and the end, there's all that starts.
func TestRestoreSaysAtItsEndWhatWasDamaged(t *testing.T) {
	t.Parallel()
	h := installed(t)
	file, key := h.backup(t), keyOf(t, h)
	const says = "is lost, because the file with that was damaged"
	if _, said, err := h.run(t, "restore.sh", file, "--key-file", key, "--replace"); err != nil || strings.Contains(said, says) {
		t.Fatalf("nothing was damaged: %v\n%s", err, said)
	}
	h.write(t, "damaged", "")
	_, said, err := h.run(t, "restore.sh", file, "--key-file", key, "--replace")
	if at := strings.LastIndex(said, says); err != nil || at < strings.Index(said, "restored, as it was at") {
		t.Errorf("it isn't there at the end: %v\n%s", err, said)
	}
}

func TestOneAtATime(t *testing.T) {
	t.Parallel()
	h := installed(t)
	cmd := exec.CommandContext(t.Context(), "flock", h.dir, "sh", "-c", "echo; cat")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := out.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if _, said, err := h.run(t, "backup.sh"); err == nil || !strings.Contains(said, "is running") {
		t.Errorf("a second one at the same time: %v\n%s", err, said)
	}
	_ = in.Close()
	_ = cmd.Wait()
	h.backup(t)
}

// Docker is only for root at first, and for the users that root allows it to. To everybody else, it looked as
// if nothing were running.
func TestAUserWhoMayNotUseDocker(t *testing.T) {
	t.Parallel()
	h := installed(t)
	file := h.backup(t)
	key := strings.TrimSpace(read(t, h.dir, "secrets", "backup_key"))
	h.write(t, "broken", "^version ")
	for _, args := range [][]string{{"backup.sh"}, {"restore.sh", file, "--replace"}, {"upgrade.sh"}} {
		_, said, err := h.run(t, args[0], args[1:]...)
		if err == nil || !strings.HasPrefix(said, args[0]+": can't use Docker: fake docker: broken on purpose\n") || !strings.Contains(said, "docs/install.md") {
			t.Errorf("%s: %v\n%s", args[0], err, said)
		}
	}
	if !h.has(t, "volume.postgres") {
		t.Error("the database is gone")
	}
	if out, said, err := h.run(t, "backup.sh", "--show-key"); err != nil || out != key {
		t.Errorf("--show-key doesn't need Docker, and says %q, %v\n%s", out, err, said)
	}
}

// setup.sh doesn't use Docker itself. But it's what everybody runs first, so it's where to say it.
func TestSetupLooksAtDocker(t *testing.T) {
	t.Parallel()
	for what, tc := range map[string]struct{ version, broken, want string }{
		"new enough":  {version: "28.0.0-rc.1", want: ""},
		"too old":     {version: "26.1.5+dfsg1", want: "note: Panoptes needs Docker Engine 28 or newer; this host has 26.1.5+dfsg1"},
		"not allowed": {broken: "^version ", want: "note: this user can't use Docker: fake docker: broken on purpose"},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			h := newHost(t)
			h.write(t, "version", tc.version+"\n")
			h.write(t, "broken", tc.broken)
			out, said, err := h.run(t, "setup.sh", "--address", "192.0.2.10")
			if err != nil {
				t.Fatalf("%v\n%s", err, said)
			}
			if noted := strings.Contains(out, "Docker Engine") || strings.Contains(out, "use Docker"); noted != (tc.want != "") || !strings.Contains(out, tc.want) {
				t.Errorf("it says:\n%s\nwant %q", out, tc.want)
			}
		})
	}
}

func TestRestoreStopsBeforeServing(t *testing.T) {
	from := installed(t)
	file, key := from.backup(t), keyOf(t, from)
	for _, failure := range []string{"PANOPTES_RESTORE_FROM", "replay_id", "journal"} {
		h := installed(t)
		if failure == "journal" {
			if err := os.Remove(filepath.Join(h.fake, "volume.deletions")); err != nil {
				t.Fatal(err)
			}
		} else {
			h.write(t, "broken", failure)
		}
		_, said, err := h.run(t, "restore.sh", file, "--key-file", key, "--replace")
		if err == nil || strings.Contains(read(t, h.fake, "log"), "up --detach --wait\n") {
			t.Errorf("%s: services admitted after failure: %v %s", failure, err, said)
		}
		if strings.Contains(said, "Monitor > Channels") {
			t.Error("a stopped restore gave the post-startup checklist")
		}
		// What migrate says goes through tee, and tee has worked.
		if failure == "PANOPTES_RESTORE_FROM" && !strings.Contains(said, "Restore stopped before startup") {
			t.Errorf("if migrate itself fails, nobody hears that the restore has stopped: %s", said)
		}
	}
}

func TestRestoreBeforeTheFirstStart(t *testing.T) {
	from, to := installed(t), newHost(t)
	mustSetup(t, to.dir, "--address", "192.0.2.10")
	if _, said, err := to.run(t, "restore.sh", from.backup(t), "--key-file", keyOf(t, from), "--replace"); err != nil || !strings.Contains(said, "without deletion history") {
		t.Fatalf("restore after setup alone: %v %s", err, said)
	}
}

// The schema can be compatible even when the migrator would ignore all the staged limits.
func TestRestoreChecksStagingBeforeReplacement(t *testing.T) {
	t.Parallel()
	from := installed(t)
	dir := t.TempDir()
	backup := func(name string) string {
		t.Helper()
		file := filepath.Join(dir, name)
		if err := os.Rename(from.backup(t), file); err != nil {
			t.Fatal(err)
		}
		return file
	}
	old, key := backup("old"), keyOf(t, from)
	if out, err := exec.CommandContext(t.Context(), "tar", "--delete", "-f", old, "limits").CombinedOutput(); err != nil { //nolint:gosec // test archive
		t.Fatalf("%v: %s", err, out)
	}
	try := func(h host, file, format string, rollback, want bool) {
		t.Helper()
		h.write(t, "staging", format)
		if rollback {
			h.env = append(h.env, "PANOPTES_ROLLBACK=1", "PANOPTES_BACKUP_IMAGE=unsealer")
		}
		before := tree(t, h.dir)
		_, said, err := h.run(t, "restore.sh", file, "--key-file", key, "--replace")
		log := read(t, h.fake, "log")
		if (err == nil) != want || !strings.Contains(log, " registry.example.com/panoptes:dev migrate --restore-staging") {
			t.Fatalf("format %q, rollback %t: %v\n%s", format, rollback, err, said)
		}
		if h.has(t, "no-replay-column") && !strings.Contains(log, "INSERT INTO restores") {
			t.Errorf("legacy rollback didn't record the restore: %s", log)
		}
		if !want && (!strings.Contains(said, "restore.sh and the migrator") || strings.Contains(log, "\nstop ") ||
			strings.Contains(log, "volume rm") || strings.Contains(log, "PANOPTES_RESTORE_FROM=") || len(changed(before, tree(t, h.dir))) != 0) {
			t.Fatalf("incompatible restore reached replacement:\n%s\n%s", log, said)
		}
	}
	try(installed(t), old, "limits-v2", false, true) // an earlier backup, with a local journal
	try(installed(t), old, "", false, false)
	legacy := installed(t)
	legacy.write(t, "no-replay-column", "")
	try(legacy, old, "", true, true)       // explicit rollback with only the local journal
	try(installed(t), old, "", true, true) // earlier reader with a replay ID
	try(installed(t), old, "limits-v3", true, false)
	for _, leftover := range []string{"acme.limits.backup", ".limits-undo"} {
		stale := installed(t)
		stale.inDeletions(t, map[string]string{leftover: "another restore"})
		try(stale, old, "", true, false)
	}
	from.inDeletions(t, map[string]string{"acme.limits": "newer"})
	selected := backup("selected")
	try(installed(t), selected, "", true, false)
	backup("panoptes-20410101T000000Z.backup")
	try(installed(t), old, "", true, false) // only the newer archive has limits
	try(installed(t), old, "", false, false)
}
