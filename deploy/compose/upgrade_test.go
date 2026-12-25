package compose

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// checkout is the source of an installation, with an origin that has a newer version.
type checkout struct {
	host
	top      string
	old, new string // commits
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return gitAt(t, time.Now(), dir, args...)
}

// gitAt does it as if it were another time.
func gitAt(t *testing.T, now time.Time, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir, "-c", "user.name=test", "-c", "user.email=test@example.com"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_COMMITTER_DATE="+now.Format(time.RFC3339))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %q: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newCheckout(t *testing.T) checkout { return newCheckoutWith(t, "") }

// newCheckoutWith is one whose newer version has this in data-format. The old one has none.
func newCheckoutWith(t *testing.T, format string) checkout {
	t.Helper()
	origin, c := t.TempDir(), checkout{host: installed(t), top: filepath.Join(t.TempDir(), "panoptes")}
	git(t, origin, "init", "--quiet", "--initial-branch", "main")
	compose := filepath.Join(origin, "deploy/compose")
	if err := os.MkdirAll(compose, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"common.sh", "backup.sh", "restore.sh", "setup.sh", "upgrade.sh"} {
		if err := os.WriteFile(filepath.Join(compose, name), []byte(read(t, name)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	commit := func(content string) string {
		if err := os.WriteFile(filepath.Join(compose, "version"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		git(t, origin, "add", ".")
		git(t, origin, "commit", "--quiet", "--message", content)
		return git(t, origin, "rev-parse", "HEAD")
	}
	c.old = commit("old")
	gitAt(t, time.Now().Add(-2*time.Hour), origin, "clone", "--quiet", origin, c.top)
	if format != "" {
		if err := os.WriteFile(filepath.Join(compose, "data-format"), []byte(format), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c.new = commit("new")
	git(t, origin, "tag", "v1.4.0")
	return c
}

func (c checkout) upgrade(t *testing.T, args ...string) (said string, err error) {
	t.Helper()
	_, said, err = c.run(t, filepath.Join(c.top, "deploy/compose/upgrade.sh"), args...)
	return said, err
}

// at fails the test if another version is checked out.
func (c checkout) at(t *testing.T, commit string) {
	t.Helper()
	if got := git(t, c.top, "rev-parse", "HEAD"); got != commit {
		t.Errorf("the source is at %s, want %s", got, commit)
	}
}

func TestUpgradeAndBack(t *testing.T) {
	t.Parallel()
	c := newCheckout(t)
	if said, err := c.upgrade(t); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	c.at(t, c.new)
	if got := strings.TrimSpace(read(t, c.fake, "built")); got != c.new {
		t.Errorf("the images say they're of %q, want %s", got, c.new)
	}
	if got := strings.TrimSpace(read(t, c.fake, "release")); got != "v1.4.0" {
		t.Errorf("the programs say they're %q, want v1.4.0", got)
	}
	// Containers read files like this one, as users of their own.
	if info, err := os.Stat(filepath.Join(c.top, "deploy/compose/version")); err != nil || info.Mode().Perm()&0o044 != 0o044 {
		t.Errorf("a file of the new version is %v, %v", info, err)
	}
	log := read(t, c.fake, "log")
	last := -1
	for _, step := range []string{"buildx bake", " pg_dump ", "tag registry.example.com/panoptes:dev-running registry.example.com/panoptes:dev-previous", " up --detach --wait"} {
		at := strings.Index(log, step)
		if at <= last {
			t.Errorf("%q is missing, or comes too early:\n%s", step, log)
		}
		last = at
	}

	if said, err := c.upgrade(t, "--back"); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	c.at(t, c.old)
	back := strings.TrimPrefix(read(t, c.fake, "log"), log)
	if !strings.Contains(back, "\ntag registry.example.com/panoptes:dev-previous registry.example.com/panoptes:dev\n") {
		t.Errorf("the old image isn't the one to run again:\n%s", back)
	}
	// The old one doesn't compare any device that the new one has compared by newer rules.
	last = -1
	for _, step := range []string{" stop vulndata\n", "UPDATE vuln_rules SET rules = 0", " up --detach --wait"} {
		at := strings.Index(back, step)
		if at <= last {
			t.Errorf("on the way back, %q is missing, or comes too early:\n%s", step, back)
		}
		last = at
	}
	if said, err := c.upgrade(t, "--back"); err == nil || !strings.Contains(said, "no version to return to") {
		t.Errorf("going back twice: %v\n%s", err, said)
	}
}

// Whoever removes the containers first, because the new version doesn't work, still gets back to the right one.
func TestBackWithoutContainers(t *testing.T) {
	t.Parallel()
	c := newCheckout(t)
	if said, err := c.upgrade(t); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	c.write(t, "down", "")
	if said, err := c.upgrade(t, "--back"); err == nil || !strings.Contains(said, "up --no-start") {
		t.Errorf("%v\n%s", err, said)
	}
	c.at(t, c.new)
	if err := os.Remove(filepath.Join(c.fake, "down")); err != nil {
		t.Fatal(err)
	}
	if said, err := c.upgrade(t, "--back"); err != nil {
		t.Errorf("with containers again: %v\n%s", err, said)
	}
	c.at(t, c.old)
}

// Vulnerabilities don't keep anybody from returning to the version before.
func TestBackWithoutTheDatabase(t *testing.T) {
	t.Parallel()
	c := newCheckout(t)
	if said, err := c.upgrade(t); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	c.write(t, "broken", "vuln_rules")
	said, err := c.upgrade(t, "--back")
	if err != nil || !strings.Contains(said, "back at "+c.old) || !strings.Contains(said, "-c 'UPDATE vuln_rules SET rules = 0'") {
		t.Errorf("%v\n%s", err, said)
	}
	c.at(t, c.old)
}

// Whatever fails before the new version starts, the old one stays, with its source.
func TestUpgradeThatFails(t *testing.T) {
	t.Parallel()
	for name, broken := range map[string]string{"building": "^buildx bake", "the backup": " pg_dump "} {
		c := newCheckout(t)
		c.write(t, "broken", broken)
		said, err := c.upgrade(t)
		if err == nil || !strings.Contains(said, "Nothing has changed") {
			t.Errorf("%s fails: %v\n%s", name, err, said)
		}
		c.at(t, c.old)
		log := read(t, c.fake, "log")
		if strings.Contains(log, " up ") {
			t.Errorf("%s fails, and something started:\n%s", name, log)
		}
		c.write(t, "broken", "")
		if said, err := c.upgrade(t); err != nil {
			t.Errorf("%s failed, and trying again: %v\n%s", name, err, said)
		}
		c.at(t, c.new)
		if !strings.Contains(log, "\ntag registry.example.com/panoptes:dev-running registry.example.com/panoptes:dev\n") {
			t.Errorf("%s fails, and the image's name may be the new one's:\n%s", name, log)
		}
	}

	c := newCheckout(t)
	c.write(t, "broken", " up --detach --wait")
	if said, err := c.upgrade(t, "--no-backup"); err == nil || !strings.Contains(said, "upgrade.sh --back") {
		t.Errorf("the new version doesn't start: %v\n%s", err, said)
	}
	c.at(t, c.new)
}

// Somebody whose upgrade fails tries again, or gets the next version. The way back has to stay the version
// that worked.
func TestTheWayBackAfterTryingAgain(t *testing.T) {
	t.Parallel()
	const tag = "\ntag registry.example.com/panoptes:dev-running registry.example.com/panoptes:dev-previous\n"
	previous := func(c checkout) string { return read(t, c.dir, ".previous") }
	running := func(c checkout, commit string) { c.write(t, "revision", commit) }

	// The new version doesn't come up, twice. The second time, it's what is running.
	c := newCheckout(t)
	running(c, c.old)
	c.write(t, "broken", " up --detach --wait")
	if said, err := c.upgrade(t); err == nil {
		t.Fatalf("it starts:\n%s", said)
	}
	first := previous(c)
	if !strings.HasPrefix(first, "from="+c.old+"\nbackup=/") {
		t.Fatalf("the way back is %q", first)
	}
	running(c, c.new)
	c.write(t, "unhealthy", "")
	said, err := c.upgrade(t)
	if err == nil || !strings.Contains(said, "the way back stays "+c.old) || previous(c) != first || strings.Count(read(t, c.fake, "log"), tag) != 1 {
		t.Errorf("trying again: %v, and the way back is %q\n%s", err, previous(c), said)
	}
	// Then there's another version, and that one works.
	origin := git(t, c.top, "remote", "get-url", "origin")
	git(t, origin, "commit", "--quiet", "--allow-empty", "--message", "newer")
	newer := git(t, origin, "rev-parse", "HEAD")
	c.write(t, "broken", "")
	if said, err := c.upgrade(t); err != nil || previous(c) != first+"up\n" || strings.Count(read(t, c.fake, "log"), tag) != 1 {
		t.Errorf("the version after: %v, and the way back is %q\n%s", err, previous(c), said)
	}
	c.at(t, newer)
	if said, err := c.upgrade(t, "--back"); err != nil || !strings.Contains(said, "back at "+c.old) {
		t.Errorf("going back: %v\n%s", err, said)
	}

	// Only the database was upgraded, and the old version still runs. Some containers are new.
	c = newCheckout(t)
	running(c, c.old)
	c.write(t, "broken", " up --detach --wait")
	if said, err := c.upgrade(t); err == nil {
		t.Fatalf("it starts:\n%s", said)
	}
	c.write(t, "broken", "")
	if said, err := c.upgrade(t); err != nil || !strings.HasPrefix(previous(c), "from="+c.old+"\n") || strings.Count(read(t, c.fake, "log"), tag) != 1 {
		t.Errorf("trying again: %v, and the way back is %q\n%s", err, previous(c), said)
	}

	// That one works. The same again changes nothing about the way back, and neither does a newer version
	// that doesn't build. When it does, the way back is to what has worked, also if that's unhealthy just now.
	running(c, c.new)
	done := previous(c)
	if said, err := c.upgrade(t); err != nil || previous(c) != done || strings.Count(read(t, c.fake, "log"), tag) != 1 {
		t.Errorf("the same again: %v, and the way back is %q\n%s", err, previous(c), said)
	}
	origin = git(t, c.top, "remote", "get-url", "origin")
	git(t, origin, "commit", "--quiet", "--allow-empty", "--message", "newer")
	c.write(t, "unhealthy", "")
	c.write(t, "broken", "^buildx bake")
	if said, err := c.upgrade(t); err == nil || previous(c) != done || strings.Count(read(t, c.fake, "log"), tag) != 1 {
		t.Errorf("a version that doesn't build: %v, and the way back is %q\n%s", err, previous(c), said)
	}
	c.write(t, "broken", "")
	if said, err := c.upgrade(t); err != nil || !strings.HasPrefix(previous(c), "from="+c.new+"\n") || strings.Count(read(t, c.fake, "log"), tag) != 2 {
		t.Errorf("the version after: %v, and the way back is %q\n%s", err, previous(c), said)
	}
}

// A version that can't use the data as the new one has left it is only returned to with a backup.
func TestUpgradeThatChangesTheData(t *testing.T) {
	t.Parallel()
	c := newCheckoutWith(t, "# Why it's 2.\n2\n")
	if said, err := c.upgrade(t, "--no-backup"); err == nil || !strings.Contains(said, "--no-backup isn't possible") {
		t.Errorf("without a backup: %v\n%s", err, said)
	}
	c.at(t, c.old)
	if said, err := c.upgrade(t); err != nil || !strings.Contains(said, "the way back is the backup") {
		t.Fatalf("%v\n%s", err, said)
	}
	c.at(t, c.new)
	before := read(t, c.fake, "log")

	said, err := c.upgrade(t, "--back")
	if err == nil || !strings.Contains(said, "upgrade.sh --back --restore") {
		t.Errorf("going back without the backup: %v\n%s", err, said)
	}
	c.at(t, c.new)
	if log := strings.TrimPrefix(read(t, c.fake, "log"), before); strings.Contains(log, "\ntag ") || strings.Contains(log, " up ") {
		t.Errorf("it refused, and still did something:\n%s", log)
	}

	c.write(t, "volume.postgres", "devices that the old version can't read")
	if said, err := c.upgrade(t, "--back", "--restore"); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	c.at(t, c.old)
	if got := read(t, c.fake, "volume.postgres"); got != "the devices\n" {
		t.Errorf("the database has %q", got)
	}
	log := read(t, c.fake, "log")
	if strings.Contains(log, "vuln_rules") {
		t.Errorf("the backup has the old version's own rules, and they were changed:\n%s", log)
	}
	// The old version's own image may not know how to open a backup.
	if !strings.Contains(log, " registry.example.com/panoptes:dev-running unseal\n") {
		t.Errorf("another image opened the backup:\n%s", log)
	}
	if tag, start := strings.LastIndex(log, "tag registry.example.com/panoptes:dev-previous"), strings.LastIndex(log, " up --detach --wait\n"); tag < 0 || start < tag {
		t.Errorf("the new version was started again:\n%s", log)
	}
}

func TestUpgradeToAnOlderVersion(t *testing.T) {
	t.Parallel()
	c := newCheckoutWith(t, "2\n")
	git(t, c.top, "fetch", "--quiet")
	git(t, c.top, "checkout", "--quiet", "--detach", c.new)
	c.write(t, "revision", c.new)
	if said, err := c.upgrade(t, c.old); err == nil || !strings.Contains(said, "can't use the data") {
		t.Errorf("%v\n%s", err, said)
	}
	c.at(t, c.new)
}

func TestUpgradeRefuses(t *testing.T) {
	t.Parallel()
	c := newCheckout(t)
	if said, err := c.upgrade(t, "no-such-version"); err == nil || !strings.Contains(said, "no version called no-such-version") {
		t.Errorf("a version that doesn't exist: %v\n%s", err, said)
	}
	if err := os.WriteFile(filepath.Join(c.top, "deploy/compose/version"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if said, err := c.upgrade(t); err == nil || !strings.Contains(said, "changed files") {
		t.Errorf("a file that was changed here: %v\n%s", err, said)
	}
	git(t, c.top, "checkout", "--quiet", ".")
	c.write(t, "down", "")
	if said, err := c.upgrade(t); err == nil || !strings.Contains(said, "no installation running") {
		t.Errorf("nothing is running: %v\n%s", err, said)
	}
	c.at(t, c.old)
}
