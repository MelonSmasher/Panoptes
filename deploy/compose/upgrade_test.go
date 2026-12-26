package compose

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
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

const oldSchema, newSchema = "20261222000000", "20261223000000"

func newCheckout(t *testing.T) checkout { return newCheckoutWith(t, "") }

// newCheckoutWith is one whose newer version has this in data-format. The old one has none.
func newCheckoutWith(t *testing.T, format string) checkout { return newCheckoutFrom(t, format, "") }

// newCheckoutFrom is one whose old version had another upgrade.sh than today's, unless that's empty.
func newCheckoutFrom(t *testing.T, format, upgrade string) checkout {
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
	migrations := filepath.Join(origin, "internal/db/migrations")
	if err := os.MkdirAll(migrations, 0o755); err != nil {
		t.Fatal(err)
	}
	commit := func(content string) string {
		// What the database looks like: the old version is as far as testdata/docker says it is, and the new one a step further.
		for _, path := range []string{filepath.Join(compose, "version"), filepath.Join(migrations, map[string]string{"old": oldSchema, "new": newSchema}[content]+"_things.sql")} {
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		git(t, origin, "add", ".")
		git(t, origin, "commit", "--quiet", "--message", content)
		return git(t, origin, "rev-parse", "HEAD")
	}
	const script = "upgrade.sh"
	if upgrade != "" {
		if err := os.WriteFile(filepath.Join(compose, script), []byte(upgrade), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	c.old = commit("old")
	if err := os.WriteFile(filepath.Join(compose, script), []byte(read(t, script)), 0o755); err != nil {
		t.Fatal(err)
	}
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
	if strings.Contains(log, "volume rm") {
		t.Errorf("the search index is gone after an upgrade:\n%s", log)
	}
	c.write(t, "volume.opensearch", "")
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
	for _, step := range []string{" stop vulndata\n", "UPDATE vuln_rules SET rules = 0; DELETE FROM vuln_device_matches WHERE kind = 'system'", " stop panoptes\n", "PERFORM public.leave_deleted_gear()", " rm --stop --force opensearch\n", "\nvolume rm fake_opensearch\n", "\ntag registry.example.com/panoptes:dev-previous registry.example.com/panoptes:dev\n", " up --detach --wait"} {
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

// Everything else goes on when nobody looks after the message bus, so the upgrade has to say it.
func TestUpgradeSaysWhenTheBusIsUnguarded(t *testing.T) {
	t.Parallel()
	for _, unguarded := range []bool{false, true} {
		c := newCheckout(t)
		bin, _, _ := strings.Cut(c.path(t), ":")
		if err := os.WriteFile(filepath.Join(bin, "sleep"), []byte("#!/bin/sh\necho \"$1\" >>\"$FAKE/slept\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if unguarded {
			c.write(t, "unguarded", "")
		}
		said, err := c.upgrade(t)
		if err != nil {
			t.Fatalf("unguarded=%v: %v\n%s", unguarded, err, said)
		}
		c.at(t, c.new)
		if got := strings.Contains(said, "nobody looks after the message bus") && strings.Contains(said, "logs nats-auth"); got != unguarded {
			t.Errorf("unguarded=%v, and it says:\n%s", unguarded, said)
		}
		if !strings.Contains(said, "upgraded to "+c.new) {
			t.Errorf("unguarded=%v, and it doesn't say that it's done:\n%s", unguarded, said)
		}
		slept := 0
		if c.has(t, "slept") {
			for _, s := range strings.Fields(read(t, c.fake, "slept")) {
				n, _ := strconv.Atoi(s)
				slept += n
			}
		}
		if want := map[bool]int{true: 180}[unguarded]; slept != want {
			t.Errorf("unguarded=%v, and it waits for %d s, want %d", unguarded, slept, want)
		}
	}
}

// If the registry has the images of the very version, nothing is built. If one of them is from another version, or somebody wants
// to build them, they're built.
func TestUpgradeDownloadsTheImages(t *testing.T) {
	t.Parallel()
	const pull, tag = "\npull --quiet registry.example.com/", "\ntag registry.example.com/"
	for name, tt := range map[string]struct {
		registry func(checkout) string
		args     []string
		pulls    bool
		builds   bool
		says     string
	}{
		"they're there":              {registry: func(c checkout) string { return c.new }, pulls: true, says: "downloading the images"},
		"there are none":             {registry: func(checkout) string { return "" }, pulls: true, builds: true, says: "doesn't have all images"},
		"they're of another version": {registry: func(c checkout) string { return c.old }, pulls: true, builds: true, says: "isn't from this version"},
		"somebody wants to build":    {registry: func(c checkout) string { return c.new }, args: []string{"--build"}, builds: true, says: "building the images"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCheckout(t)
			c.write(t, "registry", tt.registry(c))
			said, err := c.upgrade(t, tt.args...)
			if err != nil || !strings.Contains(said, tt.says) {
				t.Fatalf("%v\n%s", err, said)
			}
			c.at(t, c.new)
			log := read(t, c.fake, "log")
			if got := strings.Contains(log, "\npull "); got != tt.pulls {
				t.Errorf("it downloads: %v, want %v\n%s", got, tt.pulls, log)
			}
			if got := strings.Contains(log, "\nbuildx bake "); got != tt.builds {
				t.Errorf("it builds: %v, want %v\n%s", got, tt.builds, log)
			}
			// Nothing gets its name before all of them are there and are the right ones.
			first := strings.Index(log, tag+"panoptes:1.4.0 registry.example.com/panoptes:dev\n")
			if tt.builds {
				if first >= 0 || strings.Contains(log, tag+"panoptes-worker:sha-") {
					t.Errorf("one that isn't the right one has its name:\n%s", log)
				}
			} else if worker := strings.Index(log, pull+"panoptes-worker:1.4.0\n"); worker < 0 || first < worker || !strings.Contains(log, tag+"panoptes-worker:1.4.0 registry.example.com/panoptes-worker:dev\n") {
				t.Errorf("they don't get their names once all are there:\n%s", log)
			}
			if said, err := c.upgrade(t, "--back"); err != nil {
				t.Errorf("going back: %v\n%s", err, said)
			}
			c.at(t, c.old)
		})
	}
}

// The line can go away while one of the images is on its way. What was running still is, under its own name, and trying again works.
func TestUpgradeWhoseDownloadBreaksOff(t *testing.T) {
	t.Parallel()
	c := newCheckout(t)
	c.write(t, "registry", c.new)
	c.write(t, "no-buildx", "")
	c.write(t, "broken", "^pull .*/panoptes:") // the worker's comes first
	said, err := c.upgrade(t)
	if err == nil || !strings.Contains(said, "Nothing has changed: the version that was running still is.") {
		t.Errorf("%v\n%s", err, said)
	}
	c.at(t, c.old)
	log := read(t, c.fake, "log")
	if !strings.Contains(log, "\npull --quiet registry.example.com/panoptes-worker:1.4.0\n") {
		t.Fatalf("the first one didn't arrive, so this tests nothing:\n%s", log)
	}
	for _, never := range []string{"\ntag registry.example.com/panoptes-worker:1.4.0 ", "\ntag registry.example.com/panoptes-worker:sha-", " up ", " pg_dump ", " stop "} {
		if strings.Contains(log, never) {
			t.Errorf("there's %q, although an image is missing:\n%s", never, log)
		}
	}
	// What's running has its own name again, and nothing is left of the half that came.
	for _, want := range []string{"\ntag registry.example.com/panoptes:dev-running registry.example.com/panoptes:dev\n", "\nrmi registry.example.com/panoptes-worker:1.4.0\n"} {
		if !strings.Contains(log, want) {
			t.Errorf("there's no %q:\n%s", want, log)
		}
	}
	if _, err := os.Stat(filepath.Join(c.dir, ".previous")); err == nil {
		t.Error("there's a way back to a version that was never left")
	}
	c.write(t, "broken", "")
	if said, err := c.upgrade(t); err != nil {
		t.Errorf("trying again: %v\n%s", err, said)
	}
	c.at(t, c.new)
}

// Whoever only downloads has no plugin that builds, and gets back all the same: with the images that were kept, or if somebody has removed
// those, with the registry's.
func TestBackWithoutBuildx(t *testing.T) {
	t.Parallel()
	upgraded := func() checkout {
		c := newCheckout(t)
		c.write(t, "registry", c.new)
		c.write(t, "no-buildx", "")
		if said, err := c.upgrade(t); err != nil {
			t.Fatalf("%v\n%s", err, said)
		}
		return c
	}
	c := upgraded()
	before := read(t, c.fake, "log")
	if said, err := c.upgrade(t, "--back"); err != nil {
		t.Errorf("%v\n%s", err, said)
	}
	c.at(t, c.old)
	log := strings.TrimPrefix(read(t, c.fake, "log"), before)
	if back := strings.Index(log, "\ntag registry.example.com/panoptes:dev-previous registry.example.com/panoptes:dev\n"); back < 0 || strings.Index(log, " up --detach --wait") < back || strings.Contains(log, "\npull ") {
		t.Errorf("it doesn't start what it has kept:\n%s", log)
	}

	c = upgraded()
	c.write(t, "pruned", "")
	c.write(t, "registry", "")
	if said, err := c.upgrade(t, "--back"); err == nil || !strings.Contains(said, "Nothing has changed") {
		t.Errorf("no images anywhere: %v\n%s", err, said)
	}
	c.at(t, c.new)
	c.write(t, "registry", c.old)
	before = read(t, c.fake, "log")
	if said, err := c.upgrade(t, "--back"); err != nil {
		t.Errorf("with the registry's: %v\n%s", err, said)
	}
	c.at(t, c.old)
	if log := strings.TrimPrefix(read(t, c.fake, "log"), before); !strings.Contains(log, "\npull --quiet registry.example.com/panoptes:sha-"+c.old[:12]+"\n") || strings.Contains(log, "\nbuildx bake") {
		t.Errorf("it doesn't download the old version:\n%s", log)
	}
}

// The images of a version come some minutes after its source. Until then, it's the newest version that has them, and not one that has
// to be built here, unless somebody asks for it or never gets images from the registry.
func TestUpgradeWaitsForTheImages(t *testing.T) {
	t.Parallel()
	const old, middle, newest = 0, 1, 2
	for name, tt := range map[string]struct {
		there  []int // the versions that have images
		args   func(newest string) []string
		want   int
		says   string
		builds bool
		stops  bool
	}{
		"the one before has them":  {there: []int{old, middle}, want: middle, says: "so this takes the one before"},
		"the newest has them":      {there: []int{old, middle, newest}, want: newest, says: "upgraded to"},
		"only what's running does": {there: []int{old}, want: old, says: "Try again in half an hour", stops: true},
		"none ever does":           {want: newest, builds: true, says: "building the images"},
		"somebody wants to build":  {there: []int{old, middle}, args: func(string) []string { return []string{"--build"} }, want: newest, builds: true, says: "building the images"},
		"somebody asks for it":     {there: []int{old, middle}, args: func(newest string) []string { return []string{newest} }, want: newest, builds: true, says: "building the images"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCheckout(t)
			origin := git(t, c.top, "remote", "get-url", "origin")
			git(t, origin, "tag", "--delete", "v1.4.0")
			git(t, origin, "commit", "--quiet", "--allow-empty", "--message", "newest")
			versions := []string{c.old, c.new, git(t, origin, "rev-parse", "HEAD")}
			var there strings.Builder
			for _, i := range tt.there {
				there.WriteString(versions[i][:12] + "\n")
			}
			c.write(t, "there", there.String())
			if !tt.builds {
				c.write(t, "registry", versions[tt.want])
			}
			var args []string
			if tt.args != nil {
				args = tt.args(versions[newest])
			}
			said, err := c.upgrade(t, args...)
			if (err != nil) != tt.stops || !strings.Contains(said, tt.says) {
				t.Fatalf("%v\n%s", err, said)
			}
			c.at(t, versions[tt.want])
			log := read(t, c.fake, "log")
			if got := strings.Contains(log, "\nbuildx bake "); got != tt.builds {
				t.Errorf("it builds: %v, want %v\n%s", got, tt.builds, log)
			}
			if tt.stops && (strings.Contains(log, " up ") || strings.Contains(log, " pg_dump ")) {
				t.Errorf("it has begun all the same:\n%s", log)
			}
		})
	}
}

// A new installation goes to the newest version that has images, too. Docker would get older ones than its source, and say nothing.
func TestANewInstallationWaitsForNoImages(t *testing.T) {
	t.Parallel()
	setup := []string{"--address", "192.0.2.10"}
	for name, tt := range map[string]struct {
		there  func(checkout) string
		before func(*testing.T, checkout)
		args   []string
		stays  bool
		own    bool // it's a version that nobody else can have
	}{
		"the newest has none": {there: func(c checkout) string { return c.old }},
		"with other options":  {there: func(c checkout) string { return c.old }, args: []string{"--no-search", "--name", "panoptes.example"}},
		"the newest has them": {there: func(c checkout) string { return c.old[:12] + "\n" + c.new }, stays: true},
		"none ever does":      {there: func(checkout) string { return "" }, stays: true},
		"the registry hangs": {there: func(c checkout) string { return c.old }, stays: true, before: func(t *testing.T, c checkout) {
			t.Helper()
			c.write(t, "hangs", "")
		}},
		"somebody has changed it": {there: func(c checkout) string { return c.old }, stays: true, before: func(t *testing.T, c checkout) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(c.top, "deploy/compose/version"), []byte("mine"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		"it's somebody's own source": {there: func(c checkout) string { return c.old }, stays: true, own: true, before: func(t *testing.T, c checkout) {
			t.Helper()
			git(t, c.top, "commit", "--quiet", "--allow-empty", "--message", "mine")
		}},
		"there's an installation": {there: func(c checkout) string { return c.old }, stays: true, before: func(t *testing.T, c checkout) {
			t.Helper()
			mustSetup(t, c.dir, setup...)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCheckout(t)
			git(t, git(t, c.top, "remote", "get-url", "origin"), "tag", "--delete", "v1.4.0") // it's by its commit then
			git(t, c.top, "pull", "--quiet")
			c.dir = filepath.Join(t.TempDir(), "new")
			if tt.before != nil {
				tt.before(t, c)
			}
			head := git(t, c.top, "rev-parse", "HEAD")
			for _, name := range []string{"down", "missing.panoptes", "missing.panoptes-worker"} { // nothing is here yet
				c.write(t, name, "")
			}
			c.write(t, "registry", c.old)
			if strings.Contains(tt.there(c), c.new) {
				c.write(t, "registry", c.new)
			}
			var there strings.Builder
			for v := range strings.Lines(tt.there(c)) {
				there.WriteString(strings.TrimSpace(v)[:12] + "\n")
			}
			c.write(t, "there", there.String())
			_, said, err := c.run(t, filepath.Join(c.top, "deploy/compose/setup.sh"), append(setup, tt.args...)...)
			if err != nil {
				t.Fatalf("%v\n%s", err, said)
			}
			if !tt.stays {
				head = c.old
			}
			c.at(t, head)
			// It isn't asked about any other version if it doesn't answer.
			if asked := strings.Count(read(t, c.fake, "log"), "manifest inspect "); c.has(t, "hangs") && asked != 1 {
				t.Errorf("a registry that hangs is asked %d times", asked)
			}
			// Docker would run whatever has the right names. So the images of that very source have them, or it says so.
			for _, image := range []string{"panoptes", "panoptes-worker"} {
				tag := "\ntag registry.example.com/" + image + ":sha-" + head[:12] + " registry.example.com/" + image + ":dev\n"
				if got, want := strings.Contains(read(t, c.fake, "log"), tag), strings.Contains(there.String(), head[:12]) && !c.has(t, "hangs"); got != want {
					t.Errorf("it has %s of its own version: %v, want %v\n%s", image, got, want, said)
				}
			}
			if says, want := strings.Contains(said, "couldn't get the images of this version, "+head[:7]), !strings.Contains(there.String(), head[:12]) && !tt.own; says != want {
				t.Errorf("it says that there are none: %v, want %v\n%s", says, want, said)
			}
			if says := strings.Contains(said, "so this takes the one before"); says == tt.stays {
				t.Errorf("it says so: %v, want %v\n%s", says, !tt.stays, said)
			}
			env := read(t, c.dir, ".env")
			if want := !slices.Contains(tt.args, "--no-search"); strings.Contains(env, "COMPOSE_PROFILES='search") != want || !strings.Contains(env, "PANOPTES_MGMT_ADDR='192.0.2.10'") {
				t.Errorf("the settings aren't what was asked for:\n%s", env)
			}
		})
	}
}

// A worker that's turned on later is of the same version as the rest, whatever else has its name here.
func TestAWorkerIsOfTheSameVersion(t *testing.T) {
	t.Parallel()
	c := newCheckout(t)
	c.write(t, "made-from", c.old)
	c.write(t, "made-from.panoptes-worker", "an older version")
	c.write(t, "registry", c.old)
	c.write(t, "there", c.old[:12]+"\n")
	tag := "\ntag registry.example.com/panoptes-worker:sha-" + c.old[:12] + " registry.example.com/panoptes-worker:dev\n"
	for _, tt := range []struct {
		args []string
		want bool
	}{{nil, false}, {[]string{"--worker"}, true}} {
		if _, said, err := c.run(t, filepath.Join(c.top, "deploy/compose/setup.sh"), tt.args...); err != nil {
			t.Fatalf("%v\n%s", err, said)
		}
		if got := strings.Contains(read(t, c.fake, "log"), tag); got != tt.want {
			t.Errorf("with %q, the worker gets the image of the others: %v, want %v", tt.args, got, tt.want)
		}
	}
}

// Pictures take images that weren't needed until then.
func TestPicturesAreOfTheSameVersion(t *testing.T) {
	t.Parallel()
	for option, want := range map[string]bool{"--screenshots": true, "--vnc-pictures": true, "--camera-pictures": true, "--no-screenshots": false} {
		c := newCheckout(t)
		c.write(t, "made-from", c.old)
		c.write(t, "registry", c.old)
		c.write(t, "there", c.old[:12]+"\n")
		script := filepath.Join(c.top, "deploy/compose/setup.sh")
		if _, said, err := c.run(t, script, "--worker"); err != nil {
			t.Fatalf("%v\n%s", err, said)
		}
		before := read(t, c.fake, "log")
		c.write(t, "made-from.panoptes-worker", "an older version")
		if _, said, err := c.run(t, script, option); err != nil {
			t.Fatalf("%s: %v\n%s", option, err, said)
		}
		tag := "\ntag registry.example.com/panoptes-worker:sha-" + c.old[:12] + " registry.example.com/panoptes-worker:dev\n"
		if got := strings.Contains(strings.TrimPrefix(read(t, c.fake, "log"), before), tag); got != want {
			t.Errorf("with %s, the images are looked at: %v, want %v", option, got, want)
		}
	}
}

// Any other version than a release goes by its commit, and without the plugin that builds, there's still a way.
func TestUpgradeToACommit(t *testing.T) {
	t.Parallel()
	c := newCheckout(t)
	origin := git(t, c.top, "remote", "get-url", "origin")
	git(t, origin, "commit", "--quiet", "--allow-empty", "--message", "newer")
	newer := git(t, origin, "rev-parse", "HEAD")
	c.write(t, "no-buildx", "")
	if said, err := c.upgrade(t); err == nil || !strings.Contains(said, "takes the plugin docker buildx") || !strings.Contains(said, "Nothing has changed") {
		t.Errorf("neither downloaded nor built: %v\n%s", err, said)
	}
	c.at(t, c.old)
	c.write(t, "registry", newer)
	if said, err := c.upgrade(t); err != nil {
		t.Errorf("%v\n%s", err, said)
	}
	c.at(t, newer)
	if log := read(t, c.fake, "log"); !strings.Contains(log, "\ntag registry.example.com/panoptes:sha-"+newer[:12]+" registry.example.com/panoptes:dev\n") {
		t.Errorf("it isn't the image of that commit:\n%s", log)
	}
}

// The version from before could show everybody what the index has about people. If it can't be deleted, nothing older starts.
func TestBackWithAnIndexThatStays(t *testing.T) {
	t.Parallel()
	c := newCheckout(t)
	if said, err := c.upgrade(t); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	c.write(t, "volume.opensearch", "")
	c.write(t, "broken", "volume rm")
	log := read(t, c.fake, "log")
	if said, err := c.upgrade(t, "--back"); err == nil || !strings.Contains(said, "the search index can't be deleted") {
		t.Errorf("%v\n%s", err, said)
	}
	c.at(t, c.new)
	if back := strings.TrimPrefix(read(t, c.fake, "log"), log); strings.Contains(back, " up ") || strings.Contains(back, "dev-previous registry.example.com/panoptes:dev\n") {
		t.Errorf("something older has begun:\n%s", back)
	}
	// Panoptes has stopped by then, and somebody starts it again, as it says.
	if err := os.Remove(filepath.Join(c.fake, "off")); err != nil {
		t.Fatal(err)
	}

	// Nobody but its owner can delete one that didn't come with Panoptes.
	c.write(t, "broken", "")
	env := filepath.Join(c.dir, ".env")
	own := strings.Replace(read(t, env), "http://opensearch:9200", "https://search.example:9200", 1)
	if err := os.WriteFile(env, []byte(own), 0o644); err != nil {
		t.Fatal(err)
	}
	if said, err := c.upgrade(t, "--back"); err == nil || !strings.Contains(said, "--index-deleted") {
		t.Errorf("with an index of one's own: %v\n%s", err, said)
	}
	c.write(t, "revision", c.new)
	if said, err := c.upgrade(t, c.old); err == nil || !strings.Contains(said, "your own search index") {
		t.Errorf("the older version by its name, with an index of one's own: %v\n%s", err, said)
	}
	c.at(t, c.new)
	// As long as Panoptes runs, it makes that index again.
	log = read(t, c.fake, "log")
	if said, err := c.upgrade(t, "--back", "--index-deleted"); err == nil || !strings.Contains(said, "Panoptes is still running") {
		t.Errorf("while it's running: %v\n%s", err, said)
	}
	c.at(t, c.new)
	if back := strings.TrimPrefix(read(t, c.fake, "log"), log); strings.Contains(back, " up ") {
		t.Errorf("something older has begun:\n%s", back)
	}
	c.write(t, "off", "")
	if said, err := c.upgrade(t, "--back", "--index-deleted"); err != nil {
		t.Errorf("%v\n%s", err, said)
	}
	c.at(t, c.old)
}

// An older version that can use the data can also be asked for by its name.
func TestAnOlderVersionByItsName(t *testing.T) {
	t.Parallel()
	c := newCheckout(t)
	git(t, c.top, "fetch", "--quiet")
	git(t, c.top, "checkout", "--quiet", "--detach", c.new)
	c.write(t, "revision", c.new)
	c.write(t, "volume.opensearch", "")
	if said, err := c.upgrade(t, c.old); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	c.at(t, c.old)
	log := read(t, c.fake, "log")
	if gone, up := strings.Index(log, "\nvolume rm fake_opensearch\n"), strings.LastIndex(log, " up --detach --wait"); gone < 0 || up < gone {
		t.Errorf("the index is still there for the older version:\n%s", log)
	}
}

// Whatever version is asked for, its own upgrade.sh does the rest. One from before there were people in the search index doesn't know that
// the index has to go, so nobody gets to such a version by its name, also if there's no telling whether it's older.
func TestAVersionFromBeforePeopleByItsName(t *testing.T) {
	t.Parallel()
	before := strings.NewReplacer("forget_the_search() {", "never() {", "|| forget_the_search\n", "|| true\n").Replace(read(t, "upgrade.sh"))
	if strings.Contains(before, "forget_the_search\n") || strings.Count(before, "|| true\n") != 2+strings.Count(read(t, "upgrade.sh"), "|| true\n") {
		t.Fatal("the old version's upgrade.sh still deletes the index, so this tests nothing")
	}
	for name, known := range map[string]bool{"it's older": true, "nobody can tell": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCheckoutFrom(t, "", before)
			git(t, c.top, "fetch", "--quiet")
			git(t, c.top, "checkout", "--quiet", "--detach", c.new)
			if known {
				c.write(t, "revision", c.new)
			} else {
				git(t, c.top, "reflog", "expire", "--expire=all", "--all") // which would say what was checked out when the image was made
			}
			c.write(t, "volume.opensearch", "")
			said, err := c.upgrade(t, c.old)
			if err == nil || !strings.Contains(said, "could show everybody what the search index has about people") || strings.Contains(said, "say what that is: --from <version>") == known {
				t.Errorf("%v\n%s", err, said)
			}
			c.at(t, c.new)
			if log := read(t, c.fake, "log"); strings.Contains(log, " up ") || strings.Contains(log, " stop ") {
				t.Errorf("something older has begun, and the index is still there:\n%s", log)
			}
		})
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

func TestBackKeepsDeletedGearOut(t *testing.T) {
	t.Parallel()
	c := newCheckout(t)
	if said, err := c.upgrade(t); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	c.write(t, "broken", "leave_deleted_gear")
	if said, err := c.upgrade(t, "--back"); err == nil || !strings.Contains(said, "might read deleted gear") {
		t.Fatalf("going back without the choices: %v\n%s", err, said)
	}
	c.at(t, c.new)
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
	if err != nil || !strings.Contains(said, "back at "+c.old) || !strings.Contains(said, `-c "UPDATE vuln_rules SET rules = 0; DELETE FROM vuln_device_matches WHERE kind = 'system'"`) {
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
	if said, err := c.upgrade(t); err != nil || !strings.Contains(said, "The way back from this version is the backup") {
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
	if said, err = c.upgrade(t, "--back", "--restore"); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	c.at(t, c.old)
	if got := read(t, c.fake, "volume.postgres"); got != "the devices\n" {
		t.Errorf("the database has %q", got)
	}
	// The old version here has no backup.yaml.
	if env := read(t, c.dir, ".env"); strings.Contains(said, "every night") || !strings.Contains(env, "COMPOSE_PROFILES='search'\n") {
		t.Errorf("the old version makes no backups by itself, and it says\n%s\nwith the settings\n%s", said, env)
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
