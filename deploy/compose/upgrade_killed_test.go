package compose

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// An upgrade can end at any moment: the host loses power, or somebody presses Ctrl-C. Whoever runs it again
// afterwards has to end up with the new version, and with a way back to the one that worked.
//
// The first version is one that was built as docs/install.md says, so its images don't say which it is.
func TestAnUpgradeThatIsKilledAtAnyStep(t *testing.T) {
	t.Parallel()
	for _, downloads := range []bool{false, true} {
		killedAtAnyStep(t, downloads)
	}
}

// killedAtAnyStep does that with a registry that has the new version's images, or without one, so that they're built.
func killedAtAnyStep(t *testing.T, downloads bool) {
	t.Helper()
	// up is the call that replaces the containers, by whether the first version's images say which it is.
	up, steps := map[bool]int{}, 0
	for _, labeled := range []bool{false, true} {
		whole := newKilledWith(t, labeled, downloads)
		if said, err := whole.run(t, "", 0, ""); err != nil {
			t.Fatalf("without being killed: %v\n%s", err, said)
		}
		calls := strings.Split(strings.TrimSpace(read(t, whole.fake, "calls")), "\n")
		up[labeled] = 1 + slices.IndexFunc(calls, func(call string) bool { return strings.HasSuffix(call, " up --detach --wait") })
		if up[labeled] < 10 {
			t.Fatalf("there are only %d steps:\n%s", len(calls), strings.Join(calls, "\n"))
		}
		if !labeled {
			steps = len(calls)
		}
	}
	type end struct {
		with    string // the signal
		step    int    // the call of Docker that it dies at
		after   string // see testdata/docker-that-dies
		labeled bool   // whether the first version's images say which it is
	}
	ends := []end{
		// It can get as far as only some of the containers.
		{"KILL", up[false], "1", false}, {"KILL", up[false], "panoptes", false}, {"KILL", up[false], "panoptes-worker", false},
		{"KILL", up[true], "1", true}, {"KILL", up[true], "panoptes", true}, {"KILL", up[true], "panoptes-worker", true},
	}
	for step := 1; step <= steps; step++ {
		ends = append(ends, end{"KILL", step, "", false})
		if step%4 == 0 { // after Ctrl-C, it undoes what it can, and that's the same code at every step
			ends = append(ends, end{"INT", step, "", false})
		}
	}
	for _, e := range ends {
		t.Run(fmt.Sprintf("%s at %d %s labeled=%v downloads=%v", e.with, e.step, e.after, e.labeled, downloads), func(t *testing.T) {
			t.Parallel()
			c := newKilledWith(t, e.labeled, downloads)
			if said, err := c.run(t, e.with, e.step, e.after); err == nil {
				t.Fatalf("it wasn't killed:\n%s", said)
			}
			at := read(t, c.fake, "died")
			said, err := c.run(t, "", 0, "")
			if err != nil {
				t.Fatalf("killed at %sand run again: %v\n%s", at, err, said)
			}
			for _, name := range []string{"panoptes", "panoptes-worker"} {
				if got := read(t, c.fake, "runs", name+":dev"); got != name+" of "+c.new+" labeled\n" {
					t.Errorf("killed at %sand run again, it runs %q", at, got)
				}
			}
			said, err = c.run(t, "", 0, "", "--back")
			if err != nil {
				t.Fatalf("killed at %sthere's no way back: %v\n%s", at, err, said)
			}
			c.at(t, c.old)
			for _, name := range []string{"panoptes", "panoptes-worker"} {
				if got := read(t, c.fake, "runs", name+":dev"); !strings.HasPrefix(got, name+" of "+c.old) {
					t.Errorf("killed at %sthe way back leads to %q, want what ran before", at, got)
				}
			}
		})
	}
}

type killed struct{ checkout }

func newKilled(t *testing.T, labeled bool) killed {
	t.Helper()
	return newKilledWith(t, labeled, false)
}

// newKilledWith is one whose registry may have the images of the new version.
func newKilledWith(t *testing.T, labeled, downloads bool) killed {
	t.Helper()
	c := killed{newCheckout(t)}
	c.fake = t.TempDir()
	bin := t.TempDir()
	stand, err := filepath.Abs("testdata/docker-that-dies")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(stand, filepath.Join(bin, "docker")); err != nil {
		t.Fatal(err)
	}
	c.env = append(c.env, "FAKE="+c.fake, "PATH="+bin+":"+os.Getenv("PATH"))
	c.write(t, "created", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)+"\n") // after the source was fetched
	if downloads {
		c.write(t, "registry", c.new+"\n")
	}
	for _, dir := range []string{"names", "runs"} {
		if err := os.Mkdir(filepath.Join(c.fake, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"panoptes", "panoptes-worker"} {
			about := name + " of " + c.old
			if labeled {
				about += " labeled"
			}
			c.write(t, filepath.Join(dir, name+":dev"), about+"\n")
		}
	}
	return c
}

// run upgrades, and has the script die at one of its calls of Docker.
func (c killed) run(t *testing.T, with string, step int, after string, args ...string) (said string, err error) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(c.fake, "calls"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.WithoutCancel(t.Context()), "bash", append([]string{filepath.Join(c.top, "deploy/compose/upgrade.sh"), "--dir", c.dir}, args...)...)
	// A group of its own, so that only the script dies with everything that it runs.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = c.env
	if with != "" {
		cmd.Env = append(cmd.Env, "DIE_WITH="+with, "DIE_AT="+strconv.Itoa(step))
		if after != "" {
			cmd.Env = append(cmd.Env, "AFTER="+after)
		}
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// runs is what a container runs.
func (c killed) runs(t *testing.T, name string) string {
	t.Helper()
	return strings.TrimSpace(read(t, c.fake, "runs", name+":dev"))
}

// Whoever fetches the new source by hand first has nothing else checked out any more. But Git knows what it was
// when the images were made.
func TestUpgradeAfterFetchingTheSourceByHand(t *testing.T) {
	t.Parallel()
	c := newKilled(t, false)
	git(t, c.top, "pull", "--quiet")
	said, err := c.run(t, "", 0, "")
	if err != nil || !strings.Contains(said, "from "+c.old+" to "+c.new) {
		t.Errorf("%v\n%s", err, said)
	}
	if said, err := c.run(t, "", 0, "", "--back"); err != nil {
		t.Errorf("going back: %v\n%s", err, said)
	}
	c.at(t, c.old)

	// Unless it doesn't. Then that's said while there's still time.
	for _, known := range []bool{false, true} {
		c := newKilled(t, false)
		git(t, c.top, "pull", "--quiet")
		git(t, c.top, "reflog", "expire", "--expire=now", "--all")
		var args []string
		if known {
			args = []string{"--from", c.old}
		}
		said, err := c.run(t, "", 0, "", args...)
		if err != nil || strings.Contains(said, "add --from <version>") == known {
			t.Errorf("without a history, and with %q: %v\n%s", args, err, said)
		}
	}
}

// Before it held on to the images of what's running, an upgrade stopped where Docker keeps its images in
// containerd: they were gone once the new ones were built, and the new source stayed checked out.
func TestUpgradeAfterOneThatLostTheImages(t *testing.T) {
	t.Parallel()
	for _, former := range []bool{false, true} {
		c := newKilled(t, false)
		git(t, c.top, "pull", "--quiet")
		stopped := c.new
		c.builtByHand(t, stopped)
		for _, name := range []string{"panoptes", "panoptes-worker"} {
			c.write(t, filepath.Join("names", name+":dev-previous"), name+" of an upgrade long ago\n")
		}
		origin := git(t, c.top, "remote", "get-url", "origin")
		git(t, origin, "commit", "--quiet", "--allow-empty", "--message", "with a remedy")
		c.new = git(t, origin, "rev-parse", "HEAD")
		var args []string
		if former {
			// That's how the script that has stopped goes on, once it has the new source. It takes what it had
			// checked out itself for what's running.
			git(t, c.top, "fetch", "--quiet")
			git(t, c.top, "checkout", "--quiet", "--detach", c.new)
			args = []string{c.new, "--continue", "--from", stopped, "--to", ""}
		}
		said, err := c.run(t, "", 0, "", args...)
		if err != nil || !strings.Contains(said, "from "+c.old+" to "+c.new) || !strings.Contains(said, "An image of what's running is gone") {
			t.Fatalf("%v\n%s", err, said)
		}
		if got := c.runs(t, "panoptes"); got != "panoptes of "+c.new+" labeled" {
			t.Errorf("it runs %q", got)
		}
		if said, err := c.run(t, "", 0, "", "--back"); err != nil || !strings.Contains(said, "takes them again") {
			t.Errorf("going back: %v\n%s", err, said)
		}
		c.at(t, c.old)
		for _, name := range []string{"panoptes", "panoptes-worker"} {
			if got := c.runs(t, name); got != name+" of "+c.old+" labeled" {
				t.Errorf("then it runs %q", got)
			}
		}
	}
}

// builtByHand gives the names to images that somebody has built since. The others are gone then, unless they have
// another name.
func (c killed) builtByHand(t *testing.T, version string) {
	t.Helper()
	for _, name := range []string{"panoptes", "panoptes-worker"} {
		c.write(t, filepath.Join("names", name+":dev"), name+" of "+version+" by hand\n")
	}
}

// Whoever builds the images again after an upgrade takes them away from what's running. The way back is still there.
func TestBackAfterBuildingByHand(t *testing.T) {
	t.Parallel()
	c := newKilled(t, false)
	if said, err := c.run(t, "", 0, ""); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	c.builtByHand(t, c.new)
	if said, err := c.run(t, "", 0, "", "--back"); err != nil || strings.Contains(said, "takes them again") {
		t.Errorf("%v\n%s", err, said)
	}
	c.at(t, c.old)
	if got := c.runs(t, "panoptes"); got != "panoptes of "+c.old {
		t.Errorf("it runs %q", got)
	}

	// If that has to be built again too, and can't be, everything has the name that it had.
	c = newKilled(t, false)
	if said, err := c.run(t, "", 0, ""); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	c.builtByHand(t, c.new)
	if err := os.Remove(filepath.Join(c.fake, "names/panoptes:dev-previous")); err != nil {
		t.Fatal(err)
	}
	c.write(t, "broken", "")
	if said, err := c.run(t, "", 0, "", "--back"); err == nil || !strings.Contains(said, "Nothing has changed") {
		t.Errorf("%v\n%s", err, said)
	}
	c.at(t, c.new)
	if got := strings.TrimSpace(read(t, c.fake, "names", "panoptes:dev")); got != "panoptes of "+c.new+" by hand" {
		t.Errorf("the name is the one of %q", got)
	}
}

// Somebody cleans up, by hand or with a timer. Nothing uses the images of the version before.
func TestBackAfterCleaningUp(t *testing.T) {
	t.Parallel()
	upgraded := func(all bool) killed {
		t.Helper()
		c := newKilled(t, false)
		if said, err := c.run(t, "", 0, ""); err != nil {
			t.Fatalf("%v\n%s", err, said)
		}
		for _, name := range entries(t, filepath.Join(c.fake, "names")) {
			// docker image prune takes what has no name, which is nothing here. With --all, it also takes what no
			// container uses.
			if used, _ := os.ReadFile(filepath.Join(c.fake, "runs", name)); all && string(used) != read(t, c.fake, "names", name) {
				if err := os.Remove(filepath.Join(c.fake, "names", name)); err != nil {
					t.Fatal(err)
				}
			}
		}
		return c
	}
	for all, want := range map[bool]string{false: "", true: " labeled"} {
		c := upgraded(all)
		if got := entries(t, filepath.Join(c.fake, "names")); (len(got) == 2) != all {
			t.Fatalf("after cleaning up (all: %v), there's %q", all, got)
		}
		if said, err := c.run(t, "", 0, "", "--back"); err != nil || strings.Contains(said, "takes them again") != all {
			t.Errorf("after cleaning up (all: %v): %v\n%s", all, err, said)
		}
		c.at(t, c.old)
		if got := c.runs(t, "panoptes"); got != "panoptes of "+c.old+want {
			t.Errorf("after cleaning up (all: %v), it runs %q", all, got)
		}
		if got := entries(t, filepath.Join(c.fake, "names")); slices.ContainsFunc(got, func(name string) bool { return strings.HasSuffix(name, "-running") }) {
			t.Errorf("it leaves %q behind", got)
		}
	}

	// The internet is away, so nothing can be built.
	c := upgraded(true)
	c.write(t, "broken", "")
	if said, err := c.run(t, "", 0, "", "--back"); err == nil || !strings.Contains(said, "Nothing has changed") {
		t.Errorf("without the internet: %v\n%s", err, said)
	}
	c.at(t, c.new)
	if got, named := c.runs(t, "panoptes"), strings.TrimSpace(read(t, c.fake, "names", "panoptes:dev")); got != named || !strings.Contains(got, c.new) {
		t.Errorf("without the internet, it runs %q, and the name is the one of %q", got, named)
	}
}
