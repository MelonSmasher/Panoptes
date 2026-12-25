package hostguard

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

const (
	v4Most, v4Soft = "net.ipv4.neigh.default.gc_thresh3", "net.ipv4.neigh.default.gc_thresh2"
	v6Most, v6Soft = "net.ipv6.neigh.default.gc_thresh3", "net.ipv6.neigh.default.gc_thresh2"
)

// fakeLimits makes a /proc with these limits, and a directory for the status.
func fakeLimits(t *testing.T, values map[string]int) limits {
	t.Helper()
	l := limits{proc: t.TempDir(), dir: t.TempDir()}
	l.boot(t, "the first boot")
	for name, n := range values {
		if err := os.MkdirAll(filepath.Dir(l.path(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		l.set(t, name, n)
	}
	return l
}

func (l limits) boot(t *testing.T, id string) {
	t.Helper()
	path := filepath.Join(l.proc, "sys/kernel/random/boot_id")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(id+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (l limits) set(t *testing.T, name string, n int) {
	t.Helper()
	if err := os.WriteFile(l.path(name), []byte(strconv.Itoa(n)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (l limits) want(t *testing.T, when string, want map[string]int) {
	t.Helper()
	got := map[string]int{}
	for name := range want {
		n, err := l.read(name)
		if err != nil {
			t.Fatal(err)
		}
		got[name] = n
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("%s (-want +got):\n%s", when, diff)
	}
}

func (l limits) mustRaise(t *testing.T, want bool) {
	t.Helper()
	if changed, err := l.raise(); err != nil || changed != want {
		t.Errorf("raise: %t, %v, want %t", changed, err, want)
	}
}

func (l limits) mustPutBack(t *testing.T, want int) {
	t.Helper()
	if back, err := l.putBack(); err != nil || len(back) != want {
		t.Errorf("put back %v, %v, want %d", back, err, want)
	}
	if left, err := os.ReadDir(l.dir); err != nil || len(left) > 0 {
		t.Errorf("it left %v, %v", left, err)
	}
}

func usual() map[string]int {
	return map[string]int{v4Soft: 512, v4Most: 1024, v6Soft: 512, v6Most: 1024}
}

func TestLimitsAreRaisedAndPutBack(t *testing.T) {
	t.Parallel()
	l := fakeLimits(t, usual())
	l.mustRaise(t, true)
	raised := map[string]int{v4Soft: 32768, v4Most: 65536, v6Soft: 32768, v6Most: 65536}
	l.want(t, "raised", raised)
	l.mustRaise(t, false) // so it is after a restart: what they were comes from the file
	list, low, err := l.now()
	want := []status.Limit{{Name: v4Most, Value: 65536, Before: 1024}, {Name: v4Soft, Value: 32768, Before: 512}, {Name: v6Most, Value: 65536, Before: 1024}, {Name: v6Soft, Value: 32768, Before: 512}}
	if diff := cmp.Diff(want, list); diff != "" || low || err != nil {
		t.Errorf("too low %t, %v (-want +got):\n%s", low, err, diff)
	}
	l.mustPutBack(t, 4)
	l.want(t, "put back", usual())
	l.mustPutBack(t, 0)
	if list, low, err := l.now(); err != nil || !low || len(list) != 4 || list[0] != (status.Limit{Name: v4Most, Value: 1024}) {
		t.Errorf("afterwards: %v, too low %t, %v", list, low, err)
	}
}

// Higher ones stay as they are, and a host without IPv6 has only two.
func TestLimitsThatAreHighEnough(t *testing.T) {
	t.Parallel()
	l := fakeLimits(t, map[string]int{v4Soft: 512, v4Most: 200000})
	l.mustRaise(t, true)
	l.want(t, "raised", map[string]int{v4Soft: 32768, v4Most: 200000})
	list, low, err := l.now()
	if diff := cmp.Diff([]status.Limit{{Name: v4Most, Value: 200000}, {Name: v4Soft, Value: 32768, Before: 512}}, list); diff != "" || low || err != nil {
		t.Errorf("too low %t, %v (-want +got):\n%s", low, err, diff)
	}
	l.mustPutBack(t, 1)
	l.want(t, "put back", map[string]int{v4Soft: 512, v4Most: 200000})
	none := fakeLimits(t, nil)
	none.mustRaise(t, false)
	none.mustPutBack(t, 0)
}

// Whoever changes a limit wants it that way, or something of theirs sets it. That's what comes back.
func TestLimitsThatSomebodyElseChanges(t *testing.T) {
	t.Parallel()
	l := fakeLimits(t, usual())
	l.mustRaise(t, true)
	l.set(t, v4Most, 100000) // higher: it stays, now and later
	l.set(t, v6Most, 4096)   // too low: it's raised again
	l.mustRaise(t, true)
	l.want(t, "raised again", map[string]int{v4Soft: 32768, v4Most: 100000, v6Soft: 32768, v6Most: 65536})
	l.set(t, v6Soft, 2048) // after the last check, and just before it's stopped
	l.mustPutBack(t, 2)
	l.want(t, "put back", map[string]int{v4Soft: 512, v4Most: 100000, v6Soft: 2048, v6Most: 4096})
}

// The host starts with its own limits, and what they were before doesn't count any more.
func TestLimitsAfterTheHostHasRestarted(t *testing.T) {
	t.Parallel()
	l := fakeLimits(t, usual())
	l.mustRaise(t, true)
	l.boot(t, "the second boot")
	for name, n := range map[string]int{v4Soft: 32768, v4Most: 65536, v6Soft: 1024, v6Most: 2048} { // somebody has set the first two for good
		l.set(t, name, n)
	}
	l.mustRaise(t, true)
	l.mustPutBack(t, 2)
	l.want(t, "put back", map[string]int{v4Soft: 32768, v4Most: 65536, v6Soft: 1024, v6Most: 2048})
}

// If it can't remember what they were, it leaves them alone, because it couldn't put them back.
func TestLimitsThatCannotBeRemembered(t *testing.T) {
	t.Parallel()
	l := fakeLimits(t, usual())
	l.dir = filepath.Join(l.dir, "nowhere")
	if changed, err := l.raise(); changed || err == nil {
		t.Errorf("raise: %t, %v, want an error", changed, err)
	}
	l.want(t, "left alone", usual())
}
