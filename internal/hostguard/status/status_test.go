package status

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

func write(t *testing.T, dir string, s Status) {
	t.Helper()
	if err := Write(dir, s); err != nil {
		t.Fatal(err)
	}
}

func TestReadBack(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now, err := Now()
	if err != nil {
		t.Fatal(err)
	}
	want := Status{
		State: OK, RuleSet: "abc", Configuration: "def", VLANs: []string{"vlan10"}, Management: []string{"eno1"}, WorkerBridge: "br0", Checked: now,
		// An eye can do its work all the same.
		NeighborLimits: []Limit{{Name: "net.ipv4.neigh.default.gc_thresh3", Value: 4096, Before: 1024}}, LimitsTooLow: "for a reason",
		Allows: true, Unused: "for another reason",
	}
	write(t, dir, want)
	got, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("status changed (-written +read):\n%s", diff)
	}
	if !got.Guards("vlan10") || got.Guards("vlan20") {
		t.Errorf("Guards is wrong for %v", got.VLANs)
	}

	info, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Errorf("mode %v, want 0644: the eye reads it as another user", info.Mode())
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Errorf("%d files left in the directory, want only the status", len(files))
	}
}

// TestNotFresh covers everything that has to stop an eye.
func TestNotFresh(t *testing.T) {
	t.Parallel()
	now := Moment{Boot: "boot-1", Uptime: time.Hour}
	ago := func(d time.Duration) Moment { return Moment{Boot: "boot-1", Uptime: now.Uptime - d} }
	for name, tc := range map[string]struct {
		s    Status
		want error
	}{
		"just checked":         {Status{State: OK, Checked: ago(0)}, nil},
		"at the age limit":     {Status{State: OK, Checked: ago(MaxAge)}, nil},
		"past the age limit":   {Status{State: OK, Checked: ago(MaxAge + 1)}, ErrStale},
		"from the future":      {Status{State: OK, Checked: ago(-time.Second)}, ErrStale},
		"from before a reboot": {Status{State: OK, Checked: Moment{Boot: "boot-0", Uptime: now.Uptime}}, ErrStale},
		"no boot ID":           {Status{State: OK, Checked: Moment{Uptime: now.Uptime}}, ErrStale},
		"failed just now":      {Status{State: Failed, Problem: "it broke", Checked: ago(0)}, ErrFailed},
		"failed long ago":      {Status{State: Failed, Checked: ago(time.Hour)}, ErrFailed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			write(t, dir, tc.s)
			_, err := read(dir, now)
			if !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
			if tc.s.Problem != "" && !strings.Contains(err.Error(), tc.s.Problem) {
				t.Errorf("error %q doesn't say what the problem is", err)
			}
		})
	}
}

func TestNoUsableFile(t *testing.T) {
	t.Parallel()
	if _, err := Read(t.TempDir()); !errors.Is(err, ErrMissing) {
		t.Errorf("empty directory: %v, want ErrMissing", err)
	}
	if _, err := Read(filepath.Join(t.TempDir(), "nowhere")); !errors.Is(err, ErrMissing) {
		t.Errorf("no directory: %v, want ErrMissing", err)
	}
	// What an eye sees if its host's directory has been deleted, and maybe made anew.
	deleted, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = deleted.Close() }()
	if err := os.Remove(deleted.Name()); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(fmt.Sprintf("/proc/self/fd/%d", deleted.Fd())); !errors.Is(err, ErrMissing) || !strings.Contains(err.Error(), "Restart the eye") {
		t.Errorf("a deleted directory: %v, want ErrMissing and what to do", err)
	}
	for name, content := range map[string]string{
		"empty":         "",
		"cut short":     `{"state": "ok", "checked": {`,
		"no state":      `{}`,
		"unknown state": `{"state": "fine"}`,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, FileName), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := Read(dir); err == nil {
			t.Errorf("%s: accepted as %+v", name, s)
		}
	}
}

// TestReplacedWhole: a reader never catches a write half done.
func TestReplacedWhole(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now, err := Now()
	if err != nil {
		t.Fatal(err)
	}
	statuses := []Status{
		{State: OK, RuleSet: "short", Checked: now},
		{State: OK, RuleSet: strings.Repeat("long", 5000), Checked: now},
	}
	write(t, dir, statuses[0])
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 500 {
			if err := Write(dir, statuses[i%2]); err != nil {
				t.Error(err)
				return
			}
		}
	})
	for range 500 {
		if s, err := read(dir, now); err != nil {
			t.Fatal(err)
		} else if s.RuleSet != statuses[0].RuleSet && s.RuleSet != statuses[1].RuleSet {
			t.Fatalf("read a mix of two statuses: %d bytes of rule set", len(s.RuleSet))
		}
	}
	wg.Wait()
}

// TestDefaultDirIsTheServices: systemd makes the directory, and keeps it when the service
// stops.
func TestDefaultDirIsTheServices(t *testing.T) {
	t.Parallel()
	unit, err := os.ReadFile("../../../deploy/install/panoptes-hostguard.service")
	if err != nil {
		t.Fatal(err)
	}
	if want := "\nStateDirectory=" + strings.TrimPrefix(DefaultDir, "/var/lib/") + "\n"; !strings.Contains(string(unit), want) {
		t.Errorf("the service doesn't have the line %q", strings.TrimSpace(want))
	}
	if strings.Contains(string(unit), "\nRuntimeDirectory=") {
		t.Error("the service has a RuntimeDirectory, which goes away when it stops")
	}
}

// A worker reads what the guard wrote, and one from before says nothing about where a worker gets to.
func TestWhereAWorkerGets(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now, err := Now()
	if err != nil {
		t.Fatal(err)
	}
	in := Network{netip.MustParsePrefix("192.0.2.0/24"), "vlan10"}
	written := Status{State: OK, Checked: now, Host: "scanner", Reach: &Reach{Only: true, Open: []Network{in}}, Connected: []Network{in}}
	if err := Write(dir, written); err != nil {
		t.Fatal(err)
	}
	read, err := Read(dir)
	if err != nil || read.Host != "scanner" || read.Reach == nil || !read.Reach.Only || !slices.Equal(read.Reach.Open, []Network{in}) || !slices.Equal(read.Connected, []Network{in}) {
		t.Errorf("it reads %+v, %v", read, err)
	}
	elsewhere := netip.MustParseAddr("198.51.100.7")
	if read.Reach.Lets(elsewhere) || !read.Reach.Lets(netip.MustParseAddr("192.0.2.7")) {
		t.Error("it gets somewhere else than the guard says")
	}
	written.Reach, written.Connected = nil, nil
	if err := Write(dir, written); err != nil {
		t.Fatal(err)
	}
	if read, err = Read(dir); err != nil || read.Reach != nil || len(read.Connected) != 0 || !read.Reach.Lets(elsewhere) {
		t.Errorf("if the guard says nothing, it's %+v, %v", read.Reach, err)
	}
}
