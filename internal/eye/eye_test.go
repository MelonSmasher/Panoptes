package eye

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

func TestOneProcessAtATimeUsesTheDirectory(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "state")
	unlock, err := Lock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(dir); !errors.Is(err, ErrRunning) {
		t.Errorf("the second one gets %v", err)
	}
	unlock()
	again, err := Lock(dir)
	if err != nil {
		t.Fatalf("after the first one has gone: %v", err)
	}
	again()
}

func TestAnEyeThatHasNotEnrolledWaits(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "state")
	ctx, cancel := context.WithCancel(t.Context())
	var running sync.WaitGroup
	running.Go(func() {
		if err := Run(ctx, Options{StateDir: dir, GuardDir: t.TempDir(), Log: slog.New(slog.DiscardHandler)}); err != nil {
			t.Errorf("Run returned %v", err)
		}
	})
	waitFor(t, "it says so", func() bool {
		h, err := ReadHealth(dir)
		return err == nil && !h.OK && strings.Contains(h.Message, "hasn't enrolled")
	})
	cancel()
	running.Wait()
}

func TestADamagedIdentityIsAnError(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "identity.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Run(t.Context(), Options{StateDir: dir, GuardDir: t.TempDir(), Log: slog.New(slog.DiscardHandler)}); err == nil {
		t.Error("it runs")
	}
}

func TestHealth(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := ReadHealth(dir); err == nil {
		t.Error("an eye that has never run is healthy")
	}
	if err := writeHealth(dir, true, "collecting"); err != nil {
		t.Fatal(err)
	}
	if h, err := ReadHealth(dir); err != nil || !h.OK || h.Message != "collecting" {
		t.Errorf("got %+v, and the error %v", h, err)
	}
	for name, content := range map[string]string{
		"garbage":          "{",
		"before a restart": `{"ok": true, "written": {"boot_id": "another", "uptime_ns": 1}}`,
		"nothing":          "",
	} {
		if err := os.WriteFile(filepath.Join(dir, healthFile), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if h, err := ReadHealth(dir); err == nil {
			t.Errorf("%s: %+v", name, h)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Errorf("there are %d files left, and the error %v", len(entries), err)
	}
}

func writeGuard(t *testing.T, dir string, state status.State, age time.Duration, vlans ...string) {
	t.Helper()
	now, err := status.Now()
	if err != nil {
		t.Fatal(err)
	}
	now.Uptime -= age
	if err := status.Write(dir, status.Status{State: state, Problem: "for a reason", VLANs: vlans, Checked: now}); err != nil {
		t.Fatal(err)
	}
}

func TestTheSentryLooksEveryTime(t *testing.T) {
	t.Parallel()
	s := &sentry{dir: t.TempDir()}
	state := func() eyev1.GuardState { return guardState(s.check()) }
	s.set([]string{"eno1"}, []string{"eno1", "vlan30"})
	if got := state(); got != eyev1.GuardState_GUARD_STATE_MISSING {
		t.Errorf("without a status: %v", got)
	}
	writeGuard(t, s.dir, status.OK, 0, "vlan30")
	if got := state(); got != eyev1.GuardState_GUARD_STATE_OK {
		t.Errorf("with a good one: %v, %v", got, s.check())
	}
	writeGuard(t, s.dir, status.OK, time.Minute, "vlan30")
	if got := state(); got != eyev1.GuardState_GUARD_STATE_STALE {
		t.Errorf("with an old one: %v", got)
	}
	writeGuard(t, s.dir, status.Failed, 0, "vlan30")
	if got := state(); got != eyev1.GuardState_GUARD_STATE_FAILED {
		t.Errorf("with a failed one: %v", got)
	}
	// It only goes on once somebody has looked at the config again.
	writeGuard(t, s.dir, status.OK, 0, "vlan30")
	s.hold(true)
	if err := s.check(); !errors.Is(err, errHeld) {
		t.Errorf("while it's held: %v", err)
	}
	s.hold(false)
	if err := s.check(); err != nil {
		t.Errorf("once it isn't any more: %v", err)
	}
	for name, may := range map[string]bool{"vlan30": true, "eno1": true, "eno2": false} {
		if err := s.allows(name); (err == nil) != may {
			t.Errorf("sending through %s: %v", name, err)
		}
	}
	// Someone took the VLAN out of the guard's configuration.
	writeGuard(t, s.dir, status.OK, 0, "vlan40")
	if err := s.check(); err == nil || !strings.Contains(err.Error(), "vlan30") {
		t.Errorf("without the VLAN: %v", err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, status.FileName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := state(); got != eyev1.GuardState_GUARD_STATE_MISSING {
		t.Errorf("with garbage: %v", got)
	}
}

func TestLookingAround(t *testing.T) {
	t.Parallel()
	around, err := lookAround([]string{"b", "a", "b"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a", "b"}; !slices.Equal(around.Management, want) {
		t.Errorf("the management interfaces are %v, want %v", around.Management, want)
	}
	if got := around.Egress[netip.MustParseAddr("127.0.0.1")]; got != "lo" {
		t.Errorf("the host reaches itself through %q", got)
	}
}

func TestTheTagsOfVLANs(t *testing.T) {
	t.Parallel()
	vlan := func(name string, id int) netlink.Link {
		return &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: name}, VlanId: id}
	}
	links := []netlink.Link{&netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "eno2"}}, vlan("vlan30", 30), vlan("outer7", 7), vlan("inner9", 9), vlan("moved", 40)}
	// The port of the last one is in another namespace.
	got := tags(links, map[string]string{"vlan30": "eno2", "outer7": "eno2", "inner9": "outer7"})
	if want := map[string]uint32{"vlan30": 30, "outer7": 7, "moved": 40}; !maps.Equal(got, want) {
		t.Errorf("the tags are %v, want %v", got, want)
	}
}

func TestTheCentralServicesAreKnownByAddress(t *testing.T) {
	t.Parallel()
	var d directory
	d.update(t.Context(), []string{"nats://192.0.2.5:4222", "tls://[2001:db8::5]:4222", "https://192.0.2.5:8443", "://", "nats://localhost:1"})
	got := d.addresses()
	for _, want := range []string{"192.0.2.5", "2001:db8::5", "127.0.0.1"} {
		if !slices.Contains(got, netip.MustParseAddr(want)) {
			t.Errorf("%s isn't among %v", want, got)
		}
	}
	// What a name had before stays, whether it can be looked up right now or not.
	d.hosts["localhost"] = append(d.hosts["localhost"], netip.MustParseAddr("192.0.2.99"))
	d.update(t.Context(), []string{"nats://localhost:1"})
	if got := d.addresses(); !slices.Contains(got, netip.MustParseAddr("192.0.2.99")) || slices.Contains(got, netip.MustParseAddr("192.0.2.5")) {
		t.Errorf("after another lookup, it knows %v", got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	d.update(ctx, []string{"nats://localhost:1"})
	if got := d.addresses(); !slices.Contains(got, netip.MustParseAddr("127.0.0.1")) || slices.Contains(got, netip.MustParseAddr("192.0.2.5")) {
		t.Errorf("then it knows %v", got)
	}
}
