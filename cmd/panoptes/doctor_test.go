package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/roles"
)

// What the doctor finds is tested in its package. Here, it has nothing to go by.
func TestDoctorNeedsSettings(t *testing.T) {
	t.Parallel()
	code, _, errs := panoptes(t, nil, "doctor")
	if code != 1 || !strings.Contains(errs, "PANOPTES_DB_URL") {
		t.Errorf("doctor without settings exits with %d:\n%s", code, errs)
	}
}

// An installation where nothing answers is one that needs attention, and not a failure of the
// doctor itself: its findings are the whole answer.
func TestDoctorOfABrokenInstallation(t *testing.T) {
	t.Parallel()
	code, out, errs := panoptes(t, map[string]string{
		"PANOPTES_DB_URL": "postgres://nobody@127.0.0.1:1/none", "PANOPTES_NATS_URL": "nats://127.0.0.1:1", "PANOPTES_HEALTH_ADDR": "127.0.0.1:1",
	}, "doctor")
	if code != 1 || errs != "" || !strings.Contains(out, "PROBLEM  database") || !strings.Contains(out, "need attention") {
		t.Errorf("it exits with %d and says\n%s\n%s", code, out, errs)
	}
}

// Nobody would think of turning on what tells them that a disk is filling up.
func TestDisksAreWatchedByDefault(t *testing.T) {
	t.Parallel()
	selected, err := registry.Select(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(selected, func(r roles.Role) bool { return r.Name == "disk" }) {
		t.Error("the role disk only runs when it's named")
	}
}
