package main

import (
	"embed"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/deploy/install"
)

// The units in testdata/boot stand in for those of an Ubuntu Server with cloud-init: the same names, the
// same order and nothing else. deploy/vm/boots.sh starts the real ones.
//
//go:embed testdata/boot
var standIns embed.FS

const serviceUnit = "panoptes-hostguard.service"

// bootUnits returns the stand-ins together with hostguard's own unit, by name.
func bootUnits(t *testing.T) map[string]string {
	t.Helper()
	units := map[string]string{}
	entries, err := standIns.ReadDir("testdata/boot")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := standIns.ReadFile(path.Join("testdata/boot", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		units[e.Name()] = string(b)
	}
	own, err := install.Files.ReadFile(serviceUnit)
	if err != nil {
		t.Fatal(err)
	}
	units[serviceUnit] = string(own)
	return units
}

// setting returns the words of every line of a unit with this name.
func setting(unit, name string) (words []string) {
	for line := range strings.Lines(unit) {
		if value, ok := strings.CutPrefix(line, name+"="); ok {
			words = append(words, strings.Fields(value)...)
		}
	}
	return words
}

// startsAfter returns what each unit waits for when the system starts, the way systemd.unit(5),
// systemd.service(5), systemd.socket(5) and systemd.target(5) say, with the defaults that aren't in the
// files.
func startsAfter(units map[string]string) map[string][]string {
	after := map[string][]string{}
	wait := func(who, forWhom string) {
		if units[who] != "" && units[forWhom] != "" && !slices.Contains(after[who], forWhom) {
			after[who] = append(after[who], forWhom)
		}
	}
	defaults := func(name string) bool { return !slices.Contains(setting(units[name], "DefaultDependencies"), "no") }
	for name, unit := range units {
		for _, other := range setting(unit, "After") {
			wait(name, other)
		}
		for _, other := range setting(unit, "Before") {
			wait(other, name)
		}
		if !defaults(name) {
			continue
		}
		switch path.Ext(name) {
		case ".service":
			wait(name, "sysinit.target")
			wait(name, "basic.target")
		case ".socket":
			wait(name, "sysinit.target")
			wait("sockets.target", name)
		case ".target":
			needs := slices.Concat(setting(unit, "Wants"), setting(unit, "Requires"))
			for other, text := range units {
				if slices.Contains(slices.Concat(setting(text, "WantedBy"), setting(text, "RequiredBy")), name) {
					needs = append(needs, other)
				}
			}
			for _, other := range needs {
				if defaults(other) {
					wait(name, other)
				}
			}
		}
	}
	return after
}

// circle returns units that wait for each other, if there are any.
func circle(after map[string][]string) []string {
	done := map[string]bool{}
	var trail []string
	var visit func(string) []string
	visit = func(name string) []string {
		if i := slices.Index(trail, name); i >= 0 {
			return append(slices.Clone(trail[i:]), name)
		}
		if done[name] {
			return nil
		}
		trail = append(trail, name)
		for _, next := range slices.Sorted(slices.Values(after[name])) {
			if found := visit(next); found != nil {
				return found
			}
		}
		trail = trail[:len(trail)-1]
		done[name] = true
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(after)) {
		if found := visit(name); found != nil {
			return found
		}
	}
	return nil
}

// TestNothingWaitsInACircle: if units wait for each other, systemd leaves some of them out when the
// system starts. It doesn't matter to it which, and it was the SSH server that had to go once.
func TestNothingWaitsInACircle(t *testing.T) {
	t.Parallel()
	units := bootUnits(t)
	if found := circle(startsAfter(units)); found != nil {
		t.Errorf("these wait for each other: %s", strings.Join(found, " waits for "))
	}

	// The network has to come later than the rules, and so does Docker.
	after := startsAfter(units)
	var waits func(who, forWhom string) bool
	waits = func(who, forWhom string) bool {
		return slices.Contains(after[who], forWhom) || slices.ContainsFunc(after[who], func(next string) bool { return waits(next, forWhom) })
	}
	for _, name := range []string{"systemd-networkd.service", "docker.service"} {
		if !waits(name, serviceUnit) {
			t.Errorf("%s doesn't wait for the rules", name)
		}
	}
	for _, name := range []string{"nftables.service", "ufw.service", "netfilter-persistent.service"} {
		if !waits(serviceUnit, name) {
			t.Errorf("%s could flush the rules after they're in place", name)
		}
	}

	// Without hostguard's own unit there's no circle, and with the unit as it once was, there is.
	delete(units, serviceUnit)
	if found := circle(startsAfter(units)); found != nil {
		t.Fatalf("the stand-ins wait for each other without hostguard already: %q", found)
	}
	units[serviceUnit] = strings.Replace(bootUnits(t)[serviceUnit], "\nDefaultDependencies=no\n", "\n", 1)
	if circle(startsAfter(units)) == nil {
		t.Error("this doesn't find the circle that there was before")
	}
}
