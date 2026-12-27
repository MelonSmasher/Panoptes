package api

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestUsableGearName(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		raw, model, maker, want string
	}{
		"sensible":                 {"sw-north-core-01", "", "", "sw-north-core-01"},
		"trimmed and collapsed":    {"  sw-north\tcore  ", "", "", "sw-north core"},
		"empty":                    {"", "", "", ""},
		"spaces only":              {"   \t\n ", "", "", ""},
		"gateway":                  {"_gateway", "", "", ""},
		"gateway uppercase dotted": {"_GATEWAY.", "", "", ""},
		"outbound":                 {"_outbound", "", "", ""},
		"localdnsstub":             {"_localdnsstub", "", "", ""},
		"localdnsproxy":            {"_localdnsproxy", "", "", ""},
		"localhost":                {"localhost", "", "", ""},
		"localhost domain":         {"localhost.localdomain", "", "", ""},
		"unknown":                  {"unknown", "", "", ""},
		"default":                  {"default", "", "", ""},
		"openwrt":                  {"OpenWrt", "", "", ""},
		"ipv4 address":             {"192.0.2.10", "", "", ""},
		"ipv6 address":             {"2001:db8::1", "", "", ""},
		"own model":                {"X460G2-48p-10G4", "x460g2-48p-10g4", "Extreme Networks", ""},
		"own maker":                {"MikroTik", "CRS326-24G-2S+", "MikroTik", ""},
		"name containing model":    {"north-X460G2-48p-10G4", "X460G2-48p-10G4", "Extreme Networks", "north-X460G2-48p-10G4"},
		"long name cut to 60":      {strings.Repeat("a", 80), "", "", strings.Repeat("a", 59) + "…"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := usableGearName(tc.raw, tc.model, tc.maker); got != tc.want {
				t.Errorf("usableGearName(%q, %q, %q) = %q, want %q", tc.raw, tc.model, tc.maker, got, tc.want)
			}
		})
	}
}

func TestGearNameWithAddressFitsLimit(t *testing.T) {
	t.Parallel()
	addr := "2001:db8:1234:5678:9abc:def0:1234:5678"
	got := gearNameWithAddress(strings.Repeat("s", 60), addr)
	if _, err := checkSettingName(got); err != nil {
		t.Fatalf("gearNameWithAddress produced invalid name %q: %v", got, err)
	}
	if !strings.HasSuffix(got, " ("+addr+")") {
		t.Errorf("got %q, expected address suffix", got)
	}
}

func TestPlanGearNames(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr
	apply := func(all []gearNamed, renames []gearRename) []gearNamed {
		out := slices.Clone(all)
		byID := map[string]int{}
		for i, d := range out {
			byID[d.id] = i
		}
		for _, r := range renames {
			out[byID[r.id]].name = r.to
		}
		return out
	}

	t.Run("gateway gets its own name and settles", func(t *testing.T) {
		t.Parallel()
		all := []gearNamed{{id: "sw1", name: "_gateway", at: ip("192.0.2.1"), auto: true, system: "sw-north-core-01"}}
		got := planGearNames(all)
		want := []gearRename{{id: "sw1", from: "_gateway", to: "sw-north-core-01"}}
		if !slices.Equal(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		if again := planGearNames(apply(all, got)); len(again) != 0 {
			t.Errorf("second pass wasn't idle: %+v", again)
		}
	})

	t.Run("gateway without usable system name falls back to address", func(t *testing.T) {
		t.Parallel()
		all := []gearNamed{
			{id: "sw1", name: "_gateway", at: ip("192.0.2.1"), auto: true, system: ""},
			{id: "sw2", name: "_outbound", at: ip("192.0.2.2"), auto: true, system: "localhost"},
			{id: "sw3", name: "_localdnsstub", at: ip("192.0.2.3"), auto: true, system: "X460G2-48p", model: "X460G2-48p"},
			{id: "sw4", name: "_localdnsproxy", at: ip("192.0.2.4"), auto: true, system: "192.0.2.4"},
		}
		got := planGearNames(all)
		want := []gearRename{
			{id: "sw1", from: "_gateway", to: "192.0.2.1"},
			{id: "sw2", from: "_outbound", to: "192.0.2.2"},
			{id: "sw3", from: "_localdnsstub", to: "192.0.2.3"},
			{id: "sw4", from: "_localdnsproxy", to: "192.0.2.4"},
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		if again := planGearNames(apply(all, got)); len(again) != 0 {
			t.Errorf("second pass wasn't idle: %+v", again)
		}
	})

	t.Run("name with address drops address once nobody else has the name", func(t *testing.T) {
		t.Parallel()
		all := []gearNamed{
			{id: "sw1", name: "sw-lab-11 (192.0.2.50)", at: ip("192.0.2.50"), auto: true, system: "sw-lab-11"},
			{id: "sw2", name: "sw-lab-21 (192.0.2.49)", at: ip("192.0.2.49"), auto: true, system: "sw-lab-21"},
		}
		got := planGearNames(all)
		want := []gearRename{
			{id: "sw1", from: "sw-lab-11 (192.0.2.50)", to: "sw-lab-11"},
			{id: "sw2", from: "sw-lab-21 (192.0.2.49)", to: "sw-lab-21"},
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})

	t.Run("two with same name do not take turns", func(t *testing.T) {
		t.Parallel()
		all := []gearNamed{
			{id: "sw1", name: "192.0.2.10", at: ip("192.0.2.10"), auto: true, system: "sw-access"},
			{id: "sw2", name: "192.0.2.11", at: ip("192.0.2.11"), auto: true, system: "sw-access"},
		}
		got := planGearNames(all)
		want := []gearRename{
			{id: "sw1", from: "192.0.2.10", to: "sw-access"},
			{id: "sw2", from: "192.0.2.11", to: "sw-access (192.0.2.11)"},
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		after := apply(all, got)
		for range 5 {
			if again := planGearNames(after); len(again) != 0 {
				t.Fatalf("duplicates took turns: %+v", again)
			}
		}
	})

	t.Run("holder keeps bare name when second switch arrives", func(t *testing.T) {
		t.Parallel()
		all := []gearNamed{
			{id: "sw1", name: "192.0.2.10", at: ip("192.0.2.10"), auto: true, system: "sw-access"},
			{id: "sw2", name: "sw-access", at: ip("192.0.2.11"), auto: true, system: "sw-access"},
		}
		got := planGearNames(all)
		want := []gearRename{{id: "sw1", from: "192.0.2.10", to: "sw-access (192.0.2.10)"}}
		if !slices.Equal(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		if again := planGearNames(apply(all, got)); len(again) != 0 {
			t.Errorf("second pass wasn't idle: %+v", again)
		}
	})

	t.Run("manual name stays and blocks bare name", func(t *testing.T) {
		t.Parallel()
		all := []gearNamed{
			{id: "sw1", name: "sw-core", at: ip("192.0.2.10"), auto: false, system: "sw-something-else"},
			{id: "sw2", name: "192.0.2.11", at: ip("192.0.2.11"), auto: true, system: "sw-core"},
		}
		got := planGearNames(all)
		want := []gearRename{{id: "sw2", from: "192.0.2.11", to: "sw-core (192.0.2.11)"}}
		if !slices.Equal(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		if again := planGearNames(apply(all, got)); len(again) != 0 {
			t.Errorf("second pass wasn't idle: %+v", again)
		}
	})

	t.Run("swap resolves cleanly in one plan", func(t *testing.T) {
		t.Parallel()
		all := []gearNamed{
			{id: "sw1", name: "sw-a", at: ip("192.0.2.10"), auto: true, system: "sw-b"},
			{id: "sw2", name: "sw-b", at: ip("192.0.2.11"), auto: true, system: "sw-a"},
		}
		got := planGearNames(all)
		want := []gearRename{
			{id: "sw1", from: "sw-a", to: "sw-b"},
			{id: "sw2", from: "sw-b", to: "sw-a"},
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		if again := planGearNames(apply(all, got)); len(again) != 0 {
			t.Errorf("second pass wasn't idle: %+v", again)
		}
	})
}
