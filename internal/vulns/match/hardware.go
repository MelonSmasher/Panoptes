package match

import (
	"regexp"
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// makers are names of companies that the NVD uses for the same machines.
var makers = map[string]string{"hpe": "hp", "poly": "polycom", "hanwha": "hanwhavision"}

func makerOf(p cpe.Product) string {
	if name := makers[p.Vendor]; name != "" {
		return name
	}
	return p.Vendor
}

// plainModel leaves out how a model is written: "SoundPoint IP 331" and soundpoint_ip_331 are the same.
func plainModel(name string) string {
	return strings.NewReplacer("_", "-", " ", "-").Replace(strings.ToLower(name))
}

// sameModel reports whether two names only differ in how they're written. The NVD has vvx500 and vvx_500.
func sameModel(a, b string) bool {
	return strings.ReplaceAll(a, "-", "") == strings.ReplaceAll(b, "-", "")
}

// sameMachines are names that the NVD has for one machine.
var sameMachines = map[string]string{"integrated-dell-remote-access-controller-9": "idrac9"}

// hpNumber is the product number at the end of the NVD's name for one of HP's printers: laserjet_enterprise_mfp_m528_1pv64a, or
// just 1pv64a. Some have a star after it, by mistake.
var hpNumber = regexp.MustCompile(`^(?:.*-)?([a-z0-9]{5}a)[*\x00]?$`)

// aristaNumber is what the NVD keeps of the number that a switch of Arista's is ordered by: 7280sr3-48yc8 for DCS-7280SR3-48YC8-F. The last
// letter is for the way that the air goes.
var aristaNumber = regexp.MustCompile(`^(?:[dc]cs-)?(.+?)(?:-[fr])?$`)

// hardware reports whether a device is the machine that a criterion means. A name that only goes on after the other one, as
// "P3265" does with "P3265-LV", may be the same or not. Any other name is another machine.
func hardware(is cpe.Product, want cpe.Name) result {
	doubt := result{truth: unknown, platform: true, doubt: true}
	if is.Vendor == junos.Vendor && want.Vendor == junos.Vendor {
		// Its machines go by their series: a record names EX Series, and a device says EX3400-48P.
		a, ok := cpe.ReadJuniper(is.Name)
		b, ok2 := cpe.ReadJuniper(want.Product)
		switch same, known := a.Is(b); {
		case !ok || !ok2 || !known:
			return doubt
		case same:
			return result{truth: true_, platform: true}
		}
		return no
	}
	a, b := plainModel(is.Name), plainModel(want.Product)
	if m := hpNumber.FindStringSubmatch(b); m != nil && makerOf(is) == "hp" {
		b = m[1]
	}
	if is.Vendor == aristaEOS.Vendor {
		a, b = aristaNumber.ReplaceAllString(a, "$1"), aristaNumber.ReplaceAllString(b, "$1")
	}
	if name := sameMachines[b]; name != "" {
		b = name
	}
	goesOn := func(long, short string) bool {
		rest, ok := strings.CutPrefix(long, short)
		return ok && rest != "" && strings.ContainsAny(rest[:1], "-(/")
	}
	switch {
	case makerOf(is) != makerOf(want.Key()):
		return no
	case sameModel(a, b) && (specific(want.Version) || specific(want.Update)):
		return doubt // it's only about some of them, by a number that nobody has asked for
	case sameModel(a, b):
		return result{truth: true_, platform: true}
	case goesOn(a, b), goesOn(b, a):
		return doubt
	}
	return no
}

// evaluateEach is for a device that's known to be one of several models. It has what all of them have. What only some of
// them have is possible. A stack is all of its models, so it has what any of them has.
func (s Software) evaluateEach(configurations []Configuration) (Match, bool) {
	var m Match
	some, all := false, true
	for _, model := range s.models {
		one := s
		one.models = []cpe.Product{model}
		got, ok := one.evaluate(configurations)
		if !ok {
			all = false
			continue
		}
		if !some || s.stack && surer(got, m) || !s.stack && m.Confidence == Likely && got.Confidence == Possible {
			m = got
		}
		some = true
	}
	if some && !all && !s.stack {
		m.Confidence, m.Caveats = Possible, append(slices.Clone(m.Caveats), Model)
	}
	return m, some
}

// surer reports whether a match says more than another one of the same CVE.
func surer(a, b Match) bool {
	switch {
	case a.Confidence != b.Confidence:
		return a.Confidence == Likely
	case a.Platform != b.Platform:
		return a.Platform == Confirmed
	}
	return len(a.Caveats) < len(b.Caveats)
}

// modelsOf reads the names of the machines that a device can be.
func modelsOf(list []string) []cpe.Product {
	var out []cpe.Product
	for _, s := range list {
		if n, err := cpe.Parse(s); err == nil && n.Part == "h" && !slices.Contains(out, n.Key()) {
			out = append(out, n.Key())
		}
	}
	return out
}
