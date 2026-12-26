package cpe

import "testing"

func TestReadESXi(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]ESXiVersion{
		"8.0.3-build-24585383":      {"8.0", 3, 24585383, "8.0.3-24585383"}, // as a host says it
		"8.0.3-24585383":            {"8.0", 3, 24585383, "8.0.3-24585383"},
		"9.0.2-build-25595025":      {"9.0", 2, 25595025, "9.0.2-25595025"},
		"6.7.0-build-8169922":       {"6.7", 0, 8169922, "6.7.0-8169922"},
		"ESXi80U3d-24585383":        {"8.0", 3, 24585383, "8.0.3-24585383"}, // as VMware does
		"ESXi70U3sq-23794019":       {"7.0", 3, 23794019, "7.0.3-23794019"},
		"ESXi80U3-24022510":         {"8.0", 3, 24022510, "8.0.3-24022510"},
		"ESXi80a-20842819":          {"8.0", 0, 20842819, "8.0.0-20842819"},
		"ESXi_7.0.0-1.20.16321839":  {"7.0", 0, 16321839, "7.0.0-16321839"},
		"ESXi_7.0.1-0.0.16850804":   {"7.0", 1, 16850804, "7.0.1-16850804"},
		"ESXi-9.0.2.0100-25595025":  {"9.0", 2, 25595025, "9.0.2.0100-25595025"},
		" 8.0 ":                     {"8.0", 0, 0, "8.0"},
		"9.1.x.x":                   {"9.1", 0, 0, "9.1"},
		"9.0.2.0100":                {"9.0", 2, 0, "9.0.2.0100"},
		"10.0.1-build-30000001":     {"10.0", 1, 30000001, "10.0.1-30000001"},
		"ESXi670-202102401-SG":      {}, // that's a patch, and no build
		"ESXi 8.0U3i":               {},
		"6.7 before ESXi670-202001": {},
		"8":                         {},
		"8.0.3-":                    {},
		"8.0.3-build-":              {},
		"8.0.3-build-1.2":           {},
		"":                          {},
	} {
		if got, ok := ReadESXi(s); got != want || ok != (want != ESXiVersion{}) {
			t.Errorf("%q is %+v, %t; want %+v", s, got, ok, want)
		}
	}
}

func TestESXiVersions(t *testing.T) {
	t.Parallel()
	// Builds are numbered by time, so the last build of update 2 comes after the first one of update 3. Whether that means anything, the
	// line says.
	inOrder := []string{"6.7", "6.7.0-17499825", "7.0", "7.0.0-15843807", "7.0.3-24784741", "8.0", "8.0.1", "8.0.3", "8.0.3-24022510", "8.0.2-24585300", "8.0.3-24585383", "9.0.2.0", "9.0.2.0100", "9.0.0.0-24755229", "9.0.2-25595025", "9.1-25370933", "10.0"}
	for i, a := range inOrder[1:] {
		if ParseVersion(ESXi, inOrder[i]).Compare(ParseVersion(ESXi, a)) != -1 {
			t.Errorf("%s doesn't come before %s", inOrder[i], a)
		}
	}
	for s, want := range map[string]struct {
		line     int
		numbered bool
	}{"6.7.3-14320388": {0, false}, "7.0.3-24784741": {3, false}, "8.0.0-20513097": {0, false}, "8.0.2-24585300": {2, false}, "9.0.2-25595025": {0, true}, "10.0.1-30000001": {0, true}} {
		if v, ok := ReadESXi(s); !ok || v.Line() != want.line || v.Numbered() != want.numbered {
			t.Errorf("%s is %+v, line %d, numbered %t; want %+v", s, v, v.Line(), v.Numbered(), want)
		}
	}
	if n := (Name{Part: "o", Vendor: "vmware", Product: "vsphere_esxi", Version: "8.0.3-24585383"}).Normalize(); n.String() != "cpe:2.3:o:vmware:esxi:8.0.3-24585383:*:*:*:*:*:*:*" || ESXi.Part() != "o" {
		t.Errorf("it's called %s", n)
	}
}
