package classify

import (
	"testing"
	"time"
)

// What storage announces over mDNS has its version in fields that only make one together.
func TestVersionsThatAreAnnounced(t *testing.T) {
	t.Parallel()
	synology := func(model, major, minor, build string) MDNS {
		return MDNS{Service: "_http._tcp", Name: "files", Text: map[string]string{"vendor": "Synology", "model": model, "version_major": major, "version_minor": minor, "version_build": build}}
	}
	qnap := func(version, day string) MDNS {
		return MDNS{Service: "_qdiscover._tcp", Name: "files", Text: map[string]string{"model": "TS-X99", "displaymodel": "TS-999A", "fwver": version, "fwbuildnum": day}}
	}
	at := func(x MDNS, days int) MDNS {
		x.Origin = Origin{At: time.Date(2020, 1, 5+days, 10, 0, 0, 0, time.UTC)}
		return x
	}
	dsm := synology("DS999+", "9", "8", "98765")
	other := dsm
	other.Service = "_example._tcp"
	for name, tt := range map[string]struct {
		says []MDNS
		want map[string]string
	}{
		"DSM":                        {[]MDNS{dsm}, map[string]string{Maker: "Synology", Model: "DS999+", Firmware: "9.8-98765", OS: "dsm 9.8-98765"}},
		"DSM, twice the same":        {[]MDNS{at(dsm, 0), at(dsm, 1)}, map[string]string{Maker: "Synology", Model: "DS999+", Firmware: "9.8-98765", OS: "dsm 9.8-98765"}},
		"two that contradict":        {[]MDNS{at(dsm, 0), at(synology("DS999+", "9", "9", "99123"), 1)}, map[string]string{Maker: "Synology", Model: "DS999+", OS: "dsm"}},
		"only the build is another":  {[]MDNS{at(dsm, 0), at(synology("DS999+", "9", "8", "98766"), 1)}, map[string]string{Maker: "Synology", Model: "DS999+", OS: "dsm"}},
		"a router":                   {[]MDNS{synology("RT9999ac", "9", "8", "7654")}, map[string]string{Maker: "Synology", Model: "RT9999ac"}},
		"something new":              {[]MDNS{synology("XY999", "9", "8", "98765")}, map[string]string{Maker: "Synology", Model: "XY999"}},
		"a build that isn't one":     {[]MDNS{synology("DS999+", "9", "8", "98765 beta")}, map[string]string{Maker: "Synology", Model: "DS999+"}},
		"in another service":         {[]MDNS{other}, nil},
		"QNAP":                       {[]MDNS{qnap("9.8.7", "20200105")}, map[string]string{Maker: "QNAP", Model: "TS-999A", Firmware: "9.8.7-20200105"}},
		"QNAP, with a letter":        {[]MDNS{qnap("h9.8.7", "20200105")}, map[string]string{Maker: "QNAP", Model: "TS-999A", Firmware: "h9.8.7-20200105"}},
		"QNAP, without a number":     {[]MDNS{qnap("unknown", "20200105")}, map[string]string{Maker: "QNAP", Model: "TS-999A"}},
		"QNAP, and the day is words": {[]MDNS{qnap("9.8.7", "Sunday")}, map[string]string{Maker: "QNAP", Model: "TS-999A"}},
	} {
		d := Default().Classify(Evidence{MDNS: tt.says})
		for _, fact := range []string{Maker, Model, Firmware, OS} {
			got := ""
			if f := d.Fact(fact); f != nil {
				if got = f.Value; f.Version != "" {
					got += " " + f.Version
				}
			}
			if got != tt.want[fact] {
				t.Errorf("%s: the %s is %q, want %q", name, fact, got, tt.want[fact])
			}
		}
	}
}

// The same device can say its version over SNMP as well, and has the whole one there.
func TestVersionsThatAreAnnouncedAndRead(t *testing.T) {
	t.Parallel()
	synology := MDNS{Service: "_http._tcp", Name: "files", Text: map[string]string{"vendor": "Synology", "model": "DS999+", "version_major": "9", "version_minor": "8", "version_build": "98765"}}
	qnap := MDNS{Service: "_qdiscover._tcp", Name: "files", Text: map[string]string{"displaymodel": "TS-999A", "fwver": "9.8.7", "fwbuildnum": "20200105"}}
	for software, tt := range map[string]struct {
		says MDNS
		want string
	}{
		"DSM 9.8-98765 Update 2":            {synology, "Synology, DS999+, 9.8-98765, dsm 9.8-98765"},
		"QTS 9.8.7.6543":                    {qnap, "QNAP, TS-999A, 9.8.7.6543, qts 9.8.7.6543"},
		"QTS 9.8.7.6543 Build 20200105":     {qnap, "QNAP, TS-999A, 9.8.7.6543, qts 9.8.7.6543"},
		"QuTS hero h9.8.7.6543":             {qnap, "QNAP, TS-999A, h9.8.7.6543, quts-hero h9.8.7.6543"},
		"QuTS hero h9.8.7.6543 build 98765": {qnap, "QNAP, TS-999A, h9.8.7.6543, quts-hero h9.8.7.6543"},
	} {
		d := Default().Classify(Evidence{MDNS: []MDNS{tt.says}, Units: []Unit{{Model: tt.says.Text["model"] + tt.says.Text["displaymodel"], Software: software}}})
		if got := told(d); got != tt.want {
			t.Errorf("%s: %s, want %s", software, got, tt.want)
		}
	}
}
