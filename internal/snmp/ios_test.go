package snmp

import (
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const catalyst = "Cisco IOS Software [Fuji], Catalyst L3 Switch Software (CAT9K_IOSXE), Version "

func TestWhichIOSRestarts(t *testing.T) {
	t.Parallel()
	if len(iosLLDP) != 1132 {
		t.Errorf("there are %d versions, and Cisco lists 1132", len(iosLLDP))
	}
	for _, test := range []struct {
		descr, version string
		restarts       bool
		fixed          string
	}{
		{catalyst + "16.9.3, RELEASE SOFTWARE (fc2)", "16.9.3", true, "16.9.8"},
		{catalyst + "16.9.7, RELEASE SOFTWARE (fc1)", "16.9.7", true, "16.9.8"},
		{catalyst + "16.9.8, RELEASE SOFTWARE (fc1)", "16.9.8", false, "16.9.8"},
		{catalyst + "16.12.4a, RELEASE SOFTWARE (fc1)", "16.12.4a", true, "16.12.5"},
		{catalyst + "16.12.5b, RELEASE SOFTWARE (fc1)", "16.12.5b", false, "16.12.5"},
		{catalyst + "16.12.3z, RELEASE SOFTWARE (fc1)", "16.12.3z", true, "16.12.5"}, // a rebuild that Cisco doesn't list
		{catalyst + "17.03.02a, RELEASE SOFTWARE (fc1)", "17.3.2a", true, "17.3.3"},
		{catalyst + "17.3.3, RELEASE SOFTWARE (fc1)", "17.3.3", false, "17.3.3"},
		{catalyst + "17.12.4, RELEASE SOFTWARE (fc1)", "17.12.4", false, "17.3.3"},
		{"Cisco IOS Software, IOS-XE Software, Catalyst L3 Switch Software (CAT0K-UNIVERSALK9-M), Version 03.07.04E RELEASE SOFTWARE (fc1)", "3.7.4E", true, ""},
		{"Cisco IOS Software, C0000X Software (C0000X-UNIVERSALK9-M), Version 15.2(7)E3, RELEASE SOFTWARE (fc3)", "15.2(7)E3", true, ""},
		{"Cisco IOS Software, C0000X Software (C0000X-UNIVERSALK9-M), Version 15.2(7)E10, RELEASE SOFTWARE (fc3)", "15.2(7)E10", false, ""},
		{"Cisco Internetwork Operating System Software \r\nIOS (tm) C0000 Software (C0000-I6Q4L2-M), Version 12.1(22)EA14, RELEASE SOFTWARE (fc1)", "12.1(22)EA14", false, ""},
		{"Cisco IOS Software", "", true, ""}, // it doesn't say
	} {
		v := iosVersionOf(penCisco, test.descr)
		if v.version != test.version || v.lldpRestarts() != test.restarts || v.lldpFixed() != test.fixed {
			t.Errorf("%q is %q, restarts: %v, fixed in %q; want %+v", test.descr, v.version, v.lldpRestarts(), v.lldpFixed(), test)
		}
	}
	for descr, pen := range map[string]uint32{
		"Cisco NX-OS(tm) n9000, Software (n9000-dk9), Version 9.2(3), RELEASE SOFTWARE":   penCisco,
		"Cisco IOS XR Software (Cisco ASR9K Series), Version 6.1.1[Default]":              penCisco,
		"SG350-28 28-Port Gigabit Managed Switch":                                         penCisco,
		"a clone that says Cisco IOS Software, Version 15.2(7)E3, and is somebody else's": 99999,
	} {
		if iosVersionOf(pen, descr).lldpRestarts() {
			t.Errorf("%q isn't IOS, and counts", descr)
		}
	}
}

// Nothing of LLDP may ever be asked of a switch that can restart from it, by any way of reading it. Everything else is, and
// once it has another version, so is LLDP.
func TestIOSThatRestartsIsNotAskedForLLDP(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		profile Profile
		descr   string
		careful Careful
		asked   bool
		says    string
	}{
		"found out":                      {ProfileAuto, catalyst + "16.9.3, RELEASE SOFTWARE (fc2)", CarefulAuto, false, "version 16.9.3 of Cisco's software can restart the device when somebody reads its LLDP neighbors (cisco-sa-lldp-dos-sBnuHSjT, CVE-2021-34703); update it to 16.9.8 or newer to see them"},
		"said to be Cisco's":             {ProfileCiscoIOS, catalyst + "17.3.1, RELEASE SOFTWARE (fc2)", CarefulAuto, false, "update it to 17.3.3 or newer to see them"},
		"said to be standard":            {ProfileStandard, catalyst + "17.3.1, RELEASE SOFTWARE (fc2)", CarefulAuto, false, "update it to 17.3.3 or newer to see them"},
		"older, and no version is known": {ProfileAuto, "Cisco IOS Software, C0000X Software, Version 15.2(7)E3, RELEASE SOFTWARE", CarefulAuto, false, "Cisco's Software Checker names the versions"},
		"it doesn't say":                 {ProfileAuto, "Cisco IOS Software", CarefulAuto, false, "it doesn't say which version it has"},
		"somebody wants it all the same": {ProfileAuto, catalyst + "16.9.3, RELEASE SOFTWARE (fc2)", CarefulAnyway, true, ""},
		"one that's fine":                {ProfileAuto, catalyst + "17.12.4, RELEASE SOFTWARE (fc2)", CarefulAuto, true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 0)
				b.sharing = true // the test that people start has a connection of its own
				d := b.add("switch", "cisco-switch")
				d.Profile, d.Careful = test.profile, test.careful
				a := b.agents["switch"]
				views := recorded(t, "cisco-switch")
				for _, v := range views {
					v.Set("1.3.6.1.2.1.1.1.0", snmptest.Str(test.descr)).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.9.1.1208"))
				}
				// Only with a neighbor would it be asked what that says over LLDP-MED.
				views[""].Row(lldpRemTable.entry.String(), "0.1.1", columns{4: snmptest.Int(7), 5: snmptest.Str("a"), 6: snmptest.Int(7), 7: snmptest.Str("1")})
				a.SetViews(views)
				a.SetFaults()
				count := func(under string) int {
					n := 0
					for _, req := range a.Requests() {
						if slices.ContainsFunc(req.OIDs, func(o oid.OID) bool { return o.HasPrefix(oid.MustParse(under)) }) {
							n++
						}
					}
					return n
				}
				b.apply(1, d)
				time.Sleep(26 * time.Hour)
				report, err := b.Test(t.Context(), "switch")
				if err != nil {
					t.Fatal(err)
				}
				if n := count("1.0.8802"); (n > 0) != test.asked {
					t.Errorf("it was asked for LLDP %d times", n)
				}
				if n := count("1.0.8802.1.1.2.1.5.4795"); (n > 0) != test.asked {
					t.Errorf("it was asked for LLDP-MED %d times", n)
				}
				if count("1.3.6.1.4.1.9.9.23") == 0 {
					t.Error("it wasn't asked for CDP")
				}
				at := slices.IndexFunc(report.Checks, func(c Check) bool { return c.Method == envelopev1.Method_METHOD_SNMP_LLDP })
				if c := report.Checks[at]; (c.State == CheckSkipped) == test.asked || !strings.Contains(c.Message, test.says) {
					t.Errorf("the test of it says %+v", c)
				}
				told := func() (all []string) { // since the last time
					for _, r := range b.taken() {
						h := r.Snapshot.GetHeader()
						if h.GetMethod() != envelopev1.Method_METHOD_SNMP_LLDP {
							continue
						}
						for _, e := range h.GetErrors() {
							if strings.HasPrefix(e.GetMessage(), rules.NotAsked) {
								all = append(all, e.GetMessage())
								if !h.GetComplete() {
									t.Error("not asking for it counts as a failure")
								}
							}
						}
					}
					return all
				}
				all := told()
				if (len(all) == 0) != test.asked || len(all) > 0 && !strings.Contains(all[len(all)-1], test.says) {
					t.Errorf("people are told %q", all)
				}

				// Somebody updates it. Its version is read once an hour.
				for _, v := range views {
					v.Set("1.3.6.1.2.1.1.1.0", snmptest.Str(catalyst+"17.12.4, RELEASE SOFTWARE (fc2)"))
				}
				time.Sleep(2 * time.Hour)
				before := count("1.0.8802")
				told()
				time.Sleep(time.Hour)
				if all := told(); count("1.0.8802") == before || len(all) > 0 {
					t.Errorf("after the update, it's asked for LLDP %d times, and people are told %q", count("1.0.8802")-before, all)
				}
			})
		})
	}
}

// Somebody goes back to a version that can restart from it, right after the version was read.
func TestIOSThatWentBackIsNotAskedForLLDP(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		d := b.add("switch", "cisco-switch")
		views := recorded(t, "cisco-switch")
		says := func(version string) {
			for _, v := range views {
				v.Set("1.3.6.1.2.1.1.1.0", snmptest.Str(catalyst+version+", RELEASE SOFTWARE (fc2)")).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.9.1.1208"))
			}
		}
		says("17.12.4")
		a := b.agents["switch"]
		a.SetViews(views)
		began := booted(time.Now().Add(-time.Hour))
		a.SetFaults(running(began))
		asked := func() (n int) {
			for _, req := range a.Requests() {
				if slices.ContainsFunc(req.OIDs, func(o oid.OID) bool { return o.HasPrefix(oid.MustParse("1.0.8802")) }) {
					n++
				}
			}
			return n
		}
		b.apply(1, d)
		time.Sleep(3*time.Hour + 5*time.Minute)
		before := asked()
		says("16.9.3")
		began.set(time.Now())
		time.Sleep(26 * time.Hour)
		if n := asked(); before == 0 || n > before {
			t.Errorf("it was asked for LLDP %d times before, and %d times after", before, n-before)
		}
	})
}
