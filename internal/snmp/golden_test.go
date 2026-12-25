package snmp

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// TestGolden reads every table of the devices in the fixture bank. What comes out is in
// testdata/golden, for people to check line by line. It has to be the same over SNMPv2c and
// SNMPv3, and with a device that only sends a value at a time.
func TestGolden(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*Device){
		"access-switch": func(d *Device) {},
		"router":        func(d *Device) {},
		"old-switch":    func(d *Device) {},
		"cisco-switch": func(d *Device) {
			d.Profile, d.VRFs = ProfileCiscoIOS, []VRF{{Name: "guest"}}
		},
		"exos-stack": func(d *Device) { d.Profile = ProfileExtremeEXOS },
		"exos-old":   func(d *Device) { d.Profile = ProfileExtremeEXOS },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			views := recorded(t, name)
			d := testDevice()
			change(&d)
			read := func(t *testing.T, d Device, faults ...snmptest.Fault) (out string) {
				synctest.Test(t, func(t *testing.T) {
					a := testAgent(t, views)
					a.SetFaults(faults...)
					s := open(t, d, a)
					p := profiles[d.Profile]
					info, _ := s.read(t.Context(), envelopev1.Method_METHOD_SNMP_SYSTEM, p, place{})
					if found := detect(info.GetSnmpSystem()); found != d.Profile {
						t.Errorf("it looks like %q", found)
					}
					s.limits.tried = true // or else it wouldn't be asked yet what it's made of
					for _, m := range p.methods() {
						err := s.collect(t.Context(), m, p, func(c *envelopev1.SnapshotChunk) { out += text(c) + "\n" })
						if err != nil {
							t.Errorf("%v: %v", m, err)
						}
					}
				})
				return strings.TrimSuffix(out, "\n")
			}
			got := read(t, d)
			file := filepath.Join("testdata", "golden", name+".txt")
			if *update {
				if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(string(want), got); diff != "" {
				t.Errorf("not what's in %s (-want +got):\n%s", file, diff)
			}
			if diff := cmp.Diff(got, read(t, overV3(d))); diff != "" {
				t.Errorf("different over SNMPv3 (-v2c +v3):\n%s", diff)
			}
			if diff := cmp.Diff(got, read(t, d, snmptest.AtMost(1))); diff != "" {
				t.Errorf("different when values come one by one (-many +one):\n%s", diff)
			}
		})
	}
}
