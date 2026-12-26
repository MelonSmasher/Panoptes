package deletion

import (
	"bytes"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Whatever contains_any would find in the database is found here, too, wherever it is. Otherwise, a reading would keep it.
func TestAMACAddressInAReading(t *testing.T) {
	t.Parallel()
	const mac = "da:a1:19:00:53:ab"
	m := identity.MustParseMAC(mac)
	const id = "01JFXDEVICE0000000000GONE1"
	s := searchFor([]identity.MAC{identity.MustParseMAC("00:00:5e:00:53:01"), m}, []string{"", "dev-gone", id})
	bare := strings.ReplaceAll(mac, ":", "")
	forms := map[string][]byte{"as bytes": m[:]}
	for name, text := range map[string]string{"colons": mac, "hyphens": strings.ReplaceAll(mac, ":", "-"), "dots": bare[:4] + "." + bare[4:8] + "." + bare[8:], "bare": bare} {
		forms[name], forms[name+", in capitals"] = []byte(text), []byte(strings.ToUpper(text))
	}
	for name, form := range forms {
		for where, raw := range map[string][]byte{
			"alone": form, "at the end": append([]byte("SEP"), form...), "at the beginning": append(bytes.Clone(form), " is it"...),
			"after other digits": append([]byte("0a"), form...), "after a separator": append([]byte("x:"), form...),
		} {
			if !s.in(raw, true) {
				t.Errorf("%s, %s: not found", name, where)
			}
			if got := s.in(raw, false); got != (name == "as bytes") {
				t.Errorf("%s, %s, in a reading that only has bytes: %v", name, where, got)
			}
		}
	}
	for name, raw := range map[string][]byte{
		"nothing": nil, "too short": m[:5], "another one": {0xda, 0xa1, 0x19, 0, 0x53, 0xac}, "another one, written out": []byte("da:a1:19:00:53:ac"),
		"cut off": []byte(mac[:16]), "with a gap": []byte("da:a1:19 00:53:ab"), "a part of an ID": []byte(id[:25]), "another ID": []byte("01JFXDEVICE0000000000STAY1"),
	} {
		if s.in(raw, true) {
			t.Errorf("%s: found", name)
		}
	}
	for _, one := range []string{id, "dev-gone"} {
		if raw := []byte(`{"device_id":"` + one + `"}`); !s.in(raw, true) || s.in(raw, false) {
			t.Errorf("%s isn't found where it can be, or where it can't", one)
		}
	}
}
