package feed

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const sampleDebianJSON = `{
  "otherpkg": {"CVE-2999-9999": {"releases": {"bookworm": {"status": "open", "urgency": "high"}}}},
  "openssh": {
    "CVE-2999-0001": {
      "releases": {
        "bookworm": {"status": "resolved", "fixed_version": "1:9.2p1-2+deb12u3", "urgency": "high"}
      }
    },
    "CVE-2999-0002": {
      "releases": {
        "bookworm": {"status": "resolved", "fixed_version": "0", "urgency": "not yet assigned"}
      }
    },
    "CVE-2999-0003": {
      "releases": {
        "bookworm": {"status": "open", "urgency": "medium"}
      }
    },
    "CVE-2999-0004": {
      "releases": {
        "bookworm": {"status": "open", "urgency": "not yet assigned"}
      }
    },
    "CVE-2999-0005": {
      "releases": {
        "bookworm": {"status": "open", "urgency": "high", "nodsa": "Minor issue", "nodsa_reason": "postponed"}
      }
    },
    "CVE-2999-0006": {
      "releases": {
        "bookworm": {"status": "open", "urgency": "unimportant"}
      }
    },
    "CVE-2999-0007": {
      "releases": {
        "bookworm": {"status": "undetermined", "urgency": "not yet assigned"}
      }
    },
    "TEMP-0000001-ABCDEF": {
      "releases": {
        "bookworm": {"status": "open", "urgency": "high"}
      }
    }
  }
}`

const sampleUbuntuOVAL = `<?xml version="1.0" encoding="utf-8"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
  xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
  <definitions>
    <definition id="oval:com.ubuntu.noble:def:1" version="1" class="vulnerability">
      <metadata>
        <title>CVE-2999-0001 on Ubuntu 24.04 (noble)</title>
        <reference source="CVE" ref_id="CVE-2999-0001"/>
      </metadata>
      <criteria>
        <criterion test_ref="oval:com.ubuntu.noble:tst:1" comment="openssh source package in noble, is affected and has been fixed (note: '1:9.6p1-3ubuntu13.3')."/>
        <criterion test_ref="oval:com.ubuntu.noble:tst:99" comment="openssh-ssh1 source package in noble, might be affected and may need fixing."/>
      </criteria>
    </definition>
    <definition id="oval:com.ubuntu.noble:def:2" version="1" class="vulnerability">
      <metadata>
        <title>CVE-2999-0002 on Ubuntu 24.04 (noble)</title>
        <reference source="CVE" ref_id="CVE-2999-0002"/>
      </metadata>
      <criteria>
        <criterion test_ref="oval:com.ubuntu.noble:tst:2" comment="openssh source package in noble, in words that nobody has seen yet."/>
      </criteria>
    </definition>
    <definition id="oval:com.ubuntu.noble:def:3" version="1" class="vulnerability">
      <metadata>
        <title>CVE-2999-0003 on Ubuntu 24.04 (noble)</title>
        <reference source="CVE" ref_id="CVE-2999-0003"/>
      </metadata>
      <criteria>
        <criterion test_ref="oval:com.ubuntu.noble:tst:3" comment="openssh source package in noble, is affected and needs fixing."/>
      </criteria>
    </definition>
    <definition id="oval:com.ubuntu.noble:def:4" version="1" class="vulnerability">
      <metadata>
        <title>CVE-2999-0004 on Ubuntu 24.04 (noble)</title>
        <reference source="CVE" ref_id="CVE-2999-0004"/>
      </metadata>
      <criteria>
        <criterion test_ref="oval:com.ubuntu.noble:tst:4" comment="openssh source package in fips-updates/noble, is affected and has been fixed (note: '1:9.6p1-3ubuntu13.1+Fips1')."/>
      </criteria>
    </definition>
    <definition id="oval:com.ubuntu.noble:def:5" version="1" class="vulnerability">
      <metadata>
        <title>CVE-2999-0005 on Ubuntu 24.04 (noble)</title>
        <reference source="CVE" ref_id="CVE-2999-0005"/>
      </metadata>
      <criteria>
        <criterion test_ref="oval:com.ubuntu.noble:tst:5" comment="openssh source package in esm-infra/noble, might be affected and may need fixing."/>
      </criteria>
    </definition>
    <definition id="oval:com.ubuntu.noble:def:6" version="1" class="vulnerability">
      <metadata>
        <title>CVE-2999-0006 on Ubuntu 24.04 (noble)</title>
        <reference source="CVE" ref_id="CVE-2999-0006"/>
      </metadata>
      <criteria>
        <criterion test_ref="oval:com.ubuntu.noble:tst:6a" comment="openssh source package in noble, is affected and has been fixed (note: '1:9.6p1-3ubuntu13.2')."/>
        <criterion test_ref="oval:com.ubuntu.noble:tst:6b" comment="openssh source package in noble, is affected and has been fixed (note: '1:9.6p1-3ubuntu13.6')."/>
      </criteria>
    </definition>
  </definitions>
  <tests>
    <linux-def:dpkginfo_test id="oval:com.ubuntu.noble:tst:1" version="1" check="at least one">
      <linux-def:object object_ref="oval:com.ubuntu.noble:obj:1"/>
      <linux-def:state state_ref="oval:com.ubuntu.noble:ste:1"/>
    </linux-def:dpkginfo_test>
    <linux-def:dpkginfo_test id="oval:com.ubuntu.noble:tst:6a" version="1" check="at least one">
      <linux-def:object object_ref="oval:com.ubuntu.noble:obj:1"/>
      <linux-def:state state_ref="oval:com.ubuntu.noble:ste:6a"/>
    </linux-def:dpkginfo_test>
    <linux-def:dpkginfo_test id="oval:com.ubuntu.noble:tst:6b" version="1" check="at least one">
      <linux-def:object object_ref="oval:com.ubuntu.noble:obj:1"/>
      <linux-def:state state_ref="oval:com.ubuntu.noble:ste:6b"/>
    </linux-def:dpkginfo_test>
  </tests>
  <objects>
    <linux-def:dpkginfo_object id="oval:com.ubuntu.noble:obj:1" version="1"/>
  </objects>
  <states>
    <linux-def:dpkginfo_state id="oval:com.ubuntu.noble:ste:1" version="1">
      <linux-def:evr datatype="debian_evr_string" operation="less than">1:9.6p1-3ubuntu13.3</linux-def:evr>
    </linux-def:dpkginfo_state>
    <linux-def:dpkginfo_state id="oval:com.ubuntu.noble:ste:6a" version="1">
      <linux-def:evr datatype="debian_evr_string" operation="less than">1:9.6p1-3ubuntu13.2</linux-def:evr>
    </linux-def:dpkginfo_state>
    <linux-def:dpkginfo_state id="oval:com.ubuntu.noble:ste:6b" version="1">
      <linux-def:evr datatype="debian_evr_string" operation="less than">1:9.6p1-3ubuntu13.6</linux-def:evr>
    </linux-def:dpkginfo_state>
  </states>
</oval_definitions>`

func TestReadDebian(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	got, err := ReadDebian(strings.NewReader(sampleDebianJSON), at)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]DistroFix{
		"CVE-2999-0001": {Release: "bookworm", Package: "openssh", CVE: "CVE-2999-0001", Status: DistroFixed, FixedVersion: "1:9.2p1-2+deb12u3"},
		"CVE-2999-0002": {Release: "bookworm", Package: "openssh", CVE: "CVE-2999-0002", Status: DistroNotAffected},
		"CVE-2999-0003": {Release: "bookworm", Package: "openssh", CVE: "CVE-2999-0003", Status: DistroOpen},
		"CVE-2999-0004": {Release: "bookworm", Package: "openssh", CVE: "CVE-2999-0004", Status: DistroIgnored}, // no urgency -> ignored
		"CVE-2999-0005": {Release: "bookworm", Package: "openssh", CVE: "CVE-2999-0005", Status: DistroIgnored}, // postponed / nodsa -> ignored
		"CVE-2999-0006": {Release: "bookworm", Package: "openssh", CVE: "CVE-2999-0006", Status: DistroIgnored}, // unimportant -> ignored
		"CVE-2999-0007": {Release: "bookworm", Package: "openssh", CVE: "CVE-2999-0007", Status: DistroIgnored}, // undetermined -> ignored
	}
	if len(got.Entries) != len(want) {
		t.Fatalf("got %d entries (%+v), want %d", len(got.Entries), got.Entries, len(want))
	}
	for _, e := range got.Entries {
		if w, ok := want[e.CVE]; !ok || e != w {
			t.Errorf("got %+v, want %+v", e, w)
		}
	}
	for _, bad := range []string{"", "[]", "{}", sampleDebianJSON + " trailing", `{"openssh": {`} {
		if _, err := ReadDebian(strings.NewReader(bad), at); err == nil {
			t.Errorf("ReadDebian accepted invalid input %.40q", bad)
		}
	}
}

func TestReadUbuntuOVAL(t *testing.T) {
	t.Parallel()
	got, err := ReadUbuntuOVAL(strings.NewReader(sampleUbuntuOVAL), "noble")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]DistroFix{
		"CVE-2999-0001": {Release: "noble", Package: "openssh", CVE: "CVE-2999-0001", Status: DistroFixed, FixedVersion: "1:9.6p1-3ubuntu13.3"},
		"CVE-2999-0002": {Release: "noble", Package: "openssh", CVE: "CVE-2999-0002", Status: DistroIgnored},
		"CVE-2999-0003": {Release: "noble", Package: "openssh", CVE: "CVE-2999-0003", Status: DistroOpen},
		"CVE-2999-0005": {Release: "noble", Package: "openssh", CVE: "CVE-2999-0005", Status: DistroIgnored},
		"CVE-2999-0006": {Release: "noble", Package: "openssh", CVE: "CVE-2999-0006", Status: DistroFixed, FixedVersion: "1:9.6p1-3ubuntu13.6"}, // highest wins
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries (%+v), want %d", len(got), got, len(want))
	}
	for _, e := range got {
		if w, ok := want[e.CVE]; !ok || e != w {
			t.Errorf("got %+v, want %+v", e, w)
		}
	}
	for _, bad := range []string{"", "<other/>", "<oval_definitions/>", "<oval_definitions><definitions><definition"} {
		if _, err := ReadUbuntuOVAL(strings.NewReader(bad), "noble"); err == nil {
			t.Errorf("ReadUbuntuOVAL accepted invalid XML %.40q", bad)
		}
	}
}

func TestClientDebianAndUbuntuConditional(t *testing.T) {
	t.Parallel()
	ovalBZ2, err := os.ReadFile(filepath.Join("testdata", "ubuntu-oval.xml.bz2"))
	if err != nil {
		t.Fatal(err)
	}
	debGZ := compress(t, sampleDebianJSON)
	lastMod := time.Date(2026, 12, 26, 18, 0, 0, 0, time.UTC)

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var nobleOnly atomic.Bool

	c := against(t, "", func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			old := maxInFlight.Load()
			if cur <= old || maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}
		defer inFlight.Add(-1)

		if r.UserAgent() != userAgent {
			t.Errorf("unexpected User-Agent %q", r.UserAgent())
		}
		switch {
		case r.URL.Path == "/debian":
			if r.Header.Get("If-None-Match") == `"deb-v1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Last-Modified", lastMod.Format(http.TimeFormat))
			w.Header().Set("ETag", `"deb-v1"`)
			_, _ = w.Write(debGZ)
		case strings.HasPrefix(r.URL.Path, "/oval/com.ubuntu."):
			rel := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/oval/com.ubuntu."), ".cve.oval.xml.bz2")
			etag := `"` + rel + `-v1"`
			if nobleOnly.Load() && rel == "noble" {
				etag = `"noble-v2"`
			}
			if r.Header.Get("If-None-Match") == etag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Last-Modified", lastMod.Format(http.TimeFormat))
			w.Header().Set("ETag", etag)
			_, _ = w.Write(ovalBZ2)
		default:
			http.NotFound(w, r)
		}
	})
	base := strings.TrimSuffix(c.kev, "/kev")
	c.debian = base + "/debian"
	c.ubuntu = base + "/oval"

	// Debian full fetch then 304.
	deb, err := c.Debian(t.Context(), time.Time{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(deb.Entries) != 7 || deb.Version != `"deb-v1"` || !deb.AsOf.Equal(lastMod) {
		t.Fatalf("Debian = %+v", deb)
	}
	if _, err := c.Debian(t.Context(), deb.AsOf, deb.Version); !errors.Is(err, ErrNotModified) {
		t.Fatalf("second Debian fetch = %v, want ErrNotModified", err)
	}

	// Ubuntu full fetch (all 5 releases, one at a time) then 304, then single-release change.
	ubu, err := c.Ubuntu(t.Context(), time.Time{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(ubu.Releases) != len(UbuntuReleases) || len(ubu.Entries) != 5 { // the file is noble's, so the other releases have none
		t.Fatalf("Ubuntu releases=%v entries=%d", ubu.Releases, len(ubu.Entries))
	}
	if maxInFlight.Load() != 1 {
		t.Errorf("max concurrent downloads = %d, want 1", maxInFlight.Load())
	}
	if _, err := c.Ubuntu(t.Context(), ubu.AsOf, ubu.Version); !errors.Is(err, ErrNotModified) {
		t.Fatalf("second Ubuntu fetch = %v, want ErrNotModified", err)
	}
	nobleOnly.Store(true)
	partial, err := c.Ubuntu(t.Context(), ubu.AsOf, ubu.Version)
	if err != nil {
		t.Fatal(err)
	}
	if len(partial.Releases) != 1 || partial.Releases[0] != "noble" || len(partial.Entries) != 5 {
		t.Fatalf("partial Ubuntu = releases=%v entries=%d", partial.Releases, len(partial.Entries))
	}
}

func TestReadDebianStreamingMemory(t *testing.T) {
	// Stream ~16 MB of unrelated packages plus openssh and confirm heap stays well below 100 MB.
	var buf bytes.Buffer
	buf.WriteString("{")
	payload := strings.Repeat(`"CVE-2999-9999":{"description":"`+strings.Repeat("x", 400)+`","releases":{"bookworm":{"status":"resolved","fixed_version":"1.0-1"}}},`, 40)
	for i := range 800 {
		buf.WriteString(`"pkg-`)
		buf.WriteString(strings.Repeat("a", 5))
		buf.WriteByte(byte('0' + i%10))
		buf.WriteString(`":{`)
		buf.WriteString(payload[:len(payload)-1])
		buf.WriteString(`},`)
	}
	buf.WriteString(`"openssh":{"CVE-2999-0001":{"releases":{"bookworm":{"status":"resolved","fixed_version":"1:9.2p1-2+deb12u3"}}}}}`)

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, err := ReadDebian(bytes.NewReader(buf.Bytes()), time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if len(got.Entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(got.Entries))
	}
	if after.HeapAlloc > 100<<20 {
		t.Errorf("heap after streaming Debian JSON = %d MB, want < 100 MB", after.HeapAlloc>>20)
	}
}
