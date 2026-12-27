package match

import (
	"fmt"
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

func TestByDistro(t *testing.T) {
	t.Parallel()
	nobleKey := cpe.DistroKey{Distro: "ubuntu", Release: "noble", Package: "openssh"}
	bookwormKey := cpe.DistroKey{Distro: "debian", Release: "bookworm", Package: "openssh"}

	fixes := map[cpe.DistroKey]PackageFixes{
		nobleKey: BuildPackageFixes([]PackageFixRow{
			{CVE: "CVE-2999-0001", Status: "fixed", FixedVersion: "1:9.6p1-3ubuntu13.3"},
			{CVE: "CVE-2999-0002", Status: "fixed", FixedVersion: "1:9.6p1-3ubuntu13.8"},
			{CVE: "CVE-2999-0003", Status: "not_affected"},
			{CVE: "CVE-2999-0004", Status: "open"},
			{CVE: "CVE-2999-0005", Status: "ignored"},
		}, false),
		bookwormKey: BuildPackageFixes([]PackageFixRow{
			{CVE: "CVE-2999-0001", Status: "fixed", FixedVersion: "1:9.2p1-2+deb12u3"},
			{CVE: "CVE-2999-0002", Status: "fixed", FixedVersion: "1:9.2p1-2+deb12u10"},
			{CVE: "CVE-2999-0003", Status: "not_affected"},
			{CVE: "CVE-2999-0004", Status: "open"},
			{CVE: "CVE-2999-0005", Status: "ignored"},
		}, true), // stale (>7d): repaired still counts, missing never dropped
	}

	sshCPE := "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*"
	baseMatch := func(src Source, caveats ...Caveat) Match {
		conf := Possible
		if len(caveats) == 0 {
			conf = Likely
		}
		return Match{Source: src, CPE: sshCPE, Confidence: conf, Caveats: caveats}
	}

	noble := New(Service{CPEs: []string{sshCPE}, OS: "Ubuntu", Banner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"})

	// 1. Repaired (1:9.6p1-3ubuntu13.5 >= 1:9.6p1-3ubuntu13.3) -> dropped.
	if _, ok := noble.ByDistro(baseMatch(NVD, Packaged), "CVE-2999-0001", fixes); ok {
		t.Error("repaired CVE should be dropped")
	}
	// 2. Unrepaired (1:9.6p1-3ubuntu13.5 < 1:9.6p1-3ubuntu13.8) -> Packaged cleared -> Likely.
	if m, ok := noble.ByDistro(baseMatch(NVD, Packaged), "CVE-2999-0002", fixes); !ok || m.Confidence != Likely || len(m.Caveats) != 0 {
		t.Errorf("unrepaired CVE = (%+v, %t), want Likely with no caveats", m, ok)
	}
	// 3. Unrepaired but also has Client caveat -> Packaged cleared, Client stays -> Possible.
	if m, ok := noble.ByDistro(baseMatch(NVD, Packaged, Client), "CVE-2999-0002", fixes); !ok || m.Confidence != Possible || !slices.Equal(m.Caveats, []Caveat{Client}) {
		t.Errorf("unrepaired client CVE = (%+v, %t), want Possible [client]", m, ok)
	}
	// 4. Not affected -> dropped.
	if _, ok := noble.ByDistro(baseMatch(NVD, Packaged), "CVE-2999-0003", fixes); ok {
		t.Error("not_affected CVE should be dropped")
	}
	// 5. Open + NVD matched -> Likely; Open + Vendor-only -> stays Possible.
	if m, ok := noble.ByDistro(baseMatch(NVD, Packaged), "CVE-2999-0004", fixes); !ok || m.Confidence != Likely {
		t.Errorf("open NVD CVE = (%+v, %t), want Likely", m, ok)
	}
	if m, ok := noble.ByDistro(baseMatch(Vendor, Packaged), "CVE-2999-0004", fixes); !ok || m.Confidence != Possible {
		t.Errorf("open Vendor-only CVE = (%+v, %t), want Possible", m, ok)
	}
	if m, ok := noble.ByDistro(baseMatch(NVD, Packaged, EveryVersion), "CVE-2999-0004", fixes); !ok || m.Confidence != Possible {
		t.Errorf("open EveryVersion CVE = (%+v, %t), want Possible", m, ok)
	}
	// 6. Ignored -> stays Possible.
	if m, ok := noble.ByDistro(baseMatch(NVD, Packaged), "CVE-2999-0005", fixes); !ok || m.Confidence != Possible {
		t.Errorf("ignored CVE = (%+v, %t), want Possible", m, ok)
	}
	// 7. Missing CVE -> never dropped, stays Possible.
	if m, ok := noble.ByDistro(baseMatch(NVD, Packaged), "CVE-2999-9999", fixes); !ok || m.Confidence != Possible {
		t.Errorf("missing CVE = (%+v, %t), want Possible", m, ok)
	}

	// 8. Stale Debian feed: repaired (deb12u5 >= deb12u3) still dropped, missing stays Possible.
	bookworm := New(Service{CPEs: []string{"cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*"}, OS: "Debian", Banner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u5"})
	debMatch := Match{Source: NVD, CPE: "cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*", Confidence: Possible, Caveats: []Caveat{Packaged}}
	if _, ok := bookworm.ByDistro(debMatch, "CVE-2999-0001", fixes); ok {
		t.Error("stale feed repaired CVE should still be dropped")
	}
	if m, ok := bookworm.ByDistro(debMatch, "CVE-2999-9999", fixes); !ok || m.Confidence != Possible {
		t.Errorf("stale feed missing CVE = (%+v, %t), want Possible", m, ok)
	}

	// 9. Release-day build / FIPS / Raspbian / backport stay Possible (never parsed).
	for _, banner := range []string{
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20+Fips1",
		"SSH-2.0-OpenSSH_9.2p1 Debian-2",
		"SSH-2.0-OpenSSH_9.2p1 Debian-2~bpo12+1",
		"SSH-2.0-OpenSSH_9.2p1 Raspbian-2+deb12u3",
	} {
		s := New(Service{CPEs: []string{sshCPE}, OS: "Ubuntu", Banner: banner})
		if m, ok := s.ByDistro(baseMatch(NVD, Packaged), "CVE-2999-0001", fixes); !ok || m.Confidence != Possible {
			t.Errorf("ambiguous banner %q = (%+v, %t), want Possible", banner, m, ok)
		}
	}

	// 10. Mixed epochs refuse comparison -> stay Possible.
	mixed := map[cpe.DistroKey]PackageFixes{
		nobleKey: BuildPackageFixes([]PackageFixRow{
			{CVE: "CVE-2999-0001", Status: "fixed", FixedVersion: "1:9.6p1-3ubuntu13.3"},
			{CVE: "CVE-2999-0002", Status: "fixed", FixedVersion: "2:9.6p1-3ubuntu13.4"},
		}, false),
	}
	if m, ok := noble.ByDistro(baseMatch(NVD, Packaged), "CVE-2999-0001", mixed); !ok || m.Confidence != Possible {
		t.Errorf("mixed epochs = (%+v, %t), want Possible", m, ok)
	}

	// 11. Two ports on the same host with different patch revisions have distinct Keys.
	a := New(Service{CPEs: []string{sshCPE}, OS: "Ubuntu", Banner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.2"})
	b := New(Service{CPEs: []string{sshCPE}, OS: "Ubuntu", Banner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"})
	if a.Key() == b.Key() {
		t.Error("services with different distro patch revisions share Software.Key()")
	}
}

// Debian 13 calls its package 10.0p1, and its sshd says 10.0p2. Whoever compares that finds every server repaired.
func TestByDistroOnDebian13(t *testing.T) {
	t.Parallel()
	fixes := map[cpe.DistroKey]PackageFixes{{Distro: "debian", Release: "trixie", Package: "openssh"}: BuildPackageFixes([]PackageFixRow{
		{CVE: "CVE-2999-0001", Status: "fixed", FixedVersion: "1:10.0p1-7+deb13u1"},
		{CVE: "CVE-2999-0002", Status: "fixed", FixedVersion: "1:10.0p1-7+deb13u2"},
		{CVE: "CVE-2999-0003", Status: "fixed", FixedVersion: "4.7p1-9"}, // one of Debian's has no epoch
	}, false)}
	s := New(Service{CPEs: []string{"cpe:2.3:a:openbsd:openssh:10.0:p2:*:*:*:*:*:*"}, OS: "Debian", Banner: "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u1"})
	for cve, want := range map[string]string{"CVE-2999-0001": "none", "CVE-2999-0002": "likely []", "CVE-2999-0003": "possible [packaged]"} {
		got := "none"
		if m, ok := s.ByDistro(Match{Source: NVD, CPE: "cpe:2.3:a:openbsd:openssh:10.0:p2:*:*:*:*:*:*", Confidence: Possible, Caveats: []Caveat{Packaged}}, cve, fixes); ok {
			got = fmt.Sprint(m.Confidence, " ", m.Caveats)
		}
		if got != want {
			t.Errorf("%s: %s, want %s", cve, got, want)
		}
	}
}

// What a scan has seen of Terrapin counts more than the banner, and an old feed only for versions that repair something.
func TestByDistroWhatCountsMore(t *testing.T) {
	t.Parallel()
	const name = "cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*"
	rows := []PackageFixRow{{CVE: terrapin, Status: "fixed", FixedVersion: "1:9.2p1-2+deb12u2"}, {CVE: "CVE-2999-0002", Status: "not_affected"}, {CVE: "CVE-2999-0003", Status: "open"}}
	for what, tt := range map[string]struct {
		terrapin  Exposure
		stale     bool
		cve, want string
	}{
		"repaired":                     {Unseen, false, terrapin, "none"},
		"repaired, and it shows that":  {Closed, false, terrapin, "none"},
		"repaired, and it's open":      {Open, false, terrapin, "possible [packaged]"},
		"repaired, by an old feed":     {Unseen, true, terrapin, "none"},
		"not affected":                 {Unseen, false, "CVE-2999-0002", "none"},
		"not affected, by an old feed": {Unseen, true, "CVE-2999-0002", "possible [packaged]"},
		"not repaired":                 {Unseen, false, "CVE-2999-0003", "likely []"},
		"not repaired, by an old feed": {Unseen, true, "CVE-2999-0003", "possible [packaged]"},
	} {
		s := New(Service{CPEs: []string{name}, OS: "Debian", Banner: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u5", SSH: SSHState{Terrapin: tt.terrapin}})
		got := "none"
		fixes := map[cpe.DistroKey]PackageFixes{{Distro: "debian", Release: "bookworm", Package: "openssh"}: BuildPackageFixes(rows, tt.stale)}
		if m, ok := s.ByDistro(Match{Source: NVD, CPE: name, Confidence: Possible, Caveats: []Caveat{Packaged}}, tt.cve, fixes); ok {
			got = fmt.Sprint(m.Confidence, " ", m.Caveats)
		}
		if got != tt.want {
			t.Errorf("%s: %s, want %s", what, got, tt.want)
		}
	}
}

// Whoever has Ubuntu installs Ubuntu's package, and the newest one that repairs something ends the most.
func TestRepairOfAPackage(t *testing.T) {
	t.Parallel()
	rows := []PackageFixRow{
		{CVE: "CVE-2999-0001", Status: "fixed", FixedVersion: "1:9.6p1-3ubuntu13.3"}, {CVE: "CVE-2999-0002", Status: "fixed", FixedVersion: "1:9.6p1-3ubuntu13.9"},
		{CVE: "CVE-2999-0003", Status: "fixed", FixedVersion: "1:9.6p1-3ubuntu13.10"}, {CVE: "CVE-2999-0004", Status: "open"}, {CVE: "CVE-2999-0005", Status: "fixed", FixedVersion: "4.7p1-9"},
	}
	for name, tt := range map[string]struct {
		has  string
		cves []string
		want string
	}{
		"behind":                            {"9.6p1-3ubuntu13.2", []string{"CVE-2999-0001", "CVE-2999-0002"}, "1:9.6p1-3ubuntu13.10 ends 2"},
		"some have no repair":               {"9.6p1-3ubuntu13.9", []string{"CVE-2999-0003", "CVE-2999-0004", "CVE-2999-0005"}, "1:9.6p1-3ubuntu13.10 ends 1"},
		"the newest ends none of them":      {"9.6p1-3ubuntu13.9", []string{"CVE-2999-0004"}, " ends 0"},
		"it has the newest one":             {"9.6p1-3ubuntu13.10", []string{"CVE-2999-0004"}, " ends 0"},
		"a CVE that nobody has an entry of": {"9.6p1-3ubuntu13.2", []string{"CVE-2999-9999"}, " ends 0"},
	} {
		p := cpe.DistroPackage{DistroKey: cpe.DistroKey{Distro: "ubuntu", Release: "noble", Package: "openssh"}, Version: tt.has}
		version, ends := BuildPackageFixes(rows, false).Repair(p, tt.cves)
		if got := fmt.Sprint(version, " ends ", len(ends)); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}
