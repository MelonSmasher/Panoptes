package cpe

import "testing"

func TestCompareDPKG(t *testing.T) {
	t.Parallel()
	cases := []struct {
		a, b string
		want int
	}{
		// Basic equality and epochs
		{"1.0", "1.0", 0},
		{"0:1.0", "1.0", 0},
		{"00:1.0-0", "1.0-0", 0},
		{"9.6p1-3ubuntu13.5", "1:9.6p1-3ubuntu13.3", -1}, // missing epoch trap
		{"1:9.6p1-3ubuntu13.5", "1:9.6p1-3ubuntu13.3", 1},
		{"1:9.6p1-3ubuntu13.3", "1:9.6p1-3ubuntu13.3", 0},
		{"2:1.0-1", "1:9.9p9-99", 1},

		// Numeric revision ordering
		{"1:9.2p1-2+deb12u2", "1:9.2p1-2+deb12u10", -1},
		{"1:9.6p1-3ubuntu13.5", "1:9.6p1-3ubuntu13.20", -1},
		{"1:8.9p1-3ubuntu0.2", "1:8.9p1-3ubuntu0.10", -1},

		// Tilde (~) sorts before everything, including empty string
		{"1:9.2p1-2~bpo12+1", "1:9.2p1-2", -1},
		{"1:9.2p1-2~~a", "1:9.2p1-2~", -1},
		{"1:9.2p1-2~", "1:9.2p1-2", -1},
		{"1:9.20.30-1~deb13u1", "1:9.20.30-1", -1},
		{"1:9.20.30-1~deb13u1", "1:9.20.30-1~deb13u2", -1},

		// Plus (+) and ESM suffixes sort after base version
		{"1:9.2p1-2", "1:9.2p1-2+deb12u1", -1},
		{"1:8.2p1-4ubuntu0.13", "1:8.2p1-4ubuntu0.13+esm1", -1},
		{"1:8.2p1-4ubuntu0.13+esm3", "1:8.2p1-4ubuntu0.13+esm10", -1},

		// Letters sort before non-letters (punctuation like + and .)
		{"1.0a", "1.0+", -1},
		{"1.0a", "1.0.", -1},
		{"1:9.6", "1:9.6p1", -1},
		{"1:9.6p1", "1:9.6p2", -1},

		// Upstream without revision vs revision "0"
		{"1:9.2p1", "1:9.2p1-0", 0},
		{"1:9.2p1", "1:9.2p1-1", -1},
	}
	for _, tc := range cases {
		if got := CompareDPKG(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareDPKG(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		if got := CompareDPKG(tc.b, tc.a); got != -tc.want {
			t.Errorf("CompareDPKG(%q, %q) = %d, want %d (antisymmetry)", tc.b, tc.a, got, -tc.want)
		}
	}
}

func TestParseDistroBanner(t *testing.T) {
	t.Parallel()
	good := []struct {
		banner string
		want   DistroPackage
	}{
		{
			"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\nKey type: ssh-ed25519",
			DistroPackage{DistroKey{"debian", "bookworm", "openssh"}, "9.2p1-2+deb12u3"},
		},
		{
			// OpenSSH 10.0p1 says that it's 10.0p2, and the package is called what it is.
			"SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u1\r\n",
			DistroPackage{DistroKey{"debian", "trixie", "openssh"}, "10.0p1-7+deb13u1"},
		},
		{
			"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
			DistroPackage{DistroKey{"ubuntu", "noble", "openssh"}, "9.6p1-3ubuntu13.5"},
		},
		{
			"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
			DistroPackage{DistroKey{"ubuntu", "jammy", "openssh"}, "8.9p1-3ubuntu0.10"},
		},
		{
			"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.13+esm4",
			DistroPackage{DistroKey{"ubuntu", "focal", "openssh"}, "8.2p1-4ubuntu0.13+esm4"},
		},
		{
			"SSH-2.0-OpenSSH_7.6p1 Ubuntu-4ubuntu0.7+esm7",
			DistroPackage{DistroKey{"ubuntu", "bionic", "openssh"}, "7.6p1-4ubuntu0.7+esm7"},
		},
		{
			"SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.8",
			DistroPackage{DistroKey{"ubuntu", "resolute", "openssh"}, "10.2p1-2ubuntu3.8"},
		},
	}
	for _, tc := range good {
		got, ok := ParseDistroBanner(tc.banner)
		if !ok || got != tc.want {
			t.Errorf("ParseDistroBanner(%q) = (%+v, %t), want (%+v, true)", tc.banner, got, ok, tc.want)
		}
	}

	// Never healthier than true: release-day builds, backports, FIPS, Raspbian, addenda, non-SSH stay unknown.
	bad := []string{
		"SSH-2.0-OpenSSH_9.2p1 Debian-2",                   // Debian release-day
		"SSH-2.0-OpenSSH_10.0p1 Debian-7",                  // Debian release-day
		"SSH-2.0-OpenSSH_9.2p1 Debian-2~bpo12+1",           // Debian backport
		"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3+salsaci",   // custom suffix
		"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3",           // EOL bullseye
		"SSH-2.0-OpenSSH_9.8p1 Debian-1+deb12u1",           // not bookworm's version
		"SSH-2.0-OpenSSH_10.0p1 Debian-7+deb13u1",          // trixie's says 10.0p2
		"SSH-2.0-OpenSSH_10.6p2 Debian-1+deb14u1",          // forky isn't released
		"SSH-2.0-OpenSSH_9.2p1 Raspbian-2+deb12u2",         // Raspbian derivative
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",           // Ubuntu release-day
		"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3",                   // Ubuntu release-day
		"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0",            // Ubuntu release-day
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20+Fips1",  // Ubuntu FIPS
		"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.fips.0.2.1", // Ubuntu FIPS
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5~22.04.1", // Ubuntu backport
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5 extra",   // VersionAddendum
		"SSH-2.0-OpenSSH_9.6p1",                            // DebianBanner no
		"SSH-2.0-OpenSSH_9.9",                              // RHEL/Alma/Rocky
		"Apache/2.4.58 (Ubuntu)",                           // HTTP
		"",
	}
	for _, b := range bad {
		if got, ok := ParseDistroBanner(b); ok {
			t.Errorf("ParseDistroBanner(%q) = (%+v, true), want false", b, got)
		}
	}
}
