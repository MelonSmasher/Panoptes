package vendor

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// Records as their vendors have written them, with words where a version belongs. Some of the longer lists are cut.
func TestWordings(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ statement, want, versions string }{
		"CVE-2026-26951, the repaired one or later, and two of them in one field": {
			`{"vendor":"Dell","product":"PowerProtect Data Domain","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThan":"8.6.1.10, 8.7.0.0 or later","versionType":"semver"},
				{"status":"affected","version":"0","lessThan":"8.3.1.30 or later","versionType":"semver"},{"status":"affected","version":"0","lessThan":"7.13.1.70 or later","versionType":"semver"},
				{"status":"affected","version":"0","lessThan":"2.7.9 with DD OS 8.3.1.30","versionType":"semver"}]}`,
			"[..7.13) branches [7.13..7.13.1.70) [7.14..8.3) branches [8.3..8.3.1.30) [8.4..8.6) branches [8.6..8.6.1.10)",
			"7.13.1.69:likely 7.13.1.70:no 7.13.1.80:no 8.2.0.0:possible 8.3.1.29:likely 8.3.1.30:no 8.3.1.40:no 8.5.0.0:possible 8.6.1.9:likely 8.6.1.10:no 8.7.0.0:no",
		},
		"CVE-2026-79683, with the build, and a letter missing": {
			`{"vendor":"Dell","product":"PowerStore 1000T","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThan":"4.1.0.6-2771237 or late","versionType":"semver"}]}`,
			"[..4.1) branches [4.1..4.1.0.6) closed",
			"4.0.1.3:possible 4.1.0.5:likely 4.1.0.6:no 4.1.0.6-2771237:no",
		},
		"CVE-2026-21423, with words at both ends": {
			`{"vendor":"Dell","product":"PowerScale OneFS","defaultStatus":"unaffected","versions":[{"lessThan":"9.13.0.0 or later","status":"affected","version":"9.11.0.0 through 9.12.0.1","versionType":"semver"},
				{"lessThan":"9.10.1.6 or later","status":"affected","version":"Versions prior to 9.10.1.6","versionType":"semver"}]}`,
			"[9.11.0.0..9.13.0.0) [..9.10) branches [9.10..9.10.1.6) closed",
			"9.5.0.0:possible 9.10.1.5:likely 9.10.1.6:no 9.12.0.1:likely 9.13.0.0:no",
		},
		"CVE-2026-34088, the repaired one of each branch": {
			`{"vendor":"Wikimedia Foundation","product":"MediaWiki","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThan":"1.43.7, 1.44.4, 1.45.2","versionType":"semver"}]}`,
			"[..1.43) branches [1.43..1.43.7) [1.44..1.44.4) [1.45..1.45.2)",
			"1.42.1:possible 1.43.6:likely 1.43.7:no 1.44.3:likely 1.45.1:likely 1.45.2:no 1.46.0:no",
		},
		"CVE-2020-26181, a list that may be of the affected ones": {
			`{"vendor":"Dell","product":"PowerScale OneFS","versions":[{"lessThan":"8.1.2, 8.2.2","status":"affected","version":"unspecified","versionType":"custom"}]}`, "", "8.1.1:no",
		},
		"CVE-2026-91766, from the start of a branch": {
			`{"vendor":"PHP Group","product":"PHP","defaultStatus":"unaffected","versions":[{"status":"affected","version":"8.2.*","lessThan":"8.2.34","versionType":"semver"},
				{"status":"affected","version":"8.3.*","lessThan":"8.3.35","versionType":"semver"}]}`,
			"[8.2..8.2.34) [8.3..8.3.35) closed", "8.1.33:no 8.2.0:likely 8.2.33:likely 8.2.34:no 8.3.34:likely 8.3.35:no",
		},
		"CVE-2023-44247, a branch that never gets a repair": {
			`{"vendor":"fortinet","product":"fortios","defaultStatus":"unknown","versions":[{"status":"affected","version":"6.2.0","versionType":"custom","lessThanOrEqual":"6.2.*"}]}`,
			"[6.2.0..6.3)", "6.0.18:no 6.2.0:likely 6.2.16:likely 6.4.0:no",
		},
		"CVE-2025-59465, every branch that has ended": {
			`{"vendor":"nodejs","product":"node","defaultStatus":"unaffected","versions":[{"version":"20.19.6","status":"affected","lessThanOrEqual":"20.19.6","versionType":"semver"},{"version":"4.0","status":"affected","lessThan":"4.*","versionType":"semver"}]}`,
			"[20.19.6..20.19.6]", "4.9.1:no 20.19.6:likely",
		},
		"CVE-2022-45099, up to the end of a later branch": {
			`{"vendor":"Dell","product":"PowerScale OneFS","defaultStatus":"unaffected","versions":[{"lessThanOrEqual":"9.4.x","status":"affected","version":"8.2.x","versionType":"custom"}]}`,
			"[8.2..9.5) branches closed", "8.1.3:no 9.2.1:possible 9.4.0.9:possible 9.5.0:no",
		},
		"CVE-2025-25042, a sign in front of the end": {
			`{"vendor":"Hewlett Packard Enterprise (HPE)","product":"AOS-CX","defaultStatus":"affected","versions":[{"lessThanOrEqual":"<=10.10.1140","status":"affected","version":"10.10.0000","versionType":"semver"},
				{"lessThanOrEqual":"<=10.13.1070","status":"affected","version":"10.13.0000","versionType":"semver"}]}`,
			"[10.10.0000..10.10.1140] [10.13.0000..10.13.1070]", "10.10.1140:likely 10.10.1141:no 10.13.1070:likely 10.13.1080:no",
		},
		"CVE-2021-35583, a version and prior": {
			`{"vendor":"Oracle Corporation","product":"MySQL Server","versions":[{"status":"affected","version":"8.0.25 and prior"}]}`,
			"[..8.0) branches [8.0..8.0.25]", "5.7.34:possible 8.0.25:likely 8.0.26:no",
		},
		"CVE-2019-17563, from one version to another": {
			`{"vendor":"Apache Software Foundation","product":"Apache Tomcat","versions":[{"status":"affected","version":"9.0.0.M1 to 9.0.29"},{"status":"affected","version":"8.5.0 to 8.5.49"},{"status":"affected","version":"7.0.0 to 7.0.98"}]}`,
			"[9.0.0.m1..9.0.29] [8.5.0..8.5.49] [7.0.0..7.0.98]", "7.0.98:likely 7.0.99:no 8.5.49:likely 9.0.29:likely 9.0.30:no",
		},
		"CVE-2019-10209, a branch before its repair": {
			`{"vendor":"PostgreSQL","product":"postgresql","versions":[{"status":"affected","version":"all 11.x before 11.5"}]}`,
			"[11..11.5)", "10.9:no 11.4:likely 11.5:no",
		},
		"CVE-2019-11251, prior to a version": {
			`{"vendor":"Kubernetes","product":"Kubernetes","versions":[{"status":"affected","version":"prior to 1.13.11"},{"status":"affected","version":"prior to 1.14.7"}]}`,
			"[..1.13) branches [1.13..1.13.11) [1.14..1.14.7)", "1.13.10:likely 1.13.11:no 1.13.12:no 1.14.6:likely 1.14.7:no",
		},
		// What isn't clear.
		"CVE-2026-53478, the last affected one or later": {
			`{"vendor":"Dell","product":"PowerProtect Data Domain","defaultStatus":"unaffected","versions":[{"status":"affected","version":"0","lessThanOrEqual":"8.8.0.0 or later","versionType":"semver"}]}`, "", "8.7.0.0:no",
		},
		"CVE-2025-53591, builds of QNAP": {
			`{"vendor":"QNAP Systems Inc.","product":"QTS","defaultStatus":"unaffected","versions":[{"lessThan":"5.2.7.3256 build 20250913","status":"affected","version":"5.2.x","versionType":"custom"}]}`,
			"[5.2..5.2.7.3256) closed", "5.1.9.2954:no 5.2.6:likely 5.2.7:possible 5.2.7.3255:likely 5.2.7.3256:no 5.3.0.3192:no",
		},
		"before a branch, or before its end": {
			`{"vendor":"PHP Group","product":"PHP","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"8.x","status":"affected"}]}`, "", "7.4.1:no",
		},
		"up to a version, with it or without": {
			`{"vendor":"PHP Group","product":"PHP","versions":[{"version":"up to 8.2.1","status":"affected"},{"version":"through 8.2.1","status":"affected"}]}`, "", "8.2.0:no",
		},
	} {
		var s Statement
		if err := json.Unmarshal([]byte(tt.statement), &s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		read := Read([]Statement{s})
		if got := says(read); got != tt.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tt.want)
		}
		p, ok := s.about()
		if !ok {
			t.Errorf("%s: it's about nothing on the list", name)
		}
		var got []string
		for one := range strings.FieldsSeq(tt.versions) {
			version, _, _ := strings.Cut(one, ":")
			says := "no"
			if m, ok := match.New(match.Service{CPEs: []string{"cpe:2.3:" + p.Part() + ":" + p.Vendor + ":" + p.Name + ":" + version + ":*:*:*:*:*:*:*"}}).Weigh(nil, read); ok {
				says = string(m.Confidence)
			}
			got = append(got, version+":"+says)
		}
		if got := strings.Join(got, " "); got != tt.versions {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tt.versions)
		}
	}
}

// What the import's log counts.
func TestUnclear(t *testing.T) {
	t.Parallel()
	var list []Statement
	if err := json.Unmarshal([]byte(`[
		{"vendor":"Dell","product":"PowerProtect Data Domain","defaultStatus":"unaffected","versions":[{"version":"0","lessThan":"8.6.1.10, 8.7.0.0 or later","status":"affected"},
			{"version":"0","lessThan":"8.3.1.30 or later","status":"affected"},{"version":"0","lessThan":"2.7.9 with DD OS 8.3.1.30","status":"affected"},{"version":"0","lessThanOrEqual":"8.8.0.0 or later","status":"affected"},
			{"version":"something else","status":"unaffected"}]},
		{"vendor":"F5","product":"NGINX Open Source","versions":[{"version":"1da177e4","lessThan":"0a1b2c","status":"affected","versionType":"git"},{"version":"commit","status":"affected"},{"version":"1.25.3","status":"affected"}]},
		{"vendor":"Somebody","product":"Something","versions":[{"version":"some","status":"affected"}]}]`), &list); err != nil {
		t.Fatal(err)
	}
	if got := Unclear(list); got != 2 {
		t.Errorf("it counts %d, want the two of Data Domain that nobody can read", got)
	}
}
