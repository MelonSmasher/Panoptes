package cpe

import (
	"regexp"
	"slices"
	"strings"
)

// QNAP's systems for storage say their release and the number of the build, which goes up by one each day: 5.1.4.2596. QuTS hero has
// an h in front of that, and QuTScloud a c. Each of them counts on its own, and the product says which one it is.
var qnap = []Product{{"qnap", "qts"}, {"qnap", "quts_hero"}, {"qnap", "qutscloud"}}

var (
	qnapVersion = regexp.MustCompile(`^[hc]?(\d{1,2}\.\d{1,2}\.\d{1,2})(?:\.(\d{4}))?$`)
	qnapLetter  = regexp.MustCompile(`^[hc](\d)`)
	// qnapDay is when it was built. That says the number once more, but 4.2.6 has no numbers.
	qnapDay = regexp.MustCompile(`[-_. ]?build[-_ ]?((?:19|20)\d{6})$`)
	// qnapBeta is what the NVD writes next to some builds. Each number is only given out once, so it says that already.
	qnapBeta = regexp.MustCompile(`^beta[-_]?\d*$`)
)

// ofQNAP reports whether it's one of these systems.
func (p Product) ofQNAP() bool { return slices.Contains(qnap, p.Canonical()) }

// QNAPBuild takes a version of one of them apart. The build is empty if it only says the release.
func (p Product) QNAPBuild(version string) (release, build string, ok bool) {
	if !p.ofQNAP() {
		return "", "", false
	}
	m := qnapVersion.FindStringSubmatch(strings.ToLower(version))
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// qnapNumbers returns a version with nothing but its numbers. The day is the fourth one, if there's no other.
func qnapNumbers(version string) string {
	version = qnapLetter.ReplaceAllString(strings.ToLower(version), "$1")
	if start := qnapDay.ReplaceAllString(version, ""); start != version && qnapVersion.MatchString(start) && strings.Count(start, ".") == 3 {
		return start
	}
	return qnapDay.ReplaceAllString(version, ".$1")
}

// qnapBranch returns what gets its repairs together: 5.1, but 4.3.3, 4.3.4 and 4.3.6 each by itself.
func qnapBranch(version string) string {
	numbers := strings.Split(qnapNumbers(version), ".")
	most := 2
	if numbers[0] == "4" && len(numbers) > 1 && (numbers[1] == "2" || numbers[1] == "3") {
		most = 3
	}
	if len(numbers) < most {
		return ""
	}
	for i, n := range numbers[:most] {
		if n, _, _ = strings.Cut(n, "-"); n == "" || strings.Trim(n, "0123456789") != "" {
			return ""
		}
		numbers[i] = n
	}
	return strings.Join(numbers[:most], ".")
}
