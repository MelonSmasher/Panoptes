package match

import (
	"fmt"
	"slices"
	"strings"
)

// Updating reports whether the golden files are to be written.
func Updating() bool { return *update }

// ParseNotices reads a list of makers' notices.
func ParseNotices(list string) error { _, err := parseNotices(list); return err }

// SameRules is for golden files of tests from outside.
var SameRules = sameRules

// ESXiReleases has the names of the releases of ESXi, by their version.
var ESXiReleases = func() map[string][]string {
	m := map[string][]string{}
	for version, list := range esxiReleases {
		for _, r := range list {
			m[version] = append(m[version], fmt.Sprintf("%d %s", r.update, r.name))
		}
	}
	return m
}()

// Summary is a match as the golden files have it.
var Summary = Match.summary

// NoticesThatCount returns what the list says that decides about matches: everything but who says so, and where.
func NoticesThatCount() string {
	var b strings.Builder
	for line := range strings.Lines(noticeList) {
		if f := strings.Split(line, "|"); len(f) >= 7 && !strings.HasPrefix(line, "#") {
			for part := range slices.Values(slices.Concat(f[:5], f[7:])) {
				b.WriteString(strings.TrimSpace(part) + "|")
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}
