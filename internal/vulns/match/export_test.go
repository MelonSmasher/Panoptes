package match

import (
	"slices"
	"strings"
)

// Updating reports whether the golden files are to be written.
func Updating() bool { return *update }

// ParseNotices reads a list of makers' notices.
func ParseNotices(list string) error { _, err := parseNotices(list); return err }

// SameRules is for golden files of tests from outside.
var SameRules = sameRules

// Summary is a match as the golden files have it.
var Summary = Match.summary

// NoticesThatCount returns what the list says that decides about matches: everything but who says so, and where.
func NoticesThatCount() string {
	var b strings.Builder
	for line := range strings.Lines(noticeList) {
		if f := strings.Split(line, "|"); len(f) == 7 && !strings.HasPrefix(line, "#") {
			for part := range slices.Values(f[:5]) {
				b.WriteString(strings.TrimSpace(part) + "|")
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}
