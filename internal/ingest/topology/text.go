package topology

import (
	"strings"
	"unicode"
)

// maxText is the longest text that's kept of what a device says.
const maxText = 1024

// Line makes a name from a device fit to store and to show: one line, without characters that can't
// be seen or that change the direction of the others. Whoever types in a name doesn't mean those, and
// two names that look the same should be the same.
func Line(s string) string { return strings.Join(strings.Fields(Text(s)), " ") }

// Text is Line for a description, which can have several lines.
func Text(s string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\r\n", "\n")
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		switch {
		case r == '\n', r == '\r', r == '\u0085', r == '\u2028', r == '\u2029':
			return '\n'
		case r == '\t', r == '\v', r == '\f':
			return ' '
		case r == '\u200C', r == '\u200D': // some scripts, and emoji, need these
			return r
		case unicode.In(r, unicode.Cc, unicode.Cf):
			return -1
		}
		return r
	}, s))
	if len(s) > maxText {
		s = strings.TrimSpace(strings.ToValidUTF8(s[:maxText], ""))
	}
	return s
}
