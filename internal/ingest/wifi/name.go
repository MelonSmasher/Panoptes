package wifi

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// longestName is how many bytes the name of a Wi-Fi has at most, by IEEE 802.11.
const longestName = 32

// IsName says whether something can be the name of a Wi-Fi that people read. By the standard, a name can have any bytes. Those that
// aren't text arrive as U+FFFD from a sign-in server, and that's nobody's name.
func IsName(name string) bool {
	return len(name) <= longestName && utf8.ValidString(name) && strings.TrimSpace(name) != "" &&
		!strings.ContainsFunc(name, func(c rune) bool { return c == utf8.RuneError || !unicode.IsPrint(c) })
}
