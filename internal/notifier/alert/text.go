package alert

import (
	"fmt"
	"html"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Text is a line made of parts: our own words, and what we put between them. Channels decide
// how each kind of part is shown.
type Text []Part

// Part is a piece of a Text.
type Part struct {
	Text string `json:"text"`
	Kind Kind   `json:"kind,omitempty"`
}

// Kind says where a part comes from.
type Kind string

const (
	// Words are our own.
	Words Kind = ""
	// Value is something we've made ourselves from checked data, such as an IP address.
	Value Kind = "value"
	// Foreign text was collected from the network, or typed in by somebody. It can say
	// anything, and only ever leaves here defanged.
	Foreign Kind = "foreign"
)

// maxForeign is how many characters of a foreign text are shown. Hostnames are shorter.
const maxForeign = 200

// Say makes a Text. Strings are our own words.
func Say(parts ...any) Text {
	t := make(Text, len(parts))
	for i, p := range parts {
		switch p := p.(type) {
		case Part:
			t[i] = p
		case string:
			t[i] = Part{Text: p}
		default:
			t[i] = Part{Text: fmt.Sprint(p), Kind: Value}
		}
	}
	return t
}

// From marks text that isn't ours.
func From(s string) Part { return Part{Text: s, Kind: Foreign} }

// Plain returns the text on a single line, without markup. It has no characters that do
// something to whatever shows it, and nothing foreign in it turns into a link or a mention.
func (t Text) Plain() string {
	var b strings.Builder
	for _, p := range t {
		b.WriteString(p.Plain())
	}
	return b.String()
}

// Plain returns the part the way that Text.Plain does.
func (p Part) Plain() string {
	if p.Kind == Foreign {
		return Defang(p.Text)
	}
	return Visible(p.Text)
}

// HTML returns the text as HTML, with everything that isn't our own words in <code>.
func (t Text) HTML() string {
	var b strings.Builder
	for _, p := range t {
		s := html.EscapeString(p.Plain())
		if p.Kind != Words && s != "" {
			s = "<code>" + s + "</code>"
		}
		b.WriteString(s)
	}
	return b.String()
}

// Visible replaces characters that can't be seen, or that change how the ones around them
// are shown, with an escape such as \n or \u202e. That's the way the web UI shows them.
func Visible(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if !strings.ContainsFunc(s, unseen) {
		return s
	}
	runes := []rune(s)
	var b strings.Builder
	for i, r := range runes {
		switch {
		case !unseen(r), inEmoji(runes, i):
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == 0:
			b.WriteString(`\0`)
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r > 0xffff:
			fmt.Fprintf(&b, `\u{%x}`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

func unseen(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Cs,
		unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// inEmoji reports whether an invisible character holds an emoji together.
func inEmoji(runes []rune, i int) bool {
	picture := func(i int) bool {
		return i >= 0 && i < len(runes) && (unicode.Is(unicode.So, runes[i]) || unicode.Is(unicode.Sk, runes[i]) && runes[i] > 0xffff)
	}
	switch runes[i] {
	case '\uFE0F':
		return picture(i - 1)
	case '\u200D':
		return (picture(i-1) || i > 1 && runes[i-1] == '\uFE0F' && picture(i-2)) && picture(i+1)
	}
	return false
}

// Defang makes foreign text safe to show: it's shortened, what can't be seen is made visible,
// and nothing in it looks like a link, an address or a mention any more. Chat programs and
// mail programs turn those into something to click on, or notify people.
//
//	http://login.example.com  →  http[:]//login[.]example[.]com
//	@room                     →  [@]room
func Defang(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if utf8.RuneCountInString(s) > maxForeign {
		s = string([]rune(s)[:maxForeign]) + "…"
	}
	runes := []rune(Visible(s))
	var b strings.Builder
	for i, r := range runes {
		// The end of a sentence is no link.
		inside := i > 0 && i+1 < len(runes) && !unicode.IsSpace(runes[i-1]) && !unicode.IsSpace(runes[i+1])
		switch {
		case slices.Contains(dots, r) && inside, slices.Contains(ats, r),
			r == ':' && (inside && afterWord(runes[:i]) || i+1 < len(runes) && runes[i+1] == '/'):
			b.WriteRune('[')
			b.WriteRune(r)
			b.WriteRune(']')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// What programs take for a dot or an @ in an address. Browsers turn all of these into the
// plain ones.
var (
	dots = []rune{'.', '\u3002', '\uFF0E', '\uFF61', '\u2024', '\uFE52'}
	ats  = []rune{'@', '\uFF20', '\uFE6B'}
)

// afterWord reports whether the text ends in what could be the scheme of a URL. Two letters
// are more likely to be part of a MAC address.
func afterWord(runes []rune) bool {
	n := 0
	for i := len(runes) - 1; i >= 0 && (unicode.IsLetter(runes[i]) || unicode.IsDigit(runes[i])); i-- {
		n++
	}
	return n > 2
}
