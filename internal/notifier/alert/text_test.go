package alert

import (
	"regexp"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
)

func TestVisible(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                                  "",
		"Front Desk Printer":                "Front Desk Printer",
		"büro-drucker 打印机":                  "büro-drucker 打印机",
		"a\r\nBcc: b":                       `a\r\nBcc: b`,
		"a\tb\x00c\x1b[31m\u0085":           `a\tb\0c\x1b[31m\x85`,
		"nas\u202egnp.exe":                  `nas\u202egnp.exe`,
		"zero\u200bwidth\u2028line":         `zero\u200bwidth\u2028line`,
		"tag\U000E0041":                     `tag\u{e0041}`,
		"hangul\u3164filler":                `hangul\u3164filler`,
		"\xff\xfebad":                       "\uFFFDbad",
		"family \U0001F468\u200D\U0001F469": "family \U0001F468\u200D\U0001F469",
		"heart \u2764\uFE0F":                "heart \u2764\uFE0F",
		"joined\u200Dletters\uFE0F":         `joined\u200dletters\ufe0f`,
	} {
		if got := Visible(in); got != want {
			t.Errorf("Visible(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDefang(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("ä", maxForeign+1)
	for in, want := range map[string]string{
		"Front Desk Printer":        "Front Desk Printer",
		"login.example.com":         "login[.]example[.]com",
		"http://login.example.com/": "http[:]//login[.]example[.]com/",
		"www.example.com.":          "www[.]example[.]com.",
		"Acme Inc. printer":         "Acme Inc. printer",
		"Lobby: left":               "Lobby: left",
		"@room":                     "[@]room",
		"hey @room":                 "hey [@]room",
		"@everyone and @here":       "[@]everyone and [@]here",
		"ops@example.com":           "ops[@]example[.]com",
		"@alice:example.org":        "[@]alice[:]example[.]org",
		"#room:example.org":         "#room[:]example[.]org",
		"matrix:u/alice:example":    "matrix[:]u/alice[:]example",
		"tel:5550100":               "tel[:]5550100",
		"02:00:5e:00:53:01":         "02:00:5e:00:53:01",
		"example\u3002com":          "example[\u3002]com",
		"example\uFF0Ecom":          "example[\uFF0E]com",
		"\uFF20room":                "[\uFF20]room",
		"exam\u200bple.com":         `exam\u200bple[.]com`,
		"a\r\nb":                    `a\r\nb`,
		"<!channel> *bold* `x`":     "<!channel> *bold* `x`",
		long:                        strings.Repeat("ä", maxForeign) + "…",
	} {
		if got := Defang(in); got != want {
			t.Errorf("Defang(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTextAsHTML(t *testing.T) {
	t.Parallel()
	text := Say("New device: ", From("<img src=x onerror=alert(1)>&`</code>"), " at ", Part{"192.0.2.7", Value}, " & more")
	want := "New device: <code>&lt;img src=x onerror=alert(1)&gt;&amp;`&lt;/code&gt;</code> at <code>192.0.2.7</code> &amp; more"
	if got := text.HTML(); got != want {
		t.Errorf("HTML = %q\nwant   %q", got, want)
	}
	if got, want := text.Plain(), "New device: <img src=x onerror=alert(1)>&`</code> at 192.0.2.7 & more"; got != want {
		t.Errorf("Plain = %q, want %q", got, want)
	}
}

// Anything that a program could take for a link or a mention.
var live = regexp.MustCompile(`(?i)://|@(room|here|everyone|channel|[a-z0-9])|[^\s\p{Z}\[]\.[^\s\p{Z}\]]|\bwww\.\S`)

func checkSafe(t *testing.T, in, got string) {
	t.Helper()
	if !utf8.ValidString(got) || strings.ContainsAny(got, "\r\n\x00") {
		t.Errorf("Defang(%q) = %q, which isn't one line of text", in, got)
	}
	runes := []rune(got)
	for i, r := range runes {
		if unseen(r) && !inEmoji(runes, i) || unicode.IsControl(r) {
			t.Errorf("Defang(%q) = %q, which has an invisible %U in it", in, got, r)
		}
	}
	if m := live.FindString(got); m != "" {
		t.Errorf("Defang(%q) = %q, where %q still works", in, got, m)
	}
	// Each character turns into 10 at the most: an escape such as \u{10ffff}.
	if n := len(runes); n > 10*maxForeign+1 {
		t.Errorf("Defang made %d characters out of %q", n, in)
	}
}

func FuzzDefang(f *testing.F) {
	for _, s := range []string{
		"", "login.example.com", "http://a.b", "@room", "a@b.c", "x\u202e.\u200b.y", "..", "a..b", ". .", "://", "a://b", ":@.",
		"\u2764\uFE0F.\U0001F468\u200D\U0001F469", "\xff.\xff", "[.]", "a.\nb", "</code><script>", "`@room`", "www.", "1.2.3.4",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := Defang(s)
		checkSafe(t, s, got)

		// As HTML, it's exactly one <code> with exactly that text.
		out := Say(From(s)).HTML()
		z := html.NewTokenizer(strings.NewReader(out))
		var text string
		var tags []string
		for z.Next() != html.ErrorToken {
			switch tok := z.Token(); tok.Type {
			case html.TextToken:
				text += tok.Data
			default:
				tags = append(tags, tok.String())
			}
		}
		want := "<code> </code>"
		if got == "" {
			want = ""
		}
		if text != got || strings.Join(tags, " ") != want {
			t.Errorf("HTML of %q is %q: the text %q in %v", s, out, text, tags)
		}
	})
}
