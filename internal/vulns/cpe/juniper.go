package cpe

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Juniper is what a name says about a machine of Juniper's, or about several: EX3400-48P, ex4300 in the NVD, "SRX5000 Series".
type Juniper struct {
	Family string // srx, ex, mx, qfx, ptx, acx or nfx
	// Virtual is for what runs on a computer, such as vSRX and cSRX.
	Virtual bool
	Number  string // 3400, or empty if the whole family is meant
	More    string // 48p
	// Series says that the number stands for all that begin like it: SRX5400 and SRX5800 are of the SRX5000 Series.
	Series bool
}

// juniperName reads one name. SRX240H2 has letters right behind its number, and QFX5K is short for QFX5000. %s is what can come after a hyphen.
const juniperName = `([vc]?)(srx|qfx|ptx|acx|nfx|mx|ex)(?:[ -]?(\d{1,2}k|\d{1,5})([a-z][a-z0-9]{0,3})?((?:-(?:%s))*))?([ _]?series)?($|[^a-z0-9])`

var (
	oneJuniper = regexp.MustCompile(`(?:^|[^a-z0-9])` + fmt.Sprintf(juniperName, `[a-z0-9]+`))
	// nextJuniper is for texts that people write. In "EX4300-QFX5100", the second part is a machine of its own.
	nextJuniper = regexp.MustCompile(`^` + fmt.Sprintf(juniperName, `\d[a-z0-9]*|mp|hm|[a-z]`))
	// bareNumber is the second one in "EX2300, 3400".
	bareNumber = regexp.MustCompile(`^(?:\d{3,5}|\d{1,2}k)(?:$|[^\d.])`)
	eachWord   = regexp.MustCompile(`[a-z0-9]+`)
	// asWell are words that can stand next to the machines and take nothing back. A card that has to be in there is something that
	// nobody can see from outside.
	asWell = regexp.MustCompile(`^(?:and|or|with|using|series|vc|xre|multigigabit|builtin|ms|spc\d?|mpc\w*|fpc\w*|lc\d\w*|\d+)$`)
	// everyJuniper are ways to say that it's about all of them.
	everyJuniper = []string{"", "all", "any", "n/a", "all platforms", "all products and platforms", "junos", "junos os", "junos evolved", "junos os evolved"}
)

// ReadJuniper reads the name of a machine.
func ReadJuniper(name string) (j Juniper, ok bool) {
	m := oneJuniper.FindStringSubmatch(tidied(name))
	if m == nil {
		return j, false
	}
	return juniperOf(m[1:]), true
}

func tidied(s string) string {
	return strings.ReplaceAll(strings.Join(strings.Fields(strings.ReplaceAll(strings.ToLower(s), "\u00a0", " ")), " "), "-series", " series")
}

func juniperOf(m []string) Juniper {
	j := Juniper{Family: m[1], Virtual: m[0] != "", Number: m[2], More: strings.TrimPrefix(m[3]+m[4], "-"), Series: m[5] != "" || m[2] == ""}
	if j.Virtual {
		j.Number, j.More, j.Series = "", "", true // vSRX 3.0 is a version of it
	}
	if thousands, ok := strings.CutSuffix(j.Number, "k"); ok {
		j.Number, j.Series = thousands+"000", true
	}
	return j
}

// String is the name in the form of the NVD's.
func (j Juniper) String() string {
	s := j.Family + j.Number
	if j.Virtual {
		s = "v" + s
	}
	if j.More != "" {
		s += "-" + j.More // SRX240H2 becomes srx240-h2, which reads the same
	}
	if j.Series {
		s += "_series"
	}
	return s
}

// Is reports whether a machine is one of those that a name means. known is false if that can't be told: it's of the same family, but the
// name has another number, or says more than the machine does.
func (j Juniper) Is(of Juniper) (is, known bool) {
	switch {
	case j.Family != of.Family:
		return false, true
	case j.Virtual != of.Virtual:
		return false, false
	case of.Number == "":
		return true, true
	case of.Series && of.More == "" && len(j.Number) == len(of.Number) && strings.HasPrefix(j.Number, strings.TrimRight(of.Number, "0")):
		return true, true
	case j.Number == of.Number && (of.More == "" || j.More == of.More):
		return true, true
	}
	return false, false
}

// Junipers reads a text such as "EX2300/EX3400 Series" or "MX Series with SPC3", and returns the names of the machines in the form of the NVD's.
// There are none if it's about all of them. ok is false if something in it can't be read, and then it can be about any of them.
func Junipers(text string) (names []string, ok bool) {
	text = tidied(text)
	if slices.Contains(everyJuniper, text) {
		return nil, true
	}
	family := "" // of the last one
	for {
		at := eachWord.FindStringIndex(text)
		if at == nil {
			return names, len(names) > 0
		}
		if text = text[at[0]:]; family != "" && bareNumber.MatchString(text) {
			text = family + text
		}
		m := nextJuniper.FindStringSubmatch(text)
		if m == nil {
			word := eachWord.FindString(text)
			if !asWell.MatchString(word) {
				return nil, false
			}
			text = text[len(word):]
			continue
		}
		j := juniperOf(m[1:])
		if name := j.String(); !slices.Contains(names, name) {
			names = append(names, name)
		}
		family, text = m[1]+m[2], text[len(m[0])-len(m[7]):]
	}
}
