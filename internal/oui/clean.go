package oui

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// maxName is the longest name that's kept, in bytes. The longest there is has about 120.
const maxName = 256

// tidy makes a registered name safe to show and to compare: one line, single spaces, and
// ordinary characters instead of their full-width and other look-alikes.
func tidy(name string) string {
	if len(name) > 4*maxName {
		name = name[:4*maxName]
	}
	name = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.Is(unicode.Cf, r) { // damage, and invisible marks
			return -1
		}
		return r
	}, name)
	name = norm.NFKC.String(name)
	name = strings.Join(strings.FieldsFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
	for len(name) > maxName {
		_, size := utf8.DecodeLastRuneInString(name)
		name = strings.TrimRight(name[:len(name)-size], " ")
	}
	return name
}

// legalForms are the endings that say what kind of company it is, or that it is one, in
// lower case and without dots and slashes.
var legalForms = func() map[string]bool {
	forms := map[string]bool{}
	for form := range strings.FieldsFuncSeq(`
		inc, incorporated, corp, corporation, corporate, co, company, ltd, limited, coltd, colimited, coinc,
		private limited, private ltd, pvt ltd, pvt limited, (p) ltd, (p) limited, (pvt) ltd, (pvt) limited,
		pte ltd, pte limited, pte, pty ltd, pty limited, pty, (pty) ltd, (pty) limited, (pty), pl, ind, plc, llc, llp, lp, lc, ulc,
		gmbh, mbh, gesmbh, ag, kg, kgaa, cokg, ohg, ug, ek, se,
		sa, sas, sasu, sarl, sau, sl, slu, sll, spa, srl, srls, snc, lda, ltda, eireli,
		sa de cv, sapi de cv, s de rl de cv, s de rl, bv, nv, bvba, cvba, bvba-sprl, sprl, vof,
		as, asa, ab, abp, aps, oy, oyj, oy ab, ou, uab, sia,
		sro, spol sro, spol s ro, spol s r o, s ro, s r o, doo, d o o, dd, sp j, spj, sp k, spk, sp z oo, sp z o o, sp zoo, spz oo, spzoo, kft, zrt, bt, rt, ad, eood, ood,
		san ve tic as, san ve tic ltd sti, ltd sti, ve tic as, ve tic ltd sti, sti, aş, şti, ltd şti, san ve tic aş,
		san ve tic ltd şti, tic aş, tic ltd şti, tic as, ve tic aş,
		kk, jsc, cjsc, ojsc, pjsc, ooo, zao, oao, llc jv, sdn bhd, bhd, tbk`,
		func(r rune) bool { return r == ',' || r == '\n' || r == '\t' }) {
		if form = strings.TrimSpace(form); form != "" {
			forms[form] = true
		}
	}
	return forms
}()

// longestForm is the most words a legal form has.
const longestForm = 5

// Clean shortens a registered name to what people call the company, so that a search and a
// list of vendors find it under one name: "Apple" for "Apple, Inc.", and "Huawei
// Technologies" for "HUAWEI TECHNOLOGIES CO.,LTD". If nothing would be left, or the name
// has no such ending, it stays as it is.
func Clean(name string) string {
	name = tidy(name)
	// "Motorola Mobility LLC, a Lenovo Company"
	if lower := strings.ToLower(name); strings.HasSuffix(lower, " company") && len(lower) == len(name) {
		if short := trimEnd(name[:max(strings.LastIndex(lower, ", a "), 0)]); short != "" {
			name = short
		}
	}
	for {
		short := trimEnd(withoutForm(name))
		if short == "" || short == name {
			break
		}
		name = short
	}
	return calm(name)
}

// trimEnd removes the punctuation that a legal form leaves behind, such as the "&" of
// "GmbH & Co. KG". The dot of a single abbreviation goes too: "Hon Hai Precision Ind."
func trimEnd(name string) string {
	for {
		short := strings.TrimRight(strings.TrimSuffix(name, " +"), " ,;:&/-")
		if word := short[strings.LastIndexByte(short, ' ')+1:]; strings.Count(word, ".") == 1 {
			short = strings.TrimSuffix(short, ".")
		}
		if short == name {
			return name
		}
		name = short
	}
}

// withoutForm removes one legal form from the end of the name, the longest that fits.
func withoutForm(name string) string {
	starts := wordStarts(name)
	cut, form := 0, ""
	for i := len(starts) - 1; i >= 0 && len(starts)-i <= longestForm; i-- {
		end := len(name)
		if i+1 < len(starts) {
			end = starts[i+1]
		}
		word := strings.Map(func(r rune) rune {
			if r == '.' || r == '/' {
				return -1
			}
			return unicode.ToLower(r)
		}, strings.Trim(name[starts[i]:end], " ,;&+"))
		if form = strings.TrimSpace(word + " " + form); legalForms[form] {
			cut = starts[i]
		}
	}
	if cut == 0 { // there's none, or nothing else
		return name
	}
	return name[:cut]
}

// wordStarts returns where each word of the name starts. Many names leave out the space:
// "TECH.CO.,LTD", "(Shenzhen)Co.Ltd" and "GmbH&Co.KG" have three words each. But "S.p.A."
// is one, and so is "A&T".
func wordStarts(name string) []int {
	var starts []int
	var before, last rune // the two characters before this one
	for i, r := range name {
		letter := !strings.ContainsRune(" ,;", r)
		_, size := utf8.DecodeRuneInString(name[i:])
		next, _ := utf8.DecodeRuneInString(name[i+size:])
		switch {
		case !letter:
		case i == 0, strings.ContainsRune(" ,;", last),
			last == ')' && unicode.IsLetter(r),
			(last == '.' || last == '&') && unicode.IsLetter(before) && unicode.IsLetter(r) && unicode.IsLetter(next) && !singleLetter(name[:i-1]):
			starts = append(starts, i)
		}
		before, last = last, r
	}
	return starts
}

// singleLetter reports whether text ends with a letter that stands alone, as in "S.p".
func singleLetter(text string) bool {
	last, size := utf8.DecodeLastRuneInString(text)
	before, _ := utf8.DecodeLastRuneInString(text[:len(text)-size])
	return unicode.IsLetter(last) && !unicode.IsLetter(before)
}

// shortWord is the most letters a word in capitals can have and still be taken for an
// abbreviation.
const shortWord = 4

// calm rewrites a name that's all in capitals. It leaves the short words alone, because
// they're often abbreviations: "TP-LINK Technologies". Names that mix the two were typed
// with care, and stay.
func calm(name string) string {
	if strings.IndexFunc(name, unicode.IsLower) >= 0 {
		return name
	}
	var out strings.Builder
	for len(name) > 0 {
		n := strings.IndexFunc(name, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
		if n < 0 {
			n = len(name)
		}
		word, digits := name[:n], strings.ContainsFunc(name[:n], unicode.IsDigit)
		if !digits && utf8.RuneCountInString(word) > shortWord {
			first, size := utf8.DecodeRuneInString(word)
			word = string(first) + strings.ToLower(word[size:])
		}
		out.WriteString(word)
		if name = name[n:]; name != "" {
			_, size := utf8.DecodeRuneInString(name)
			out.WriteString(name[:size])
			name = name[size:]
		}
	}
	return out.String()
}
