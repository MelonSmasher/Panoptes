package oui

import (
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestClean(t *testing.T) {
	t.Parallel()
	for registered, want := range map[string]string{
		"Apple, Inc.":                                        "Apple",
		"Intel Corporate":                                    "Intel",
		"HUAWEI TECHNOLOGIES CO.,LTD":                        "Huawei Technologies",
		"Huawei Technologies Co., Ltd.":                      "Huawei Technologies",
		"Samsung Electronics.,LTD":                           "Samsung Electronics",
		"SAMSUNG ELECTRONICS":                                "Samsung Electronics",
		"Hon Hai Precision Ind. Co.,Ltd.":                    "Hon Hai Precision",
		"Hon Hai Precision IND.CO.,LTD":                      "Hon Hai Precision",
		"Motorola Mobility LLC, a Lenovo Company":            "Motorola Mobility",
		"TP-LINK TECHNOLOGIES CO.,LTD.":                      "TP-LINK Technologies",
		"GUANGDONG OPPO MOBILE TELECOMMUNICATIONS CORP.,LTD": "Guangdong OPPO Mobile Telecommunications",
		"zte corporation":                                    "zte",
		"ASUSTek COMPUTER INC.":                              "ASUSTek COMPUTER",
		"IBM Corp":                                           "IBM",
		"3COM":                                               "3COM",
		"Texas Instruments":                                  "Texas Instruments",

		// Legal forms from elsewhere, and the ways people write them.
		"AVM GmbH":                            "AVM",
		"Nokia Danmark A/S":                   "Nokia Danmark",
		"TECLA S.p.A.":                        "Tecla",
		"Weidmüller Interface GmbH & Co. KG":  "Weidmüller Interface",
		"Oerlikon Textile Gmbh&Co.KG":         "Oerlikon Textile",
		"Vemco Sp. z o. o.":                   "Vemco",
		"InfoMac Sp. z o.o. Sp.k.":            "InfoMac",
		"AEV, spol. s r. o.":                  "AEV",
		"Evercomm (Pty) Ltd":                  "Evercomm",
		"EAGLE TECHNOLOGIES PTY.LTD.":         "Eagle Technologies",
		"Edata Elektronik San. ve Tic. A.Ş.":  "Edata Elektronik",
		"Unisyue Technologies Co;LTD":         "Unisyue Technologies",
		"MeLE Technologies(Shenzhen)Co.,Ltd.": "MeLE Technologies(Shenzhen)",
		"NTmore.Co.,Ltd":                      "NTmore",
		"Potter Electric Signal Co. LLC":      "Potter Electric Signal",
		"Corporation Company Inc.":            "Corporation", // something always stays

		// What isn't a legal form stays, even if it looks like one.
		"A&T Corporation":                        "A&T",
		"Sequip S+E GmbH":                        "Sequip S+E",
		"7+ Kft":                                 "7+",
		"C.A.E.N.":                               "C.A.E.N.",
		"S.E.I. CO.,LTD.":                        "S.E.I.",
		"D-Link (Shanghai)Limited Corp.":         "D-Link (Shanghai)",
		"LG Electronics (Mobile Communications)": "LG Electronics (Mobile Communications)",
		"SAS":                                    "SAS",
		"Co":                                     "Co",

		// Spaces and marks that nobody sees.
		"  Sichuan\u00a0AI-Link\u00a0Technology\u00a0Co.,\u00a0Ltd. ": "Sichuan AI-Link Technology",
		"SHENZHEN BILIAN ELECTRONIC CO.，LTD":                          "Shenzhen Bilian Electronic",
		"\u200bASUNG TECHNO CO.,Ltd":                                  "Asung Techno",
		"Two\nlines\tand\x00more Inc":                                 "Two lines and more",
		"broken\xff Ltd":                                              "broken",
		"":                                                            "",
		" . ":                                                         ".",
	} {
		if got := Clean(registered); got != want {
			t.Errorf("Clean(%q) = %q, want %q", registered, got, want)
		}
	}
}

// checkClean checks what holds for every name there could be.
func checkClean(t *testing.T, name string) {
	t.Helper()
	kept, got := tidy(name), Clean(name)
	if tidy(kept) != kept {
		t.Errorf("tidy(%q) = %q, and tidying that gives %q", name, kept, tidy(kept))
	}
	if again := Clean(got); again != got {
		t.Errorf("Clean(%q) = %q, and cleaning that gives %q", name, got, again)
	}
	if (got == "") != (kept == "") {
		t.Errorf("Clean(%q) = %q, but the name has %q in it", name, got, kept)
	}
	for _, s := range []string{kept, got} {
		if !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) || strings.TrimSpace(s) != s || strings.Contains(s, "  ") {
			t.Errorf("from %q comes %q, which isn't fit to show", name, s)
		}
	}
	if len(kept) > maxName {
		t.Errorf("tidy(%q) has %d bytes, want at most %d", name, len(kept), maxName)
	}
}

func TestCleanEveryRegisteredName(t *testing.T) {
	t.Parallel()
	for _, name := range Embedded().names {
		checkClean(t, name)
	}
}

// fromEnv returns a whole number from the environment, or def.
func fromEnv(t *testing.T, name string, def int) int {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		return def
	}
	n, err := strconv.Atoi(value)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return n
}

// eachSeed runs a property on many seeds. OUI_ROUNDS sets how many, and OUI_SEED the first.
func eachSeed(t *testing.T, rounds int, property func(t *testing.T, rnd *rand.Rand)) {
	t.Helper()
	first := fromEnv(t, "OUI_SEED", 1)
	for seed := first; seed < first+fromEnv(t, "OUI_ROUNDS", rounds); seed++ {
		property(t, rand.New(rand.NewPCG(uint64(seed), 0)))
		if t.Failed() {
			t.Fatalf("failing seed: OUI_SEED=%d OUI_ROUNDS=1", seed)
		}
	}
}

// Names made of everything that Clean looks at.
func TestCleanRandomNames(t *testing.T) {
	t.Parallel()
	var parts []string
	for form := range legalForms {
		parts = append(parts, form, strings.ToUpper(form), strings.Join(strings.Split(form, ""), "."))
	}
	parts = append(parts, "Example", "EXAMPLE", "example", "A", "a", "AB", "3COM", "é", "É", "e\u0301", "İ", "ß", "ŞTİ", "公司", "ﬁ", "Ａ",
		"&amp;", "&#32;", "&", "+", "(", ")", "-", "\u00a0", "\u200b", "\u200d", "\u0301", "\xff", "\x00", "\n", "a Lenovo Company", ", a ", ", A ")
	joints := []string{" ", " ", "", ".", ",", ", ", ".,", " & ", "&", ";", "/", "  "}
	eachSeed(t, 20_000, func(t *testing.T, rnd *rand.Rand) {
		var name strings.Builder
		for range 1 + rnd.IntN(8) {
			name.WriteString(parts[rnd.IntN(len(parts))])
			name.WriteString(joints[rnd.IntN(len(joints))])
		}
		checkClean(t, name.String())
	})
}

func FuzzClean(f *testing.F) {
	for _, name := range []string{"Apple, Inc.", "HUAWEI TECHNOLOGIES CO.,LTD", "GmbH&Co.KG", "Sp. z o. o.", "\u200b\u0301\xff", "X, a Y Company"} {
		f.Add(name)
	}
	f.Fuzz(checkClean)
}
