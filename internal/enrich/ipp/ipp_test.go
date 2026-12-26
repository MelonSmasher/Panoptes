package ipp

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
)

type attribute struct {
	tag    byte
	name   string
	values []string
}

func answer(status uint16, list ...attribute) []byte {
	b := []byte{2, 0, byte(status >> 8), byte(status), 0, 0, 0, 1, tagOperation, tagCharset, 0, 1, 'c', 0, 1, 'x', tagPrinter}
	for _, a := range list {
		for i, v := range a.values {
			name := a.name
			if i > 0 {
				name = ""
			}
			b = append(b, a.tag)
			b = binary.BigEndian.AppendUint16(b, uint16(len(name)))
			b = append(b, name...)
			b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
			b = append(b, v...)
		}
	}
	return append(b, tagEnd)
}

func number(n int32) string { return string(binary.BigEndian.AppendUint32(nil, uint32(n))) }

func (p *Printer) String() string {
	if p == nil {
		return "nothing"
	}
	list := []string{fmt.Sprintf("%q %q %q %q", p.Maker, p.Model, p.Serial, p.Firmware)}
	if p.Pages != nil {
		list = append(list, fmt.Sprintf("%d pages", *p.Pages))
	}
	for _, s := range p.Supplies {
		t := s.Name + " ?"
		if s.Percent != nil {
			t = fmt.Sprintf("%s %d%%", s.Name, *s.Percent)
		}
		if s.Fills {
			t += " full"
		}
		if s.Some {
			t += " some"
		}
		list = append(list, t)
	}
	return strings.Join(list, ", ")
}

func TestAnswers(t *testing.T) {
	t.Parallel()
	model := attribute{tagText, "printer-make-and-model", []string{"Example Laser 7"}}
	for name, tt := range map[string]struct {
		b    []byte
		want string
	}{
		"only what it must say": {answer(0, model), `"" "Example Laser 7" "" ""`},
		"everything": {answer(1, model, attribute{tagText, "printer-device-id", []string{"MFG:Example;MDL:Laser 7;CMD:PWG;SN:ABC123;"}}, attribute{tagText, "printer-firmware-string-version", []string{"2.7.1"}},
			attribute{tagInteger, "printer-impressions-completed", []string{number(12345)}},
			attribute{tagOctets, "printer-supply", []string{"index=1;class=receptacleThatIsFilled;type=wasteToner;unit=percent;maxcapacity=100;level=25;", "type=toner;maxcapacity=2000;level=1500;class=supplyThatIsConsumed;",
				"type=drumUnit;maxcapacity=100;level=-3;", "type=ink;maxcapacity=100;level=-2;", "type=staples;level=x;"}},
			attribute{tagText, "printer-supply-description", []string{"Toner Waste Tank", "Black Toner"}}),
			`"Example" "Laser 7" "ABC123" "2.7.1", 12345 pages, Toner Waste Tank 75% full, Black Toner 75%, drum unit ? some, ink ?`},
		// The standard's own example, PWG 5100.13, 6.6.11.2. This printer has 33 % of the tank in use.
		"waste of another class":       {answer(0, model, attribute{tagOctets, "printer-supply", []string{"type=wasteToner;maxcapacity=100;level=67;unit=percent;colorantname=no-color;class=other;"}}), `"" "Example Laser 7" "" "", waste toner 33% full`},
		"waste, and who knows of what": {answer(0, model, attribute{tagOctets, "printer-supply", []string{"type=wasteToner;maxcapacity=-2;level=67;", "type=wasteInk;maxcapacity=100;level=-3;", "type=wasteWax;maxcapacity=100;level=0;"}}), `"" "Example Laser 7" "" "", waste toner ? full, waste ink ? full, waste wax 100% full`},
		"texts with a language":        {answer(0, attribute{tagTextIn, "printer-make-and-model", []string{"\x00\x02de\x00\x07Drucker"}}, attribute{tagNameIn, "marker-names", []string{"\x00\x02de\x00\x07Schwarz"}}, attribute{tagInteger, "marker-levels", []string{number(40)}}), `"" "Drucker" "" "", Schwarz 40%`},
		"an address for a model":       {answer(0, attribute{tagURI, "printer-make-and-model", []string{"ipp://192.0.2.7"}}), "nothing"},
		"a name that isn't one":        {answer(0, model, attribute{0x12, "marker-names", []string{""}}, attribute{tagName, "marker-names", []string{"Cyan"}}, attribute{tagInteger, "marker-levels", []string{number(40), number(50)}}), `"" "Example Laser 7" "" "", Cyan 50%`},
		"a language without an end":    {answer(0, attribute{tagTextIn, "printer-make-and-model", []string{"\x00\x09de"}}), "nothing"},
		"the older kind": {answer(0, model, attribute{tagName, "marker-names", []string{"Black", "Waste", "Cyan", "Drum"}}, attribute{tagKeyword, "marker-types", []string{"toner", "waste-toner", "toner"}},
			attribute{tagInteger, "marker-levels", []string{number(40), number(10), number(-1), number(-3), number(5)}}), `"" "Example Laser 7" "" "", Black 40%, Waste 10% full, Cyan ?, Drum ? some`},
		"numbers that can't be":       {answer(0, model, attribute{tagInteger, "printer-impressions-completed", []string{number(-2)}}, attribute{tagName, "marker-names", []string{"Black"}}, attribute{tagInteger, "marker-levels", []string{number(900)}}), `"" "Example Laser 7" "" "", Black ?`},
		"attributes nobody asked for": {answer(0, attribute{tagText, "printer-location", []string{"Hall"}}, model), `"" "Example Laser 7" "" ""`},
		"no model":                    {answer(0), "nothing"},
		"no such printer":             {answer(0x0406, model), "nothing"},
		"a web page":                  {[]byte("<html><body>Hello</body></html>"), "nothing"},
		"no end":                      {answer(0, model)[:30], "nothing"},
		"a length past the end":       {append(answer(0, model)[:17], tagText, 0xff, 0xff, 'a'), "nothing"},
	} {
		p, err := Read(tt.b)
		if got := p.String(); got != tt.want || (err == nil) != (p != nil) {
			t.Errorf("%s:\ngot  %s, %v\nwant %s", name, got, err, tt.want)
		}
	}
	for _, status := range []uint16{0x0401, 0x0402, 0x0403} {
		if _, err := Read(answer(status)); !errors.Is(err, ErrLogin) {
			t.Errorf("status %#x: %v", status, err)
		}
	}
	for _, status := range []uint16{0x0500, 0x0507, 0x05ff} {
		if _, err := Read(answer(status, model)); !errors.Is(err, ErrLater) {
			t.Errorf("status %#x: %v", status, err)
		}
	}
}

// The lists are as these printers gave them, by reports of their owners that are public.
func TestWhichFirmware(t *testing.T) {
	t.Parallel()
	list := func(s string) []string { return strings.Split(s, ",") }
	for name, tt := range map[string]struct{ names, versions, want string }{
		"a Sharp MX-3071, first":             {"ICU-MAIN,IPP,JPEG,PDF,URF", "04.50.Zd.00,2.0,1.02,1.7,1.4", "04.50.Zd.00"},
		"a Sharp MX-C357F, last":             {"IPP,JPEG,PDF,URF,FirmwareVersion", "2.0,1.02,1.7,1.4,CXTZJ.076.081", "CXTZJ.076.081"},
		"a Sharp MX-3060V, not at all":       {"IPP,JPEG,PDF,URF", "2.0,1.02,1.7,1.4", ""},
		"an Epson ET-4750":                   {"Firmware", "10.58.LU12J7", "10.58.LU12J7"},
		"the same one's fax":                 {"Main,Network", "LU12J7,10.58", "LU12J7"},
		"a Canon TS6100, after the model":    {"TS6100 series", "1.100", "1.100"},
		"only the version of its IPP":        {"IPP", "03.05", ""},
		"a Canon":                            {"Main Controller", "13.01", "13.01"},
		"no names, and one version":          {"", "2.7.1", "2.7.1"},
		"no names, and several":              {"", "ZH2603181659:F3B3,1.05", "ZH2603181659:F3B3"},
		"names that nobody knows":            {"Alpha,Beta", "1.1,2.2", "1.1"},
		"one that says more than the others": {"Alpha,Main,Firmware", "1.1,2.2,3.3", "3.3"},
		"its own is empty":                   {"Firmware,Alpha", ",2.2", ""},
		"more names than versions":           {"Firmware,IPP", "3.3", ""},
		"more versions than names":           {"Firmware", "3.3,2.0", ""},
		"nothing":                            {"Firmware", "", ""},
	} {
		attributes := []attribute{{tagText, "printer-make-and-model", []string{"Example Laser 7"}}}
		if tt.names != "" {
			attributes = append(attributes, attribute{tagName, "printer-firmware-name", list(tt.names)})
		}
		p, err := Read(answer(0, append(attributes, attribute{tagText, "printer-firmware-string-version", list(tt.versions)})...))
		if err != nil || p.Firmware != tt.want {
			t.Errorf("%s: the firmware is %q, want %q (%v)", name, p.Firmware, tt.want, err)
		}
	}
	// In the first answer of that Epson, the second name has another kind of text.
	p, err := Read(answer(0, attribute{tagText, "printer-make-and-model", []string{"Example Laser 7"}}, attribute{tagName, "printer-firmware-name", []string{"Main"}},
		attribute{tagText, "", []string{"Network"}}, attribute{tagInteger, "printer-firmware-string-version", []string{number(7)}}, attribute{tagText, "", []string{"10.58"}}))
	if err != nil || p.Firmware != "" {
		t.Errorf("a number for a version, and then the network card's: %q, %v", p.Firmware, err)
	}
	if !strings.Contains(string(Question(netip.MustParseAddrPort("192.0.2.7:631"), false)), "printer-firmware-name") {
		t.Error("it doesn't ask for the names")
	}
}

// It asks for reading, and for nothing that would print.
func TestTheQuestion(t *testing.T) {
	t.Parallel()
	b := Question(netip.MustParseAddrPort("[2001:db8::7]:631"), false)
	if op := binary.BigEndian.Uint16(b[2:]); op != getPrinterAttributes || b[len(b)-1] != tagEnd {
		t.Errorf("the operation is %#x", op)
	}
	if s := string(b); !strings.Contains(s, "ipp://[2001:db8::7]:631/ipp/print") || strings.Contains(s, "user") {
		t.Errorf("it says %q", s)
	}
	if s := string(Question(netip.MustParseAddrPort("192.0.2.7:631"), true)); !strings.Contains(s, "ipps://192.0.2.7:631/ipp/print") {
		t.Errorf("over TLS, it says %q", s)
	}
}

// Another protocol can have the number of a refusal in the same place. That's no printer that wants a login.
func TestARefusalHasToBeAnAnswer(t *testing.T) {
	t.Parallel()
	for name, b := range map[string][]byte{
		"noise": []byte("\x02\x00\x04\x01\x00\x00\x00\x01\xff\xff\xff\xff\xff"), "no end": answer(0x0401)[:12], "nothing after it": {2, 0, 4, 1, 0, 0, 0, 1, 0xff},
	} {
		if _, err := Read(b); err == nil || errors.Is(err, ErrLogin) || errors.Is(err, ErrLater) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What the sample printer of CUPS 2.4.10 says, as it came.
func TestARealAnswer(t *testing.T) {
	t.Parallel()
	text, err := os.ReadFile("testdata/ippeveprinter.hex")
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(strings.Join(strings.Fields(string(text)), ""))
	if err != nil {
		t.Fatal(err)
	}
	p, err := Read(b)
	if got := p.String(); err != nil || got != `"Example" "Laser 7" "" "", Toner Waste Tank 75% full, Black Toner 75%` {
		t.Errorf("got %s, %v", got, err)
	}
}

func FuzzRead(f *testing.F) {
	f.Add(answer(0, attribute{tagText, "printer-make-and-model", []string{"x"}}, attribute{tagOctets, "printer-supply", []string{"type=toner;maxcapacity=100;level=75;"}}))
	f.Add(answer(0x0401))
	f.Add(answer(0x0500))
	f.Add([]byte{2, 0, 0, 0, 0, 0, 0, 1, tagPrinter, tagText, 0, 22, 'p', 'r', 'i', 'n', 't', 'e', 'r', '-', 'm', 'a', 'k', 'e', '-', 'a', 'n', 'd', '-', 'm', 'o', 'd', 'e', 'l', 0, 1, 'A', tagEnd})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 64<<10 {
			return
		}
		p, err := Read(b)
		p2, err2 := Read(b)
		if (err == nil) != (err2 == nil) || (err == nil) != (p != nil) {
			t.Fatalf("inconsistent or nondeterministic Read: (%v,%v) vs (%v,%v)", p, err, p2, err2)
		}
		if err != nil {
			return
		}
		if p.Model == "" || len(p.Supplies) > maxSupplies || p.String() != p2.String() {
			t.Fatalf("invalid or nondeterministic printer: %+v vs %+v", p, p2)
		}
		if p.Pages != nil && *p.Pages < 0 {
			t.Errorf("negative pages: %d", *p.Pages)
		}
		for _, s := range p.Supplies {
			if s.Name == "" || s.Percent != nil && (*s.Percent < 0 || *s.Percent > 100) {
				t.Errorf("%v", p)
			}
		}
	})
}
