// Package ipp asks a printer what it is, how much of its supplies is left and how many pages it has printed. The Internet
// Printing Protocol (RFC 8010 and 8011) has one question for that, Get-Printer-Attributes, which is for reading and which
// every printer has to answer. It prints nothing. The names of the attributes are from RFC 8011, and from PWG 5100.13 and
// 5107.2.
//
// Everything in an answer comes from the network and can be hostile. Numbers and lengths are checked before they're used.
package ipp

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const (
	// Path is where a printer has to be, by PWG 5100.14.
	Path = "/ipp/print"
	// Type is the content type of questions and answers.
	Type = "application/ipp"

	getPrinterAttributes = 0x000b
	// maxValues is how many values of an answer are looked at, and maxSupplies how many supplies are kept.
	maxValues   = 5000
	maxSupplies = 32
)

// The tags that matter: what a group begins with, and kinds of values.
const (
	tagOperation = 0x01
	tagEnd       = 0x03
	tagPrinter   = 0x04
	tagInteger   = 0x21
	tagOctets    = 0x30
	tagText      = 0x41
	tagName      = 0x42
	tagKeyword   = 0x44
	// A text or a name that says its language.
	tagTextIn   = 0x35
	tagNameIn   = 0x36
	tagURI      = 0x45
	tagCharset  = 0x47
	tagLanguage = 0x48
)

// wanted is all that's asked for. Without it, a printer sends some hundred attributes.
var wanted = []string{
	"printer-make-and-model", "printer-device-id", "printer-serial-number", "printer-firmware-name", "printer-firmware-string-version",
	"printer-impressions-completed",
	"printer-supply", "printer-supply-description", "marker-names", "marker-types", "marker-levels",
}

// Question returns the request. It doesn't say who's asking. Over TLS, the printer's address has a scheme of its own
// (RFC 7472), and a strict printer refuses the other one.
func Question(to netip.AddrPort, secure bool) []byte {
	scheme := "ipp"
	if secure {
		scheme = "ipps"
	}
	b := []byte{1, 1, 0, getPrinterAttributes, 0, 0, 0, 1, tagOperation}
	add := func(tag byte, name, value string) {
		b = append(b, tag)
		b = binary.BigEndian.AppendUint16(b, uint16(len(name))) //nolint:gosec // they're short
		b = append(b, name...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(value))) //nolint:gosec // likewise
		b = append(b, value...)
	}
	add(tagCharset, "attributes-charset", "utf-8")
	add(tagLanguage, "attributes-natural-language", "en")
	add(tagURI, "printer-uri", scheme+"://"+to.String()+Path)
	for i, w := range wanted {
		name := ""
		if i == 0 {
			name = "requested-attributes" // the others are more values of it
		}
		add(tagKeyword, name, w)
	}
	return append(b, tagEnd)
}

// Printer is what a printer says of itself. What it doesn't say is empty.
type Printer struct {
	Maker, Model, Serial, Firmware string
	// Pages is how many sides it has printed, or nil.
	Pages    *int64
	Supplies []Supply
}

// Supply is toner, ink, a drum, or a tank for what's left over.
type Supply struct {
	Name string
	// Percent is how much is left, or how full it is if it Fills up. Nil: it doesn't say.
	Percent *int64
	Fills   bool
	// Some says that there's still something left, and that it doesn't know how much.
	Some bool
}

// ErrLogin means that the printer wants to know who's asking, and ErrLater that it can't answer right now, such as when
// it's busy.
var (
	ErrLogin = errors.New("the printer wants a login")
	ErrLater = errors.New("the printer can't answer now")
)

var errNoAnswer = errors.New("it isn't an answer of a printer")

// Read reads an answer.
func Read(b []byte) (*Printer, error) {
	if len(b) < 9 || b[0] < 1 || b[0] > 2 {
		return nil, errNoAnswer
	}
	// It has to be an answer in this protocol from beginning to end, before anything in it counts. Something else can have the
	// bytes of a refusal in the same place, and would never be asked again.
	attributes, err := read(b[8:])
	if err != nil {
		return nil, err
	}
	switch status := binary.BigEndian.Uint16(b[2:]); {
	case status >= 0x0401 && status <= 0x0403: // forbidden, not authenticated, not authorized
		return nil, ErrLogin
	case status >= 0x0500 && status <= 0x05ff:
		return nil, ErrLater
	case status > 0x00ff:
		return nil, errNoAnswer
	}
	first := func(name string) string {
		if v := attributes[name]; len(v) > 0 && v[0].tag != tagInteger {
			return string(v[0].b)
		}
		return ""
	}
	id := deviceID(first("printer-device-id"))
	p := &Printer{
		Maker: id.get("MFG", "MANUFACTURER"), Model: id.get("MDL", "MODEL"), Serial: id.get("SN", "SERN", "SERIALNUMBER"),
		Firmware: firmware(attributes["printer-firmware-name"], attributes["printer-firmware-string-version"]),
	}
	if s := first("printer-serial-number"); s != "" {
		p.Serial = s
	}
	if p.Model == "" {
		p.Model = first("printer-make-and-model")
	}
	if p.Model == "" {
		return nil, errNoAnswer // every printer has to say this
	}
	if v := attributes["printer-impressions-completed"]; len(v) > 0 {
		if n, ok := v[0].integer(); ok && n >= 0 {
			p.Pages = &n
		}
	}
	if p.Supplies = supplies(attributes["printer-supply"], attributes["printer-supply-description"]); len(p.Supplies) == 0 {
		p.Supplies = markers(attributes["marker-names"], attributes["marker-types"], attributes["marker-levels"])
	}
	return p, nil
}

// By PWG 5100.13, 6.6.5 and 6.6.7, a printer lists the parts of its firmware by name, and the versions in a list next to it, in the
// same order. It doesn't say which part is the printer's own. Those that real ones have are in here: a Sharp MX-3071 has it first,
// under ICU-MAIN, an MX-C357F has it last, under FirmwareVersion, and an MX-3060V hasn't got it at all.
var (
	// printersOwn are names of the part that people mean by a printer's firmware, the plainest first.
	printersOwn = []string{"firmware", "firmwareversion", "main", "maincontroller", "icumain"}
	// ofParts are names of what else is in the list: what it reads, and its network card.
	ofParts = []string{"ipp", "ippserver", "jpeg", "pdf", "pdfinterpreter", "urf", "network"}
)

// firmware returns the version of the printer's own firmware, or nothing if only others are there.
func firmware(names, versions []value) string {
	text := func(v value) string {
		if v.tag == tagInteger {
			return ""
		}
		return strings.TrimSpace(string(v.b))
	}
	switch {
	case len(versions) == 0:
		return ""
	case len(names) == 0:
		return text(versions[0]) // most printers have only one, and don't say what it's of
	case len(names) != len(versions):
		return "" // nobody knows which is which
	}
	best, found := "", len(printersOwn)+1
	for i, v := range versions {
		name := strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				return unicode.ToLower(r)
			}
			return -1
		}, text(names[i]))
		rank := slices.Index(printersOwn, name)
		if rank < 0 {
			rank = len(printersOwn) // many call it after the model
		}
		if !slices.Contains(ofParts, name) && rank < found {
			best, found = text(v), rank // also if it's empty: then it doesn't say, and no other part's version is the printer's
		}
	}
	return best
}

type value struct {
	tag byte
	b   []byte
}

func (v value) integer() (int64, bool) {
	if v.tag != tagInteger || len(v.b) != 4 {
		return 0, false
	}
	return int64(int32(binary.BigEndian.Uint32(v.b))), true //nolint:gosec // that's what it is
}

// read returns the values of the printer's attributes. What's inside a collection has no name of its own there, and
// counts as more values of one that nobody asked for.
func read(b []byte) (map[string][]value, error) {
	out := map[string][]value{}
	group, last := byte(0), ""
	next := func() ([]byte, bool) {
		if len(b) < 2 {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(b))
		if n > len(b)-2 {
			return nil, false
		}
		v := b[2 : 2+n]
		b = b[2+n:]
		return v, true
	}
	for range maxValues {
		if len(b) == 0 {
			return nil, errNoAnswer // it has to say that it's over
		}
		tag := b[0]
		b = b[1:]
		if tag == tagEnd {
			return out, nil
		}
		if tag < 0x10 {
			group, last = tag, ""
			continue
		}
		name, ok := next()
		if !ok {
			return nil, errNoAnswer
		}
		v, ok := next()
		if !ok {
			return nil, errNoAnswer
		}
		if len(name) > 0 {
			last = string(name)
		}
		if group == tagPrinter && slices.Contains(wanted, last) {
			switch tag {
			case tagInteger, tagOctets, tagText, tagName, tagKeyword:
			case tagTextIn, tagNameIn:
				v = withoutLanguage(v)
			default:
				v = nil // no text and no number, but it has its place in a list
			}
			out[last] = append(out[last], value{tag, v})
		}
	}
	return nil, errNoAnswer
}

// withoutLanguage returns the text of a value that begins with its language. Each of the two has its length before it.
func withoutLanguage(v []byte) []byte {
	for i := range 2 {
		if len(v) < 2 {
			return nil
		}
		n := int(binary.BigEndian.Uint16(v))
		if n > len(v)-2 {
			return nil
		}
		if i == 1 {
			return v[2 : 2+n]
		}
		v = v[2+n:]
	}
	return nil
}

// id is what the IEEE 1284 made up for printers on a cable: MFG:Example;MDL:Laser 7;SN:123;
type id map[string]string

func deviceID(s string) id {
	out := id{}
	for _, part := range strings.Split(s, ";") {
		if k, v, ok := strings.Cut(part, ":"); ok {
			out[strings.ToUpper(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return out
}

func (i id) get(names ...string) string {
	for _, n := range names {
		if i[n] != "" {
			return i[n]
		}
	}
	return ""
}

// percent makes one out of a level and what it can be at most. Below zero, a level is a word: -1 for one that isn't
// counted, -2 for one that isn't known, and -3 for some that's left, or some room that is.
func percent(level, most int64, supply *Supply) {
	switch {
	case level == -3:
		supply.Some = !supply.Fills
	case level < 0 || most <= 0 || level > most:
	default:
		n := level * 100 / most
		supply.Percent = &n
	}
}

// supplies reads the newer kind: "type=toner;maxcapacity=100;level=75;class=supplyThatIsConsumed;". The names stand in a
// list next to it.
//
// PWG 5100.13, 6.6.11, takes the level directly from the printer MIB's prtMarkerSuppliesLevel, and RFC 3805 says of that:
// "The current level if this supply is a container; the remaining space if this supply is a receptacle." So a tank for waste
// with a level of 25 is 75 % full. Not every maker keeps to that. The standard's own example has such a tank of the class
// "other", so its type counts as well.
func supplies(list, names []value) (out []Supply) {
	for i, v := range list[:min(len(list), maxSupplies)] {
		if v.tag != tagOctets && v.tag != tagText {
			continue
		}
		fields := map[string]string{}
		for _, part := range strings.Split(string(v.b), ";") {
			if k, v, ok := strings.Cut(part, "="); ok {
				fields[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
		}
		s := Supply{Name: words(fields["type"]), Fills: strings.EqualFold(fields["class"], "receptacleThatIsFilled") || strings.HasPrefix(strings.ToLower(fields["type"]), "waste")}
		if i < len(names) && names[i].tag != tagInteger && len(names[i].b) > 0 {
			s.Name = string(names[i].b)
		}
		level, err := strconv.ParseInt(fields["level"], 10, 32)
		most, err2 := strconv.ParseInt(fields["maxcapacity"], 10, 32)
		if s.Name == "" || err != nil {
			continue
		}
		if err2 != nil {
			most = 0
		}
		if fields["unit"] == "percent" && most <= 0 {
			most = 100
		}
		percent(level, most, &s)
		if s.Fills && s.Percent != nil {
			full := 100 - *s.Percent
			s.Percent = &full
		}
		out = append(out, s)
	}
	return out
}

// markers reads the older kind: three lists, and the levels are percent. They're CUPS's own, and CUPS says how full a tank for
// waste is: in backend/snmp-supplies.c, it turns the MIB's remaining space around.
func markers(names, types, levels []value) (out []Supply) {
	for i, v := range levels[:min(len(levels), maxSupplies)] {
		level, ok := v.integer()
		if !ok || i >= len(names) || names[i].tag == tagInteger || len(names[i].b) == 0 {
			continue
		}
		s := Supply{Name: string(names[i].b)}
		if i < len(types) {
			kind := string(types[i].b)
			s.Fills = strings.HasPrefix(kind, "waste")
		}
		percent(level, 100, &s)
		out = append(out, s)
	}
	return out
}

var humps = regexp.MustCompile(`([a-z])([A-Z])`)

// words makes "waste toner" out of "wasteToner".
func words(s string) string { return strings.ToLower(humps.ReplaceAllString(s, "$1 $2")) }
