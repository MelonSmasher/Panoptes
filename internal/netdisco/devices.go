package netdisco

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

const (
	maxDevices = 10_000
	// maxCells is how many cells the list can have. Each takes far more room than the comma in front of it, so
	// a file of nothing but commas could take more memory than there is.
	maxCells = 100 * maxDevices
	// maxName is how long the name of a switch can be in Panoptes.
	maxName = 100
)

// device is one line of the list of devices.
type device struct {
	line    int
	address netip.Addr
	name    string // it's never empty
	// credential is the tag of the one that NetDisco read it with last. It can be a community string,
	// and it can look like a number.
	credential string
	// number is the credential that somebody has chosen for it, as the preview counts them. It has a
	// column of its own, so that no tag is taken for somebody's choice.
	number  string
	version int // of SNMP. 0: unknown
	problem string
}

// clean returns text that can be shown on a terminal, in one line. Letters that look like nothing are left out
// too, so that no two names look the same. It's empty if nothing is left.
func clean(s string, most int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r) || r == unicode.ReplacementChar || r == '\u2800' || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > most {
		s = strings.TrimSpace(string(r[:most]))
	}
	return s
}

// parseDevices reads what the command in docs/netdisco.md writes. Spreadsheets change a few things
// about such a file when they save it, and it's still readable then.
func parseDevices(data []byte) ([]*device, error) {
	const wrong = "; is it what the command in docs/netdisco.md has written?"
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord, r.TrimLeadingSpace = -1, true
	if header, _, _ := bytes.Cut(data, []byte("\n")); !bytes.Contains(header, []byte(",")) && bytes.Contains(header, []byte(";")) {
		r.Comma = ';'
	}
	if bytes.Count(data, []byte(string(r.Comma))) > maxCells {
		return nil, errors.New("the list of devices has far too many columns" + wrong)
	}
	header, err := r.Read()
	if err != nil {
		return nil, errors.New("the list of devices is empty, or isn't CSV" + wrong)
	}
	column := map[string]int{}
	for i, name := range header {
		column[strings.ToLower(strings.TrimSpace(name))] = i
	}
	for _, name := range []string{"ip", "name"} {
		if _, ok := column[name]; !ok {
			return nil, fmt.Errorf("the list of devices has no column %q in its first line%s", name, wrong)
		}
	}
	var out []*device
	lines := map[netip.Addr]int{}
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		line := 0
		var bad *csv.ParseError
		if errors.As(err, &bad) {
			return nil, fmt.Errorf("line %d of the list of devices isn't CSV%s", bad.Line, wrong)
		} else if err != nil {
			return nil, errors.New("the list of devices isn't CSV" + wrong)
		}
		if line, _ = r.FieldPos(0); len(out) == maxDevices {
			return nil, fmt.Errorf("the list has more than %d devices, which is the most that can be added at once; split it", maxDevices)
		}
		cell := func(name string) string {
			if i, ok := column[name]; ok && i < len(row) {
				return strings.TrimSpace(row[i])
			}
			return ""
		}
		if len(row) == 0 || strings.Join(row, "") == "" {
			continue
		}
		address, _, _ := strings.Cut(cell("ip"), "/") // PostgreSQL may add the length
		d := &device{line: line, credential: cell("credential"), number: strings.TrimPrefix(cell("number"), "#")}
		if d.address, err = netip.ParseAddr(address); err != nil || d.address.Zone() != "" {
			return nil, fmt.Errorf("line %d of the list of devices has no IP address in the column ip%s", line, wrong)
		}
		d.address = d.address.Unmap()
		if first := lines[d.address]; first != 0 {
			return nil, fmt.Errorf("lines %d and %d of the list of devices are both about %s; remove one of them", first, line, d.address)
		}
		lines[d.address] = line
		for _, name := range []string{cell("name"), cell("dns"), d.address.String()} {
			if d.name = clean(name, maxName); d.name != "" {
				break
			}
		}
		d.version, _ = strconv.Atoi(cell("snmp_ver"))
		switch {
		case slices.Contains([]string{"t", "true", "1"}, strings.ToLower(cell("is_pseudo"))):
			d.problem = "it's a pseudo device, so there's nothing to read"
		case !forwards(cell("layers")):
			d.problem = "NetDisco doesn't see a switch or a router in it"
		case d.version == 1:
			d.problem = "NetDisco reads it with SNMPv1, and Panoptes takes SNMPv2c or SNMPv3"
		}
		out = append(out, d)
	}
	distinguish(out)
	return out, nil
}

// forwards is whether a device works on layer 2 or 3, going by NetDisco's 8 digits for the layers
// from 8 to 1. If that isn't known, it does. NetDisco has zeros then.
func forwards(layers string) bool {
	if strings.Trim(layers, "0") == "" || strings.Trim(layers, "01") != "" || len(layers) > 8 {
		return true
	}
	layers = strings.Repeat("0", 8-len(layers)) + layers // a spreadsheet takes it for a number
	return layers[5] == '1' || layers[6] == '1'
}

// distinguish adds the address to the names that several devices have. In Panoptes, a name is for one
// switch.
func distinguish(list []*device) {
	seen := map[string]int{}
	for _, d := range list {
		seen[strings.ToLower(d.name)]++
	}
	for _, d := range list {
		if seen[strings.ToLower(d.name)] > 1 {
			address := " (" + d.address.String() + ")"
			d.name = clean(d.name, maxName-len(address)) + address
		}
	}
}
