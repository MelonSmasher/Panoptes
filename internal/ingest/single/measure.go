// Package single interprets standard readings from one approved device.
package single

import (
	"fmt"
	"math"
	"strings"
	"time"
	"unicode"

	pb "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/singlemib"
)

type Line struct {
	Field, Index, Identity string
	Number                 *float64
	// Percent is set only for a supply level or a disk, before display rounding.
	Percent      *float64
	Label, Value string
	Other        bool
	// A fixed disk at the signed 32-bit limit identifies storage even
	// though its true size and utilization are unknown.
	diskAtLimit bool
}

type row map[string]*pb.Cell

func (r row) number(key string) int64 {
	if n, ok := r[key].GetValue().(*pb.Cell_Number); ok {
		return n.Number
	}
	return math.MinInt64
}
func (r row) label(key, fallback string) string {
	s := strings.TrimSpace(strings.Map(func(c rune) rune {
		if unicode.IsControl(c) || unicode.Is(unicode.Cf, c) {
			return -1
		}
		return c
	}, r[key].GetText()))
	if s == "" || len(s) > 160 {
		return fallback
	}
	return s
}

func supply(r row) Line {
	if r.number("prtMarkerSuppliesClass") != 3 {
		return Line{}
	}
	var kind string
	switch r.number("prtMarkerSuppliesType") {
	case 3, 21:
		kind = "Toner"
	case 5, 6, 7:
		kind = "Ink"
	default:
		return Line{}
	}
	level := r.number("prtMarkerSuppliesLevel")
	maximum := r.number("prtMarkerSuppliesMaxCapacity")
	unit := r.number("prtMarkerSuppliesSupplyUnit")
	var value string
	var ratio *float64
	switch level {
	case -1:
		value = "Other"
	case -2:
		value = "Unknown"
	case -3:
		value = "Some left"
	default:
		switch unit {
		case 19:
			maximum = 100
		case 1, 2, 3, 4, 7, 8, 11, 12, 13, 14, 15, 16, 17, 18:
		default:
			return Line{}
		}
		if maximum <= 0 || maximum > math.MaxInt32 || level < 0 || level > maximum+maximum/5 {
			return Line{}
		}
		if level > maximum {
			level = maximum
		}
		value = percent(level, maximum)
		ratio = percentage(level, maximum)
	}
	return Line{Field: strings.ToLower(kind), Number: ratio, Label: r.label("prtMarkerSuppliesDescription", kind), Value: value, Percent: ratio}
}
func percentage(n, d int64) *float64 {
	p := 100 * float64(n) / float64(d)
	return &p
}
func percent(n, d int64) string { return fmt.Sprintf("%.0f%%", *percentage(n, d)) }

func storage(r row) Line {
	typ := strings.TrimPrefix(r["hrStorageType"].GetOid(), ".")
	const prefix = "1.3.6.1.2.1.25.2.1."
	if typ != prefix+"4" && typ != prefix+"2" {
		return Line{}
	}
	size, used, unit := r.number("hrStorageSize"), r.number("hrStorageUsed"), r.number("hrStorageAllocationUnits")
	if size <= 0 || used < 0 || unit <= 0 || (used > size && used-size > size/5) {
		return Line{}
	}
	l := Line{Label: r.label("hrStorageDescr", "Volume")}
	ram := typ == prefix+"2"
	if ram {
		l.Label = r.label("hrStorageDescr", "Memory")
		if strings.EqualFold(l.Label, "physical memory") {
			l.Label = "Memory"
		}
	}
	if size >= math.MaxInt32 || unit > math.MaxInt64/size {
		l.diskAtLimit = !ram && size == math.MaxInt32 && used <= size && unit <= math.MaxInt32
		l.Value = "Too large for this device to report"
		return l
	}
	if used > size {
		used = size
	}
	if ram {
		l.Value = percent(used, size) + " used"
		if l.Label == "Memory" {
			l.Value += ", with cache"
		}
		return l
	}
	l.Other = size*unit < 1<<30 || singlemib.OtherDisk(l.Label)
	l.Percent = percentage(used, size)
	l.Number, l.Field = l.Percent, "volume"
	l.Value = percent(used, size) + " full"
	return l
}

func scalar(name string, r row) Line {
	n := r.number(name)
	if n < 0 || n > math.MaxUint32 {
		return Line{}
	}
	switch name {
	case "hrSystemUptime", "sysUpTime":
		label := "Running for"
		if name == "sysUpTime" {
			label = "SNMP running for"
		}
		return Line{Label: label, Value: elapsed(time.Duration(n/100) * time.Second)}
	case "upsOutputSource":
		values := []string{"", "Unknown", "Output off", "On mains", "Bypass", "On battery", "Boosting voltage", "Reducing voltage"}
		if n > 0 && n < int64(len(values)) {
			return Line{Label: "Power", Value: values[n]}
		}
	case "upsBatteryStatus":
		values := []string{"", "Unknown", "Normal", "Low", "Depleted"}
		if n > 0 && n < int64(len(values)) {
			return Line{Label: "Battery", Value: values[n]}
		}
	case "upsSecondsOnBattery":
		if n > 0 && n < 60 {
			return Line{Label: "On battery", Value: "Less than 1 min"}
		}
		if n > 0 {
			return Line{Label: "On battery", Value: fmt.Sprintf("At least %d min", n/60)}
		}
	case "upsEstimatedMinutesRemaining":
		if n == 0 {
			return Line{Label: "Time left", Value: "Less than 1 min"}
		}
		if n > 0 {
			return Line{Label: "Time left", Value: fmt.Sprintf("About %d min", n)}
		}
	case "upsEstimatedChargeRemaining":
		if n <= 100 {
			return Line{Label: "Charge", Value: percent(n, 100)}
		}
	}
	return Line{}
}

// Measure keeps the full index as the row key. Never join by a name or the last subscript.
func Measure(g *pb.Group) []Line { return measure(g, nil) }

func measure(g *pb.Group, colors map[colorKey]string) []Line {
	return linesFor(g, colors, false)
}

// Include a known row with a missing counter for rules. It breaks a streak,
// while an absent row in a completed table retires the association.
func linesFor(g *pb.Group, colors map[colorKey]string, missing bool) []Line {
	rows := map[string]row{}
	var order []string
	name := g.GetMibObject()
	if !validCells(g) {
		return nil
	}
	for _, c := range g.GetCells() {
		key := fmt.Sprint(c.GetIndex())
		if rows[key] == nil {
			rows[key] = row{}
			order = append(order, key)
		}
		rows[key][c.GetColumn()] = c
	}
	var out []Line
	for _, key := range order {
		r := rows[key]
		var l Line
		switch name {
		case "prtMarkerSuppliesTable":
			l = supply(r)
			if color := r.number("prtMarkerSuppliesColorantIndex"); color > 0 && l.Value != "" {
				index := r["prtMarkerSuppliesLevel"].GetIndex()
				label := colors[colorKey{index[0], r.number("prtMarkerSuppliesMarkerIndex"), color}]
				if r.number("prtMarkerSuppliesMarkerIndex") == 0 && label == "" {
					for key, value := range colors {
						if key.device == index[0] && key.color == color {
							if label != "" && label != value {
								label = ""
								break
							}
							label = value
						}
					}
				}
				if label != "" && !strings.Contains(strings.ToLower(l.Label), strings.ToLower(label)) {
					l.Label = label + " " + strings.ToLower(l.Label)
				}
			}
		case "hrStorageTable":
			l = storage(r)
		case "prtGeneralTable":
			l = Line{Label: "Serial number", Value: r.label("prtGeneralSerialNumber", "")}
		case "prtMarkerTable":
			unit := map[int64]string{7: "Impressions", 8: "Sheets"}[r.number("prtMarkerCounterUnit")]
			if count := r.number("prtMarkerLifeCount"); unit != "" && count >= 0 && count <= math.MaxUint32 {
				l = Line{Label: unit, Value: grouped(count)}
			}
		default:
			l = scalar(name, r)
		}
		if missing && l.Value == "" {
			switch name {
			case "hrStorageTable":
				if strings.TrimPrefix(r["hrStorageType"].GetOid(), ".") == "1.3.6.1.2.1.25.2.1.4" {
					l.Field = "volume"
				}
			case "prtMarkerSuppliesTable":
				if r.number("prtMarkerSuppliesClass") == 3 {
					switch r.number("prtMarkerSuppliesType") {
					case 3, 21:
						l.Field = "toner"
					case 5, 6, 7:
						l.Field = "ink"
					}
				}
			}
		}
		if l.Value != "" || l.Field != "" {
			l.Index = key
			switch name {
			case "upsOutputSource", "upsEstimatedMinutesRemaining":
				n := float64(r.number(name))
				if name == "upsOutputSource" {
					l.Field = "power"
					if n >= 3 && n <= 7 {
						l.Number = &n
					}
				} else {
					l.Field = "runtime"
					l.Number = &n
				}
			case "hrStorageTable", "prtMarkerSuppliesTable":
				if l.Field != "" {
					l.Identity = identity(r)
				}
			}
			out = append(out, l)
		}
	}
	return out
}

var objects = singlemib.Objects()

func validCells(g *pb.Group) bool {
	var table singlemib.Object
	for _, o := range objects {
		if o.Name == g.GetMibObject() {
			table = o
			break
		}
	}
	if table.Name == "" {
		return false
	}
	seen := map[string]map[string]bool{}
	for _, c := range g.GetCells() {
		col := c.GetColumn()
		if len(c.GetIndex()) != table.Width || len(c.GetText()) > 1024 || len(c.GetOid()) > 256 {
			return false
		}
		switch c.GetValue().(type) {
		case *pb.Cell_Number:
			if table.Columns[col].Kind != singlemib.Number {
				return false
			}
		case *pb.Cell_Text:
			if table.Columns[col].Kind != singlemib.Text {
				return false
			}
		case *pb.Cell_Oid:
			if table.Columns[col].Kind != singlemib.OID {
				return false
			}
		default:
			return false
		}
		for _, i := range c.GetIndex() {
			if i == 0 || i > math.MaxInt32 {
				return false
			}
		}
		key := fmt.Sprint(c.GetIndex())
		if seen[key] == nil {
			seen[key] = map[string]bool{}
		}
		if seen[key][col] || len(seen) > 256 {
			return false
		}
		seen[key][col] = true
	}
	return true
}

type colorKey struct {
	device        uint32
	marker, color int64
}

func colorants(g *pb.Group) map[colorKey]string {
	out := map[colorKey]string{}
	markers := map[[2]uint32]int64{}
	for _, c := range g.GetCells() {
		if len(c.GetIndex()) == 2 && c.GetColumn() == "prtMarkerColorantMarkerIndex" {
			markers[[2]uint32(c.GetIndex())] = c.GetNumber()
		}
	}
	for _, c := range g.GetCells() {
		if len(c.GetIndex()) != 2 || c.GetColumn() != "prtMarkerColorantValue" {
			continue
		}
		index := [2]uint32(c.GetIndex())
		marker := markers[index]
		if marker >= 0 {
			label := []rune(row{"color": c}.label("color", ""))
			if len(label) == 0 || strings.EqualFold(string(label), "unknown") || strings.EqualFold(string(label), "other") {
				continue
			}
			label[0] = unicode.ToUpper(label[0])
			out[colorKey{index[0], marker, int64(index[1])}] = string(label)
		}
	}
	return out
}

func grouped(count int64) string {
	digits := fmt.Sprint(count)
	for i := len(digits) - 3; i > 0; i -= 3 {
		digits = digits[:i] + "," + digits[i:]
	}
	return digits
}

func elapsed(d time.Duration) string {
	var words []string
	for _, u := range []struct {
		size time.Duration
		name string
	}{{24 * time.Hour, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}, {time.Second, "second"}} {
		n := d / u.size
		d %= u.size
		if n == 0 {
			continue
		}
		if n != 1 {
			u.name += "s"
		}
		words = append(words, fmt.Sprintf("%d %s", n, u.name))
		if len(words) == 2 {
			break
		}
	}
	if len(words) == 0 {
		return "0 seconds"
	}
	return strings.Join(words, ", ")
}
