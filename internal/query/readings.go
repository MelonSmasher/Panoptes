package query

import "strings"

var readingFields = []*Field{
	{Name: "power", Path: "reading.power", Phase: 7, Keys: NoKey, Type: Keyword, Values: []string{"battery"}, Single: true, AnyAge: true, Example: "battery", Doc: "Battery backups running on battery power"},
	{Name: "runtime", Path: "reading.runtime", Phase: 7, Keys: NoKey, Type: Float, Min: 0, Max: 4294967295, Single: true, AnyAge: true, Example: "<10", Doc: "Estimated minutes left on a battery backup"},
	{Name: "toner", Path: "reading.toner", Phase: 7, Keys: NoKey, Type: Float, Min: 0, Max: 100, AnyAge: true, Example: "<15", Doc: "Percent of toner left in a cartridge"},
	{Name: "ink", Path: "reading.ink", Phase: 7, Keys: NoKey, Type: Float, Min: 0, Max: 100, AnyAge: true, Example: "<15", Doc: "Percent of ink left in a cartridge"},
	{Name: "volume", Path: "reading.volume", Phase: 7, Keys: NoKey, Type: Float, Min: 0, Max: 100, AnyAge: true, Example: ">=90", Doc: "Percent of a visible disk in use"},
	{Name: "snmp", Path: "reading.snmp", Phase: 7, Keys: NoKey, Type: Keyword, Values: []string{"stale"}, AnyAge: true, Example: "stale", Doc: "No reading for five polling intervals and at least ten minutes"},
}

func (f *Field) Reading() bool { return strings.HasPrefix(f.Path, "reading.") }

// ReadingRule distinguishes per-row alerts from ordinary saved searches.
// A compound search has no single row to attach a streak to.
func (q *Query) ReadingRule() (term Term, mixed bool) {
	for _, a := range q.Alternatives {
		for _, t := range a.Device {
			if t.Field.Reading() {
				return t, len(q.Alternatives) != 1 || len(a.Device) != 1 || len(a.Present)+len(a.Absent) > 0 || t.Negated
			}
		}
	}
	return Term{}, false
}

func (t Term) MatchesReading(n float64) bool {
	if t.Field.Name == "power" {
		return n == 5
	}
	for _, v := range t.Values {
		if n == v.Float {
			return true
		}
	}
	for _, b := range t.Bounds {
		v := b.Value.Float
		if b.Op == Less && n >= v || b.Op == LessEqual && n > v || b.Op == Greater && n <= v || b.Op == GreaterEqual && n < v {
			return false
		}
	}
	return len(t.Bounds) > 0
}
