package snmptest

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
)

// Var is a value and its name.
type Var struct {
	OID   oid.OID
	Value Value
}

// View is all that an agent serves in one context. It can be changed while the agent runs.
type View struct {
	mu     sync.Mutex
	vars   []Var // in order
	sorted bool
	jumps  map[string]oid.OID
}

// NewView returns a view with nothing in it.
func NewView() *View { return &View{jumps: map[string]oid.OID{}} }

// Set adds a value, or replaces it.
func (v *View) Set(name string, value Value) *View {
	o := oid.MustParse(name)
	v.mu.Lock()
	defer v.mu.Unlock()
	if i, ok := v.find(o); ok {
		v.vars[i].Value = value
	} else {
		v.vars = slices.Insert(v.vars, i, Var{o, value}) // so that the next one needn't sort them all again
	}
	return v
}

// Columns are the values of one row of a table, by column number.
type Columns map[int]Value

// Row adds a row to the table that has this entry, or replaces the columns that are given.
func (v *View) Row(entry, index string, columns Columns) *View {
	for c, value := range columns {
		v.Set(fmt.Sprintf("%s.%d.%s", entry, c, index), value)
	}
	return v
}

// Delete removes everything under a name.
func (v *View) Delete(name string) *View {
	prefix := oid.MustParse(name)
	v.mu.Lock()
	defer v.mu.Unlock()
	v.vars = slices.DeleteFunc(v.vars, func(x Var) bool { return x.OID.HasPrefix(prefix) })
	return v
}

// DeleteRow removes a row from the table that has this entry.
func (v *View) DeleteRow(entry, index string) *View {
	prefix, row := oid.MustParse(entry), oid.MustParse(index)
	v.mu.Lock()
	defer v.mu.Unlock()
	v.vars = slices.DeleteFunc(v.vars, func(x Var) bool {
		return x.OID.HasPrefix(prefix) && len(x.OID) > len(prefix) && slices.Equal(x.OID[len(prefix)+1:], row)
	})
	return v
}

// Jump makes the agent go wrong: what it says comes after one name is another, wherever
// that is. A jump back makes a walk go around in circles, and a jump ahead hides rows.
func (v *View) Jump(after, to string) *View {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.jumps[oid.MustParse(after).String()] = oid.MustParse(to)
	return v
}

// Vars returns all of it, in order.
func (v *View) Vars() []Var {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.find(nil) // which sorts them
	return slices.Clone(v.vars)
}

// Clone returns a copy.
func (v *View) Clone() *View {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := &View{vars: slices.Clone(v.vars), sorted: v.sorted, jumps: map[string]oid.OID{}}
	for k, o := range v.jumps {
		out.jumps[k] = o
	}
	return out
}

func compareVars(a, b Var) int { return oid.Compare(a.OID, b.OID) }

func (v *View) find(o oid.OID) (int, bool) {
	if !v.sorted {
		slices.SortFunc(v.vars, compareVars)
		v.sorted = true
	}
	return slices.BinarySearchFunc(v.vars, Var{OID: o}, compareVars)
}

func (v *View) get(o oid.OID) Var {
	v.mu.Lock()
	defer v.mu.Unlock()
	if i, ok := v.find(o); ok {
		return v.vars[i]
	}
	return Var{o, Value{Type: NoSuchObject}}
}

func (v *View) next(o oid.OID) Var {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.jumps) > 0 { // hardly any has some, and a walk comes by here for each value
		if to, ok := v.jumps[o.String()]; ok {
			if i, ok := v.find(to); ok {
				return v.vars[i]
			}
		}
	}
	i, ok := v.find(o)
	if ok {
		i++
	}
	if i == len(v.vars) {
		return Var{o, Value{Type: EndOfMIBView}}
	}
	return v.vars[i]
}

// ParseWalk reads a recorded walk, as net-snmp's tools print it with these flags:
//
//	snmpbulkwalk -v2c -c <community> -m '' -On -Ox <device> .1
//
// The .1 is there because LLDP's and link aggregation's tables aren't under the usual
// .1.3.6.1. A line that starts with # is a comment.
func ParseWalk(r io.Reader) (*View, error) {
	v := NewView()
	seen := map[string]bool{}
	var name, text string
	line, started := 0, 0
	flush := func() error {
		if name == "" {
			return nil
		}
		o, err := oid.Parse(name)
		if err != nil {
			return fmt.Errorf("line %d: %w", started, err)
		}
		value, err := parseValue(strings.TrimSpace(text))
		if err != nil {
			return fmt.Errorf("line %d: %w", started, err)
		}
		if seen[name] {
			return fmt.Errorf("line %d: %s is there twice", started, name)
		}
		seen[name] = true
		v.vars = append(v.vars, Var{o, value})
		return nil
	}
	lines := bufio.NewScanner(r)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		line++
		s := lines.Text()
		if strings.HasPrefix(s, "#") || strings.TrimSpace(s) == "" && name == "" {
			continue
		}
		left, right, isValue := strings.Cut(s, " = ")
		if !isValue || !strings.HasPrefix(left, ".") {
			// Long values take several lines.
			if name == "" {
				return nil, fmt.Errorf("line %d isn't a value", line)
			}
			text += "\n" + s
			continue
		}
		if err := flush(); err != nil {
			return nil, err
		}
		if strings.HasPrefix(right, "No more variables left") {
			name = ""
			continue
		}
		name, text, started = strings.TrimSpace(left), right, line
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	return v, flush()
}

func parseValue(s string) (Value, error) {
	if s == `""` {
		return Str(""), nil
	}
	kind, rest, ok := strings.Cut(s, ":")
	if !ok {
		return Value{}, fmt.Errorf("%q has no type", s)
	}
	rest = strings.TrimSpace(rest)
	number := func(t Type, bits int) (Value, error) {
		if in, _, ok := strings.Cut(strings.TrimPrefix(rest, "("), ")"); ok {
			rest = in // time, which is there a second time in words
		}
		n, err := strconv.ParseUint(rest, 10, bits)
		if err != nil {
			return Value{}, fmt.Errorf("%q isn't a number", rest)
		}
		return Value{t, unsigned(n)}, nil
	}
	switch kind {
	case "INTEGER":
		n, err := strconv.ParseInt(rest, 10, 32)
		if err != nil {
			return Value{}, fmt.Errorf("%q isn't a number", rest)
		}
		return Int(n), nil
	case "STRING":
		if unquoted, ok := strings.CutPrefix(rest, `"`); ok {
			rest = strings.TrimSuffix(unquoted, `"`)
			rest = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(rest)
		}
		return Str(rest), nil
	case "Hex-STRING":
		b, err := hex.DecodeString(string(bytes.Join(bytes.Fields([]byte(rest)), nil)))
		if err != nil {
			return Value{}, fmt.Errorf("%q isn't in hexadecimal", rest)
		}
		return Bytes(b...), nil
	case "OID":
		o, err := oid.Parse(rest)
		if err != nil {
			return Value{}, err
		}
		return Value{ObjectID, encodeOID(o)}, nil
	case "IpAddress":
		o, err := oid.Parse(rest)
		if err != nil {
			return Value{}, err
		}
		b, ok := o.Bytes()
		if !ok || len(b) != 4 {
			return Value{}, fmt.Errorf("%q isn't an IPv4 address", rest)
		}
		return Value{IPAddress, b}, nil
	case "Counter32":
		return number(Counter32, 32)
	case "Gauge32":
		return number(Gauge32, 32)
	case "Timeticks":
		return number(TimeTicks, 32)
	case "Counter64":
		return number(Counter64, 64)
	}
	return Value{}, fmt.Errorf("%q isn't a type of value", kind)
}
