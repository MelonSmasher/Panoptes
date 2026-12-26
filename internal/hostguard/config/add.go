package config

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
)

// Addition is what a configuration is to let in besides what it does already.
type Addition struct {
	// Management and VLANs are interfaces for the lists at the top. One that's in either of them stays where it is.
	Management, VLANs []string
	// WorkerVLANs and Routed are what the worker gets into besides.
	WorkerVLANs []string
	Routed      []rules.Route
	// Worker is what the section about it says to begin with, if there's none yet.
	Worker *rules.Worker
	// Only means that the worker gets into nothing but WorkerVLANs and Routed from now on.
	Only bool
}

// ErrNoWorker is that there's something to let a worker into, and nothing in the configuration about one.
var ErrNoWorker = errors.New("the configuration has no section [worker] yet")

// With returns the text of a configuration with something added. Everything else in it stays as it is, with its comments. If there's
// nothing to add, it's the same text.
//
// It edits the text, and then reads it back: it's an error if that says anything but what was there and what was to be added.
func With(text string, a Addition) (string, error) {
	was, err := Parse(text)
	if err != nil {
		return "", err
	}
	want := was.Host
	for _, list := range []struct {
		key  string
		to   *[]string
		what []string
	}{{"management_interfaces", &want.Management, a.Management}, {"vlan_interfaces", &want.VLANs, a.VLANs}} {
		for _, name := range list.what {
			if slices.Contains(want.Management, name) || slices.Contains(want.VLANs, name) {
				continue
			}
			*list.to = append(slices.Clone(*list.to), name)
			if text, err = insert(text, "", list.key, name); err != nil {
				return "", err
			}
		}
	}
	if len(a.WorkerVLANs)+len(a.Routed) > 0 {
		if text, err = withWorker(text, &want, a); err != nil {
			return "", err
		}
	}
	now, err := Parse(text)
	if err != nil {
		return "", err
	}
	if !reflect.DeepEqual(now.Host, want) || now.LeaveLimits != was.LeaveLimits {
		return "", errors.New("the configuration is written in a way that nothing can be added to by itself")
	}
	return text, nil
}

func withWorker(text string, want *rules.Host, a Addition) (string, error) {
	fresh := want.Worker == nil
	if fresh && a.Worker == nil {
		return "", ErrNoWorker
	}
	from := a.Worker
	if !fresh {
		from = want.Worker
	}
	w := *from
	w.VLANs, w.Routed = slices.Clone(w.VLANs), slices.Clone(w.Routed)
	if a.Only {
		w.VLANs, w.Routed = nil, nil
	}
	var names []string
	for _, name := range a.WorkerVLANs {
		if !slices.Contains(w.VLANs, name) {
			names, w.VLANs = append(names, name), append(w.VLANs, name)
		}
	}
	var routes []rules.Route
	for _, r := range a.Routed {
		covered := func(have rules.Route) bool {
			return have.Interface == r.Interface && have.To.Bits() <= r.To.Bits() && have.To.Contains(r.To.Addr())
		}
		if !slices.ContainsFunc(w.Routed, covered) {
			routes, w.Routed = append(routes, r), append(w.Routed, r)
		}
	}
	same := !fresh && slices.Equal(w.VLANs, want.Worker.VLANs) && slices.Equal(w.Routed, want.Worker.Routed)
	want.Worker = &w
	if same {
		return text, nil
	}
	if fresh || a.Only {
		return withoutWorker(text) + section(w), nil
	}
	for _, name := range names {
		next, err := insert(text, "worker", "vlan_interfaces", name)
		if errors.Is(err, errNoList) {
			next, err = beneath(text, "worker", fmt.Sprintf("vlan_interfaces = [%q]\n", name))
		}
		if err != nil {
			return "", err
		}
		text = next
	}
	return ended(text) + routedText(routes), nil
}

// section is what the file says about a worker.
func section(w rules.Worker) string {
	var b strings.Builder
	list := func(key string, n int, at func(int) string) {
		if n == 0 {
			return
		}
		all := make([]string, n)
		for i := range all {
			all[i] = fmt.Sprintf("%q", at(i))
		}
		fmt.Fprintf(&b, "%s = [%s]\n", key, strings.Join(all, ", "))
	}
	b.WriteString("\n[worker]\n")
	fmt.Fprintf(&b, "bridge = %q\n", w.Bridge)
	list("nats", len(w.NATS), func(i int) string { return w.NATS[i].String() })
	list("agent_endpoint", len(w.Agent), func(i int) string { return w.Agent[i].String() })
	list("resolvers", len(w.Resolvers), func(i int) string { return w.Resolvers[i].String() })
	list("central_addresses", len(w.Central), func(i int) string { return w.Central[i].String() })
	list("vlan_interfaces", len(w.VLANs), func(i int) string { return w.VLANs[i] })
	return b.String() + routedText(w.Routed)
}

func routedText(routes []rules.Route) string {
	var b strings.Builder
	for _, r := range routes {
		fmt.Fprintf(&b, "\n[[worker.routed]]\ncidr = %q\ninterface = %q\n", r.To, r.Interface)
	}
	return b.String()
}

// ended is a text whose last line is over.
func ended(text string) string {
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return text
}

var errNoList = errors.New("there's no such list")

// insert adds a name to the end of a list in a table of the file. The table at the top has no name.
func insert(text, table, key, name string) (string, error) {
	for _, l := range lines(text) {
		if l.table != table || l.key != key {
			continue
		}
		open := strings.IndexByte(text[l.value:], '[')
		if open < 0 || strings.TrimSpace(text[l.value:l.value+open]) != "" {
			break
		}
		// The end of the last thing in the list, and whether that's a comma.
		last, comma := l.value+open+1, true
		end, err := scan(text, last, func(at int, c byte) bool {
			if c == ']' {
				return false
			}
			last, comma = at+1, c == ','
			return true
		})
		if err != nil || end == len(text) {
			break
		}
		quoted := fmt.Sprintf("%q", name)
		switch before := text[l.value+open+1 : last]; {
		case before == "":
		case comma:
			quoted = " " + quoted + ","
		default:
			quoted = ", " + quoted
		}
		return text[:last] + quoted + text[last:], nil
	}
	return "", fmt.Errorf("%s: %w", key, errNoList)
}

// beneath adds a line right below the header of a table.
func beneath(text, table, line string) (string, error) {
	for _, l := range lines(text) {
		if l.header && l.table == table {
			return ended(text[:l.end]) + line + text[l.end:], nil
		}
	}
	return "", fmt.Errorf("[%s]: %w", table, errNoList)
}

// withoutWorker takes the section about the worker out, with the tables that belong to it.
func withoutWorker(text string) string {
	var b strings.Builder
	from, inside := 0, false
	for _, l := range lines(text) {
		if !l.header {
			continue
		}
		worker := l.table == "worker" || strings.HasPrefix(l.table, "worker.")
		if worker && !inside {
			b.WriteString(text[from:l.start])
		}
		if !worker && inside {
			from = l.start
		}
		inside = worker
	}
	if !inside {
		b.WriteString(text[from:])
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// line is a table's header, or the beginning of a setting.
type line struct {
	start, end int
	header     bool
	table      string // that it opens, or that it's in
	key        string
	value      int // where what comes after the equals sign begins
}

// lines finds the headers and the settings. What goes over several lines counts as one, and what isn't written in the plain way isn't found.
func lines(text string) (out []line) {
	table := ""
	for at := 0; at < len(text); {
		end, err := scanLine(text, at)
		if err != nil {
			return out
		}
		l := line{start: at, end: end, table: table}
		switch content := strings.TrimSpace(text[at:end]); {
		case content == "" || content[0] == '#':
		case content[0] == '[':
			name, _, _ := strings.Cut(strings.TrimLeft(content, "["), "]")
			table = strings.TrimSpace(name)
			l.header, l.table = true, table
			out = append(out, l)
		default:
			key, _, ok := strings.Cut(text[at:end], "=")
			if !ok {
				return out
			}
			l.key, l.value = strings.TrimSpace(key), at+len(key)+1
			out = append(out, l)
		}
		at = end
	}
	return out
}

// scanLine returns where the line at at ends, with all the lines that a list in it goes over.
func scanLine(text string, at int) (end int, err error) {
	first := strings.TrimSpace(text[at:min(len(text), at+1+strings.IndexByte(text[at:]+"\n", '\n'))])
	if first == "" || first[0] == '#' || first[0] == '[' {
		if n := strings.IndexByte(text[at:], '\n'); n >= 0 {
			return at + n + 1, nil
		}
		return len(text), nil
	}
	depth := 0
	for at < len(text) {
		n := strings.IndexByte(text[at:], '\n')
		stop := len(text)
		if n >= 0 {
			stop = at + n + 1
		}
		if _, err := scan(text[:stop], at, func(_ int, c byte) bool {
			switch c {
			case '[':
				depth++
			case ']':
				depth--
			}
			return true
		}); err != nil {
			return 0, err
		}
		if at = stop; depth <= 0 {
			return at, nil
		}
	}
	return at, nil
}

var errText = errors.New("a text isn't over at the end of its line")

// scan goes over everything but space, comments and what's inside of texts, until see says no. It returns where that was.
func scan(text string, at int, see func(at int, c byte) bool) (int, error) {
	for at < len(text) {
		switch c := text[at]; c {
		case ' ', '\t', '\r', '\n':
		case '#':
			n := strings.IndexByte(text[at:], '\n')
			if n < 0 {
				return len(text), nil
			}
			at += n
		case '"', '\'':
			end := at + 1
			for end < len(text) && text[end] != c {
				if text[end] == '\n' {
					return 0, errText
				}
				if c == '"' && text[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(text) {
				return 0, errText
			}
			at = end
			if !see(at, 'x') {
				return at, nil
			}
		default:
			if !see(at, c) {
				return at, nil
			}
		}
		at++
	}
	return len(text), nil
}

// Private are the networks that nobody on the internet has, as wide as a routed range may be.
var Private = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fd00::/8"),
}
