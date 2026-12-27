package keepaway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"time"
)

// fromBackup is what a file ends in that restore.sh has taken out of a newer backup than the one that it restores, see File.next.
const fromBackup = ".limits.backup"

// next is that file. It only counts if this host has none of its own, such as a new one. The backup can also be from a copy that somebody has tried
// something with. So whatever is in there can only make things stricter: each field of a kind has a rule for that.
func (f File) next() File { return File{Dir: f.Dir, patience: f.patience, ending: fromBackup} }

// ForgetBackups deletes what's left of those files once a restore is through. They can be of organizations that it doesn't have.
func (f File) ForgetBackups() error {
	names, err := filepath.Glob(filepath.Join(f.Dir, "*"+fromBackup))
	if err != nil {
		return fmt.Errorf("keepaway: %w", err)
	}
	for _, name := range names {
		if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("keepaway: %w", err)
		}
	}
	return nil
}

// rule says of a field what counts of a file from another backup.
type rule struct {
	// pick returns the stricter one of two values: has is the database's, and is the file's. Without it, the database's stays.
	pick func(has, is any) any
	// fresh returns the value for something that the database doesn't have. says is whether the file has the field at all. Without it, that's what the
	// file says.
	fresh func(is any, says bool) any
	// why says why the database's stays.
	why string
}

func stays(why string) rule { return rule{why: why} }

const (
	where    = "it says where or what that is"
	words    = "nobody goes anywhere because of it"
	together = "it only means something together with others, see the kind's whole"
)

// off is for something that one value turns off, or on if that's what keeps somebody away.
func off(strict any) rule {
	return rule{
		pick: func(has, is any) any {
			if is == strict {
				return strict
			}
			return has
		},
		fresh: func(is any, says bool) any {
			if !says || is == nil {
				return strict
			}
			return is
		},
	}
}

// always is off, and something new has it off whatever the file says.
func always(strict any) rule {
	r := off(strict)
	r.fresh = func(any, bool) any { return strict }
	return r
}

// schedule is how often an eye does something by itself. Nothing: it doesn't. What's new does nothing.
func schedule() rule {
	return rule{
		pick: func(has, is any) any {
			if has == nil || is == nil {
				return nil
			}
			return slowerOf(has, is)
		},
		fresh: func(any, bool) any { return nil },
	}
}

// interval is the same where nothing says that it goes by a default, which isn't in the database.
func interval() rule {
	return rule{pick: func(has, is any) any {
		if has == nil || is == nil {
			return has
		}
		return slowerOf(has, is)
	}}
}

var length = regexp.MustCompile(`^(?:(\d{1,4}) days?)? ?(?:(\d{1,4}):(\d{2}):(\d{2}))?$`)

func slowerOf(has, is any) any {
	long := func(v any) time.Duration {
		m := length.FindStringSubmatch(fmt.Sprint(v))
		if m == nil {
			return 0
		}
		n := make([]time.Duration, len(m))
		for i := range m {
			x, _ := strconv.Atoi(m[i])
			n[i] = time.Duration(x)
		}
		return n[1]*24*time.Hour + n[2]*time.Hour + n[3]*time.Minute + n[4]*time.Second
	}
	if a, b := long(has), long(is); a > 0 && b > a {
		return is
	}
	return has
}

// lower is for a limit. None is less strict than any.
func lower() rule {
	return rule{pick: func(has, is any) any {
		x, isNumber := is.(float64)
		y, hasOne := has.(float64)
		if isNumber && x >= 1 && x == float64(int64(x)) && (has == nil || hasOne && x < y) {
			return is
		}
		return has
	}}
}

// fewer is for a list of what somebody does. Whatever isn't in both goes. empty says that there may be nothing left.
func fewer(empty bool) rule {
	return rule{
		pick: func(has, is any) any {
			a, ok := has.([]any)
			b, isList := is.([]any)
			if !ok || !isList {
				return has
			}
			left := []any{}
			for _, x := range a {
				if slices.ContainsFunc(b, func(y any) bool { return reflect.DeepEqual(x, y) }) {
					left = append(left, x)
				}
			}
			if len(left) == 0 && !empty {
				return has
			}
			return left
		},
		fresh: func(any, bool) any { return []any{} },
	}
}

// more is for a list of what's an old one, by itself or with a time.
func more() rule {
	return rule{pick: func(has, is any) any {
		switch a := has.(type) {
		case []any:
			b, _ := is.([]any)
			all := slices.Clone(a)
			for _, y := range b {
				if !slices.ContainsFunc(all, func(x any) bool { return reflect.DeepEqual(x, y) }) {
					all = append(all, y)
				}
			}
			return all
		case map[string]any:
			b, _ := is.(map[string]any)
			all := maps.Clone(a)
			for id, at := range b {
				if _, there := all[id]; !there {
					all[id] = at
				}
			}
			return all
		}
		return has
	}}
}

// most is for a choice, from what's least strict to what's most.
func most(order ...any) rule {
	return rule{pick: func(has, is any) any {
		if slices.Index(order, is) > slices.Index(order, has) {
			return is
		}
		return has
	}}
}

// sinceWhen is for a time that says that something is so. The first one stays.
func sinceWhen() rule {
	return rule{pick: func(has, is any) any {
		if has == nil {
			return is
		}
		return has
	}}
}

// Each field that the file has, by its kind. TestEveryFieldHasARule fails if there's another one.
var (
	exclusionRules = map[string]rule{"space": stays(together), "cidr": stays(together), "reason": stays(words)}
	eyeRules       = map[string]rule{"packets": lower(), "name": stays(words)}
	keyRules       = map[string]rule{"name": stays(words), "again": {why: "the page says so, and the key is shut out in any case", fresh: func(is any, _ bool) any { return is == true }}}

	rangeRules = map[string]rule{
		"site_id": stays(where), "address_space_id": stays(where), "eye_id": stays(where), "kind": stays(where), "cidr": stays(where), "interface": stays(where), "anchor": stays(where),
		"sweep_every": schedule(), "arp_refresh_every": schedule(), "ipv6_probe_every": schedule(), "neighbor_table_every": schedule(), "ask_every": schedule(),
		"listen": fewer(true), "reverse_dns": always(false), "packets_per_second": lower(),
		// Without any, a sweep takes those that it takes by itself.
		"tcp_ports": fewer(false),
		"resolvers": {why: "which DNS servers it asks, and another one would be somewhere new", fresh: func(any, bool) any { return []any{} }},
		"port_scan": off(false), "every_port_off": off(true),
		// This one lifts what keeps workers away from a controller or a medical device.
		"whole_blocks_override": always(false),
	}

	networkRules = map[string]rule{
		"space": stays(where), "cidr": stays(where), "site": stays(where), "by_itself": stays("who has made it"), "once": stays("what people were told"),
		"eyes": stays("one that was replaced is an old one, see reading by itself"), "logins": stays("the same"),
		"alone": sinceWhen(), "asks": off(false), "goes_on": off(false), "sends_v2c": off(false), "old_logins": more(), "old_eyes": more(),
	}

	gearRules = map[string]rule{
		"ip": stays(where), "mac": stays(where), "engine_id": stays(where), "wanted": stays(together), "chosen_at": stays(together), "chosen_by": stays(together),
		"as_new": always(false),
		// These are excluded, and somebody wants it read all the same.
		"despite": {why: together, fresh: func(any, bool) any { return []any{} }},
	}

	switchRules = map[string]rule{
		"space": stays(where), "ip": stays(where), "mac": stays(where), "name": stays(words),
		"away": stays(together), "since": stays(together), "eye": stays(together), "network": stays(together), "by_hand": stays(together), "withdrawn": stays(together),
		"login": stays(together), "entered": stays(together), "outdated": stays("it's worked out anew"),
		"careful_neighbors": most("anyway", "", "never"), "topology_every": interval(), "fdb_every": interval(), "neighbors_every": interval(), "port_health": off(false),
	}

	readingRules = map[string]rule{
		"eyes": stays(together), "logins": stays(together), "space": stays(where), "cidr": stays(where),
		"reads": stays("it never begins because of that"), "widened": stays("the same"), "v2c": stays("the same"),
	}
)

// stricter returns what counts of one of them: has is what the database has, or nil if it has nothing under that key, and is what the file says. It
// returns nil if the file has nothing stricter, or makes no sense.
func (k kind) stricter(has, is map[string]any) map[string]any {
	if is == nil {
		return nil
	}
	counts := map[string]any{}
	if has == nil {
		for name, r := range k.rules {
			value, says := is[name]
			if r.fresh != nil {
				counts[name] = r.fresh(value, says)
			} else if says {
				counts[name] = value
			}
		}
	} else {
		maps.Copy(counts, has)
		for name, r := range k.rules {
			value, says := is[name]
			if old, there := has[name]; there && says && r.pick != nil {
				counts[name] = r.pick(old, value)
			}
		}
	}
	if k.whole != nil {
		counts = k.whole(has, is, counts)
	}
	if counts == nil || has != nil && reflect.DeepEqual(counts, has) {
		return nil
	}
	return counts
}

// onlyStricter returns what of the file counts. had is what's in the database. Nothing is taken away, because somebody could go there again.
func (k kind) onlyStricter(was *section, had map[string]json.RawMessage) (*section, error) {
	is := &section{Checked: was.Checked, Restored: was.Restored, Is: map[string]entry{}}
	for key, e := range was.Is {
		var has map[string]any
		if raw, there := had[key]; there {
			has = fields(raw)
		}
		counts := k.stricter(has, fields(e.Is))
		if counts == nil {
			continue
		}
		raw, err := json.Marshal(counts)
		if err != nil {
			return nil, fmt.Errorf("keepaway: %w", err)
		}
		is.Is[key] = entry{At: e.At, Is: raw}
	}
	return is, nil
}

// These look at several fields together. counts is what the rules have made of them, and they return what's to become of it, or nil.

// wholeExclusion is for one that's wider, and otherwise the same.
func wholeExclusion(has, is, counts map[string]any) map[string]any {
	now, err := netip.ParsePrefix(fmt.Sprint(is["cidr"]))
	if err != nil || now != now.Masked() {
		return nil
	}
	if has == nil {
		return counts
	}
	was, err := netip.ParsePrefix(fmt.Sprint(has["cidr"]))
	if err != nil || now.Bits() > was.Bits() || !now.Contains(was.Addr()) || is["space"] != nil && is["space"] != has["space"] {
		return nil
	}
	counts["space"], counts["cidr"], counts["reason"] = is["space"], is["cidr"], is["reason"]
	return counts
}

// wholeNetwork is for one that's left alone: nobody asks there either.
func wholeNetwork(_, _, counts map[string]any) map[string]any {
	if counts["alone"] != nil {
		counts["asks"] = false
	}
	return counts
}

// wholeGear is for what's to be left alone. Any other choice has somebody go there.
func wholeGear(has, is, counts map[string]any) map[string]any {
	if is["wanted"] != "leave" || has["wanted"] == "leave" {
		return nil
	}
	for _, name := range []string{"wanted", "chosen_at", "chosen_by"} {
		counts[name] = is[name]
	}
	counts["despite"], counts["as_new"] = []any{}, false
	return counts
}

// wholeSwitch is for one that's out of service, that nobody reads any more, that somebody has taken out of its network, or that has another login.
func wholeSwitch(has, is, counts map[string]any) map[string]any {
	if has == nil {
		return counts
	}
	if is["withdrawn"] == true && has["withdrawn"] != true {
		counts["network"], counts["by_hand"], counts["withdrawn"] = false, false, true
	}
	switch {
	case is["away"] == true && has["away"] != true:
		counts["away"], counts["since"] = true, is["since"]
	case is["away"] == false && has["away"] == false && is["network"] == false:
		if eye, says := is["eye"]; says && eye == nil {
			counts["eye"], counts["network"] = nil, false
		}
	}
	if login, says := is["login"]; says && (login != has["login"] || newerThan(is["entered"], has["entered"])) {
		counts["login"], counts["entered"] = login, is["entered"]
	}
	return counts
}

func newerThan(a, b any) bool {
	at := func(v any) time.Time {
		t, err := time.Parse(time.RFC3339Nano, fmt.Sprint(v))
		if err != nil {
			return time.Time{}
		}
		return t
	}
	return at(a).After(at(b))
}

// wholeReading is for a login or an eye that was replaced: the network notes that what it has is an old one.
func wholeReading(has, is, counts map[string]any) map[string]any {
	_, eyes := is["eyes"].([]any)
	_, logins := is["logins"].(map[string]any)
	if has == nil || !eyes || !logins {
		return nil
	}
	counts["eyes"], counts["logins"] = is["eyes"], is["logins"]
	return counts
}
