package db_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db"
)

// If a clock jumps ahead, everything seems to be old. So whoever deletes something because it's old goes by the trusted time (see
// inventory.Trusted, and trusted_now in the database), or says here why the clock alone is good enough. "The file, and the table" for Go, and the
// function for SQL.
//
// The reasons that are good: it's worth nothing after a few minutes, it's a right that mustn't last for longer because of a wrong clock, it's made
// again by itself, or it isn't a time at all.
var byTheClockAlone = map[string]string{
	// Rights that end. Trusted time stands still, and they'd go on.
	"internal/api/provider.go sign_on_trips":              "a sign-in that has begun is good for minutes",
	"internal/api/provider.go sign_on_links":              "the same",
	"internal/api/provider.go sign_on_waiting":            "whoever waits to be let in asks again",
	"internal/api/sso_trip.go sign_on_trips":              "a sign-in that has begun is good for minutes",
	"internal/api/session.go sessions":                    "a session mustn't go on because of a wrong clock",
	"internal/api/directory_checks.go sessions":           "those from before somebody's rights were changed, by the same clock",
	"internal/api/tries.go sign_on_tries":                 "tries of the last minutes",
	"internal/enroll/server/suspended.go bus_suspensions": "who was shut out lately, for telling it once",

	// What's going on right now.
	"internal/ingest/inventory/waiting.go address_answers":  "the answers of one claim, from its first to its last, when somebody has it forgotten. It isn't about their age",
	"internal/ingest/own.go addresses":                      "whether a switch still has an address where a host was seen: it has answered since the host got it. That compares two times that are written down, and it isn't about their age",
	"internal/ingest/wifinames.go infrastructure_wifi":      "names that an access point doesn't have any more, by its own newest reading. The number of an interface is compared, and no time",
	"internal/ingest/wifi/wifi.go wifi_learned":             "which names count, worked out anew each time. Its 14 days end when a switch last saw somebody there, so it compares times that are written down",
	"internal/ingest/nps/store.go signin_posts":             "how many messages came in the last minute",
	"internal/ingest/leases/scopes.go dhcp_scopes_full":     "a network that has room again, by the number of its addresses. No time is compared",
	"internal/ingest/leases/store.go lease_parts":           "only parts waiting for the rest of a list, for up to an hour. The previous complete list stays",
	"internal/api/gear_way_back.go gear_back":               "what's back in service and hasn't been told yet. It goes when people are told, and a clock that jumps only has them told sooner",
	"internal/outbox/aside/aside.go bus_attempts":           "how often a message was tried in the last days. It counts anew",
	"internal/outbox/aside/aside.go bus_set_aside":          "messages that nobody could work on",
	"internal/ingest/allowance.go eye_charges":              "what an eye has used up lately. It's a limit, and no history",
	"internal/ingest/allowance.go eye_pauses":               "the same",
	"internal/ingest/allowance.go eye_usage":                "the same",
	"internal/ingest/services.go passive_records":           "an announcement that a newer one of the same device replaces, by the device's own order",
	"internal/ingest/poll.go infrastructure_default_routes": "routes that the same reading doesn't have any more",
	"internal/ingest/timer.go passive_services":             "what isn't announced any more. It goes into the history, and comes back with the next announcement",
	"internal/roles/disk/watch.go disk_samples":             "measurements of the last days, for telling when a disk is full. Those from the future have to go",
	"internal/notifier/eyes.go eye_outages":                 "an outage that wasn't one, noted seconds ago",

	// The guide says that these go by the host's clock.
	"internal/trends/run.go table":                       "the numbers of the trends, as the guide says",
	"internal/results/block_state.go block_harm_events":  "records of scans, as the guide says",
	"internal/results/block_state.go block_stops":        "the same. A stop that has ended mustn't go on",
	"internal/results/block_state.go round_finds":        "records of scans",
	"internal/results/controls.go stand_ins":             "records of scans",
	"internal/results/doubt.go doubted_closings":         "records of scans",
	"internal/results/pages.go web_pages":                "records of scans",
	"internal/results/pages.go web_sites":                "records of scans",
	"internal/results/schedule.go enrichment_jobs":       "records of scans",
	"internal/results/schedule.go tried_ports":           "records of scans",
	"internal/results/schedule.go first_scan_allowances": "how many first scans there were this week",
	"internal/results/schedule.go screen_looks":          "records of scans",
	"internal/results/schedule.go camera_looks":          "records of scans",

	"internal/results/block_state.go block_coverage":     "an answer that waited for a sign of an eye, and didn't get one. It's a record of a scan",
	"internal/results/block_state.go device_block_state": "whether a device bears scans, by when it was scanned. After a month, one that only slept is tried again, twice at most",
	"internal/results/cancel.go enrichment_schedule":     "a person has taken back a scan that they had asked for",
	"internal/vulns/suppress.go vuln_suppressions":       "somebody suppresses it again, and the one before has run out by the same clock that says so on the page",

	// Made again by itself.
	"internal/classify/devices/devices.go device_types":         "when to look at a type again. That's done then, and nothing goes",
	"internal/enroll/server/unread.go infrastructure_snmp":      "whether people were told that nobody reads a device",
	"internal/ingest/absence.go eye_watches":                    "since when an eye is listening. After a jump, it begins anew, so nobody counts as gone because of it",
	"internal/enroll/server/scope.go eye_config_scopes":         "what an older config allowed an eye, for messages that come late. It's only looked at when a config changes, and costs at most those",
	"internal/ingest/dns.go named_dns_servers":                  "which DNS servers were named lately, by when the newest was. They're named again within hours",
	"internal/ingest/single/readings.go single_values":          "current readings that are too old to show. They're read again",
	"internal/ingest/services.go passive_services":              "a service that has said goodbye. It goes into the history",
	"internal/ingest/responders.go responders":                  "who has stopped to answer for others, by the same run",
	"internal/api/service_tries.go sign_on_tries":               "tries of the last two days. They only say for how long a password has to wait",
	"internal/ingest/silence.go infrastructure_contact":         "swept_at records a check. Only the times of observations are compared",
	"internal/ingest/silence.go infrastructure_unanswered_days": "days without an answer from before the last answer. They're counted anew",
	"internal/ingest/looks.go engine_looks":                     "which addresses an eye has just asked at once. The list is made again every minute",

	// Only observations are compared to each other.
	"internal/ingest/keepaway/kinds.go infrastructure_devices":      "whether a switch has got another login since a backup. That compares two times that are written down, and the switch stays",
	"internal/enroll/silence/silence.go infrastructure_silent_days": "a sign of the device ends its silence. Only the times of the observations are compared",
	"internal/ingest/nps/store.go signin_waiting":                   "of two refused tries on one device that nobody knows, the newer one waits",
	"internal/ingest/poll.go port_states":                           "a returning port always gives up its saved role. The time between two readings decides whether to restore it",

	// These aren't times.
	"function leave_deleted_gear":                          "it notes when gear went out of service, on the way back to an older version. Nothing goes because of its age",
	"internal/results/last_known.go device_last_services":  "what a device ran at an address that it had before the one where something was found since, however long ago that is",
	"internal/api/gear_tries.go infrastructure_hardware":   "how many serial numbers and ports a device has named, when it has moved",
	"internal/api/read_gear.go gear_choices":               "whether somebody has said that before a device last answered at its old address, and so about that one. That compares two times that are written down, and it isn't about their age",
	"internal/api/same_device.go addresses":                "how many devices still contest an address, once two were made one",
	"internal/indexer/postgres.go search_gaps":             "a version",
	"internal/outbox/eyeconfig.go eye_configs":             "all but the ten newest versions",
	"internal/relay/relay.go outbox":                       "a sequence number",
	"internal/ingest/inventory/write.go passive_services":  "of two announcements of one service, the newer one stays",
	"internal/ingest/neighbors.go eye_neighbors":           "all but the newest so many",
	"internal/ingest/still_asked_for.go address_askers":    "all but the newest so many",
	"internal/ingest/review.go locations":                  "a switch that isn't read any more. It goes into the history",
	"internal/vulns/catalog/catalog.go vuln_epss":          "published numbers that aren't published any more",
	"internal/ingest/inventory/archive.go bindings":        "tidy calls it with the trusted time, and they go into the history",
	"internal/vulns/catalog/catalog.go vuln_nvd_incoming":  "whichever version of a published record is older",
	"internal/ingest/inventory/archive.go arp_sweeps":      "tidy calls it with the trusted time",
	"internal/ingest/inventory/archive.go arp_coverage":    "tidy calls it with the trusted time",
	"internal/ingest/whose/run.go signin_days":             "see calls prune with the trusted time",
	"internal/ingest/whose/choice.go device_whose_choices": "what somebody has said counts again, since a device was taken apart. Nothing goes",
}

var (
	deletes = regexp.MustCompile(`(?i)\b(?:DELETE FROM|TRUNCATE|DROP TABLE)\s+(?:ONLY\s+)?(?:public\.)?([a-z_]*)`)
	// compares is a comparison with something that's more or less, and no arrow of JSON, no array's and no "differs from".
	compares = regexp.MustCompile(`(?:^|[^<>@=\-|&])[<>]=?(?:$|[^<>=@|&])|\bBETWEEN\b|\bexpired\b`)
	// blanks is an UPDATE that takes something away, or says that it's over: emptied, retired, ended or swept.
	blanks = regexp.MustCompile(`(?is)\bUPDATE\s+(?:ONLY\s+)?(?:public\.)?([a-z_]+)\b.*?\bSET\b.*?(?:=\s*(?:NULL\b|''|'\{\}')|\b(?:ended|expired|retired|swept|swept_again|dropped|lists_dropped)(?:_at)?\s*=|=\s*'(?:retired|expired|ended)')`)
	// gates asks whether a deletion was so long ago that nobody has to look out for it any more.
	gates = regexp.MustCompile(`(?is)\bSELECT\b.*\bFROM\s+(?:public\.)?(deleted_[a-z_]+)`)
	// raw is a comparison with the clock itself, and not only a time that's written down.
	raw = regexp.MustCompile(`(?i)(?:(?:^|[^-=<>@])[<>]=?|\bBETWEEN)\s*(?:now\(\)|current_(?:date|timestamp)\b)|(?:\bnow\(\)|\bcurrent_(?:date|timestamp)\b)\s*(?:[-+]\s*(?:interval\s*)?(?:'[^']*'|[^\s,<>=])+\s*)?[<>]`)
	// ofItself compares the clock with itself, such as for how long somebody wants something kept. That's no age.
	ofItself = regexp.MustCompile(`(?i)\bnow\(\)\s*-\s*[a-z_]+\s*[<>]=?\s*now\(\)\s*-\s*interval\s*'[^']*'`)
	clocks   = regexp.MustCompile(`(?i)\bnow\(\)|\bcurrent_(?:date|timestamp)\b|\b(?:clock|statement|transaction)_timestamp\(\)`)
)

func TestWhateverIsDeletedByAgeGoesByTheTrustedTime(t *testing.T) {
	t.Parallel()
	used := map[string]bool{}
	problem := func(key, where string) {
		if _, ok := byTheClockAlone[key]; ok {
			used[key] = true
			return
		}
		t.Errorf("%s deletes something by age, and by a clock that can be wrong. Go by the trusted time, or say in byTheClockAlone why not: %q", where, key)
	}
	root := "../.."
	if err := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		if dir := filepath.Base(filepath.Dir(path)); strings.HasSuffix(dir, "test") {
			return nil
		}
		text, err := os.ReadFile(path) //nolint:gosec // our own sources
		if err != nil {
			return err
		}
		name, _ := filepath.Rel(root, path)
		for _, x := range deletionsIn(t, name, text) {
			if !x.trusted {
				problem(name+" "+x.table, name+":"+strconv.Itoa(x.line))
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	names, err := fs.Glob(db.Migrations(), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(names)
	newest, in := map[string]string{}, map[string]string{}
	for _, name := range names {
		sql, err := fs.ReadFile(db.Migrations(), name)
		if err != nil {
			t.Fatal(err)
		}
		up, _, _ := strings.Cut(string(sql), "-- +goose Down")
		versions := map[string]string{}
		for _, s := range statements(up) {
			if fn := made[0].is.FindStringSubmatch(s); fn != nil {
				versions[strings.ToLower(fn[1])] += s
			}
		}
		for fn, s := range versions {
			newest[fn], in[fn] = s, name
		}
	}
	for _, fn := range slices.Sorted(maps.Keys(newest)) {
		if s := newest[fn]; byAgeInSQL(s) && (!strings.Contains(s, "trusted_now()") || byTheClock(s)) {
			problem("function "+fn, in[fn])
		}
	}
	for key := range byTheClockAlone {
		if !used[key] {
			t.Errorf("nothing is deleted by age any more in %q, or it goes by the trusted time. Take it out of byTheClockAlone", key)
		}
	}
}

// byTheClock says whether something is compared with the clock itself.
func byTheClock(s string) bool { return raw.MatchString(ofItself.ReplaceAllString(s, "")) }

func byAgeInSQL(s string) bool {
	return (deletes.MatchString(s) || blanks.MatchString(s)) && clocks.MatchString(s)
}

// deletion is one in a Go file. It's trusted if the function that it's in asks for the trusted time.
type deletionByAge struct {
	table   string
	line    int
	trusted bool
}

func deletionsIn(t *testing.T, name string, text []byte) (found []deletionByAge) {
	t.Helper()
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, name, text, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range file.Decls {
		trusted := false
		ast.Inspect(d, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				trusted = trusted || x.Sel.Name == "trusted" || x.Sel.Name == "Trusted"
			case *ast.Ident:
				trusted = trusted || x.Name == "Trusted"
			}
			return true
		})
		// The parts of a text that's put together belong to one statement.
		var whole func(e ast.Expr) string
		whole = func(e ast.Expr) string {
			switch x := e.(type) {
			case *ast.BasicLit:
				if x.Kind == token.STRING {
					s, _ := strconv.Unquote(x.Value)
					return s
				}
			case *ast.BinaryExpr:
				if x.Op == token.ADD {
					return whole(x.X) + whole(x.Y)
				}
			case *ast.ParenExpr:
				return whole(x.X)
			case *ast.Ident, *ast.SelectorExpr:
				if id, ok := x.(*ast.Ident); ok {
					return " " + id.Name + " "
				}
				return " " + x.(*ast.SelectorExpr).Sel.Name + " "
			}
			return ""
		}
		ast.Inspect(d, func(n ast.Node) bool {
			e, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			switch e.(type) {
			case *ast.BasicLit, *ast.BinaryExpr:
			default:
				return true
			}
			s := whole(e)
			if !compares.MatchString(s) {
				return false
			}
			for _, kind := range []*regexp.Regexp{deletes, blanks, gates} {
				if m := kind.FindStringSubmatch(s); m != nil && (kind != gates || clocks.MatchString(s) || strings.Contains(s, "trusted_now()")) {
					// Whoever asks for the trusted time, and compares with the clock all the same, has done half of it.
					found = append(found, deletionByAge{strings.TrimSpace(m[1]), files.Position(e.Pos()).Line, (trusted || strings.Contains(s, "trusted_now()")) && !byTheClock(s)})
					break
				}
			}
			return false // its parts are in it
		})
	}
	return found
}

func TestComparisonsWithTheClock(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]bool{
		"at < now() - interval '7 days'":            true,
		"now() - keep > at":                         true,
		"now() - interval '7 days' > at":            true,
		"at BETWEEN now() - interval '1 day' AND":   true,
		"day <= current_date":                       true,
		"now() - keep > now() - interval '2 years'": false,
		"at < trusted_now() - interval '7 days'":    false,
		"at < public.trusted_now()":                 false,
		"SET swept_at = now() WHERE at < $1":        false,
		"least(now(), $1)":                          false,
	} {
		if byTheClock(s) != want {
			t.Errorf("%s: %t", s, !want)
		}
	}
}

func TestDeletionsByAgeAreNoticed(t *testing.T) {
	t.Parallel()
	const head = "package x\n\nfunc a() {\n"
	for _, c := range []struct {
		body, table string
		trusted     bool
	}{
		{"q(`DELETE FROM old WHERE at < $1`, now)", "old", false},
		{"now, _ := i.cfg.trusted(ctx)\nq(`DELETE FROM old WHERE at < $1`, now)", "old", true},
		{"now, _ := inventory.Trusted(ctx)\nq(`DELETE FROM old WHERE at < $1`, now)", "old", true},
		{"q(`DELETE FROM ` + table + ` WHERE day < $2`, now)", "table", false},
		{"q(`WITH x AS (DELETE FROM old WHERE $1 >= at RETURNING 1) SELECT`)", "old", false},
		{"q(`DELETE FROM old WHERE at BETWEEN $1 AND $2`)", "old", false},
		{"q(`DELETE FROM old WHERE tag <> ALL ($1) AND x -> 'a' ->> 'b' = $2 AND c @> $3 AND d >>= $4`)", "", false},
		{"q(`SELECT 1 FROM old WHERE at < $1`)", "", false},
		{"q(`SELECT max(at) > now() - interval '11 days' FROM deleted_devices`)", "deleted_devices", false},
		{"q(`SELECT max(at) > trusted_now() - interval '11 days' FROM deleted_devices`)", "deleted_devices", true},
		{"now, _ := inventory.Trusted(ctx)\nq(`DELETE FROM old WHERE at < $1 OR swept < now() - interval '7 days'`, now)", "old", false},
		{"q(`UPDATE old SET who = NULL WHERE at < $1`, now)", "old", false},
		{"q(`UPDATE old SET told_at = $2 WHERE at < $1`, now)", "", false},
	} {
		found := deletionsIn(t, "x.go", []byte(head+c.body+"\n}\n"))
		if c.table == "" && len(found) == 0 {
			continue
		}
		if len(found) != 1 || found[0].table != c.table || found[0].trusted != c.trusted {
			t.Errorf("%s\nis %+v, want %q, trusted: %t", c.body, found, c.table, c.trusted)
		}
	}
	for s, want := range map[string]bool{
		"CREATE FUNCTION f() AS $$ DELETE FROM public.old WHERE at < now() - interval '1 day' $$":       true,
		"CREATE FUNCTION f() AS $$ EXECUTE format('DROP TABLE public.%I', child); x := current_date $$": true,
		"CREATE FUNCTION f() AS $$ UPDATE old SET swept_at = now(), who = NULL WHERE at < x $$":         true,
		"CREATE FUNCTION f() AS $$ DELETE FROM old WHERE id = $1 $$":                                    false,
	} {
		if byAgeInSQL(s) != want {
			t.Errorf("%s: %t", s, !want)
		}
	}
}
