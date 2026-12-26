package match

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

func TestRepairOf(t *testing.T) {
	t.Parallel()
	in := func(product, from, last, before string) Record {
		c := vulnerable(product)
		c.StartIncluding, c.EndIncluding, c.EndExcluding = from, last, before
		return Record{NVD: one(c)}
	}
	exact := func(product string) Record { return Record{NVD: one(vulnerable(product))} }
	byVendor := func(r Record) Record { return Record{Vendor: r.NVD} }
	named := func(id, text string, r Record) Record { r.CVE, r.Description = id, text; return r }
	const web, ssh, sql, bind = "example:server:*", "openbsd:openssh:*", "microsoft:sql_server", "isc:bind:*"
	onAlpine := in(ssh, "", "", "99")
	onAlpine.NVD[0].Operator = "AND"
	onAlpine.NVD[0].Nodes = append(onAlpine.NVD[0].Nodes, Node{Criteria: []Criterion{{Criteria: "cpe:2.3:o:alpinelinux:alpine_linux:*:*:*:*:*:*:*:*"}}})
	vague := in(web, "", "", "1.9").NVD
	vague[0].Nodes[0].Criteria[0].Caveat = Conditional
	for name, tt := range map[string]struct {
		have    string
		records []Record
		want    string
	}{
		"nothing is known":                           {"example:server:1.4", nil, "none"},
		"one record":                                 {"example:server:1.4", []Record{in(web, "", "", "1.6")}, "1.6"},
		"the one that goes further":                  {"example:server:1.4", []Record{in(web, "", "", "1.6"), in(web, "1.0", "", "1.9"), in(web, "", "", "1.2")}, "1.9"},
		"the last one that has it":                   {"example:server:1.4", []Record{in(web, "", "1.6", "")}, "later than 1.6"},
		"the very one that's there":                  {"example:server:1.4", []Record{in(web, "", "1.4", "")}, "later than 1.4"},
		"only this version":                          {"example:server:1.4", []Record{exact("example:server:1.4")}, "later than 1.4"},
		"the version that repairs it has another":    {"example:server:1.4", []Record{in(web, "", "", "1.6"), in(web, "1.6", "", "1.7")}, "1.7"},
		"a gap between two branches":                 {"example:server:1.4", []Record{in(web, "1.0", "", "1.5"), in(web, "2.0", "", "2.3")}, "1.5"},
		"a branch that nobody repairs":               {"example:server:1.4", []Record{in(web, "1.0", "1.9", ""), in(web, "2.0", "", "2.3")}, "later than 1.9"},
		"a list of versions":                         {"example:server:1.4", []Record{exact("example:server:1.4"), exact("example:server:1.5")}, "later than 1.4"},
		"nobody has named a repair":                  {"example:server:1.4", []Record{in(web, "", "", "1.6"), exact(web)}, "1.6"}, // that's never sure
		"other software":                             {"example:server:1.4", []Record{in("example:tool:*", "", "", "9"), in(web, "", "", "1.6")}, "1.6"},
		"the vendor goes further than the NVD":       {"openbsd:openssh:8.1", []Record{{NVD: in(ssh, "", "", "10.6").NVD, Vendor: in(ssh, "", "", "10.6p2").NVD}, byVendor(in(ssh, "", "", "10.6p2"))}, "10.6p2"},
		"a patch that the next version doesn't have": {"openbsd:openssh:8.1", []Record{in(ssh, "", "", "9.9"), exact("openbsd:openssh:9.9:p1")}, "later than 9.9p1"},
		"what's only possible, too":                  {"openbsd:openssh:8.1", []Record{in(ssh, "", "", "9.6"), onAlpine}, "99"},
		"a patch of the last one that has it":        {"openbsd:openssh:8.1", []Record{in(ssh, "", "10.6", ""), in(ssh, "", "", "10.6p2")}, "10.6p2"},
		"a day isn't a part of the version":          {"eclipse:jetty:9.4.0", []Record{exact("eclipse:jetty:9.4.0:20161207")}, "later than 9.4.0"},
		"SQL Server, in its own year":                {"microsoft:sql_server:15.0.2000", []Record{in(sql+"_2019:*", "15.0.2000.5", "", "15.0.2220.5"), in(sql+"_2022:*", "", "", "16.0.1230.4")}, "15.0.2220.5"},
		"SQL Server, next to the line with updates":  {"microsoft:sql_server:15.0.2000", []Record{in(sql+"_2019:*", "15.0.2000.5", "", "15.0.2220.5"), in(sql+"_2019:*", "15.0.4003.23", "", "15.0.4520.7")}, "15.0.2220.5"},
		"BIND, and not its edition for customers":    {"isc:bind:9.20.17", []Record{in(bind, "9.20.0", "9.20.29", ""), in("isc:bind:*:*:*:*:supported_preview", "9.20.9", "9.20.31", "")}, "later than 9.20.29"},
		"CUPS, and not the numbers of Apple's":       {"openprinting:cups:2.2.1", []Record{in("apple:cups:*", "", "", "499.4"), in("openprinting:cups:*", "", "", "2.4.2")}, "2.4.2"},
		"the vendor is vague where the NVD isn't":    {"example:server:1.4", []Record{{NVD: in(web, "1.0", "1.6", "").NVD, Vendor: vague}, in(web, "", "", "1.7")}, "1.7"},
		"nobody knows if it's in use":                {"example:server:1.4", []Record{{Vendor: vague}, in(web, "", "", "1.7")}, "1.9"},
		"its text goes on after its range":           {"example:server:2.7.5", []Record{named("", "Server 2.x through 2.7.11 stores a token.", in(web, "2.7", "2.7.10", ""))}, "none"},
		"and somebody has named a repair after that": {"example:server:2.7.5", []Record{named("", "Server 2.x through 2.7.11 stores a token.", in(web, "2.7", "2.7.10", "")), in(web, "", "", "2.7.11"), in(web, "", "", "2.7.12")}, "2.7.12"},
		"its text ends where its range does":         {"example:server:2.7.5", []Record{named("", "Server 2.x through 2.7.10 stores a token.", in(web, "2.7", "2.7.10", ""))}, "later than 2.7.10"},
		"its text goes on in another branch":         {"example:server:2.7.5", []Record{named("", "Server 2.7.0 through 2.7.10 and 2.8.0 through 2.8.3.", in(web, "2.7", "2.7.10", ""))}, "later than 2.7.10"},
		"its text names the repair":                  {"example:server:2.7.5", []Record{named("", "Server before 2.7.11 stores a token.", in(web, "2.7", "2.7.10", ""))}, "later than 2.7.10"},
		"one that only matters on macOS":             {"openbsd:openssh:8.1", []Record{named("CVE-2026-106588", "", in(ssh, "", "10.6", "")), in(ssh, "", "", "10.6")}, "10.6"},
		"no version":                                 {"example:server:*", []Record{in(web, "", "", "1.6")}, "none"},
	} {
		n, err := cpe.Parse(names(tt.have)[0])
		if err != nil {
			t.Fatal(err)
		}
		r := RepairOf(Service{CPEs: []string{n.Normalize().String()}}, tt.records)
		got := r.Version
		if got == "" {
			got = "none"
		} else if r.Later {
			got = "later than " + got
		}
		if got != tt.want {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
	if r := RepairOf(Service{CPEs: []string{"nonsense"}}, nil); r != (Repair{}) {
		t.Errorf("nonsense: %+v", r)
	}
}

// Whatever it says: that version has nothing for sure, and nothing that a record names lies between.
func TestRepairOfRandom(t *testing.T) {
	t.Parallel()
	eachSeed(t, 2_000, func(t *testing.T, rnd *rand.Rand) {
		version := func() string { return fmt.Sprintf("%d.%d", 1+rnd.IntN(3), rnd.IntN(6)) }
		var records []Record
		for range 1 + rnd.IntN(6) {
			c := vulnerable("example:server:*")
			switch rnd.IntN(4) {
			case 0:
				c = vulnerable("example:server:" + version())
			case 1:
				c.EndIncluding = version()
			case 2:
				c.EndExcluding = version()
			case 3:
				c.StartIncluding, c.EndExcluding = version(), version()
			}
			records = append(records, Record{NVD: one(c)})
		}
		affected := func(version string) bool {
			for _, r := range records {
				if m, ok := New(Service{CPEs: names("example:server:" + version)}).Weigh(r.NVD, nil); ok && m.Confidence == Likely {
					return true
				}
			}
			return false
		}
		have := version()
		r := RepairOf(Service{CPEs: names("example:server:" + have)}, records)
		if !affected(have) {
			return // nobody asks then
		}
		if r.Version == "" {
			t.Fatalf("there's no repair for %s in %+v", have, records)
		}
		at := func(major, minor int) string { return fmt.Sprintf("%d.%d", major, minor) }
		if !r.Later && affected(r.Version) {
			t.Fatalf("%s has something, too: %+v", r.Version, records)
		}
		p := cpe.Product{Vendor: "example", Name: "server"}
		for major := 1; major <= 3; major++ {
			for minor := range 6 {
				v := at(major, minor)
				d := cpe.ParseVersion(p, v)
				if d.Compare(cpe.ParseVersion(p, have)) > 0 && d.Compare(cpe.ParseVersion(p, r.Version)) < 0 && !affected(v) {
					// Only if a record names it: nobody knows about the others whether they exist.
					for _, x := range records {
						if x.NVD[0].Nodes[0].Criteria[0].EndExcluding == v {
							t.Fatalf("%s would do for %s, and it says %s: %+v", v, have, r.Version, records)
						}
					}
				}
			}
		}
	})
}

// If the maker only looks at newer versions, an old one looks healthier than it is.
func TestVersionsThatNobodyLooksAt(t *testing.T) {
	t.Parallel()
	day := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	records := func(n int, change func(i int, c *Criterion)) (out []Record) {
		for i := range n {
			c := vulnerable("microsoft:sql_server_2016:*")
			c.StartIncluding, c.EndExcluding = "13.0.6300.2", fmt.Sprintf("13.0.6%d.1", 400+i)
			if change != nil {
				change(i, &c)
			}
			out = append(out, Record{Published: day.AddDate(0, 0, i), NVD: one(c)})
		}
		return out
	}
	const name = "cpe:2.3:a:microsoft:sql_server:%s:*:*:*:*:*:*:*"
	for what, tt := range map[string]struct {
		version string
		records []Record
		want    string
	}{
		"older than the last service pack": {"13.0.5108", records(12, nil), "13.0.6300.2"},
		"the last service pack":            {"13.0.6300", records(12, nil), ""},
		"too few to tell":                  {"13.0.5108", records(9, nil), ""},
		"one of the newest is about it": {"13.0.5108", records(12, func(i int, c *Criterion) {
			if i == 8 {
				c.StartIncluding = ""
			}
		}), ""},
		"only an older one is": {"13.0.5108", records(12, func(i int, c *Criterion) {
			if i == 1 {
				c.StartIncluding = ""
			}
		}), "13.0.6300.2"},
		"they begin at different versions": {"13.0.5108", records(12, func(i int, c *Criterion) {
			if i%2 == 0 {
				c.StartIncluding = "13.0.6000.1"
			}
		}), ""},
		"they're about another branch": {"12.0.5108", records(12, nil), ""},
	} {
		if got := RepairOf(Service{CPEs: []string{fmt.Sprintf(name, tt.version)}}, tt.records).Counted; got != tt.want {
			t.Errorf("%s: %q, want %q", what, got, tt.want)
		}
	}
}
