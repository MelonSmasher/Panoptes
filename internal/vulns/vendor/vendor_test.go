package vendor

import (
	_ "embed"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// says writes what came out as "from..to", with "(" and ")" for bounds that aren't in it.
func says(list []match.Configuration) string {
	var out []string
	for _, c := range list {
		var parts []string
		for _, criterion := range c.Nodes[0].Criteria {
			s := "[" + criterion.StartIncluding
			if criterion.StartExcluding != "" {
				s = "(" + criterion.StartExcluding
			}
			if s += ".." + criterion.EndIncluding + criterion.EndExcluding; criterion.EndExcluding != "" {
				s += ")"
			} else {
				s += "]"
			}
			if criterion.Caveat != "" {
				s += " " + string(criterion.Caveat)
			}
			parts = append(parts, s)
		}
		s := strings.Join(parts, " ")
		if c.Closed {
			s += " closed"
		}
		if len(c.Nodes) > 1 {
			s += " on"
			for _, criterion := range c.Nodes[1].Criteria {
				s += " " + strings.Split(criterion.Criteria, ":")[4]
			}
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

func TestRead(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ versions, more, want string }{
		"within a branch":              {`{"version":"1.25.0","lessThan":"1.25.3","status":"affected"}`, ``, "[1.25.0..1.25.3)"},
		"the repair is a new branch":   {`{"version":"1.2","lessThan":"2.0.0","status":"affected"}`, ``, "[1.2..2.0.0) branches"},
		"up to the repair":             {`{"version":"1.0","lessThan":"1.25.3","status":"affected","versionType":"semver"}`, `,"defaultStatus":"unaffected"`, "[1.0..1.25) branches [1.25..1.25.3) closed"},
		"with the last one":            {`{"version":"0","lessThanOrEqual":"1.25.2","status":"affected"}`, ``, "[..1.25) branches [1.25..1.25.2]"},
		"one version":                  {`{"version":"1.24.0","status":"affected"}`, `,"defaultStatus":"unaffected"`, "[1.24.0..1.24.0] closed"},
		"one version with a type":      {`{"version":"1.24.0","status":"affected","versionType":"semver"}`, ``, "[1.24.0..1.24.0]"},
		"up to itself":                 {`{"version":"1.24.0","lessThanOrEqual":"1.24.0","status":"affected","versionType":"semver"}`, `,"defaultStatus":"unaffected"`, "[1.24.0..1.24.0]"},
		"up to itself, and a range":    {`{"version":"1.22.0","lessThanOrEqual":"1.22.4","status":"affected"},{"version":"1.24.0","lessThanOrEqual":"1.24.0","status":"affected"}`, `,"defaultStatus":"unaffected"`, "[1.22.0..1.22.4] [1.24.0..1.24.0] closed"},
		"most likely the repaired":     {`{"version":"1.24.1","status":"affected"},{"version":"1.25.3","status":"affected"}`, ``, ""},
		"one next to a range":          {`{"version":"1.24.1","status":"affected"},{"version":"1.22.0","lessThanOrEqual":"1.22.4","status":"affected"}`, ``, "[1.22.0..1.22.4] [1.24.1..1.24.1]"},
		"the repaired next to a range": {`{"version":"1.22.0","lessThan":"1.22.5","status":"affected"},{"version":"1.22.5","status":"affected"}`, ``, "[1.22.0..1.22.5)"},
		"one inside a range":           {`{"version":"1.22.0","lessThan":"1.22.5","status":"affected"},{"version":"1.22.3","status":"affected"}`, ``, "[1.22.0..1.22.5) [1.22.3..1.22.3]"},
		"one that isn't affected":      {`{"version":"1.22.0","lessThan":"1.22.5","status":"affected"},{"version":"1.24.1","status":"affected"},{"version":"1.24.1","status":"unaffected"}`, ``, ""},
		"with a v":                     {`{"version":"v1.2","lessThan":"V1.3","status":"affected"}`, ``, "[1.2..1.3) branches"},
		"never repaired":               {`{"version":"1.2","lessThan":"*","status":"affected"}`, ``, "[1.2..] unrepaired"},
		"a branch":                     {`{"version":"1.9.x","status":"affected"}`, ``, "[1.9..1.10)"},
		"limits in words":              {`{"version":">= 1.2, < 1.3.5","status":"affected"},{"version":"<= 0.9","status":"affected"}`, ``, "[1.2..1.3.5) [..0.9] branches"},
		"the first and the last":       {`{"version":"1.24.0-1.24.3","status":"affected"},{"version":"1.26.0 - 1.26.2","status":"affected"}`, ``, "[1.24.0..1.24.3] [1.26.0..1.26.2]"},
		"a version with a dash":        {`{"version":"1.24.3-4","status":"affected"},{"version":"1.24.3-1","status":"affected"}`, ``, ""},
		"across branches":              {`{"version":"1.24.0-1.26.3","status":"affected"},{"version":"1.24-1.26","status":"affected"}`, ``, ""},
		"the last one first":           {`{"version":"1.24.3-1.24.0","status":"affected"}`, ``, ""},
		"three of them":                {`{"version":"1.24.0-1.24.3-1.24.5","status":"affected"},{"version":"-1.24.5","status":"affected"},{"version":"1.24.0-","status":"affected"}`, ``, ""},
		"one of the limits":            {`{"version":"> 1.2","status":"affected"},{"version":"< 1.4","status":"affected"}`, ``, "[..1.4) branches"},
		"a change is the repair":       {`{"version":"1.0","lessThan":"*","status":"affected","changes":[{"at":"1.4.2","status":"unaffected"}]}`, ``, "[1.0..1.4) branches [1.4..1.4.2)"},
		"a repair in each branch":      {`{"version":"1.5.13","lessThan":"*","status":"affected","changes":[{"at":"1.27.1","status":"unaffected"},{"at":"1.26.2","status":"unaffected"}]}`, ``, "[1.5.13..1.26.2) [1.27..1.27.1)"},
		"a branch without it":          {`{"version":"1.5","lessThan":"*","status":"affected","changes":[{"at":"1.26.2","status":"unaffected"},{"at":"1.27.0","status":"unaffected"}]}`, ``, "[1.5..1.26) branches [1.26..1.26.2)"},
		"two repairs in one branch":    {`{"version":"1.5","lessThan":"*","status":"affected","changes":[{"at":"1.26.2","status":"unaffected"},{"at":"1.26.4","status":"unaffected"}]}`, ``, ""},
		"branches":                     {`{"version":"0","lessThan":"1.4.2","status":"affected"},{"version":"1.5.0","lessThan":"1.5.3","status":"affected"}`, ``, "[..1.4) branches [1.4..1.4.2) [1.5.0..1.5.3)"},
		"branches without a start":     {`{"version":"0","lessThan":"1.5.3","status":"affected"},{"version":"0","lessThan":"1.4.2","status":"affected"}`, ``, "[..1.4) branches [1.4..1.4.2) [1.5..1.5.3)"},
		"a range within another":       {`{"version":"1.4","lessThanOrEqual":"1.6.3","status":"affected"},{"version":"1.5","lessThan":"1.5.6","status":"affected"}`, ``, "[1.4..1.5.6) [1.6..1.6.3] [1.5..1.5.6)"},
		"all but the repaired":         {`{"version":"1.4.2","lessThan":"*","status":"unaffected"}`, `,"defaultStatus":"affected"`, "[..1.4) branches [1.4..1.4.2)"},
		"the repaired one is named":    {`{"version":"0","lessThan":"1.4.2","status":"affected"},{"version":"1.4.2","status":"unaffected"}`, `,"defaultStatus":"unaffected"`, "[..1.4) branches [1.4..1.4.2) closed"},
		"something isn't known":        {`{"version":"1.0","lessThan":"1.4","status":"affected"},{"version":"0.9","status":"unknown"}`, `,"defaultStatus":"unaffected"`, "[1.0..1.4) branches"},
		"something can't be read":      {`{"version":"1.0","lessThan":"1.4","status":"affected"},{"version":"see advisory","status":"affected"}`, `,"defaultStatus":"unaffected"`, "[1.0..1.4) branches"},
		"only on Windows":              {`{"version":"1.0","lessThan":"1.4","status":"affected"}`, `,"platforms":["Windows"]`, "[1.0..1.4) branches on windows"},
		"on several":                   {`{"version":"1.0","lessThan":"1.4","status":"affected"}`, `,"platforms":["Windows","Linux","x86"]`, "[1.0..1.4) branches on windows linux_kernel"},
		"only on macOS":                {`{"version":"1.0","lessThan":"1.4","status":"affected"}`, `,"platforms":["macOS"]`, "[1.0..1.4) branches on macos"},
		"only on Unix":                 {`{"version":"1.0","lessThan":"1.4","status":"affected"}`, `,"platforms":["Unix","macOS"]`, "[1.0..1.4) branches on linux_kernel freebsd netbsd openbsd macos"},
		"on some processors":           {`{"version":"1.0","lessThan":"1.4","status":"affected"}`, `,"platforms":["x86","ARM"]`, "[1.0..1.4) branches"},
		"everywhere":                   {`{"version":"1.0","lessThan":"1.4","status":"affected"}`, `,"platforms":["Windows","All"]`, "[1.0..1.4) branches"},
		"on what nobody can tell":      {`{"version":"1.4.0","lessThan":"1.4.2","status":"affected"}`, `,"platforms":["Solaris 11"]`, "[1.4.0..1.4.2) conditional"},
		"only on itself":               {`{"version":"1.4.0","lessThan":"1.4.2","status":"affected"}`, `,"platforms":["NGINX"]`, "[1.4.0..1.4.2)"},
		"only the core":                {`{"version":"1.4.0","lessThan":"1.4.2","status":"affected"}`, `,"modules":["ngx_http_core_module"]`, "[1.4.0..1.4.2)"},
		"where all of it began":        {`{"version":"1.31.0","lessThan":"1.31.7","status":"affected"},{"version":"1.30.0","lessThan":"1.30.6","status":"affected"},{"version":"1.23.3","lessThan":"*","status":"affected"}`, ``, "[1.31.0..1.31.7) [1.30.0..1.30.6) [1.23.3..1.30.6)"},
		"sorted like packages":         {`{"version":"1.16","lessThan":"1.16.12","status":"affected","versionType":"rpm"}`, `,"defaultStatus":"unaffected"`, "[1.16..1.16.12) closed"},
		"only a module":                {`{"version":"1.4.0","lessThan":"1.4.2","status":"affected"}`, `,"modules":["ngx_http_mp4_module"]`, "[1.4.0..1.4.2) conditional"},
		"a module without a repair":    {`{"version":"1.4.0","lessThan":"*","status":"affected"}`, `,"modules":["ngx_http_mp4_module"]`, "[1.4.0..] conditional"},
		"a module, behind a repair":    {`{"version":"1.29.2","lessThan":"1.31.6","status":"affected"},{"version":"1.30.4","lessThan":"1.30.5","status":"affected"}`, `,"modules":["ngx_http_v3_module"]`, "[1.29.2..1.30.5) conditional [1.31..1.31.6) conditional [1.30.4..1.30.5) conditional"},
		"twice the same":               {`{"version":"1.0","lessThan":"2.0","status":"affected"},{"version":"1.0","lessThan":"2.0","status":"affected"}`, ``, "[1.0..2.0)"},
		"every version":                {`{"version":"0","lessThan":"*","status":"affected"}`, ``, ""},
		"an exception inside":          {`{"version":"1.0","lessThan":"1.4","status":"affected"},{"version":"1.2.5","status":"unaffected"}`, ``, ""},
		"an exception nobody can read": {`{"version":"1.0","lessThan":"1.4","status":"affected"},{"version":"some","status":"unaffected"}`, ``, ""},
		"words":                        {`{"version":"some before 1.4","status":"affected"},{"version":"the first ones and earlier","status":"affected"},{"version":"n/a","status":"affected"},{"version":"*","status":"affected"}`, ``, ""},
		"commits":                      {`{"version":"1da177e4c3f4","lessThan":"0a1b2c","status":"affected","versionType":"git"},{"version":"1.0","status":"affected","versionType":"git"}`, ``, ""},
		"packages":                     {`{"version":"0:1.4.2-3.el9","lessThan":"*","status":"unaffected","versionType":"rpm"}`, `,"defaultStatus":"affected"`, ""},
		"upside down":                  {`{"version":"1.5","lessThan":"1.4","status":"affected"},{"version":"1.4","lessThan":"1.4","status":"affected"},{"version":">= 3, < 2","status":"affected"}`, ``, ""},
		"two ends":                     {`{"version":"1.5","lessThan":"1.6","lessThanOrEqual":"1.7","status":"affected"},{"version":"< 3, < 2","status":"affected"}`, ``, ""},
		"a changing range":             {`{"version":"1.0","lessThan":"*","status":"affected","changes":[{"at":"1.4","status":"unaffected"},{"at":"1.6","status":"affected"}]}`, ``, ""},
		"none":                         {``, ``, ""},
	} {
		var s Statement
		if err := json.Unmarshal([]byte(`{"vendor":"F5, Inc.","product":"NGINX Open Source","versions":[`+tt.versions+`]`+tt.more+`}`), &s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := says(Read([]Statement{s})); got != tt.want {
			t.Errorf("%s is read as %q, want %q", name, got, tt.want)
		}
	}
	if got := Read([]Statement{{Vendor: "F5", Product: "NGINX Plus", Versions: []Version{{Version: "1.0", Status: "affected"}}}}); got != nil {
		t.Errorf("another product comes out as %v", got)
	}
}

// CVE-2026-21712, as Node.js and the NVD have it. The vendor names the last version of each branch as if it were the only one.
// That mustn't make it doubtful what the NVD says about the versions before it, or nobody hears of them.
func TestUpToItself(t *testing.T) {
	t.Parallel()
	var s Statement
	if err := json.Unmarshal([]byte(`{"vendor":"nodejs","product":"node","defaultStatus":"unaffected","versions":[
		{"version":"24.14.0","lessThanOrEqual":"24.14.0","versionType":"semver","status":"affected"},
		{"version":"25.8.1","lessThanOrEqual":"25.8.1","versionType":"semver","status":"affected"}]}`), &s); err != nil {
		t.Fatal(err)
	}
	const name = "cpe:2.3:a:nodejs:node.js:"
	nvd := []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{
		{Vulnerable: true, Criteria: name + "*:*:*:*:-:*:*:*", StartIncluding: "24.0.0", EndIncluding: "24.14.0"},
		{Vulnerable: true, Criteria: name + "*:*:*:*:-:*:*:*", StartIncluding: "25.0.0", EndIncluding: "25.8.1"},
	}}}}}
	for version, want := range map[string]string{"24.13.0": "likely nvd", "24.14.0": "likely both", "24.14.1": "", "25.8.1": "likely both"} {
		got := ""
		if m, ok := match.New(match.Service{CPEs: []string{name + version + ":*:*:*:*:*:*:*"}}).Weigh(nvd, Read([]Statement{s})); ok {
			got = string(m.Confidence) + " " + string(m.Source)
		}
		if got != want {
			t.Errorf("%s is %q, want %q", version, got, want)
		}
	}
}

// Oracle, Jenkins and others name the last version of each branch, and no start. Branches that aren't
// named may have been repaired too, or not have it at all.
func TestBranchesWithoutAStart(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ statement, product, versions string }{
		"MySQL": {`{"vendor":"Oracle Corporation","product":"MySQL Server","versions":[{"version":"*","status":"affected","lessThanOrEqual":"8.0.39"},
			{"version":"*","status":"affected","lessThanOrEqual":"8.4.2"},{"version":"*","status":"affected","lessThanOrEqual":"9.0.1"}]}`,
			"oracle:mysql", "5.7.44:possible 8.0.39:likely 8.0.40:possible 8.4.1:likely 8.4.3:possible 9.0.1:likely 9.0.2:no"},
		"MySQL, since it names both ends": {`{"vendor":"Oracle Corporation","product":"MySQL Server","versions":[{"version":"8.4.0-8.4.13","status":"affected"},
			{"version":"9.7.0-9.7.4","status":"affected"},{"version":"26.10","status":"affected"}]}`,
			"oracle:mysql", "5.7.44:no 8.0.46:no 8.4.0:likely 8.4.13:likely 8.4.14:no 9.7.4:likely 9.7.5:no 26.10.0:likely 26.10.1:no"},
		"Jenkins": {`{"vendor":"Jenkins Project","product":"Jenkins","defaultStatus":"unaffected","versions":[{"version":"0","status":"affected","lessThanOrEqual":"2.426.2","versionType":"maven"},
			{"version":"0","status":"affected","lessThanOrEqual":"2.441","versionType":"maven"}]}`,
			"jenkins:jenkins", "2.401.3:possible 2.426.2:likely 2.441:likely 2.442:no"},
		"OpenSSH, where only the newest gets repairs": {`{"vendor":"OpenBSD","product":"OpenSSH","versions":[{"version":"0","status":"affected","lessThan":"10.4","versionType":"custom"}]}`,
			"openbsd:openssh", "7.1:likely 9.8:likely 10.3:likely 10.4:no"},
		"OpenSSH, twice": {`{"vendor":"OpenBSD","product":"OpenSSH","versions":[{"version":"0","status":"affected","lessThan":"9.8","versionType":"custom"},
			{"version":"0","status":"affected","lessThan":"10.4","versionType":"custom"}]}`,
			"openbsd:openssh", "9.7:likely 9.8:likely 10.3:likely 10.4:no"},
		"the one that repaired a branch": {`{"vendor":"PostgreSQL","product":"PostgreSQL","versions":[{"version":"0","status":"affected","lessThan":"16.4"},{"version":"0","status":"affected","lessThan":"17.2"}]}`,
			"postgresql:postgresql", "15.9:possible 16.3:likely 16.4:no 16.5:no 17.0:likely 17.1:likely 17.2:no"},
		"three branches, and some in between": {`{"vendor":"PostgreSQL","product":"PostgreSQL","versions":[{"version":"0","status":"affected","lessThan":"17.2"},{"version":"0","status":"affected","lessThan":"15.9"},
			{"version":"0","status":"affected","lessThan":"13.20"}]}`,
			"postgresql:postgresql", "12.9:possible 13.19:likely 13.20:no 13.21:no 14.5:possible 15.8:likely 15.10:no 16.1:possible 17.1:likely"},
		"affected again after a repair": {`{"vendor":"PostgreSQL","product":"PostgreSQL","versions":[{"version":"0","status":"affected","lessThan":"15.9"},{"version":"15.11","status":"affected","lessThan":"17.2"}]}`,
			"postgresql:postgresql", "15.8:likely 15.10:no 15.11:likely 16.1:likely 17.1:likely 17.2:no"},
		"the last one of a branch": {`{"vendor":"PostgreSQL","product":"PostgreSQL","versions":[{"version":"0","status":"affected","lessThanOrEqual":"16.4"},{"version":"0","status":"affected","lessThan":"17.2"}]}`,
			"postgresql:postgresql", "16.4:likely 16.5:possible 17.2:no"},
		"Squid, which had one number more": {`{"vendor":"squid-cache","product":"squid","versions":[{"version":"0","status":"affected","lessThan":"3.5.28","versionType":"custom"}]}`,
			"squid-cache:squid", "3.4.1:possible 3.5.27:likely 3.5.28:no"},
	} {
		var s Statement
		if err := json.Unmarshal([]byte(tt.statement), &s); err != nil {
			t.Fatal(err)
		}
		var got []string
		for one := range strings.FieldsSeq(tt.versions) {
			version, _, _ := strings.Cut(one, ":")
			says := "no"
			if m, ok := match.New(match.Service{CPEs: []string{"cpe:2.3:a:" + tt.product + ":" + version + ":*:*:*:*:*:*:*"}}).Weigh(nil, Read([]Statement{s})); ok {
				says = string(m.Confidence)
			}
			got = append(got, version+":"+says)
		}
		if got := strings.Join(got, " "); got != tt.versions {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tt.versions)
		}
	}
}

// If only a module has it, and a branch was repaired on the way, the NVD can still settle that. This is CVE-2026-42055.
func TestARepairedBranchOfAModule(t *testing.T) {
	t.Parallel()
	const said = `{"vendor":"F5","product":"NGINX Open Source","defaultStatus":"unknown","modules":["ngx_http_proxy_v2_module","ngx_http_grpc_module"],
		"versions":[{"version":"1.13.10","lessThan":"1.31.2","versionType":"semver","status":"affected"},{"version":"1.30.2","lessThan":"1.30.3","versionType":"semver","status":"affected"}]}`
	criterion := func(from, to string) match.Criterion {
		return match.Criterion{Vulnerable: true, Criteria: "cpe:2.3:a:f5:nginx_open_source:*:*:*:*:*:*:*:*", StartIncluding: from, EndIncluding: to}
	}
	nvd := []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{criterion("1.0.0", "1.30.2"), criterion("1.31.0", "1.31.1")}}}}}
	for version, want := range map[string][3]string{ // by the vendor alone, together with the NVD, and by a vendor who only names the last one that has it
		"1.29.0": {"possible", "likely", "possible"}, "1.30.2": {"possible", "likely", "possible"}, "1.30.3": {"no", "no", "possible"}, "1.30.5": {"no", "no", "possible"},
		"1.31.1": {"possible", "likely", "possible"}, "1.31.2": {"no", "no", "no"},
	} {
		software := match.New(match.Service{CPEs: []string{"cpe:2.3:a:f5:nginx:" + version + ":*:*:*:*:*:*:*"}})
		last := strings.Replace(said, `"lessThan":"1.30.3"`, `"lessThanOrEqual":"1.30.2"`, 1)
		for i, by := range []struct {
			nvd  []match.Configuration
			said string
			want string
		}{{nil, said, want[0]}, {nvd, said, want[1]}, {nil, last, want[2]}, {nvd, last, want[1]}} {
			var s Statement
			if err := json.Unmarshal([]byte(by.said), &s); err != nil {
				t.Fatal(err)
			}
			got := "no"
			if m, ok := software.Weigh(by.nvd, Read([]Statement{s})); ok {
				got = string(m.Confidence)
			}
			if got != by.want {
				t.Errorf("%s, case %d, is %s, want %s", version, i, got, by.want)
			}
		}
	}
}

// A statement that says that nothing else is affected only stands if every statement about the product
// can be read.
func TestSeveralStatements(t *testing.T) {
	t.Parallel()
	const closed = `{"vendor":"F5","product":"NGINX Open Source","defaultStatus":"unaffected","versions":[{"version":"1.25.0","lessThan":"1.25.3","status":"affected"}]}`
	for name, tt := range map[string]struct{ second, want string }{
		"alone":            {`{}`, "[1.25.0..1.25.3) closed"},
		"the same again":   {`{"vendor":"F5","product":"NGINX Open Source","defaultStatus":"unknown","versions":[{"version":"1.25.0","lessThan":"1.25.3","status":"affected"}]}`, "[1.25.0..1.25.3) closed; [1.25.0..1.25.3)"},
		"nothing affected": {`{"vendor":"F5","product":"NGINX Open Source","defaultStatus":"unaffected"}`, "[1.25.0..1.25.3) closed"},
		"words":            {`{"vendor":"n/a","product":"nginx","versions":[{"version":"some older ones","status":"affected"}]}`, "[1.25.0..1.25.3)"},
		"partly words":     {`{"vendor":"F5","product":"NGINX Open Source","versions":[{"version":"1.20.0","lessThan":"1.20.2","status":"affected"},{"version":"1.1 and others","status":"affected"}]}`, "[1.25.0..1.25.3); [1.20.0..1.20.2)"},
		"all of them":      {`{"vendor":"F5","product":"NGINX Open Source","defaultStatus":"affected"}`, "[1.25.0..1.25.3)"},
		"it contradicts":   {`{"vendor":"F5","product":"NGINX Open Source","versions":[{"version":"1.20.0","lessThan":"1.21.0","status":"affected"},{"version":"1.20.1","status":"unaffected"}]}`, "[1.25.0..1.25.3)"},
		"something else":   {`{"vendor":"OpenBSD","product":"OpenSSH","versions":[{"version":"some","status":"affected"}]}`, "[1.25.0..1.25.3) closed"},
	} {
		for _, list := range []string{"[" + closed + "," + tt.second + "]", "[" + tt.second + "," + closed + "]"} {
			var s []Statement
			if err := json.Unmarshal([]byte(list), &s); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			got := strings.Split(says(Read(s)), "; ")
			want := strings.Split(tt.want, "; ")
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("%s: %q, want %q", name, got, want)
			}
		}
	}
}

// What a vendor says about some systems doesn't count for software on others.
func TestStatementsForSystems(t *testing.T) {
	t.Parallel()
	for platforms, want := range map[string]map[string]string{
		`["macOS"]`:           {"Ubuntu": "", "Windows": "", "FreeBSD": "", "": "unconfirmed"},
		`["Unix"]`:            {"Ubuntu": "confirmed", "Linux": "confirmed", "Windows": "", "FreeBSD": "confirmed", "": "unconfirmed"},
		`["Windows"]`:         {"Ubuntu": "", "Windows": "confirmed", "": "unconfirmed"},
		`["Linux","x86"]`:     {"Ubuntu": "confirmed", "Windows": "", "": "unconfirmed"},
		`["Linux","Windows"]`: {"Ubuntu": "confirmed", "Windows": "confirmed", "": "unconfirmed"},
		`["x86"]`:             {"Ubuntu": "anywhere", "Windows": "anywhere", "": "anywhere"},
	} {
		var s Statement
		raw := `{"vendor":"F5","product":"NGINX Open Source","platforms":` + platforms + `,"versions":[{"version":"1.25.0","lessThan":"1.25.3","status":"affected"}]}`
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			t.Fatal(err)
		}
		for os, platform := range want {
			m, ok := match.New(match.Service{CPEs: []string{"cpe:2.3:a:f5:nginx:1.25.1:*:*:*:*:*:*:*"}, OS: os}).Weigh(nil, Read([]Statement{s}))
			got := string(m.Platform)
			if ok && got == "" {
				got = "anywhere"
			}
			if got != platform {
				t.Errorf("a statement for %s, on %q: %q, want %q", platforms, os, got, platform)
			}
		}
	}
}

// A telephone, a firewall or a printer isn't software on a computer. What its maker writes about the system is what's inside.
func TestSystemsInsideDevices(t *testing.T) {
	t.Parallel()
	const conditional = "conditional"
	yealink, xerox := cpe.Product{Vendor: "yealink", Name: "sip-t46u_firmware"}, cpe.Product{Vendor: "xerox", Name: "versalink_b405_firmware"}
	sonicwall, ok := Product("SonicWall", "SonicOS")
	array, ok2 := Product("Pure Storage", "FlashArray")
	blade, ok3 := Product("PureStorage", "FlashBlade")
	if !ok || !ok2 || !ok3 {
		t.Fatal("SonicOS, FlashArray or FlashBlade has no name")
	}
	for _, tt := range []struct {
		product                    cpe.Product
		platforms, vendor, version string
		want                       string // the caveat
	}{
		{yealink, `["Linux"]`, "Yealink", `{"version":"108.86.0.1","lessThan":"108.86.0.90","status":"affected","versionType":"custom"}`, ""},
		{yealink, `["Android","Linux"]`, "Yealink", `{"version":"108.86.0.1","lessThan":"108.86.0.90","status":"affected","versionType":"custom"}`, ""},
		{yealink, `["RTOS"]`, "Yealink", `{"version":"108.86.0.1","lessThan":"108.86.0.90","status":"affected","versionType":"custom"}`, ""},
		{xerox, `["Windows"]`, "Xerox", `{"version":"0","lessThan":"37.82.53","status":"affected","versionType":"custom"}`, ""},
		{sonicwall, `["Linux"]`, "SonicWall", `{"version":"7.1.1","lessThan":"7.1.3","status":"affected"}`, ""},
		// A generation of the hardware does narrow it down, and nobody checks it.
		{sonicwall, `["Linux","Gen7","Gen8"]`, "SonicWall", `{"version":"7.1.1","lessThan":"7.1.3","status":"affected"}`, conditional},
		// Pure Storage writes what its own system is called. "Purity" alone is the one of FlashArray, and it isn't clear for a FlashBlade.
		{array, `["Purity"]`, "Pure Storage", `{"version":"6.3.0","lessThanOrEqual":"6.3.14","status":"affected"}`, ""},
		{array, `["Purity//FA"]`, "PureStorage", `{"version":"6.3.0","lessThanOrEqual":"6.3.14","status":"affected"}`, ""},
		{blade, `["Purity//FB"]`, "PureStorage", `{"version":"4.1.0","lessThanOrEqual":"4.1.5","status":"affected"}`, ""},
		{blade, `["Purity"]`, "PureStorage", `{"version":"4.1.0","lessThanOrEqual":"4.1.5","status":"affected"}`, conditional},
	} {
		var s Statement
		if err := json.Unmarshal([]byte(`{"vendor":"`+tt.vendor+`","defaultStatus":"unaffected","platforms":`+tt.platforms+`,"versions":[`+tt.version+`]}`), &s); err != nil {
			t.Fatal(err)
		}
		criteria, clear, _ := s.criteria(tt.product)
		if len(criteria) == 0 || !clear {
			t.Errorf("%s for %s isn't read", tt.vendor, tt.platforms)
			continue
		}
		if got := criteria[len(criteria)-1].Caveat; string(got) != tt.want {
			t.Errorf("%s for %s has the caveat %q, want %q", tt.vendor, tt.platforms, got, tt.want)
		}
		if on := s.systems(tt.product); len(on) > 0 {
			t.Errorf("%s for %s has to be on %v", tt.vendor, tt.platforms, on)
		}
	}

	// All the way, for a firewall whose system nobody mistakes for Linux.
	var s Statement
	if err := json.Unmarshal([]byte(`{"vendor":"SonicWall","product":"SonicOS","defaultStatus":"unaffected","platforms":["Linux"],"versions":[{"version":"7.1.1","lessThan":"7.1.3","status":"affected"}]}`), &s); err != nil {
		t.Fatal(err)
	}
	for _, os := range []string{"", "SonicOS"} {
		m, ok := match.New(match.Service{CPEs: []string{"cpe:2.3:o:sonicwall:sonicos:7.1.2:*:*:*:*:*:*:*"}, OS: os}).Weigh(nil, Read([]Statement{s}))
		if !ok || m.Confidence != match.Likely || m.Platform != "" {
			t.Errorf("a firewall on %q: %v, %q on %q", os, ok, m.Confidence, m.Platform)
		}
	}
}

// Synology repairs each release by itself, and says nothing about older ones. The versions here are made up.
func TestSynology(t *testing.T) {
	t.Parallel()
	const releases = `{"version":"0","lessThan":"9.2.1","status":"unknown","versionType":"semver"},{"version":"9.2.1","lessThan":"9.2.1-92345-2","status":"affected","versionType":"semver"},
		{"version":"9.2.2","lessThan":"9.2.2-92806","status":"affected","versionType":"semver"}`
	of := func(product, versions string) string {
		return `{"vendor":"Synology","product":"` + product + `","defaultStatus":"affected","versions":[` + versions + `]}`
	}
	const dsm, srm, bsm = "DiskStation Manager (DSM)", "Synology Router Manager (SRM)", "BeeStation OS (BSM)"
	read := func(raw string) []match.Configuration {
		var s Statement
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			t.Fatal(err)
		}
		return Read([]Statement{s})
	}
	for name, tt := range map[string]struct{ statement, want string }{
		"each release": {of(dsm, releases), "[9.2.1..9.2.1-92345-2) [9.2.2..9.2.2-92806)"},
		"from the release before": {of(dsm, `{"version":"9.1","lessThan":"9.1.1-91234-8","status":"affected"},{"version":"9.2","lessThan":"9.2-92222-4","status":"affected"},{"version":"9.2.1","lessThan":"9.2.1-92345-6","status":"affected"}`),
			"[9.1..9.1.1-91234-8) [9.2..9.2-92222-4) [9.2.1..9.2.1-92345-6)"},
		"one release":           {of(dsm, `{"version":"9.2.1","lessThan":"9.2.1-92345-2","status":"affected"}`), "[9.2.1..9.2.1-92345-2)"},
		"without a start":       {of(dsm, `{"version":"unspecified","lessThan":"9.1.1-91234-2","status":"affected","versionType":"custom"}`), "[..9.1.1) branches [9.1.1..9.1.1-91234-2)"},
		"a router":              {of(srm, `{"version":"1.8","lessThan":"1.8.5-8111-6","status":"affected"},{"version":"1.9","lessThan":"1.9.1-9111-3","status":"affected"}`), "[1.8..1.8.5-8111-6) [1.9..1.9.1-9111-3)"},
		"a line without an end": {of(srm, `{"version":"1.8","lessThan":"1.8.5-8111-4","status":"affected"},{"version":"1.9","lessThan":"1.9.*","status":"affected"}`), "[1.8..1.8.5-8111-4) [1.9..1.10)"},
		"a BeeStation":          {of(bsm, `{"version":"1.1","lessThan":"1.1-65999","status":"affected"}`), "[1.1..1.1-65999)"},
		"somebody else's build": {`{"vendor":"F5","product":"NGINX Open Source","versions":[{"version":"1.2","lessThan":"1.2.1-92345","status":"affected"}]}`, ""},
	} {
		if got := says(read(tt.statement)); got != tt.want {
			t.Errorf("%s is read as %q, want %q", name, got, tt.want)
		}
	}
	for version, want := range map[string]string{
		"9.2-92222":   "possible", // devices leave out the third number, and nobody knows this build
		"9.2.1-92344": "likely", "9.2.1-92345": "possible", "9.2.1-92345-1": "likely", "9.2.1-92345-2": "", "9.2.1-92345-3": "",
		"9.2.2-92805": "likely", "9.2.2-92806": "", "9.2.0-92222": "", "9.1.1-91234": "", "9.3-93333": "",
	} {
		name := cpe.Name{Part: "o", Vendor: "synology", Product: "diskstation_manager", Version: version}
		m, ok := match.New(match.Service{CPEs: []string{name.String()}}).Weigh(nil, read(of(dsm, releases)))
		if got := string(m.Confidence); ok != (want != "") || got != want {
			t.Errorf("DSM %s: %q (%v), want %q", version, got, m.Caveats, want)
		}
	}
}

// QNAP writes the day behind the number of a build, and a letter in front of two of its systems. The versions here are made up.
func TestQNAP(t *testing.T) {
	t.Parallel()
	of := func(product, versions string) string {
		return `{"vendor":"QNAP Systems Inc.","product":"` + product + `","defaultStatus":"unaffected","versions":[` + versions + `]}`
	}
	entry := func(from, before string) string {
		return `{"version":"` + from + `","lessThan":"` + before + `","status":"affected","versionType":"custom"}`
	}
	for name, tt := range map[string]struct{ statement, want string }{
		"a branch":                 {of("QTS", entry("9.2.x", "9.2.6.7195 build 20200715")), "[9.2..9.2.6.7195) closed"},
		"with a star":              {of("QTS", entry("9.2.*", "9.2.6.7195 build 20200715")), "[9.2..9.2.6.7195) closed"},
		"from a release":           {of("QTS", entry("9.2.1", "9.2.6.7195 build 20200715")), "[9.2.1..9.2.6.7195) closed"},
		"QuTS hero, two branches":  {of("QuTS hero", entry("h9.2.x", "h9.2.6.7195 build 20200715")+","+entry("h9.3.0", "h9.3.1.7250 build 20200908")), "[h9.2..h9.2.6.7195) [h9.3.0..h9.3.1.7250) closed"},
		"it says its name":         {of("QuTS hero", entry("h9.2.x", "QuTS hero h9.2.5.7138 build 20200519")), "[h9.2..h9.2.5.7138) closed"},
		"from who knows where":     {of("QuTS hero", entry("h9.2.0", "h9.2.9.7499 build 20200514")+","+entry("?", "h9.6.0.7459 build 20200409")), "[h9.2.0..h9.2.9.7499) [h9.6..h9.6.0.7459) closed"},
		"without a start":          {of("QTS", entry("unspecified", "9.1.1.7346 build 20200322")), "[..9.1) branches [9.1..9.1.1.7346) closed"},
		"QuTScloud":                {of("QuTScloud", entry("c9.x.x", "c9.1.5.7651")+","+entry("c8.1.x", "c8.1.3.6651")), "[c9..c9.1.5.7651) [c8.1..c8.1.3.6651) closed"},
		"up to the next branch":    {of("QTS", entry("9.1.x", "9.2.0.7737 build 20200417")+`,{"version":"9.0.x","status":"unaffected"}`), "[9.1..9.2.0.7737) closed"},
		"from any of them":         {of("QTS", entry("9.x", "QTS 9.2.0.7851 build 20200808")), "[9..9.2.0.7851) closed"},
		"only a day":               {of("QTS", entry("4.2.x", "4.2.6 build 20200131")+","+entry("4.3.4", "4.3.4.2451 build 20200131")), "[4.2..4.2.6-20200131) [4.3.4..4.3.4.2451) closed"},
		"another branch hasn't it": {of("QTS", entry("9.2.x", "9.2.6.7195 build 20200715")+`,{"version":"9.1.x","status":"unaffected"}`), "[9.2..9.2.6.7195) closed"},
		"nobody knows which":       {of("QTS", entry("9.2.x", "9.2.6.7195 build 20200715")+`,{"version":"?","status":"unaffected"}`), ""},
		"another system's version": {of("QTS", entry("h9.2.x", "h9.2.6.7195 build 20200715")), ""},
		"one of its programs":      {of("QTS File Station", entry("9.2.x", "9.2.6.7195 build 20200715")), ""},
	} {
		var s Statement
		if err := json.Unmarshal([]byte(tt.statement), &s); err != nil {
			t.Fatal(err)
		}
		if got := says(Read([]Statement{s})); got != tt.want {
			t.Errorf("%s is read as %q, want %q", name, got, tt.want)
		}
	}
}

// Extreme says that what it writes about Switch Engine is for the platform Switch Engine, and writes patches into its versions.
func TestEXOS(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ statement, want string }{
		"platform":         {`{"vendor":"Extreme Networks","product":"Switch Engine (EXOS)","defaultStatus":"unaffected","platforms":["Switch Engine"],"versions":[{"version":"30.0.0","lessThan":"30.7.4","status":"affected"},{"version":"31.0.0","lessThan":"31.7.4.1","status":"affected"}]}`, "[30.0.0..30.7.4) [31.0.0..31.7.4.1) closed"},
		"another platform": {`{"vendor":"Extreme Networks","product":"Switch Engine (EXOS)","platforms":["Fabric Engine"],"versions":[{"version":"30.7.0","lessThan":"30.7.4","status":"affected"}]}`, "[30.7.0..30.7.4) conditional"},
		"patches":          {`{"vendor":"Extreme Networks","product":"Switch Engine (EXOS)","versions":[{"version":"30.7.0","lessThan":"30.7.4-patch1-11","status":"affected"}]}`, "[30.7.0..30.7.4-patch1-11)"},
		"for one customer": {`{"vendor":"Extreme Networks","product":"Switch Engine (EXOS)","versions":[{"version":"30.7.0","lessThan":"30.7.4-patch1cc-11","status":"affected"}]}`, ""},
		"something else":   {`{"vendor":"dormakaba","product":"Kaba exos 9300","versions":[{"version":"4.0","lessThan":"4.3.0","status":"affected"}]}`, ""},
		"by CISA":          {`{"vendor":"extremenetworks","product":"exos","versions":[{"version":"30.0","lessThan":"30.2","status":"affected"}]}`, ""},
	} {
		var s Statement
		if err := json.Unmarshal([]byte(tt.statement), &s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		list := Read([]Statement{s})
		if got := says(list); got != tt.want {
			t.Errorf("%s is read as %q, want %q", name, got, tt.want)
		}
		for _, c := range list {
			if got := c.Nodes[0].Criteria[0].Criteria; !strings.HasPrefix(got, "cpe:2.3:o:extremenetworks:exos:") {
				t.Errorf("%s is about %s", name, got)
			}
		}
	}
	// Somebody else's platform of that name isn't the product.
	var s Statement
	if err := json.Unmarshal([]byte(`{"vendor":"n/a","product":"nginx","platforms":["Switch Engine"],"versions":[{"version":"1.4.0","lessThan":"1.4.2","status":"affected"}]}`), &s); err != nil {
		t.Fatal(err)
	}
	if got := says(Read([]Statement{s})); got != "[1.4.0..1.4.2) conditional" {
		t.Errorf("nginx on a switch is read as %q", got)
	}
	if _, ok := plain(cpe.Product{Vendor: "f5", Name: "nginx"}, "1.2.3-patch1-4"); ok {
		t.Error("another product has versions like EXOS")
	}
}

// VMware writes the name of the release and its build. Before 2024, it was all in one text, and the patches of 6.7 have no build.
func TestESXi(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ statement, want string }{
		"two lines and an older one": {`{"vendor":"VMware","product":"ESXi","defaultStatus":"unaffected","versions":[{"version":"8.0 ","lessThan":"ESXi80U3d-24585383","status":"affected","versionType":"custom"},{"version":"8.0","lessThan":"ESXi80U2sd-24585300","status":"affected","versionType":"custom"},{"version":"7.0","lessThan":"ESXi70U3s-24585291","status":"affected","versionType":"custom"}]}`,
			"[8.0..8.0.3-24585383) [8.0..8.0.2-24585300) [7.0..7.0.3-24585291) closed"},
		"with numbers":        {`{"vendor":"VMware","product":"VMware ESX","defaultStatus":"unaffected","versions":[{"version":"9.1.x.x","lessThan":"ESXi-9.1.2.0-25946735","status":"affected"},{"version":"9.0.x.x","status":"affected"}]}`, "[9.1..9.1.2.0-25946735) [9.0..9.0] closed"},
		"in words":            {`{"vendor":"n/a","product":"VMware ESXi","versions":[{"version":"7.0 before ESXi70U1b-17168206","status":"affected"},{"version":"6.7 before ESXi670-202011101-SG","status":"affected"}]}`, "[7.0..7.0.1-17168206)"},
		"with a package":      {`{"vendor":"VMware","product":"VMware ESXi","versions":[{"version":"7.0 before ESXi_7.0.0-1.20.16321839","status":"affected"}]}`, "[7.0..7.0.0-16321839)"},
		"all of it at once":   {`{"vendor":"n/a","product":"VMware ESXi","versions":[{"version":"VMware ESXi (7.0 prior to ESXi70U3si-20841705, 6.7 prior to ESXi670-202210101-SG)","status":"affected"}]}`, ""},
		"what it's a part of": {`{"vendor":"VMware","product":"VMware Cloud Foundation (ESX)","defaultStatus":"unaffected","versions":[{"version":"5.x","lessThan":"5.2.5","status":"affected"}]}`, ""},
	} {
		var s Statement
		if err := json.Unmarshal([]byte(tt.statement), &s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := says(Read([]Statement{s})); got != tt.want {
			t.Errorf("%s is read as %q, want %q", name, got, tt.want)
		}
	}
}

// Every name has to lead to a product under the name that the matcher compares, and be one that
// somebody could have typed.
func TestNames(t *testing.T) {
	t.Parallel()
	if len(names) == 0 || !strings.HasPrefix(Edition, "vendors-") {
		t.Fatal("there are no names")
	}
	for from, to := range names {
		if to.Canonical() != to {
			t.Errorf("%q leads to %v, which is %v", from, to, to.Canonical())
		}
		n := cpe.Name{Part: to.Part(), Vendor: to.Vendor, Product: to.Name}
		if again, err := cpe.Parse(n.String()); err != nil || again.Key() != to {
			t.Errorf("%q leads to %q, which isn't a CPE name: %v", from, n, err)
		}
	}
	for _, bad := range []string{"f5:nginx", "f5:nginx = f5", "nginx = f5 ; nginx", "a:b = c ; d\na:e = c ; d", "a:b = c ; -",
		"apache:http_server = n/a ; http server", "a:b = c | unknown ; d", "a:b = c |  ; d", // that's nobody
		"a:b = c ; #", "a:b = c ; d # e#", "a:b = c# ; d", // that's any number of names
		"apache:http_server = apache ; http server!", "roundcube:webmail = roundcube ; webmail!", "a:b = c ; Open Source CMS!", // that's anything
	} {
		if _, err := parse(bad); err == nil {
			t.Errorf("%q is a list of names", bad)
		}
	}
}

//go:embed testdata/devices.txt
var devicesList string

// Makers of devices have names of their own for what those run. Each one leads to the product that it means, and nothing else that
// they make does.
func TestNamesOfDevices(t *testing.T) {
	t.Parallel()
	of, spelled := map[cpe.Product]bool{}, map[name]bool{}
	for line := range strings.Lines(devicesList) {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, " | ")
		if len(f) != 3 {
			t.Fatalf("%q isn't a line", line)
		}
		record, err := json.Marshal(Statement{Vendor: f[1], Product: f[2], Versions: []Version{{Version: "7.2.0", LessThan: "7.2.4", Status: "affected", Type: "semver"}}})
		if err != nil {
			t.Fatal(err)
		}
		var s Statement
		if err := json.Unmarshal(record, &s); err != nil {
			t.Fatal(err)
		}
		list := Read([]Statement{s})
		if f[0] == "-" {
			if len(list) > 0 {
				t.Errorf("%s's %q is %s", f[1], f[2], list[0].Nodes[0].Criteria[0].Criteria)
			}
			continue
		}
		p, ok := Product(f[1], f[2])
		if got := p.Part() + ":" + p.Vendor + ":" + p.Name; !ok || got != f[0] {
			t.Errorf("%s's %q is %q, want %s", f[1], f[2], got, f[0])
			continue
		}
		of[p], spelled[name{clean(f[1]), clean(f[2])}] = true, true
		letter := qnapLetters[p] // two of QNAP's systems have one in front of each version
		if got := says(list); got != "["+letter+"7.2.0.."+letter+"7.2.4)" {
			t.Errorf("a record about %s's %q is read as %q", f[1], f[2], got)
			continue
		}
		if n, err := cpe.Parse(list[0].Nodes[0].Criteria[0].Criteria); err != nil || n.Part+":"+n.Vendor+":"+n.Product != f[0] {
			t.Errorf("a record about %s's %q is about %v: %v", f[1], f[2], n, err)
		}
	}
	// Whoever adds a name says here how it's spelled.
	products, vendors := map[string]bool{}, map[string]bool{}
	for n := range spelled {
		products[n.product], vendors[n.vendor] = true, true
	}
	for from, to := range names {
		if of[to] && !slices.Contains(nobody, from.vendor) && (!products[from.product] || !vendors[from.vendor]) {
			t.Errorf("%q has no line in devices.txt", from)
		}
	}
}

// Microsoft's names for SQL Server have the number of the newest update in them, which changes each month.
func TestNumbersInNames(t *testing.T) {
	t.Parallel()
	for product, want := range map[string]bool{
		"Microsoft SQL Server 2022 (GDR)":                                    true,
		"Microsoft SQL Server 2025 for x64-based Systems (GDR)":              true,
		"Microsoft SQL Server 2022 for x64-based Systems (CU28)":             true,
		"Microsoft SQL Server 2022 for x64-based Systems (CU 130)":           true,
		"Microsoft SQL Server 2019 (CU 32)":                                  true,
		"Microsoft SQL Server 2017 (CU31)":                                   true,
		"SQL Server":                                                         true,
		"Microsoft SQL Server 2022 for x64-based Systems (CU)":               false,
		"Microsoft SQL Server 2022 for x64-based Systems (CU#)":              false,
		"Microsoft SQL Server 2022 for x86-based Systems (CU28)":             false,
		"Microsoft SQL Server 2022 for x64-based Systems (CU28) and later":   false,
		"Microsoft SQL Server 2022 Integration Services (CU28)":              false,
		"Microsoft SQL Server 2023 (CU28)":                                   false,
		"Microsoft SQL Server 28 (CU28)":                                     false,
		"Microsoft SQL Server 2016 Service Pack 3 (GDR)":                     false,
		"Microsoft SQL Server 2022 (CU28)" + strings.Repeat(" ", 50):         true,
		"Microsoft SQL Server 2022 (CU28)" + strings.Repeat(" 1", 1_000_000): false,
		"Azure Arc SQL Server Extension":                                     false,
		"Microsoft SQL Server Management Studio 22":                          false,
	} {
		p, ok := Product("Microsoft", product)
		if ok != want || ok && p != sqlServer {
			t.Errorf("%.80q is %v %t, want %t", product, p, ok, want)
		}
		if _, ok := Product("Somebody else", product); ok {
			t.Errorf("%.80q counts, whoever says it", product)
		}
	}
	// Whoever adds a year has to say where its updates begin.
	for from, to := range names {
		if to != sqlServer || !strings.Contains(from.product, " cu") {
			continue
		}
		year := cpe.Name{Vendor: to.Vendor, Product: to.Name + "_" + strings.Fields(from.product)[3]}
		start, _, ok := year.Year()
		if first := firstCU[start]; !ok || !strings.HasPrefix(first, start+".") {
			t.Errorf("%q has no first build: %q, %q", from.product, start, first)
		}
	}
}

// SQL Server has two lines, with repairs of their own. A build of the one that only gets repairs of
// vulnerabilities has a lower number than any of the other, and can still have all of them.
func TestLinesOfSQLServer(t *testing.T) {
	t.Parallel()
	const gdr = `{"vendor":"Microsoft","product":"Microsoft SQL Server 2022 (GDR)","platforms":["x64-based Systems"],
		"versions":[{"version":"16.0.0","lessThan":"16.0.1230.4","versionType":"custom","status":"affected"}]}`
	cu := func(from string) string {
		return `{"vendor":"Microsoft","product":"Microsoft SQL Server 2022 for x64-based Systems (CU28)","platforms":["x64-based Systems"],
			"versions":[{"version":"` + from + `","lessThan":"16.0.4335.5","versionType":"custom","status":"affected"}]}`
	}
	const both = "15.0.2000:no 16.0.1050:likely 16.0.1229:likely 16.0.1230:no 16.0.4002:no 16.0.4003:likely 16.0.4300:likely 16.0.4335:no 17.0.1000:no"
	for name, tt := range map[string]struct{ statements, versions string }{
		"each from where it begins": {gdr + "," + cu("16.0.4003.1"), both},
		"both from the year":        {gdr + "," + cu("16.0.0.0"), both},
		"the other way around":      {cu("16.0.0") + "," + gdr, both},
		"from nothing":              {cu("0"), "16.0.1230:no 16.0.4300:likely 16.0.4335:no"},
		"from a later update":       {cu("16.0.4260.1"), "16.0.4003:no 16.0.4300:likely 16.0.4335:no"},
		"it ends before it begins":  {strings.Replace(cu("16.0.0"), "4335.5", "1230.4", 1), "16.0.1050:no 16.0.4003:no"},
		"on others' processors":     {strings.ReplaceAll(gdr, "x64-based Systems", "Itanium-based Systems"), "16.0.1050:possible"},
	} {
		var s []Statement
		if err := json.Unmarshal([]byte("["+tt.statements+"]"), &s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []string
		for one := range strings.FieldsSeq(tt.versions) {
			version, _, _ := strings.Cut(one, ":")
			says := "no"
			if m, ok := match.New(match.Service{CPEs: []string{"cpe:2.3:a:microsoft:sql_server:" + version + ":*:*:*:*:*:*:*"}}).Weigh(nil, Read(s)); ok {
				says = string(m.Confidence)
			}
			got = append(got, version+":"+says)
		}
		if got := strings.Join(got, " "); got != tt.versions {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tt.versions)
		}
	}
}

// Whoever proposes names has to compare them in the same way as the list, or it proposes what's there already.
func TestKeysOfNames(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{"F5, Inc.": "f5 inc", " Node.js ": "node js", "Backup & Replication": "backup replication", "...": ""} {
		if got := Key(name); got != want {
			t.Errorf("the key of %q is %q, want %q", name, got, want)
		}
	}
	for name, want := range map[string]bool{"n/a": true, "": true, "Unknown": true, "-": true, "F5": false, "Nobody": false} {
		if got := Nobody(name); got != want {
			t.Errorf("%q names nobody: %t, want %t", name, got, want)
		}
	}
}

// Many write "n/a" for the vendor. Then the product has to say by itself what it is.
func TestNamesWithoutAVendor(t *testing.T) {
	t.Parallel()
	for _, vendor := range []string{"n/a", "", "unknown", "Unspecified", "-"} {
		for _, product := range []string{"HTTP Server", "Webmail", "Server", "Core", "CMS", "Node", "SQL Server", "BIND", "Framework", "Portal", "MySQL Server", "Tornado", "Envoy", "Caddy", "Squid"} {
			if p, ok := Product(vendor, product); ok {
				t.Errorf("%q by %q counts as %v", product, vendor, p)
			}
		}
		for product, want := range map[string]string{
			"Apache HTTP Server": "http_server", "OpenSSH": "openssh", "PostgreSQL": "postgresql", "Roundcube Webmail": "webmail", "keycloak": "keycloak", "nginx": "nginx",
		} {
			if p, _ := Product(vendor, product); p.Name != want {
				t.Errorf("%q by %q is %v, want %s", product, vendor, p, want)
			}
		}
	}
	for vendor, product := range map[string]string{"Apache Software Foundation": "HTTP Server", "Roundcube": "Webmail", "Nextcloud": "Server", "drupal": "core"} {
		if _, ok := Product(vendor, product); !ok {
			t.Errorf("%q by %q isn't known any more", product, vendor)
		}
	}
}

func FuzzRead(f *testing.F) {
	f.Add(`{"vendor":"f5","product":"nginx","versions":[{"version":">= 1.2, < 1.3.5","status":"affected","changes":[{"at":"1.3","status":"unaffected"}]}]}`, "1.2.9")
	f.Add(`{"vendor":"f5","product":"nginx","defaultStatus":"affected","platforms":["Windows"],"versions":[{"version":"99.x","lessThan":"*","status":"unaffected"}]}`, "9")
	f.Fuzz(func(t *testing.T, raw, version string) {
		var s Statement
		if json.Unmarshal([]byte(raw), &s) != nil {
			return
		}
		s.Vendor, s.Product = "f5", "nginx"
		list := Read([]Statement{s})
		for _, c := range list {
			for _, criterion := range c.Nodes[0].Criteria {
				if _, err := cpe.Parse(criterion.Criteria); err != nil {
					t.Fatalf("%q isn't a name: %v", criterion.Criteria, err)
				}
				if criterion.StartIncluding+criterion.StartExcluding+criterion.EndIncluding+criterion.EndExcluding == "" {
					t.Fatal("every version is affected")
				}
			}
		}
		n := cpe.Name{Part: "a", Vendor: "f5", Product: "nginx", Version: version}
		match.New(match.Service{CPEs: []string{n.String()}}).Weigh(nil, list) // doesn't panic
	})
}

// CVE-2026-33380 and two of Forgejo's. Whoever names the repaired version of a branch is believed about that branch. The rest is only possible
// by their word alone, and what the NVD says as well is sure. Grafana repaired 11.6.14 as 11.6.14+security-04, and the NVD leaves that out.
func TestLooseRanges(t *testing.T) {
	t.Parallel()
	read := func(statement string) []match.Configuration {
		var s Statement
		if err := json.Unmarshal([]byte(statement), &s); err != nil {
			t.Fatal(err)
		}
		return Read([]Statement{s})
	}
	grafana := read(`{"vendor": "Grafana", "product": "Grafana OSS", "defaultStatus": "unaffected", "versions": [{"version": "11.6.0", "lessThanOrEqual": "11.6.14", "versionType": "semver", "status": "affected"}, {"version": "11.6.14", "lessThan": "11.6.14+security-04", "versionType": "custom", "status": "affected"}, {"version": "12.0.0", "lessThanOrEqual": "12.2.8", "versionType": "semver", "status": "affected"}, {"version": "12.2.8", "lessThan": "12.2.8+security-04", "versionType": "custom", "status": "affected"}]}`)
	before := read(`{"vendor":"Forgejo","product":"Forgejo","defaultStatus":"unaffected","versions":[{"version":"16.0.0","lessThan":"17.0.5","status":"affected"},{"version":"0","lessThan":"15.0.15","status":"affected"}]}`)
	through := read(`{"vendor":"Forgejo","product":"Forgejo","defaultStatus":"unaffected","versions":[{"version":"17.0.0","lessThanOrEqual":"17.0.4","status":"affected"},{"version":"16.0.0","lessThanOrEqual":"16.0.7","status":"affected"}]}`)
	backslash := read(`{"vendor":"Grafana","product":"Grafana","defaultStatus":"unaffected","versions":[{"version":"11.0.0","lessThan":"11.0.5\\+security-01","status":"affected","versionType":"semver"}]}`)
	for what, tt := range map[string]struct {
		got  []match.Configuration
		want string
	}{
		"Grafana":          {grafana, "[11.6.0..11.6.14+security-04) [12.0.0..12.2) loose [12.2..12.2.8+security-04) closed"},
		"Forgejo, before":  {before, "[16.0.0..17.0) loose [17.0..17.0.5) [..15.0) branches [15.0..15.0.15) closed"},
		"Forgejo, through": {through, "[17.0.0..17.0.4] loose [16.0.0..16.0.7] loose closed"},
		"a backslash":      {backslash, "[11.0.0..11.0.5+security-01) closed"},
	} {
		if got := says(tt.got); got != tt.want {
			t.Errorf("%s:\n got %s\nwant %s", what, got, tt.want)
		}
	}
	nvd := []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{Vulnerable: true, Criteria: "cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*", StartIncluding: "11.6.0", EndExcluding: "11.6.14"}}}}}}
	for _, tt := range []struct {
		name        string
		nvd, vendor []match.Configuration
		want        string
	}{
		{`grafana:grafana:11.6.13`, nil, grafana, "likely vendor"},
		{`grafana:grafana:11.6.13`, nvd, grafana, "likely both"},
		{`grafana:grafana:11.6.14`, nil, grafana, "likely vendor"},
		{`grafana:grafana:11.6.14\+security-03`, nil, grafana, "likely vendor"},
		{`grafana:grafana:11.6.14\+security-04`, nil, grafana, ""},
		{`grafana:grafana:11.6.14\+security-04`, nvd, grafana, ""},
		{`grafana:grafana:11.6.15`, nil, grafana, ""},
		{`grafana:grafana:12.1.3`, nil, grafana, "possible vendor loose"},
		{`grafana:grafana:12.2.0`, nil, grafana, "likely vendor"},
		{`forgejo:forgejo:15.0.14`, nil, before, "likely vendor"},
		{`forgejo:forgejo:16.0.7`, nil, before, "possible vendor loose"},
		{`forgejo:forgejo:17.0.5`, nil, before, ""},
		{`forgejo:forgejo:17.0.4`, nil, through, "possible vendor loose"},
	} {
		got := ""
		if m, ok := match.New(match.Service{CPEs: []string{"cpe:2.3:a:" + tt.name + ":*:*:*:*:*:*:*"}}).Weigh(tt.nvd, tt.vendor); ok {
			got = string(m.Confidence) + " " + string(m.Source)
			for _, c := range m.Caveats {
				got += " " + string(c)
			}
		}
		if got != tt.want {
			t.Errorf("%s, with the NVD: %t: it's %q, want %q", tt.name, tt.nvd != nil, got, tt.want)
		}
	}
}
