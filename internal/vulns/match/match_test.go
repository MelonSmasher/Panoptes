package match

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// app is a criterion for software.
func app(product, version string) Criterion {
	return Criterion{Vulnerable: true, Criteria: "cpe:2.3:a:example:" + product + ":" + version + ":*:*:*:*:*:*:*"}
}

func on(criteria string) Criterion {
	return Criterion{Criteria: criteria + strings.Repeat(":*", 13-1-strings.Count(criteria, ":"))}
}

func any_(list ...Criterion) Node { return Node{Operator: "OR", Criteria: list} }

func both(nodes ...Node) []Configuration { return []Configuration{{Operator: "AND", Nodes: nodes}} }

func TestEvaluate(t *testing.T) {
	t.Parallel()
	server := []string{"cpe:2.3:a:example:server:1.5:*:*:*:*:*:*:*"}
	fits, misses := app("server", "1.5"), app("server", "1.4")
	windows, debian := on("cpe:2.3:o:microsoft:windows:-"), on("cpe:2.3:o:debian:debian_linux")
	server2003, linux := on("cpe:2.3:o:microsoft:windows_server_2003"), on("cpe:2.3:o:linux:linux_kernel:-")
	box, library := on("cpe:2.3:h:example:box"), on("cpe:2.3:a:example:library:3.0")
	not := func(n Node) Node { n.Negate = true; return n }
	with := func(c Criterion, change func(*Criterion)) Criterion { change(&c); return c }

	for _, test := range []struct {
		name   string
		os     string
		others []string
		tree   []Configuration
		want   string // the confidence and the platform, or "" for no match
	}{
		{name: "nothing at all", tree: nil},
		{name: "an empty configuration", tree: []Configuration{{}}},
		{name: "a node with nothing in it", tree: []Configuration{{Nodes: []Node{{Operator: "AND"}}}}},
		{name: "the version", tree: []Configuration{{Nodes: []Node{any_(fits)}}}, want: "likely"},
		{name: "another version", tree: []Configuration{{Nodes: []Node{any_(misses)}}}},
		{name: "one of two versions", tree: []Configuration{{Nodes: []Node{any_(misses, fits)}}}, want: "likely"},
		{name: "the second configuration", tree: []Configuration{{Nodes: []Node{any_(misses)}}, {Nodes: []Node{any_(fits)}}}, want: "likely"},
		{name: "a criterion that isn't vulnerable", tree: []Configuration{{Nodes: []Node{any_(with(fits, func(c *Criterion) { c.Vulnerable = false }))}}}},

		{name: "on Windows, and it is", os: "Windows", tree: both(any_(fits), any_(windows)), want: "likely confirmed"},
		{name: "on Windows, and nobody knows", tree: both(any_(fits), any_(windows)), want: "possible unconfirmed"},
		{name: "on Windows, and it's Debian", os: "Debian", tree: both(any_(fits), any_(windows))},
		{name: "on Debian or Windows, and it's Debian", os: "Debian", tree: both(any_(fits), any_(windows, debian)), want: "possible confirmed"},
		{name: "on Debian, and it's Ubuntu", os: "Ubuntu", tree: both(any_(fits), any_(debian))},
		{name: "on Debian, and it's some Linux", os: "Linux", tree: both(any_(fits), any_(debian)), want: "possible unconfirmed"},
		{name: "on hardware that nobody knows", os: "Windows", tree: both(any_(fits), any_(box)), want: "possible unconfirmed"},
		{name: "on a version of Windows, and it's one of them", os: "Windows", tree: both(any_(fits), any_(server2003)), want: "likely unconfirmed"},
		{name: "on a version of Windows, and nobody knows", tree: both(any_(fits), any_(server2003)), want: "possible unconfirmed"},
		{name: "on Linux, and nobody knows", tree: both(any_(fits), any_(linux)), want: "likely unconfirmed"},
		{name: "on Debian or Linux, and nobody knows", tree: both(any_(fits), any_(debian, linux)), want: "likely unconfirmed"},
		{name: "on Debian, or anywhere", tree: []Configuration{both(any_(fits), any_(debian))[0], {Nodes: []Node{any_(fits)}}}, want: "likely"},
		{name: "the other way around", os: "Windows", tree: both(any_(windows), any_(fits)), want: "likely confirmed"},
		{name: "on Windows, but another version", os: "Windows", tree: both(any_(misses), any_(windows))},

		{name: "with a library that another service has", others: []string{"cpe:2.3:a:example:library:3.0:*:*:*:*:*:*:*"},
			tree: both(any_(fits), any_(library)), want: "likely confirmed"},
		{name: "with a library that nobody has seen", tree: both(any_(fits), any_(library)), want: "possible unconfirmed"},
		{name: "only another service has it", others: []string{"cpe:2.3:a:example:library:3.0:*:*:*:*:*:*:*"},
			tree: []Configuration{{Nodes: []Node{any_(app("library", "3.0"))}}}},

		{name: "not on Windows, and it's Debian", os: "Debian", tree: both(any_(fits), not(any_(windows))), want: "possible confirmed"},
		{name: "not on Windows, and it is", os: "Windows", tree: both(any_(fits), not(any_(windows)))},
		{name: "not on Windows, and nobody knows", tree: both(any_(fits), not(any_(windows))), want: "likely unconfirmed"},
		{name: "everything but this version", tree: []Configuration{{Nodes: []Node{not(any_(fits))}}}},
		{name: "everything but another version", tree: []Configuration{{Nodes: []Node{not(any_(misses))}}}},
		{name: "a negated configuration", tree: []Configuration{{Negate: true, Nodes: []Node{any_(misses)}}}},

		{name: "for Windows, and it is", os: "Windows", want: "likely confirmed",
			tree: []Configuration{{Nodes: []Node{any_(with(fits, func(c *Criterion) { c.Criteria = "cpe:2.3:a:example:server:1.5:*:*:*:*:windows:*:*" }))}}}},
		{name: "for Windows, and it's Debian", os: "Debian",
			tree: []Configuration{{Nodes: []Node{any_(with(fits, func(c *Criterion) { c.Criteria = "cpe:2.3:a:example:server:1.5:*:*:*:*:windows:*:*" }))}}}},
		{name: "for some other platform", want: "possible unconfirmed",
			tree: []Configuration{{Nodes: []Node{any_(with(fits, func(c *Criterion) { c.Criteria = "cpe:2.3:a:example:server:1.5:*:*:*:*:wordpress:*:*" }))}}}},

		{name: "a service pack that the version doesn't tell", want: "possible",
			tree: []Configuration{{Nodes: []Node{any_(with(fits, func(c *Criterion) { c.Criteria = "cpe:2.3:a:example:server:1.5:sp2:*:*:*:*:*:*" }))}}}},
		{name: "a patch that the version would tell",
			tree: []Configuration{{Nodes: []Node{any_(with(fits, func(c *Criterion) { c.Criteria = "cpe:2.3:a:example:server:1.5:p2:*:*:*:*:*:*" }))}}}},
		{name: "only the enterprise edition", want: "possible",
			tree: []Configuration{{Nodes: []Node{any_(with(fits, func(c *Criterion) { c.Criteria = "cpe:2.3:a:example:server:1.5:*:*:*:enterprise:*:*:*" }))}}}},
		{name: "a version that isn't given", want: "possible", tree: []Configuration{{Nodes: []Node{any_(app("server", "-"))}}}},
		{name: "every version", want: "possible", tree: []Configuration{{Nodes: []Node{any_(app("server", "*"))}}}},
		{name: "every version that starts with 1", want: "likely", tree: []Configuration{{Nodes: []Node{any_(app("server", "1.*"))}}}},
		{name: "every version that starts with 2", tree: []Configuration{{Nodes: []Node{any_(app("server", "2.*"))}}}},
		{name: "a criterion that nobody can read", tree: []Configuration{{Nodes: []Node{any_(Criterion{Vulnerable: true, Criteria: "nonsense"})}}}},
		{name: "a platform that nobody can read", want: "likely unconfirmed", tree: both(any_(fits), any_(Criterion{Criteria: "nonsense"}))},

		{name: "the better one of two", want: "likely confirmed", os: "Windows",
			tree: []Configuration{{Nodes: []Node{any_(app("server", "-"))}}, both(any_(fits), any_(windows))[0]}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			m, ok := New(Service{CPEs: server, OS: test.os}, Service{CPEs: test.others}).Evaluate(test.tree)
			got := strings.TrimSpace(string(m.Confidence) + " " + string(m.Platform))
			if got != test.want || ok != (test.want != "") {
				t.Errorf("it says %q (%+v), want %q", got, m, test.want)
			}
			if (m.Confidence == Possible) != (len(m.Caveats) > 0) {
				t.Errorf("a %s match has the caveats %q", m.Confidence, m.Caveats)
			}
		})
	}
}

// Whether a service is from the device's system is the same if it's compared with each of the others by itself.
func TestDeviceRandom(t *testing.T) {
	t.Parallel()
	var pool []Service
	for _, s := range []struct{ name, os, banner string }{
		{"openbsd:openssh:9.6p1", "Ubuntu", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"}, {"openbsd:openssh:9.6p1", "", "OpenSSH_9.6p1"}, {"openbsd:openssh:8.7", "", "OpenSSH_8.7"},
		{"openbsd:openssh:9.7", "", "OpenSSH_9.7"}, {"openbsd:openssh:10.0p2", "Debian", "OpenSSH_10.0p2 Debian-7"}, {"openbsd:openssh:9.5", "Windows", "OpenSSH_for_Windows_9.5"},
		{"f5:nginx:1.24.0", "", "nginx/1.24.0"}, {"f5:nginx:1.24.0", "Ubuntu", "nginx/1.24.0 (Ubuntu)"}, {"jenkins:jenkins:2.426.2", "", ""}, {"redis:redis:7.4.12", "Linux", ""},
		{"mariadb:mariadb:11.8.10", "Ubuntu", "11.8.10-MariaDB-ubu2404"}, {"oracle:mysql:8.4.13", "", "8.4.13"}, {"apache:http_server:2.4.62", "Linux", "Apache/2.4.62 (Rocky Linux)"},
	} {
		pool = append(pool, Service{CPEs: []string{"cpe:2.3:a:" + s.name + ":*:*:*:*:*:*:*"}, OS: s.os, Banner: s.banner})
	}
	eachSeed(t, 5_000, func(t *testing.T, rnd *rand.Rand) {
		var device []Service
		for range 1 + rnd.IntN(6) {
			device = append(device, pool[rnd.IntN(len(pool))])
		}
		for i, got := range Device(device, false) {
			want := New(device[i]).system.packaged
			for k, other := range device {
				want = want || k != i && New(device[i], other).system.packaged
			}
			if got.system.packaged != want {
				t.Errorf("service %d of %+v is from the system: %t, want %t", i, device, got.system.packaged, want)
			}
		}
	})
}

// Services with the same key are only compared once, so whatever can make a difference has to be in there.
func TestKey(t *testing.T) {
	t.Parallel()
	const debian, plain = "OpenSSH_9.6p1 Debian-1", "nginx/1.24.0"
	service := func(name, os, banner string) Service {
		name = "cpe:2.3:a:" + name
		name += strings.Repeat(":*", 12-strings.Count(name, ":"))
		if _, err := cpe.Parse(name); err != nil {
			t.Fatal(err)
		}
		return Service{CPEs: []string{name}, OS: os, Banner: banner}
	}
	first := service("f5:nginx:1.24.0", "", plain)
	for what, tt := range map[string]struct {
		other Service
		same  bool
	}{
		"the same on another port":  {first, true},
		"other words around it":     {service("f5:nginx:1.24.0", "", plain+" and a date"), true},
		"another version":           {service("f5:nginx:1.24.1", "", plain), false},
		"an update":                 {service("f5:nginx:1.24.0:rc1", "", plain), false},
		"another product":           {service("f5:nginx_plus:1.24.0", "", plain), false},
		"another system":            {service("f5:nginx:1.24.0", "Windows", plain), false},
		"the version of a package":  {service(`f5:nginx:1.24.0-2ubuntu7`, "", plain), false},
		"one more name":             {Service{CPEs: append(slices.Clone(first.CPEs), "cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*"), Banner: plain}, false},
		"another offer in SSH":      {Service{CPEs: first.CPEs, Banner: plain, SSH: SSHState{Terrapin: Open}}, false},
		"nothing that's recognized": {Service{Banner: plain}, false},
	} {
		list := Device([]Service{first, tt.other}, false)
		if same := list[0].Key() == list[1].Key(); same != tt.same {
			t.Errorf("%s: the keys are the same: %t\n%s\n%s", what, same, list[0].Key(), list[1].Key())
		}
	}
	// It matters whether the makers have built it, and only the banner tells.
	list := Device([]Service{service("openbsd:openssh:9.6p1", "Debian", debian), service("apache:http_server:2.4.49", "", "Apache/2.4.49"), service("apache:http_server:2.4.49", "", "Apache/2.4.49 (Unix)")}, false)
	if list[1].Key() == list[2].Key() {
		t.Error("the system's own httpd and one from its makers have the same key")
	}
}

func TestUnchecked(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		names string
		want  bool
	}{
		{"", false}, // nobody knows what it is, so there's nothing to say about its version
		{"samba:samba:*", true},
		{"samba:samba:-", true},
		{"samba:samba:4.19.5", false},
		{"eclipse:jetty:9.4.z-snapshot", false}, // some of it can be compared
		{"eclipse:jetty:* jenkins:jenkins:2.426.2", false},
		{"eclipse:jetty:* jenkins:jenkins:*", true},
	} {
		var cpes []string
		for _, name := range strings.Fields(tt.names) {
			cpes = append(cpes, "cpe:2.3:a:"+name+":*:*:*:*:*:*:*")
		}
		if got := Unchecked(cpes); got != tt.want {
			t.Errorf("%q can't be checked: %t", tt.names, got)
		}
	}
}

func TestProducts(t *testing.T) {
	t.Parallel()
	s := New(Service{CPEs: []string{
		"cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*", "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*",
		"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "nonsense",
	}})
	got := s.Products()
	if !slices.Contains(got, cpe.Product{Vendor: "f5", Name: "nginx"}) || !slices.Contains(got, cpe.Product{Vendor: "nginx", Name: "nginx"}) {
		t.Errorf("nginx has the names %v", got)
	}
	if slices.ContainsFunc(got, func(p cpe.Product) bool { return p.Vendor == "openssl" }) {
		t.Error("software without a version can't match, so nobody should look for it")
	}
	if len(slices.Compact(got)) != len(got) {
		t.Errorf("there are repeats in %v", got)
	}
}

func eachSeed(t *testing.T, rounds int, property func(t *testing.T, rnd *rand.Rand)) {
	t.Helper()
	env := func(name string, def int) int {
		if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
			return n
		}
		return def
	}
	first := env("VULNS_SEED", 1)
	for seed := first; seed < first+env("VULNS_ROUNDS", rounds); seed++ {
		property(t, rand.New(rand.NewPCG(uint64(seed), 0)))
		if t.Failed() {
			t.Fatalf("failing seed: VULNS_SEED=%d VULNS_ROUNDS=1", seed)
		}
	}
}

// fact is one thing about a device that a criterion asks for. Its first few are known.
type fact struct {
	criterion Criterion
	known     bool
	truth     bool
}

// eval works a tree out when everything is known. mine says which criteria the software itself
// fits.
func eval(c Configuration, facts map[string]bool) bool {
	join := func(operator string, negate bool, list []bool) bool {
		out := slices.Contains(list, true)
		if operator == "AND" {
			out = len(list) > 0 && !slices.Contains(list, false)
		}
		return out != negate
	}
	var nodes []bool
	for _, n := range c.Nodes {
		var list []bool
		for _, criterion := range n.Criteria {
			list = append(list, facts[criterion.Criteria])
		}
		nodes = append(nodes, join(n.Operator, n.Negate, list))
	}
	return join(c.Operator, c.Negate, nodes)
}

// However the things turn out that nobody knows, a match without a remark about the platform has
// to be one, and a match with one has to be possible. That second part doesn't hold for a tree
// that asks for the same unknown thing twice, such as "with it, and without it".
func TestEvaluateRandomTrees(t *testing.T) {
	t.Parallel()
	eachSeed(t, 20_000, func(t *testing.T, rnd *rand.Rand) {
		// The software fits the first two criteria, and not the third. Of the others, which are
		// about other software, some are known to be on the device.
		facts := []*fact{
			{app("server", "1.5"), true, true}, {app("server", "*"), true, true}, {app("server", "1.4"), true, false},
		}
		var others []string
		for i := range 4 {
			f := &fact{criterion: Criterion{Criteria: fmt.Sprintf("cpe:2.3:a:example:part%d:1.0:*:*:*:*:*:*:*", i)}, known: rnd.IntN(2) == 0, truth: true}
			if f.known {
				others = append(others, f.criterion.Criteria)
			}
			facts = append(facts, f)
		}
		operator := func() string { return []string{"AND", "OR", ""}[rnd.IntN(3)] }
		negate := func() bool { return rnd.IntN(5) == 0 }
		tree := Configuration{Operator: operator(), Negate: negate()}
		asked, repeated := map[string]bool{}, false
		for range 1 + rnd.IntN(3) {
			n := Node{Operator: operator(), Negate: negate()}
			for range 1 + rnd.IntN(3) {
				f := facts[rnd.IntN(len(facts))]
				repeated = repeated || !f.known && asked[f.criterion.Criteria]
				asked[f.criterion.Criteria] = true
				n.Criteria = append(n.Criteria, f.criterion)
			}
			tree.Nodes = append(tree.Nodes, n)
		}
		m, ok := New(Service{CPEs: []string{"cpe:2.3:a:example:server:1.5:*:*:*:*:*:*:*"}}, Service{CPEs: others}).Evaluate([]Configuration{tree})

		// Try every way that the unknown ones can be.
		always, never := true, true
		for bits := range 1 << 4 {
			world := map[string]bool{}
			possible := true
			for i, f := range facts {
				world[f.criterion.Criteria] = f.truth
				if i >= 3 {
					world[f.criterion.Criteria] = bits>>(i-3)&1 == 1
					possible = possible && (!f.known || world[f.criterion.Criteria])
				}
			}
			if !possible {
				continue
			}
			if eval(tree, world) {
				never = false
			} else {
				always = false
			}
		}
		switch {
		case ok && never && !repeated:
			t.Errorf("%+v can't be true, but it's %+v", tree, m)
		case ok && m.Platform != Unconfirmed && !always:
			t.Errorf("%+v depends on what nobody knows, but it's %+v", tree, m)
		case ok && !m.Criterion.Vulnerable:
			t.Errorf("%+v matches with a criterion that isn't vulnerable", tree)
		}
	})
}

// What only one of them says is a match if the other is silent, and only possible if it says
// something else.
func TestWeigh(t *testing.T) {
	t.Parallel()
	before := func(v string, closed bool) []Configuration {
		return []Configuration{{Closed: closed, Nodes: []Node{{Criteria: []Criterion{{Vulnerable: true, Criteria: "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", EndExcluding: v}}}}}}
	}
	other := []Configuration{{Closed: true, Nodes: []Node{{Criteria: []Criterion{{Vulnerable: true, Criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", EndExcluding: "1.0"}}}}}}
	nginx := New(Service{CPEs: []string{"cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"}})
	for name, tt := range map[string]struct {
		nvd, vendor []Configuration
		want        string
	}{
		"nobody":                          {nil, nil, ""},
		"both":                            {before("1.25", false), before("1.25.3", true), "both likely []"},
		"only the NVD has said anything":  {before("1.25", false), nil, "nvd likely []"},
		"only the vendor has":             {nil, before("1.25.3", true), "vendor likely []"},
		"the NVD says no":                 {before("1.20", false), before("1.25.3", true), "vendor possible [disputed]"},
		"the vendor says no":              {before("1.25", false), before("1.20", true), "nvd possible [disputed]"},
		"the vendor may not know":         {before("1.25", false), before("1.20", false), "nvd likely []"},
		"the vendor means something else": {before("1.25", false), other, "nvd likely []"},
		"the NVD means something else":    {other, before("1.25.3", true), "vendor possible [disputed]"},
		"both say no":                     {before("1.20", false), before("1.20", true), ""},
	} {
		got := ""
		if m, ok := nginx.Weigh(tt.nvd, tt.vendor); ok {
			got = fmt.Sprint(m.Source, " ", m.Confidence, " ", m.Caveats)
		}
		if got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
	if got := About("cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*", slices.Concat(before("1.25", false), other, before("1.25", true))); len(got) != 1 || got[0].EndExcluding != "1.25" {
		t.Errorf("what's said about nginx is %+v", got)
	}
}
