// Package match decides which vulnerabilities a piece of software has, from what the NVD says
// about them. It only compares names and versions: nobody tests anything, so a match is a good
// reason to look, and no proof.
//
// The NVD describes which software is affected with a small tree for each CVE. Its leaves are
// criteria, which name a product and a range of versions. They're joined by AND and OR, and some
// only describe what the software has to run on.
//
// What isn't known never counts as a yes or a no. If it's about the version, the match is only
// possible. If it's about what the software runs on, the match says that it isn't confirmed, and it's only
// possible if nothing speaks for what the CVE needs.
package match

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// Configuration is one of the trees of a CVE. The CVE applies if any of them does. The names of
// the fields are the NVD's.
type Configuration struct {
	Operator string `json:"operator,omitempty"` // AND, or OR if it's empty
	Negate   bool   `json:"negate,omitempty"`
	Nodes    []Node `json:"nodes"`

	// Closed says that whoever wrote it has said that no other version is affected. The NVD's don't
	// say so: it's for those that package vendor makes.
	Closed bool `json:"closed,omitempty"`
}

// Node joins criteria.
type Node struct {
	Operator string      `json:"operator,omitempty"`
	Negate   bool        `json:"negate,omitempty"`
	Criteria []Criterion `json:"cpeMatch"`
}

// Criterion names a product, and which of its versions are meant. If it isn't Vulnerable, it only
// says what the software in another criterion runs on.
type Criterion struct {
	Vulnerable     bool   `json:"vulnerable"`
	Criteria       string `json:"criteria"`
	StartIncluding string `json:"versionStartIncluding,omitempty"`
	StartExcluding string `json:"versionStartExcluding,omitempty"`
	EndIncluding   string `json:"versionEndIncluding,omitempty"`
	EndExcluding   string `json:"versionEndExcluding,omitempty"`

	// Caveat is why it isn't sure that the criterion means what it says. The NVD's have none: it's
	// for those that package vendor makes.
	Caveat Caveat `json:"caveat,omitempty"`
}

// ranged reports whether it's only for some versions, from one to another.
func (c Criterion) ranged() bool {
	return c.StartIncluding+c.StartExcluding+c.EndIncluding+c.EndExcluding != ""
}

// Confidence is how sure a match is of the version.
type Confidence string

const (
	// Likely means that the version is one that has the vulnerability.
	Likely Confidence = "likely"
	// Possible means that something about the version isn't known. Caveats says what.
	Possible Confidence = "possible"
)

// Caveat is a reason why a match is only possible.
type Caveat string

const (
	// Packaged means that the software is from a distribution. Those repair old versions without
	// changing the number that the software gives.
	Packaged Caveat = "packaged"
	// PartOfVersion means that only the start of the version is known, and just some of the
	// versions that start like that are affected.
	PartOfVersion Caveat = "part_of_version"
	// Update means that it depends on an update or a service pack, which the version doesn't tell.
	Update Caveat = "update"
	// Edition means that only some editions are affected.
	Edition Caveat = "edition"
	// Unspecific means that the NVD doesn't say which versions are affected.
	Unspecific Caveat = "unspecific"
	// EveryVersion means that the NVD says that all of them are, so nobody has repaired it, or nobody has said
	// so to the NVD.
	EveryVersion Caveat = "every_version"
	// Conditional means that only a part of the software is affected, or only on some systems, and
	// that nobody can tell from outside whether that's the case.
	Conditional Caveat = "conditional"
	// Branches means that several branches were repaired, and that it isn't clear in which of them
	// this version is.
	Branches Caveat = "branches"
	// Loose means that only the vendor says so, and that its ranges are known to be off, or can't be checked.
	Loose Caveat = "loose"
	// Unrepaired means that the vendor hasn't named a version that repairs it. Many never come back
	// to say so once there's one.
	Unrepaired Caveat = "unrepaired"
	// OtherNumbers means that the version that the NVD names is one of another kind, and can't be compared
	// with this one.
	OtherNumbers Caveat = "other_numbers"
	// FIPS means that the repair only works in FIPS mode, and the version doesn't tell whether that's on.
	FIPS Caveat = "fips"
	// Model means that only some of the models have it that this device can be.
	Model Caveat = "model"
	// OlderLine means that its maker only names the repair in a newer line of the software, and says nothing about this one.
	OlderLine Caveat = "older_line"
	// Disputed means that the NVD and the vendor don't agree on whether the version is affected.
	Disputed Caveat = "disputed"
	// PassedOn means that a proxy passes on what the software says, so it may be on another machine.
	PassedOn Caveat = "passed_on"
	// System means that it only matters on a certain system, or together with something else, and that nothing
	// here speaks for that. Needs says what it is.
	System Caveat = "system"
	// Client means that only the programs that connect to others have it, and not the server that was found.
	Client Caveat = "client"
	// GSSAPI means that it only matters if somebody can log in with GSSAPI, and that the server hasn't shown that.
	GSSAPI Caveat = "gssapi"
	// Ciphers means that it only matters with certain ciphers, and that the server hasn't offered those.
	Ciphers Caveat = "ciphers"
	// HTTP2 means that it only matters if the server speaks HTTP/2, and that it hasn't offered that.
	HTTP2 Caveat = "http2"
	// Setting means that it only matters once somebody has set something that is off by default.
	Setting Caveat = "setting"
)

// Platform is whether the software runs on what it has to for the vulnerability to matter.
type Platform string

const (
	// AnyPlatform means that it doesn't matter.
	AnyPlatform Platform = ""
	// Confirmed means that the device has what it takes.
	Confirmed Platform = "confirmed"
	// Unconfirmed means that nobody knows.
	Unconfirmed Platform = "unconfirmed"
)

// Source is who says that a version is affected.
type Source string

const (
	// NVD means that the NVD does.
	NVD Source = "nvd"
	// Vendor means that the vendor does, or whoever else gave out the CVE's ID.
	Vendor Source = "vendor"
	// Both means that they agree.
	Both Source = "both"
)

// Match says why a CVE applies to a service.
type Match struct {
	Source Source
	// CPE is the name that was found, as it was compared.
	CPE string
	// Criterion is what it fits.
	Criterion  Criterion
	Confidence Confidence
	Caveats    []Caveat
	Platform   Platform
}

// WithoutRepair reports whether the only doubt about a match is that nobody has named a version that repairs it.
// If attackers use it already, that's all the more reason to tell people.
func (m Match) WithoutRepair() bool {
	return len(m.Caveats) > 0 && !slices.ContainsFunc(m.Caveats, func(c Caveat) bool { return c != EveryVersion && c != Unrepaired })
}

// Software is what's known about a service, and about the device that it's on.
type Software struct {
	names     []name                 // the service's own
	device    map[cpe.Product][]name // those of all of the device's services
	system    system
	models    []cpe.Product // the machines that it can be. None: nobody knows
	onlyNamed bool          // only what names a machine is about it
	any       bool          // and it's the same on all of them
	doubt     Caveat
	maybe     bool // the models rule nothing out
	stack     bool // it's all of the models at once
	// until is the last day on which the system repaired it, such as 2024-06-30. Empty: it still does, or nobody knows.
	until string
	http2 HTTP2State
	ssh   SSHState
	// appliance says that its maker has built all that's on the device, and on is the system that it has by who has made it.
	appliance bool
	on        string
	// distro is an exact Debian/Ubuntu package version parsed from the service's banner, if any.
	distro cpe.DistroPackage
	// read has the names in the records that it's compared with, if somebody has read them.
	read reader
}

// Service is what was found on one port.
type Service struct {
	// CPEs are the names of its software.
	CPEs []string
	// OS is the operating system that it names, in the words of internal/enrich, or empty.
	OS string
	// Banner is what it said. Some only tell there who has built them.
	Banner string
	// Behind excludes the answer from device evidence even when it only names a system.
	Behind bool
	// PassedOn are those of the CPEs that a proxy on the port surely passes on from something behind it. That can run on another
	// machine, or on this one.
	PassedOn []string
	// HTTP2 is whether the port has shown that it speaks HTTP/2.
	HTTP2 HTTP2State
	// SSH is what it has offered there.
	SSH SSHState
	// On is the system that the device has by who has made it, or empty: see SystemBy.
	On string
	// Models are the CPE names of the machines that this can be, if it's what a device runs itself. It's exactly one of them.
	Models []string
	// OnlyNamed, AnyMachine and Doubt are as in Itself.
	OnlyNamed, AnyMachine bool
	Doubt                 Caveat
	// MaybeModels and Stack are as in Itself.
	MaybeModels, Stack bool
}

// New prepares what was found on a service. others are the device's other services. Names that can't
// be read are left out.
func New(s Service, others ...Service) Software {
	return Device(append([]Service{s}, others...), false)[0]
}

// forwarded reports whether nothing that a port says is surely about this device. The nginx in front of Grafana is this one's, and
// so is the system that it names.
func (s Service) forwarded(names []name) bool {
	return s.Behind || len(names) > 0 && !slices.ContainsFunc(names, func(n name) bool { return !n.passedOn })
}

// Device prepares what was found on each of a device's services. There can be hundreds, so nothing in here may
// look at each together with each other. appliance says that its maker has built all that's on it, and repairs it. Then software only
// comes from a distribution if something names that: that its version is one that Red Hat has, too, says nothing.
func Device(services []Service, appliance bool) []Software {
	out := make([]Software, len(services))
	names := map[cpe.Product][]name{}
	comes := make([]string, len(services)) // the system that each says the device has
	count := map[string]int{}
	for i, s := range services {
		out[i].names, out[i].http2, out[i].ssh, out[i].models = parse(s), s.HTTP2, s.SSH, modelsOf(s.Models)
		out[i].onlyNamed, out[i].any, out[i].doubt = s.OnlyNamed, s.AnyMachine, s.Doubt
		out[i].maybe, out[i].stack = s.MaybeModels, s.Stack
		out[i].appliance, out[i].on = appliance, s.On
		out[i].system = systemOf(s.OS, out[i].names)
		if s.forwarded(out[i].names) {
			continue // what it names can belong to a different machine
		}
		if dp, ok := cpe.ParseDistroBanner(s.Banner); ok {
			out[i].distro = dp
		}
		out[i].device = names
		for _, n := range out[i].names {
			if !n.passedOn { // the nginx in front of Grafana is this device's, and says which system it has
				names[n.Key().Canonical()] = append(names[n.Key().Canonical()], n)
			}
		}
		if comes[i] = hostOf(s, out[i]); comes[i] != "" && (!appliance || comes[i] == s.OS) {
			count[comes[i]]++
		}
	}
	for i, s := range services {
		var systems []string
		if out[i].system.packaged {
			systems = append(systems, s.OS)
		}
		// Many servers don't say where they're from. If another one says that the device has a system
		// that comes with its own software, this one may too.
		if out[i].system.vague() {
			for system, n := range count {
				if system == comes[i] {
					n--
				}
				if n > 0 {
					systems = append(systems, system)
				}
			}
		}
		out[i].system.packaged = builtBySystem(out[i].names, s, systems, appliance)
		for j := range out[i].names {
			out[i].names[j].own = out[i].names[j].byMaker(append(systems, s.OS))
		}
	}
	repairsEnd(services, out, comes)
	return out
}

// hostOf returns the system that a service says the device has, if that comes with its own software.
func hostOf(s Service, about Software) string {
	switch {
	case slices.ContainsFunc(about.names, func(n name) bool { return !n.passedOn && n.fromElsewhere(s.Banner) }):
		return "" // it names the system that its makers have built it on, and that's their own
	case about.system.packaged:
		return s.OS
	case s.OS == "" && slices.ContainsFunc(about.names, name.isRedHatSSH):
		return redHat
	}
	if i := slices.IndexFunc(about.names, name.isDebianSSH); i >= 0 {
		return about.names[i].whoseSSH()
	}
	return ""
}

// name is what something that was found is called.
type name struct {
	cpe.Name
	// packaged says that it comes from a distribution. The version said so, before it was brought
	// into the form that the NVD has.
	packaged bool
	// passedOn says that a proxy has passed it on.
	passedOn bool
	// between says that it's a build between two releases. The number doesn't tell what's repaired in it.
	between bool
	// security is what it says behind the number if that's how Grafana numbers its repairs, such as "+security-04".
	security string
	// own says that its makers have built it, whoever has built the server that it runs in.
	own bool
}

var security = regexp.MustCompile(`\+security-\d{1,3}$`)

func securityOf(n cpe.Name) string {
	if n.Key().Canonical() != (cpe.Product{Vendor: "grafana", Name: "grafana"}) {
		return ""
	}
	return security.FindString(strings.ToLower(n.Version))
}

func parse(s Service) []name {
	var names []name
	for _, one := range s.CPEs {
		if n, err := cpe.Parse(one); err == nil {
			names = append(names, name{Name: n.Normalize(), packaged: n.Packaged(), passedOn: slices.Contains(s.PassedOn, one), between: n.Between(), security: securityOf(n)})
		}
	}
	return names
}

// Whether are the doubts about whether a record means this device at all: its version, its model, or the system that a CVE needs. With any
// other, only the circumstances are open, such as whether something is switched on.
var Whether = []Caveat{Packaged, PartOfVersion, Update, Edition, Unspecific, EveryVersion, Branches, Loose, OtherNumbers, Model, OlderLine, System}

// Rules stands for the rules in here. It has to go up whenever they give other results, so that
// every device is compared again. The golden test notices. A process with a lower number leaves the
// devices to those with a higher one.
//
// It also goes up when people begin to hear of something that can have been there all along, as with names that
// attackers use. Then what's there on the day of the upgrade goes into a digest, and nobody gets an alert for each device.
const Rules = 29

// Unchecked reports whether a service names its software and gives no version of any. Nothing is ever found for
// those, which looks the same as if they had no vulnerabilities, so whoever shows them has to say it.
func Unchecked(cpes []string) bool {
	s := New(Service{CPEs: cpes})
	return len(s.names) > 0 && len(s.Products()) == 0
}

// Key is the same for two services of a device if every comparison gives the same for both.
func (s Software) Key() string {
	key := fmt.Sprintf("%+v %s %s %+v %v %t %t %s %t %t %+v", s.system, s.until, s.http2, s.ssh, s.models, s.onlyNamed, s.any, s.doubt, s.maybe, s.stack, s.distro)
	for _, n := range s.names {
		key += fmt.Sprintf("\n%t %t %t %t %q %q", n.packaged, n.passedOn, n.between, n.own, n.security, n.String())
	}
	return key
}

// Products returns every name that the NVD can have for the service's own software. Only CVEs
// with a vulnerable criterion for one of them can match. Software without a known version isn't
// in there, because it never matches.
func (s Software) Products() []cpe.Product {
	var list []cpe.Product
	for _, n := range s.names {
		if n.HasVersion() {
			list = append(list, n.Key().Aliases()...)
			list = append(list, laterLines(n.Key())...)
		}
	}
	slices.SortFunc(list, func(a, b cpe.Product) int {
		return strings.Compare(a.Vendor+":"+a.Name, b.Vendor+":"+b.Name)
	})
	return slices.Compact(list)
}

// Evaluate decides whether a CVE with these configurations applies to the service. If several of
// them do, it returns the match that's the most certain. A criterion that can't be read counts as
// one that nothing is known about.
func (s Software) Evaluate(configurations []Configuration) (Match, bool) {
	configurations = s.ownLine(configurations)
	if s.onlyNamed {
		configurations = slices.DeleteFunc(slices.Clone(configurations), func(c Configuration) bool { return !namesMachine(c) })
	}
	if len(s.models) > 1 {
		return s.evaluateEach(configurations)
	}
	return s.evaluate(configurations)
}

func (s Software) evaluate(configurations []Configuration) (Match, bool) {
	best := no
	for _, c := range configurations {
		results := make([]result, len(c.Nodes))
		for i, n := range c.Nodes {
			criteria := make([]result, len(n.Criteria))
			for j, criterion := range n.Criteria {
				criteria[j] = s.check(criterion, n.Criteria)
			}
			results[i] = join(n.Operator, n.Negate, criteria)
		}
		if r := join(c.Operator, c.Negate, results); r.truth != false_ && r.hit != nil && r.better(best) {
			best = r
		}
	}
	if best.hit == nil {
		return s.olderLine(configurations)
	}
	m := *best.hit
	switch {
	case best.truth == unknown:
		m.Platform = Unconfirmed
		if best.doubt {
			m.Confidence, m.Caveats = Possible, append(slices.Clone(m.Caveats), System)
		}
	case best.platform:
		m.Platform = Confirmed
	}
	return m, true
}

// Weigh decides whether a CVE applies to the service, from what the NVD says and from what the
// vendor does. Either can be missing. If one says yes and the other no, it's only possible, and
// whoever shows it has to show both. It's only possible, too, if a proxy has passed the software's name on.
func (s Software) Weigh(nvd, vendor []Configuration) (Match, bool) {
	m, ok := s.weigh(nvd, vendor)
	if ok && slices.ContainsFunc(s.names, func(n name) bool { return n.passedOn && n.String() == m.CPE }) {
		m.Confidence, m.Caveats = Possible, append(slices.Clone(m.Caveats), PassedOn)
	}
	return m, ok
}

// clear reports whether nothing speaks against being sure of a match, but what speaks against all that's said about this software.
func (s Software) clear(m Match) bool {
	return m.Confidence == Likely || s.doubt != "" && !slices.ContainsFunc(m.Caveats, func(c Caveat) bool { return c != s.doubt })
}

func (s Software) weigh(nvd, vendor []Configuration) (Match, bool) {
	if m, affected, settled := s.weighESXi(nvd, vendor); settled {
		return m, affected
	}
	a, byNVD := s.Evaluate(nvd)
	b, byVendor := s.Evaluate(vendor)
	switch {
	case byNVD && byVendor:
		// They agree, and one of them may have said it more clearly. Only the NVD knows about editions, and if it
		// names a system, the vendor has just not said so. If it has, and this is one, that's the clearer one: Juniper says EX Series, and
		// the NVD lists the models of that day.
		if !s.clear(a) && s.clear(b) && !slices.Contains(a.Caveats, Edition) && (b.Platform == Confirmed || !slices.Contains(a.Caveats, System)) {
			a = b
		}
		a.Source = Both
		return a, true
	case byNVD:
		a.Source = NVD
		if ruledOut(a.CPE, vendor) {
			a.dispute()
		}
		return a, true
	case byVendor:
		b.Source = Vendor
		if (b.Criterion.Caveat == Branches || b.Criterion.Caveat == Unrepaired) && !isVersion(b.CPE, b.Criterion.EndIncluding) && repaired(b.CPE, nvd) {
			return Match{}, false // the vendor hasn't made that clear, and the NVD has
		}
		if len(nvd) > 0 {
			b.dispute() // it has looked into it, and says something else
		}
		return b, true
	}
	return Match{}, false
}

// isVersion reports whether this is the very version that something has.
func isVersion(name, version string) bool {
	have, err := cpe.Parse(name)
	return err == nil && version != "" && cpe.ParseVersion(have.Key(), version).Compare(have.Full()) == 0
}

// repaired reports whether somebody says that this version is one that repairs it, or that an earlier one of
// the same branch was the last that's affected.
func repaired(name string, configurations []Configuration) bool {
	have, err := cpe.Parse(name)
	if err != nil {
		return false
	}
	p := have.Key()
	branch := p.Branch(have.Version)
	return branch != "" && slices.ContainsFunc(About(name, configurations), func(c Criterion) bool {
		end := c.EndIncluding + c.EndExcluding
		order := cpe.ParseVersion(p, end).Compare(have.Base())
		return p.Branch(end) == branch && (order < 0 || order == 0 && c.EndExcluding != "")
	})
}

// About returns the vulnerable criteria for the product that a CPE name is about, for showing what
// somebody says about it.
func About(name string, configurations []Configuration) []Criterion {
	have, err := cpe.Parse(name)
	if err != nil {
		return nil
	}
	return reader(nil).about(have, configurations)
}

// reader has the names in some records, once they've been read. The same ones come up in thousands of records, and reading them takes longer than
// comparing them. It's only written while it's made, so that several can use it. What isn't in there is read as always, so nil is one, too.
type reader map[string]readName

type readName struct {
	name cpe.Name
	err  error
}

// parse is cpe.Parse.
func (r reader) parse(criteria string) (cpe.Name, error) {
	if x, ok := r[criteria]; ok {
		return x.name, x.err
	}
	return cpe.Parse(criteria)
}

// about is About for a name that has been read.
func (r reader) about(have cpe.Name, configurations []Configuration) []Criterion {
	var out []Criterion
	for _, c := range configurations {
		for _, n := range c.Nodes {
			for _, criterion := range n.Criteria {
				if criterion.Vulnerable && r.isAbout(have, criterion) && !slices.Contains(out, criterion) {
					out = append(out, criterion)
				}
			}
		}
	}
	return out
}

// isAbout reports whether a criterion is for the product of a name.
func (r reader) isAbout(have cpe.Name, c Criterion) bool {
	want, err := r.parse(c.Criteria)
	return err == nil && samePart(have, want) && have.Key().Canonical() == want.Key().Canonical()
}

// samePart reports whether two names are about the same kind of thing. The NVD has some of what devices run themselves as a
// system in one record and as an application in another.
func samePart(a, b cpe.Name) bool {
	return a.Part == b.Part || a.Part != "h" && b.Part != "h" && a.Key().Part() == "o" && b.Key().Part() == "o"
}

func (m *Match) dispute() {
	m.Confidence, m.Caveats = Possible, append(slices.Clone(m.Caveats), Disputed)
}

// ruledOut reports whether the vendor has said that none but other versions of this software are
// affected.
func ruledOut(name string, vendor []Configuration) bool {
	return slices.ContainsFunc(vendor, func(c Configuration) bool { return c.Closed && len(About(name, []Configuration{c})) > 0 })
}

type truth int8

const (
	false_ truth = iota
	unknown
	true_
)

// result is what's known about a part of a tree.
type result struct {
	truth truth
	// hit is the vulnerable criterion that the service itself fits, if there's one in this part.
	hit *Match
	// platform says that something else had to be true too, and is.
	platform bool
	// doubt says that what isn't known is a system or something else, and that nothing speaks for it.
	doubt bool
}

var no = result{truth: false_}

// better reports whether r is a stronger reason to say yes than o.
func (r result) better(o result) bool {
	rank := func(r result) int {
		n := 2 * int(r.truth)
		if r.truth == unknown && !r.doubt {
			n++
		}
		if r.hit != nil && r.truth != false_ {
			n += 10
			if r.hit.Confidence == Likely {
				n += 10
			}
		}
		return n
	}
	return rank(r) > rank(o)
}

func join(operator string, negate bool, list []result) result {
	out := no
	if strings.EqualFold(operator, "AND") && len(list) > 0 {
		out.truth = true_
		for _, r := range list {
			out.truth = min(out.truth, r.truth)
			out.doubt = out.doubt || r.truth == unknown && r.doubt
			// Whatever isn't the software itself is something that it runs on, or with.
			out.platform = out.platform || r.platform || r.hit == nil
			out.hit = together(out.hit, r.hit)
		}
	} else {
		for _, r := range list {
			out = pick(out, r)
		}
	}
	if negate {
		// What mustn't be there is no reason to say that something is vulnerable.
		return result{truth: true_ - out.truth, platform: true}
	}
	return out
}

// together joins two hits that are both needed. The result is only as sure as the one that's less
// sure, and has the caveats of both.
func together(a, b *Match) *Match {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	}
	m := *a
	if a.Confidence == Likely && b.Confidence == Possible {
		m = *b
	}
	m.Caveats = nil
	for _, c := range slices.Concat(a.Caveats, b.Caveats) {
		if !slices.Contains(m.Caveats, c) {
			m.Caveats = append(m.Caveats, c)
		}
	}
	return &m
}

// check compares one criterion of a node with what's known.
func (s Software) check(c Criterion, node []Criterion) result {
	want, err := s.read.parse(c.Criteria)
	if err != nil {
		return result{truth: unknown}
	}
	want = want.Apart()
	if want.Part == "h" && !c.Vulnerable && s.any {
		return result{truth: true_, platform: true}
	}
	if want.Part == "h" && !c.Vulnerable && len(s.models) == 1 {
		r := hardware(s.models[0], want)
		if s.maybe && r.truth == false_ {
			r = result{truth: unknown, platform: true, doubt: true}
		}
		return r
	}
	best, ruledOut := no, false
	for _, have := range s.names {
		if !samePart(have.Name, want) || have.Key().Canonical() != want.Key().Canonical() {
			continue
		}
		if !have.HasVersion() {
			// Nothing to go by. As a platform it's still there, in some version.
			best = pick(best, result{truth: unknown})
			continue
		}
		at, between := have.Name, have.between
		if have.security != "" && strings.Contains(c.EndIncluding+c.EndExcluding, "+security-") {
			at.Version, between = at.Version+have.security, false // whoever writes it like that knows which of them has the repair
		}
		var fits bool
		var caveats []Caveat
		if have.Key() == cpe.ESXi {
			fits, caveats = esxiFits(have.Name, want, c, node)
		} else {
			fits, caveats = compare(at, want, c)
		}
		if !fits && !c.ranged() && have.Key().Canonical() == cpe.EXOS && sameLine(have.Name, want, node) {
			fits, caveats = true, []Caveat{Unspecific}
		}
		if !fits {
			ruledOut = true
			continue
		}
		if !c.Vulnerable {
			best = pick(best, result{truth: true_, platform: true})
			continue
		}
		if c.Caveat != "" {
			caveats = append(caveats, c.Caveat)
		}
		if s.doubt != "" {
			caveats = append(caveats, s.doubt)
		}
		if (s.system.packaged && !have.own || have.packaged) && want.Part == "a" && !have.overtaken(c) {
			caveats = append(caveats, Packaged)
		}
		if between && !slices.Contains(caveats, Update) {
			caveats = append(caveats, Update)
		}
		m := &Match{CPE: have.String(), Criterion: c, Confidence: Likely, Caveats: caveats}
		if len(caveats) > 0 {
			m.Confidence = Possible
		}
		r := result{truth: true_, hit: m}
		if on := s.system.runs(want.TargetSoftware); on != true_ || specific(want.TargetSoftware) {
			r.truth, r.platform, r.doubt = on, true, on == unknown && !anyLinux(want.TargetSoftware)
		}
		best = pick(best, r)
	}
	if best.truth != false_ || ruledOut {
		return best
	}
	// If this were about the service's own software, it would be settled by now. So these are the others'.
	for _, have := range s.device[want.Key().Canonical()] {
		if !samePart(have.Name, want) || !have.HasVersion() {
			continue
		}
		if fits, caveats := compare(have.Name, want, c); fits && len(caveats) == 0 {
			return result{truth: true_, platform: true}
		}
	}
	truth := s.system.is(want, c.ranged())
	return result{truth: truth, platform: true, doubt: truth == unknown && !s.system.near(want)}
}

func pick(a, b result) result {
	if b.better(a) {
		return b
	}
	return a
}

// specific reports whether a value of a CPE narrows anything down.
func specific(v string) bool { return v != cpe.Any && v != cpe.NA && v != "" }

// visible are updates that software gives as a part of its version. If it doesn't, it hasn't got
// them.
func visible(update string) bool {
	word := strings.TrimRight(update, "0123456789_.-")
	switch word {
	case "p", "rc", "alpha", "beta", "pre", "preview", "dev", "cr", "milestone", "m", "test", "maintenance", "stable", "snapshot":
		return true
	}
	return len(word) == 1
}

// compare reports whether something that was found is what a criterion means, and what speaks
// against being sure of it. The product is the right one already.
func compare(have, want cpe.Name, c Criterion) (fits bool, caveats []Caveat) {
	add := func(c Caveat) {
		if !slices.Contains(caveats, c) {
			caveats = append(caveats, c)
		}
	}
	key := have.Key()
	if key == junos || key == evolved {
		have = junosUpTo(have, c.EndIncluding)
	}
	span := have.Span()
	every := want.Version == cpe.Any
	if year, instead, ok := want.Year(); ok {
		like := key.Prefix(year)
		if some, _ := span.Within(&like.From, &like.To, false, false); !some {
			return false, nil
		}
		if instead {
			want.Version, want.Update = cpe.Any, cpe.Any
			add(Update) // which one it has, the year doesn't tell
		}
		if !instead && want.TargetHardware == "x64" {
			want.TargetHardware = cpe.Any // since 2016, there's no other
		}
	}
	if key.Canonical() == bind {
		// The edition for customers says that it's one: 9.18.50-S1 is 9.18.50, and some more.
		mine := preview.FindStringSubmatch(have.Version)
		switch want.SoftwareEdition {
		case "supported_preview":
			if mine == nil {
				return false, nil
			}
			want.SoftwareEdition = cpe.Any
			for _, b := range []*string{&c.StartIncluding, &c.StartExcluding, &c.EndIncluding, &c.EndExcluding} {
				if *b != "" && !preview.MatchString(*b) {
					*b += "-" + mine[1] // the NVD leaves that out, because the edition says it
				}
			}
			if want.HasVersion() && want.Update == cpe.Any && !preview.MatchString(want.Version) {
				want.Version += "-" + mine[1]
			}
		case cpe.NA:
			if mine != nil {
				return false, nil
			}
		}
	}
	if key.Canonical() == jenkins && have.HasVersion() {
		fits, doubt := jenkinsLine(have.Version, want.SoftwareEdition, c)
		if !fits {
			return false, nil
		}
		if doubt {
			add(Branches)
		}
	}
	if key.Canonical() == axisOS.product && want.SoftwareEdition == "active" {
		want.SoftwareEdition = cpe.Any // the version says that too: the lines that get repairs for longer have numbers of their own
	}
	bound := func(texts ...string) *cpe.Version {
		for _, s := range texts {
			if s != "" {
				v := cpe.ParseVersion(key, s)
				return &v
			}
		}
		return nil
	}
	if key == aristaEOS && c.EndIncluding != "" && strings.Trim(c.EndIncluding, "0123456789.") == "" {
		c.EndIncluding, c.EndExcluding = "", after(key, c.EndIncluding) // "up to 4.23.9" means 4.23.9M as well
	}
	from, to := bound(c.StartIncluding, c.StartExcluding), bound(c.EndIncluding, c.EndExcluding)
	switch {
	case from != nil || to != nil:
		if key.Canonical() == cups && macOS(c.EndIncluding+c.EndExcluding) {
			add(OtherNumbers)
		}
		if ofQNAP(key) && onlyRelease(have, c.EndIncluding) {
			like := key.Prefix(c.EndIncluding)
			to = &like.To // up to and with 4.3.3, but nobody says up to which build
			add(Unspecific)
		}
		some, all := span.Within(from, to, c.StartIncluding == "", c.EndIncluding == "")
		if v, ok := deviceDSM(have); ok {
			if a, b, ok := dsmWithin(v, c); ok {
				some, all = a, b
			}
		} else if key.Canonical() == cpe.EXOS {
			some, all = exosWithin(have, c, from, to, add)
		} else if lineOf(key) >= 0 && futureSmartVersion.MatchString(have.Version) {
			if some, all = futureSmartWithin(have, c); some && !all {
				add(OtherNumbers)
				all = true
			}
		} else if !some && c.EndIncluding != "" && have.Update != cpe.Any && strings.HasPrefix(have.Update, "p") {
			// Up to 7.3, and this is 7.3p1. Some mean that to be in there, and some don't.
			base := cpe.Span{From: have.Base(), To: have.Base()}
			if some, _ = base.Within(from, to, c.StartIncluding == "", false); some && have.Base().Compare(*to) == 0 {
				add(Update)
				all = true
			}
		}
		if !some {
			return false, nil
		}
		if !all {
			add(PartOfVersion)
		}
	case want.Version == cpe.NA:
		add(Unspecific)
	case want.Version == cpe.Any:
		// A few dozen CVEs name every version there is and will be. Most are from before 2015, and only mean
		// that nobody knew. Otherwise the newest OpenSSH would have three vulnerabilities forever.
		if every && c.Vulnerable {
			add(EveryVersion)
		}
	case key.Canonical() == cpe.EXOS && !wildcard(want):
		if !sameEXOS(have, want) {
			return false, nil
		}
	case ofQNAP(key) && want.Update == cpe.Any && onlyRelease(have, want.Version):
		add(Unspecific)
	case (key == junos || key == evolved) && !wildcard(want):
		if !sameJunos(have, want) {
			return false, nil
		}
	default:
		if v, ok := deviceDSM(have); ok && !wildcard(want) {
			if some, all, ok := sameDSM(v, want); ok {
				if !some {
					return false, nil
				}
				if !all {
					add(PartOfVersion)
				}
				break
			}
		}
		if !sameVersion(have, want, span, add) {
			return false, nil
		}
	}
	for _, v := range []string{want.Edition, want.SoftwareEdition, want.TargetHardware, want.Other} {
		// Long-term releases have versions of their own, so there's nothing left to tell.
		if specific(v) && v != "lts" && v != "esr" {
			add(Edition)
		}
	}
	return true, caveats
}

// wildcard reports whether a criterion is for every version that starts like its own.
func wildcard(want cpe.Name) bool {
	_, some := want.VersionPrefix()
	return some
}

// sameVersion compares with a criterion that's for one version.
func sameVersion(have, want cpe.Name, span cpe.Span, add func(Caveat)) bool {
	if pattern, ok := want.VersionPrefix(); ok {
		like := have.Key().Prefix(pattern)
		some, all := span.Within(&like.From, &like.To, false, false)
		if some && !all {
			add(PartOfVersion)
		}
		return some
	}
	exact := want.Base()
	switch {
	case specific(want.Update):
		full := ParseFull(have.Key(), want)
		if have.Full().Compare(full) == 0 {
			return true
		}
		if some, _ := span.Within(&full, &full, false, false); some {
			add(PartOfVersion)
			return true
		}
		// It's the right version, and might have that update.
		if have.Full().Compare(exact) == 0 && !visible(want.Update) {
			add(Update)
			return true
		}
		return false
	case want.Update == cpe.NA:
		// The version without any update.
		if some, all := span.Within(&exact, &exact, false, false); some {
			if !all {
				add(PartOfVersion)
			}
			return true
		}
		return false
	}
	base := have.BaseSpan()
	some, all := base.Within(&exact, &exact, false, false)
	if some && !all {
		add(PartOfVersion)
	}
	return some
}

var (
	jenkins = cpe.Product{Vendor: "jenkins", Name: "jenkins"}
	cups    = cpe.Product{Vendor: "openprinting", Name: "cups"}
	bind    = cpe.Product{Vendor: "isc", Name: "bind"}
)

// preview is in the versions of BIND that only customers get. One of those can have a patch, too.
var preview = regexp.MustCompile(`(?i)\d-?(s\d+)(?:-?p\d+)?$`)

// macOS reports whether a version of CUPS is one of Apple's packages. Its 499.4 has CUPS 2.3 in it, and
// comes after every other version.
func macOS(version string) bool {
	first, _, _ := strings.Cut(version, ".")
	return len(first) == 3
}

// jenkinsLine reports whether a version of Jenkins can be of the line that a criterion means. The
// weekly ones have two numbers, and the long-term ones that start from one of them have three:
// 2.426.3 has repairs that 2.440 doesn't. A criterion for both only has the weekly numbers, so
// there's doubt.
func jenkinsLine(version, line string, c Criterion) (fits, doubt bool) {
	long := strings.Count(version, ".") >= 2
	switch line {
	case "lts":
		return long, false
	case cpe.NA:
		return !long, false
	}
	end := c.EndIncluding + c.EndExcluding
	return true, long && end != "" && strings.Count(end, ".") < 2
}

// ParseFull returns the version and update of a criterion, as a version of the product that it's
// compared with.
func ParseFull(p cpe.Product, n cpe.Name) cpe.Version {
	return cpe.ParseVersion(p, n.Version+"-"+n.Update)
}
