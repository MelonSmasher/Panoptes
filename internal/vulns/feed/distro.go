package feed

import (
	"cmp"
	"compress/bzip2"
	"compress/gzip"
	"context"
	_ "embed"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

//go:embed ubuntu.LICENSE
var UbuntuLicense string

// ErrNotModified reports that a conditional request returned 304 Not Modified.
var ErrNotModified = errors.New("feed: not modified")

// Distro fix statuses stored in vuln_distro_fixes.
const (
	DistroFixed       = "fixed"
	DistroOpen        = "open"
	DistroNotAffected = "not_affected"
	DistroIgnored     = "ignored"
)

// UbuntuReleases are the active Ubuntu LTS codenames whose OVAL CVE feeds are mirrored.
var UbuntuReleases = []string{"bionic", "focal", "jammy", "noble", "resolute"}

// trackedDistroPackages lists the source packages whose banners carry package revisions.
var trackedDistroPackages = map[string]map[string]bool{
	"debian": {"openssh": true},
	"ubuntu": {"openssh": true},
}

// DistroFixes is a snapshot of package-level repair verdicts from one distribution.
type DistroFixes struct {
	Distro  string    `json:"distro"`
	Version string    `json:"version,omitempty"`
	AsOf    time.Time `json:"as_of"`
	License string    `json:"license,omitempty"`
	// Releases lists the releases covered by this snapshot. Empty means all releases of Distro.
	Releases []string    `json:"releases,omitempty"`
	Entries  []DistroFix `json:"entries"`
}

// DistroFix is one distribution's verdict for one (release, source package, CVE).
type DistroFix struct {
	Release      string `json:"release"`
	Package      string `json:"package"`
	CVE          string `json:"cve"`
	Status       string `json:"status"`
	FixedVersion string `json:"fixed_version,omitempty"`
}

// Check validates a DistroFixes snapshot before it is applied or imported.
func (f *DistroFixes) Check() error {
	if f.Distro != "debian" && f.Distro != "ubuntu" {
		return fmt.Errorf("feed: unknown distro %q", f.Distro)
	}
	if f.AsOf.IsZero() {
		return fmt.Errorf("feed: %s package fixes have no date", f.Distro)
	}
	if f.Distro == "ubuntu" && f.License != UbuntuLicense {
		return errors.New("feed: ubuntu package fixes lack the expected license text")
	}
	if len(f.Entries) == 0 {
		return fmt.Errorf("feed: %s package fixes are empty", f.Distro)
	}
	seen := make(map[[3]string]bool, len(f.Entries))
	for _, e := range f.Entries {
		if e.Release == "" || e.Package == "" || !validID.MatchString(e.CVE) ||
			clean(e.Release, 64) != e.Release || clean(e.Package, 128) != e.Package {
			return fmt.Errorf("feed: %s has a bad entry (%q, %q, %q)", f.Distro, e.Release, e.Package, e.CVE)
		}
		k := [3]string{e.Release, e.Package, e.CVE}
		if seen[k] {
			return fmt.Errorf("feed: %s has a duplicate entry for %v", f.Distro, k)
		}
		seen[k] = true
		switch e.Status {
		case DistroFixed:
			if !cpe.ValidDPKGVersion(e.FixedVersion) {
				return fmt.Errorf("feed: %s %s has bad fixed version %q", f.Distro, e.CVE, e.FixedVersion)
			}
		case DistroOpen, DistroNotAffected, DistroIgnored:
			if e.FixedVersion != "" {
				return fmt.Errorf("feed: %s %s has unexpected fixed version for status %q", f.Distro, e.CVE, e.Status)
			}
		default:
			return fmt.Errorf("feed: %s %s has unknown status %q", f.Distro, e.CVE, e.Status)
		}
	}
	return nil
}

// Debian fetches Debian's security tracker JSON conditionally, streaming only tracked source packages.
func (c *Client) Debian(ctx context.Context, since time.Time, etag string) (*DistroFixes, error) {
	var out *DistroFixes
	lastMod, gotETag, notMod, err := c.getConditional(ctx, c.debian, maxDebian, since, etag, true, func(r io.Reader, hdr http.Header) error {
		var plain io.Reader
		if strings.EqualFold(strings.TrimSpace(hdr.Get("Content-Encoding")), "gzip") {
			gz, err := gzip.NewReader(r)
			if err != nil {
				return fmt.Errorf("feed: debian tracker gzip: %w", err)
			}
			defer func() { _ = gz.Close() }()
			plain = Limit(gz, maxDebianPlain)
		} else {
			plain = Limit(r, maxDebianPlain)
		}
		asOf := headerTime(hdr)
		var err error
		out, err = ReadDebian(plain, asOf)
		return err
	})
	if err != nil {
		return nil, err
	}
	if notMod {
		return nil, ErrNotModified
	}
	if !lastMod.IsZero() {
		out.AsOf = lastMod
	}
	out.Version = gotETag
	return out, out.Check()
}

type ubuntuReleaseTag struct {
	ETag    string `json:"etag,omitempty"`
	LastMod string `json:"last_mod,omitempty"`
}

// Ubuntu fetches Canonical's per-release CVE OVAL files one at a time, using conditional GETs.
// state is the opaque JSON string previously stored in vuln_sources.version.
func (c *Client) Ubuntu(ctx context.Context, _ time.Time, state string) (*DistroFixes, error) {
	prev := map[string]ubuntuReleaseTag{}
	if state != "" {
		_ = json.Unmarshal([]byte(state), &prev)
	}
	next := make(map[string]ubuntuReleaseTag, len(UbuntuReleases))
	out := &DistroFixes{Distro: "ubuntu", License: UbuntuLicense}
	for _, rel := range UbuntuReleases {
		tag := prev[rel]
		var since time.Time
		if tag.LastMod != "" {
			since, _ = time.Parse(time.RFC3339, tag.LastMod)
		}
		endpoint := strings.TrimRight(c.ubuntu, "/") + "/com.ubuntu." + rel + ".cve.oval.xml.bz2"
		var entries []DistroFix
		lastMod, gotETag, notMod, err := c.getConditional(ctx, endpoint, maxUbuntuOVAL, since, tag.ETag, false, func(r io.Reader, _ http.Header) error {
			bz := bzip2.NewReader(r)
			var err error
			entries, err = ReadUbuntuOVAL(Limit(bz, maxUbuntuOVALPlain), rel)
			return err
		})
		if err != nil {
			return nil, fmt.Errorf("feed: ubuntu %s: %w", rel, err)
		}
		if notMod {
			next[rel] = tag
			if !since.IsZero() && since.After(out.AsOf) {
				out.AsOf = since
			}
			continue
		}
		if lastMod.IsZero() {
			lastMod = time.Now().UTC().Truncate(time.Second)
		}
		next[rel] = ubuntuReleaseTag{ETag: gotETag, LastMod: lastMod.UTC().Format(time.RFC3339)}
		if lastMod.After(out.AsOf) {
			out.AsOf = lastMod
		}
		out.Releases = append(out.Releases, rel)
		out.Entries = append(out.Entries, entries...)
	}
	if len(out.Releases) == 0 {
		return nil, ErrNotModified
	}
	rawState, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	out.Version = string(rawState)
	sortDistroFixes(out.Entries)
	return out, out.Check()
}

func headerTime(hdr http.Header) time.Time {
	for _, key := range []string{"Last-Modified", "Date"} {
		if v := hdr.Get(key); v != "" {
			if t, err := http.ParseTime(v); err == nil {
				return t.UTC()
			}
		}
	}
	return time.Now().UTC().Truncate(time.Second)
}

type debianCVE struct {
	Releases map[string]debianRelease `json:"releases"`
}

type debianRelease struct {
	Status       string `json:"status"`
	FixedVersion string `json:"fixed_version"`
	Urgency      string `json:"urgency"`
	NoDSA        string `json:"nodsa"`
	NoDSAReason  string `json:"nodsa_reason"`
}

// ReadDebian streams Debian's security tracker JSON, retaining only tracked source packages.
// Non-tracked packages are skipped token-by-token so memory stays small regardless of file size.
func ReadDebian(r io.Reader, asOf time.Time) (*DistroFixes, error) {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("feed: debian tracker: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("feed: debian tracker: expected top-level object")
	}
	tracked := trackedDistroPackages["debian"]
	out := &DistroFixes{Distro: "debian", AsOf: asOf.UTC()}
	packages := 0
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("feed: debian tracker: %w", err)
		}
		pkg, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("feed: debian tracker: expected package name")
		}
		packages++
		if !tracked[pkg] {
			if err := skipJSONValue(dec); err != nil {
				return nil, fmt.Errorf("feed: debian tracker (%s): %w", pkg, err)
			}
			continue
		}
		var cves map[string]debianCVE
		if err := dec.Decode(&cves); err != nil {
			return nil, fmt.Errorf("feed: debian tracker (%s): %w", pkg, err)
		}
		for cve, info := range cves {
			if !validID.MatchString(cve) {
				continue
			}
			for rel, rinfo := range info.Releases {
				rel = strings.TrimSpace(rel)
				if rel == "" {
					continue
				}
				status, fixed := classifyDebian(rinfo)
				out.Entries = append(out.Entries, DistroFix{
					Release:      rel,
					Package:      pkg,
					CVE:          cve,
					Status:       status,
					FixedVersion: fixed,
				})
			}
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("feed: debian tracker: %w", err)
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return nil, errors.New("feed: debian tracker: expected closing brace")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("feed: debian tracker goes on after its end")
	}
	if packages == 0 {
		return nil, errors.New("feed: debian tracker has no packages")
	}
	sortDistroFixes(out.Entries)
	return out, out.Check()
}

// classifyDebian maps one Debian release entry to a Panoptes verdict.
// An "open" entry is confirmed only when urgency is low/medium/high and no nodsa/nodsa_reason is set.
func classifyDebian(r debianRelease) (status, fixed string) {
	switch r.Status {
	case "resolved":
		if r.FixedVersion == "0" {
			return DistroNotAffected, ""
		}
		if cpe.ValidDPKGVersion(r.FixedVersion) {
			return DistroFixed, r.FixedVersion
		}
		return DistroIgnored, ""
	case "open":
		u := strings.ToLower(strings.TrimSpace(r.Urgency))
		if (u == "low" || u == "medium" || u == "high") &&
			strings.TrimSpace(r.NoDSA) == "" && strings.TrimSpace(r.NoDSAReason) == "" {
			return DistroOpen, ""
		}
		return DistroIgnored, ""
	default: // "undetermined" or unknown
		return DistroIgnored, ""
	}
}

// skipJSONValue consumes one JSON value from dec without allocating a Go tree for it.
func skipJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok || (d != '{' && d != '[') {
		return nil
	}
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
	return nil
}

// ReadUbuntuOVAL streams one Canonical Ubuntu CVE OVAL XML file, keeping only tracked source packages.
// Peak memory stays a few megabytes because definitions, tests, objects, and states for other packages
// are discarded immediately as tokens stream past.
func ReadUbuntuOVAL(r io.Reader, release string) ([]DistroFix, error) {
	dec := xml.NewDecoder(r)
	tracked := trackedDistroPackages["ubuntu"]

	type pending struct {
		cve     string
		pkg     string
		status  string
		testRef string
	}

	var items []pending
	wantedTests := map[string]bool{}
	testToState := map[string]string{}
	wantedStates := map[string]bool{}
	stateToEVR := map[string]string{}

	var (
		sawRoot    bool
		totalDefs  int
		section    string // definitions, tests, objects, states
		inVulnDef  bool
		defCVE     string
		defItems   []pending
		curTestID  string
		curStateID string
		readingEVR bool
		evrBuf     strings.Builder
	)

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("feed: ubuntu oval (%s): %w", release, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := t.Name.Local
			switch name {
			case "oval_definitions":
				sawRoot = true
			case "definitions", "tests", "objects", "states":
				section = name
			case "definition":
				if section == "definitions" {
					totalDefs++
					inVulnDef = attr(t.Attr, "class") == "vulnerability"
					defCVE = ""
					defItems = defItems[:0]
				}
			case "reference":
				if inVulnDef && attr(t.Attr, "source") == "CVE" {
					if id := strings.TrimSpace(attr(t.Attr, "ref_id")); validID.MatchString(id) {
						defCVE = id
					}
				}
			case "criterion":
				if inVulnDef {
					comment := attr(t.Attr, "comment")
					if pkg, status, ok := classifyUbuntuOVALComment(comment, release, tracked); ok {
						ref := attr(t.Attr, "test_ref")
						if status == DistroFixed {
							if ref == "" {
								status = DistroIgnored
							} else {
								wantedTests[ref] = true
							}
						}
						defItems = append(defItems, pending{pkg: pkg, status: status, testRef: ref})
					}
				}
			case "dpkginfo_test":
				if section == "tests" {
					if id := attr(t.Attr, "id"); wantedTests[id] {
						curTestID = id
					}
				}
			case "state":
				if curTestID != "" {
					if ref := attr(t.Attr, "state_ref"); ref != "" {
						testToState[curTestID] = ref
						wantedStates[ref] = true
					}
				}
			case "dpkginfo_state":
				if section == "states" {
					if id := attr(t.Attr, "id"); wantedStates[id] {
						curStateID = id
					}
				}
			case "evr":
				if curStateID != "" && attr(t.Attr, "datatype") == "debian_evr_string" && attr(t.Attr, "operation") == "less than" {
					readingEVR = true
					evrBuf.Reset()
				}
			}
		case xml.CharData:
			if readingEVR {
				evrBuf.Write(t)
			}
		case xml.EndElement:
			name := t.Name.Local
			switch name {
			case "definitions", "tests", "objects", "states":
				if section == name {
					section = ""
				}
			case "definition":
				if inVulnDef && defCVE != "" {
					for _, it := range defItems {
						it.cve = defCVE
						items = append(items, it)
					}
				}
				inVulnDef = false
				defCVE = ""
				defItems = defItems[:0]
			case "dpkginfo_test":
				curTestID = ""
			case "dpkginfo_state":
				curStateID = ""
				readingEVR = false
			case "evr":
				if readingEVR {
					stateToEVR[curStateID] = strings.TrimSpace(evrBuf.String())
					readingEVR = false
				}
			}
		}
	}

	if !sawRoot || totalDefs == 0 {
		return nil, fmt.Errorf("feed: ubuntu oval (%s): empty or invalid OVAL document", release)
	}

	// Resolve test -> state -> fixed EVR and deduplicate conservatively (never healthier than true).
	byKey := map[[2]string]DistroFix{}
	for _, it := range items {
		fix := DistroFix{Release: release, Package: it.pkg, CVE: it.cve, Status: it.status}
		if it.status == DistroFixed {
			evr := stateToEVR[testToState[it.testRef]]
			if !cpe.ValidDPKGVersion(evr) {
				fix.Status = DistroIgnored
			} else {
				fix.FixedVersion = evr
			}
		}
		k := [2]string{fix.Package, fix.CVE}
		if prev, ok := byKey[k]; ok {
			byKey[k] = mergeUbuntuFix(prev, fix)
		} else {
			byKey[k] = fix
		}
	}

	out := make([]DistroFix, 0, len(byKey))
	for _, fix := range byKey {
		out = append(out, fix)
	}
	sortDistroFixes(out)
	return out, nil
}

// mergeUbuntuFix combines two OVAL verdicts for the same (release, package, CVE) conservatively:
// open beats fixed, highest fixed version wins, ignored beats not_affected.
func mergeUbuntuFix(a, b DistroFix) DistroFix {
	rank := func(s string) int {
		switch s {
		case DistroOpen:
			return 4
		case DistroFixed:
			return 3
		case DistroIgnored:
			return 2
		default:
			return 1
		}
	}
	ra, rb := rank(a.Status), rank(b.Status)
	if ra != rb {
		if rb > ra {
			return b
		}
		return a
	}
	if a.Status == DistroFixed && cpe.CompareDPKG(b.FixedVersion, a.FixedVersion) > 0 {
		return b
	}
	return a
}

// ubuntuSays is what Canonical's files say about a package: "openssh source package in esm-infra/focal, is affected and has been fixed
// (note: '1:8.2p1-4ubuntu0.13+esm1')." They only have two sentences, as of December 2026, and nothing about what isn't affected.
var ubuntuSays = regexp.MustCompile(`^(\S+) (?:source )?package in (?:esm-(?:infra|apps)/)?([a-z]+),? (.*)$`)

// classifyUbuntuOVALComment returns what a sentence says about one of the tracked packages in this release. Other pockets, such as those with
// FIPS, have versions of their own.
func classifyUbuntuOVALComment(comment, release string, tracked map[string]bool) (pkg, status string, ok bool) {
	m := ubuntuSays.FindStringSubmatch(comment)
	if m == nil || !tracked[m[1]] || m[2] != release {
		return "", "", false
	}
	switch says := m[3]; {
	case strings.HasPrefix(says, "is affected and has been fixed"):
		return m[1], DistroFixed, true
	case strings.HasPrefix(says, "is affected and needs fixing"):
		return m[1], DistroOpen, true
	}
	return m[1], DistroIgnored, true // "might be affected and may need fixing", and what nobody has seen yet
}

func attr(list []xml.Attr, name string) string {
	for _, a := range list {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func sortDistroFixes(list []DistroFix) {
	slices.SortFunc(list, func(a, b DistroFix) int {
		return cmp.Or(cmp.Compare(a.Release, b.Release), cmp.Compare(a.Package, b.Package), cmp.Compare(a.CVE, b.CVE))
	})
}
