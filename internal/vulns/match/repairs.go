package match

import (
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// That software comes from a distribution is only a reason for doubt while the distribution repairs it, and only if
// it does so without changing the number.

// releases are those of Debian, by the versions that no other release of it has, with the last day on which somebody
// repaired them for everybody: the end of the long-term support, as endoflife.date has it. What was published
// later is still in there. Companies that pay for longer support do have it repaired; most don't. Ubuntu isn't in
// here, because its longer support is free for a few machines. Apache httpd is only in here where Debian has kept one version.
var releases = []struct {
	until string
	has   map[cpe.Product]string
}{
	{"2012-02-06", map[cpe.Product]string{openSSH: "5.1p1", httpd: "2.2.9"}},  // Debian 5
	{"2016-02-29", map[cpe.Product]string{openSSH: "5.5p1", httpd: "2.2.16"}}, // Debian 6
	{"2018-05-31", map[cpe.Product]string{openSSH: "6.0p1", httpd: "2.2.22"}}, // Debian 7
	{"2020-06-30", map[cpe.Product]string{openSSH: "6.7p1", httpd: "2.4.10"}}, // Debian 8
	{"2022-06-30", map[cpe.Product]string{openSSH: "7.4p1", httpd: "2.4.25"}}, // Debian 9
	{"2024-06-30", map[cpe.Product]string{openSSH: "7.9p1", httpd: "2.4.38"}}, // Debian 10
	{"2026-08-31", map[cpe.Product]string{openSSH: "8.4p1"}},                  // Debian 11
	{"2028-06-30", map[cpe.Product]string{openSSH: "9.2p1"}},                  // Debian 12
}

// endOf returns until when the release of Debian that this is from was repaired, if its version tells.
func endOf(n name) string {
	for _, r := range releases {
		if v := r.has[n.Key().Canonical()]; v != "" && v == n.Version+n.updated() {
			return r.until
		}
	}
	return ""
}

// updated returns the update that belongs to the version, or nothing.
func (n name) updated() string {
	if !specific(n.Update) {
		return ""
	}
	return n.Update
}

// repairsEnd finds out until when each service's software was repaired by the system that has built it. Its own version
// says so, or else the device's SSH does, for whatever says nothing about where it's from. Something that names its
// system can be from a newer one, in a container. comes has the system that each service says the device has.
func repairsEnd(services []Service, out []Software, comes []string) {
	host, known := "", true
	for i, s := range services {
		if s.forwarded(out[i].names) {
			continue // a forwarded answer cannot date packages on other ports
		}
		n := slices.IndexFunc(out[i].names, name.isDebianSSH)
		if n < 0 {
			known = known && isDebian(comes[i]) // or else Debian's SSH is the one in a container
			continue
		}
		until := ""
		if isDebian(s.OS) {
			until = endOf(out[i].names[n])
		}
		host, known = max(host, until), known && until != ""
	}
	for i, s := range services {
		if !out[i].system.packaged || !isDebian(s.OS) {
			continue
		}
		for _, n := range out[i].names {
			if s.OS != "" || n.isDebianSSH() { // Ubuntu 12.04 had the same Apache httpd as Debian 7
				out[i].until = max(out[i].until, endOf(n))
			}
		}
		if out[i].until == "" && s.OS == "" && known {
			out[i].until = host
		}
	}
}

// Repaired reports whether the system that it's from still repairs it, as far as anybody knows.
func (s Software) Repaired(now time.Time) bool {
	return s.until == "" || now.UTC().Format(time.DateOnly) <= s.until
}

// At returns the software as it counts for a CVE that was published then: if nobody repaired it any more, it's what its
// makers have released.
func (s Software) At(published time.Time) Software {
	if s.Repaired(published) {
		return s
	}
	s.system.packaged, s.names = false, slices.Clone(s.names)
	for i := range s.names {
		s.names[i].packaged = false
	}
	return s
}

// isDebian reports whether a service is Debian's, or doesn't say. Raspbian has the same versions, for as long.
func isDebian(os string) bool { return os == "" || os == debian || os == raspbian }

// follows are products of which distributions take over the makers' new versions, because the makers have no other
// repairs: Debian, Ubuntu and Red Hat do so with MariaDB, MySQL and PostgreSQL. Then the number does tell.
var follows = []cpe.Product{mysql, mariadb, {Vendor: "postgresql", Name: "postgresql"}}

// overtaken reports whether we take it that a package wasn't repaired, because the repair came with a newer version of the
// same branch. If this is the last one that a criterion names, there may be no newer one, and the distribution may have
// repaired it by itself.
func (n name) overtaken(c Criterion) bool {
	p := n.Key().Canonical()
	end := c.EndIncluding + c.EndExcluding
	if !slices.Contains(follows, p) || end == "" || !n.HasVersion() {
		return false
	}
	branch := p.Branch(n.Version)
	return branch != "" && branch == p.Branch(end) && n.Base().Compare(cpe.ParseVersion(p, end)) < 0
}
