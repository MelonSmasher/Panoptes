package match

import (
	"regexp"
	"slices"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// A distribution repairs old versions without changing their number, so what comes from one is never
// likely to have a vulnerability, as far as its version tells. That's only true of what the distribution
// has built. Most hosts have SSH from Ubuntu or Debian, which always says so, and next to it something from
// elsewhere: from its makers' own packages, or in a container.

// elsewhere are products that don't come from a distribution, with the last version that one had. Empty:
// there's never been one, or not in ten years. The archives of Debian and Ubuntu, Fedora, and EPEL for
// RHEL 8 to 10 were asked on 2026-12-22, and what Red Hat had in its Software Collections is from memory.
// Alpine Linux and FreeBSD do have some of these, but they take the new versions and don't repair old ones.
var elsewhere = map[cpe.Product]string{
	{Vendor: "allegrosoft", Name: "rompager"}:                    "",      // in the firmware of routers
	{Vendor: "amazon", Name: "opensearch"}:                       "2.4.1", // in Ubuntu 24.04, and in no other
	{Vendor: "apache", Name: "couchdb"}:                          "1.7.2", // out of Debian since 2017, and of Ubuntu since 16.04. The makers have their own.
	{Vendor: "coredns.io", Name: "coredns"}:                      "",      // mostly in Kubernetes
	{Vendor: "elastic", Name: "elasticsearch"}:                   "1.7.3", // in Ubuntu 16.04. Its license doesn't allow it any more.
	{Vendor: "elastic", Name: "kibana"}:                          "",
	{Vendor: "embedthis", Name: "goahead"}:                       "", // in the firmware of cameras and the like
	{Vendor: "envoyproxy", Name: "envoy"}:                        "",
	{Vendor: "filezilla-project", Name: "filezilla_server"}:      "", // for Windows
	{Vendor: "gitea", Name: "gitea"}:                             "",
	{Vendor: "influxdata", Name: "influxdb"}:                     "1.6.7", // in Debian 12 and Ubuntu 24.04. Neither has ever had version 2.
	{Vendor: "jenkins", Name: "jenkins"}:                         "",      // out of Debian and Ubuntu since 2015. The makers have their own.
	{Vendor: "linuxfoundation", Name: "vitess"}:                  "",
	{Vendor: "litespeedtech", Name: "litespeed_web_server"}:      "", // sold by its makers
	{Vendor: "microsoft", Name: "exchange_server"}:               "",
	{Vendor: "microsoft", Name: "internet_information_services"}: "",
	{Vendor: "microsoft", Name: "sql_server"}:                    "", // on Linux, from Microsoft's own packages
	{Vendor: "minio", Name: "minio"}:                             "",
	{Vendor: "octoprint", Name: "octoprint"}:                     "",
	{Vendor: "proxmox", Name: "virtual_environment"}:             "",      // it's a system of its own, and its makers repair by the number
	{Vendor: "mongodb", Name: "mongodb"}:                         "3.6.9", // in Ubuntu 20.04. Its license doesn't allow it any more.
	{Vendor: "openresty", Name: "openresty"}:                     "",
	{Vendor: "pingcap", Name: "tidb"}:                            "",
	{Vendor: "plex", Name: "media_server"}:                       "",
	{Vendor: "sftpgo_project", Name: "sftpgo"}:                   "",
}

// only are products that no other systems than these build without saying so. Next to another system, they're from their makers.
// The archives of Debian and Ubuntu, Fedora, and EPEL for RHEL 9 and 10 were asked on 2026-12-26, and that Red Hat has Grafana is from
// memory. Debian and Ubuntu do have phpMyAdmin, and theirs says so: 5.2.1deb1.
var only = map[cpe.Product][]string{
	{Vendor: "forgejo", Name: "forgejo"}:            {fedora},
	{Vendor: "grafana", Name: "grafana"}:            {fedora, redHat, centOS},
	{Vendor: "nextcloud", Name: "nextcloud_server"}: {fedora, redHat, centOS},
	{Vendor: "phpmyadmin", Name: "phpmyadmin"}:      {fedora, redHat, centOS},
}

// byMaker reports whether none of these systems can have built it.
func (n name) byMaker(systems []string) bool {
	builders := only[n.Key().Canonical()]
	return builders != nil && !slices.ContainsFunc(systems, func(system string) bool { return slices.Contains(builders, system) })
}

// signed are packages that say in their banner which distribution they're from, whatever somebody has
// configured. If there's one without that on a host with this system, it's from elsewhere. servers.json has
// examples of most, and the versions in the archives show the others.
var signed = map[cpe.Product][]string{
	{Vendor: "f5", Name: "nginx"}:        {"Ubuntu"},                                                 // nginx/1.24.0 (Ubuntu). Debian's says nothing.
	{Vendor: "isc", Name: "bind"}:        {"Debian", "Ubuntu", "Red Hat Enterprise Linux", "CentOS"}, // 9.18.39-0ubuntu0.24.04.9-Ubuntu, 9.16.50-RH
	{Vendor: "mariadb", Name: "mariadb"}: {"Debian", "Ubuntu", "Raspbian"},                           // 10.11.14-MariaDB-0ubuntu0.24.04.1
	{Vendor: "openbsd", Name: "openssh"}: {"Debian", "Ubuntu", "Raspbian"},                           // OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
	{Vendor: "oracle", Name: "mysql"}:    {"Debian", "Ubuntu", "Raspbian"},                           // 8.0.46-0ubuntu0.24.04.6. Debian only has MariaDB.
}

// byMakers are banners of what the makers of some software have built themselves, for others' systems.
var byMakers = map[cpe.Product]*regexp.Regexp{
	// Distributions put their own name there. This is the name if nobody has given one.
	{Vendor: "apache", Name: "http_server"}: regexp.MustCompile(`(?i)\bApache/\S+ \(Unix\)`),
	// 11.8.10-MariaDB-ubu2404, and 10.6.5-MariaDB-1:10.6.5+maria~focal before.
	{Vendor: "mariadb", Name: "mariadb"}: regexp.MustCompile(`(?i)-mariadb-(?:ubu\d{4}|deb\d+\b|\S*\+maria~)`),
	// Somebody has installed it by hand. Windows only updates the one that it comes with, and that one doesn't say this.
	openSSH: regexp.MustCompile(`(?i)Win32-OpenSSH-GitHub`),
}

// quiet are the versions of OpenSSH that Red Hat Enterprise Linux and those that are built from it have, by
// its release notes: 7.4 for RHEL 7, 8.0 since RHEL 8.1, 8.7 since RHEL 9.0, and 9.9 since RHEL 9.8 and
// 10.0. They don't say where they're from, and they've been repaired many times.
var quiet = []string{"7.4", "8.0", "8.7", "9.9"}

// builtBySystem reports whether a service's software comes from one of the systems that the service or
// another one on the device has named. On an appliance, it takes more than the version of OpenSSH to say so.
func builtBySystem(names []name, s Service, systems []string, appliance bool) bool {
	if slices.ContainsFunc(names, func(n name) bool { return !n.passedOn && n.fromElsewhere(s.Banner) }) {
		return false // and neither is what it's made of, such as the Jetty in Jenkins. Who passes something on isn't made of it.
	}
	if slices.ContainsFunc(names, func(n name) bool {
		// Windows comes with one, and repairs it as well.
		return s.OS == "Windows" && n.Key().Canonical() == openSSH || !appliance && (s.OS == "" && n.isRedHatSSH() || n.isDebianSSH())
	}) {
		return true
	}
	return slices.ContainsFunc(systems, func(system string) bool {
		return system == s.OS || !slices.ContainsFunc(names, func(n name) bool { return slices.Contains(signed[n.Key().Canonical()], system) })
	})
}

// redHat is what the scanner calls it, and what counts for those that are built from it. debian counts for
// Ubuntu, too, if there's only its SSH to go by, and its version could be from either.
const redHat, debian, raspbian, ubuntu = "Red Hat Enterprise Linux", "Debian", "Raspbian", "Ubuntu"

const fedora, centOS = "Fedora", "CentOS"

// ubuntus are the versions of OpenSSH in Ubuntu's long-term releases from 14.04 to 24.04. No release of Debian has had
// any of them.
var ubuntus = []string{"6.6.1p1", "7.2p2", "7.6p1", "8.2p1", "8.9p1", "9.6p1"}

// whoseSSH returns the system that OpenSSH from Debian or Ubuntu is from, by its version.
func (n name) whoseSSH() string {
	if slices.Contains(ubuntus, n.Version+n.Update) {
		return ubuntu
	}
	return debian
}

func (n name) isRedHatSSH() bool {
	return n.Key().Canonical() == openSSH && n.Update == cpe.Any && slices.Contains(quiet, n.Version)
}

// isDebianSSH reports whether this is OpenSSH from Debian, Ubuntu, or one that's made from them. With
// "DebianBanner no", they leave out who they are, and still say 9.6p1. OpenSSH's own server only says 9.6: the
// patches debian-banner and package-versioning in Debian's package have both.
func (n name) isDebianSSH() bool {
	return n.Key().Canonical() == openSSH && patch.MatchString(n.Update)
}

var patch = regexp.MustCompile(`^p\d+$`)

var openSSH = cpe.Product{Vendor: "openbsd", Name: "openssh"}

// ofFirmware are those of elsewhere that only makers of devices build in.
var ofFirmware = []cpe.Product{{Vendor: "allegrosoft", Name: "rompager"}, {Vendor: "embedthis", Name: "goahead"}}

// Installed reports whether people install software by itself wherever it is, also on storage, so that no firmware brings it: Grafana, or
// Jenkins. cpe is its name, as in a Match.
func Installed(name string) bool {
	n, err := cpe.Parse(name)
	if err != nil {
		return false
	}
	p := n.Key().Canonical()
	_, own := elsewhere[p]
	return (own || only[p] != nil) && !slices.Contains(ofFirmware, p)
}

// fromElsewhere reports whether no distribution can have built this.
func (n name) fromElsewhere(banner string) bool {
	p := n.Key().Canonical()
	if mark := byMakers[p]; mark != nil && mark.MatchString(banner) {
		return true
	}
	last, ok := elsewhere[p]
	return ok && (last == "" || n.HasVersion() && n.Base().Compare(cpe.ParseVersion(p, last)) > 0)
}
