package match

import (
	"regexp"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// Words are what a CVE's record says about it besides the versions.
type Words struct {
	ID string
	// Description is somebody else's text. Its start is enough: 600 characters.
	Description string
	Published   time.Time
}

// Reconsider returns a match as it is once the CVE's own words count, too. It never takes one away.
func (m Match) Reconsider(w Words) Match {
	if have, err := cpe.Parse(m.CPE); err == nil && inClients(have.Key().Canonical(), w) {
		m.Confidence, m.Caveats = Possible, append(slices.Clone(m.Caveats), Client)
	}
	return m
}

// A server has the same version as the programs that come with it, and the NVD has one name for all of them. But
// what answers on a port is the server: a hole in ssh or scp only matters to whoever uses those on the device, to
// get somewhere else.

// clients are how records about such programs begin. The makers of OpenSSH name the program first: "In sftp in
// OpenSSH before 10.6", and "sshd and ssh in OpenSSH" if it's in both. Oracle has a word for it in all of its
// records. Whoever adds a product reads its CVEs first, and what doesn't fit counts as the server's.
var clients = map[cpe.Product]*regexp.Regexp{
	openSSH:  regexp.MustCompile(`(?i)^(?:(?:[^.]|\.\S){0,160}? in |in )?(?:the )?(?:(?:ssh|scp|sftp|ssh-agent|ssh-keygen|ssh-add|ssh-keyscan)(?: client)?|client(?: side)?) in openssh\b`),
	dropbear: regexp.MustCompile(`(?i)^(?:the |in )?(?:dbclient|dropbearconvert|scp\.c)(?: command)? in dropbear\b`),
	mysql:    oracles,
	mariadb:  oracles, // it has the same programs, and Oracle's CVEs are its own as well
}

var oracles = regexp.MustCompile(`(?i)\((?:sub)?component: client\b|\bin the mysql client (?:product|component)\b`)

// servers are the names of OpenSSH's own. If one comes before the client's, it's in both.
var servers = regexp.MustCompile(`(?i)\b(?:sshd|sftp-server)\b`)

// clientsOnly are those whose text says it in some other way. They were read in December 2026.
var clientsOnly = []string{
	"CVE-2018-20685", "CVE-2019-6109", "CVE-2019-6110", "CVE-2019-6111", // scp, from a malicious server
	"CVE-2021-36368",                   // ssh, with a security key
	"CVE-2025-26465",                   // ssh, with VerifyHostKeyDNS
	"CVE-2026-35385", "CVE-2026-35386", // scp as root, and a user's name for ssh
	"CVE-2026-35388",                   // ssh, with a connection for several sessions
	"CVE-2026-55653", "CVE-2026-55655", // ssh, from a malicious server, and its X11 forwarding
	"CVE-2024-39894",                    // ssh, which hides what somebody types: ObscureKeystrokeTiming
	"CVE-2021-36369", "CVE-2026-151151", // Dropbear's dbclient and scp
}

var (
	dropbear = cpe.Product{Vendor: "dropbear_ssh_project", Name: "dropbear_ssh"}
	mysql    = cpe.Product{Vendor: "oracle", Name: "mysql"}
	mariadb  = cpe.Product{Vendor: "mariadb", Name: "mariadb"}
)

// inClients reports whether only programs that connect to others have a vulnerability of this product, and not
// its server.
func inClients(p cpe.Product, w Words) bool {
	begins, ok := clients[p]
	if !ok {
		return false
	}
	start := begins.FindString(w.Description)
	return start != "" && !servers.MatchString(start) || slices.Contains(clientsOnly, w.ID)
}
