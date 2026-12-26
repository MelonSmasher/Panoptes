package match

import (
	"slices"
	"strings"
)

// The NVD's ranges name every OpenSSH, and the CVE's own text says that it only matters on one system, or with something that most
// servers don't have. The texts were read in December 2026, and what they say is next to each. What's missing in here counts as
// before. Whoever adds some raises Rules.

// onlyOn are the CVEs that only matter on certain systems.
var onlyOn = map[string][]string{
	"CVE-2026-106588": {"macOS"}, // "use of the macOS 27 (or later) SDK has the side effect of loss of sandboxing"
	// "in certain environments such as QNX 6 and SCO OpenServer 5", for "lack of support for file-descriptor passing". Microsoft builds
	// it without that as well: DISABLE_FD_PASSING in contrib/win32/openssh/config.h.vs.
	"CVE-2026-106589": {"QNX", "SCO OpenServer", "Windows"},
}

// OnlyOn returns the systems on which a CVE matters, if it's one of those whose record doesn't say it in the NVD's way.
func OnlyOn(id string) []string { return onlyOn[id] }

// SystemBy returns the system that a company's computers come with, if no service of theirs says so: Remote Login on a Mac is a plain
// OpenSSH. maker is what people call the company, as in device_facts.
func SystemBy(maker string) string {
	if maker == "Apple" {
		return "macOS"
	}
	return ""
}

// isOn reports whether the device has one of these systems, as far as that's known. What a service says goes first.
func (s Software) isOn(list []string) (here, known bool) {
	switch {
	case s.system.family == windows:
		return slices.Contains(list, "Windows"), true
	case s.system.family != "":
		return false, true // no service can name any of the others
	case s.on != "" && slices.Contains(list, s.on):
		return true, true
	}
	return false, s.appliance && slices.Contains(list, "macOS")
}

// needGSSAPI are the CVEs that only matter if people can log in with GSSAPI. It's off unless somebody turns it on, or a distribution.
var needGSSAPI = []string{
	"CVE-2005-2798",   // "when GSSAPIDelegateCredentials is enabled"
	"CVE-2006-5052",   // "vectors involving a GSSAPI "authentication abort""
	"CVE-2011-5000",   // "when gssapi-with-mic authentication is enabled"
	"CVE-2017-2659",   // Dropbear "with GSSAPI"
	"CVE-2018-15919",  // "when GSS2 is in use"
	"CVE-2026-3497",   // "during the GSSAPI key exchange", which only distributions have
	"CVE-2026-55654",  // "under specific configurations involving GSSAPI authentication"
	"CVE-2026-59998",  // "GSSAPIStrictAcceptorCheck has no value if the server is in Windows Active Directory"
	"CVE-2026-60000",  // "MaxAuthTries was mishandled for GSSAPIAuthentication"
	"CVE-2026-106553", // "after failure of a GSSAPIAuthentication authentication attempt"
	"CVE-2026-106555", // "GSSAPIAuthentication authentication state can incorrectly be persisted"
}

// terrapin is an attack on SSH itself, whoever has built it. "The bypass occurs in chacha20-poly1305@openssh.com and (if CBC is used)
// the -etm@openssh.com MAC algorithms." Its authors say that CTR with these MACs is open to it in theory, and that nobody can make use
// of that. It takes both sides to prevent it, and a server that can shows that with a name of its own: https://terrapin-attack.com.
const terrapin = "CVE-2023-48795"

// SSHState is what a server has offered, as far as a CVE depends on it. It's empty if nobody has seen that.
type SSHState struct {
	// GSSAPI says that it takes keys by GSSAPI, so people can log in with it as well.
	GSSAPI bool
	// Terrapin is whether what it offers is open to that attack.
	Terrapin Exposure
}

// Exposure is how far something that a server offers is open to an attack.
type Exposure string

const (
	// Unseen means that nobody knows, or that it's only so in theory.
	Unseen Exposure = ""
	// Open means that it is.
	Open Exposure = "open"
	// Closed means that it isn't.
	Closed Exposure = "closed"
)

// StateOfSSH returns what a server has shown with the names that it offers.
func StateOfSSH(kex, ciphers, macs []string) SSHState {
	has := func(list []string, part string) bool {
		return slices.ContainsFunc(list, func(name string) bool { return strings.Contains(name, part) })
	}
	s := SSHState{GSSAPI: has(kex, "gss-")}
	afterwards := has(macs, "-etm@openssh.com")
	switch {
	case len(ciphers) == 0:
	case has(kex, "kex-strict-s-"):
		s.Terrapin = Closed
	case has(ciphers, "chacha20-poly1305") || has(ciphers, "-cbc") && afterwards:
		s.Terrapin = Open
	case !has(ciphers, "-ctr") || !afterwards:
		s.Terrapin = Closed
	}
	return s
}

// byHand returns a match as it is once it counts what was read by hand. ok is false if the service can't have it at all.
func (s Software) byHand(m Match, id string) (_ Match, ok bool) {
	doubt := func(c Caveat) { m.Confidence, m.Caveats = Possible, append(slices.Clone(m.Caveats), c) }
	if on := onlyOn[id]; on != nil {
		here, known := s.isOn(on)
		if known && !here {
			return Match{}, false
		}
		if !here {
			m.Platform = Unconfirmed
			doubt(System)
		}
	}
	if slices.Contains(needGSSAPI, id) && !s.ssh.GSSAPI {
		doubt(GSSAPI)
	}
	if id == terrapin {
		switch s.ssh.Terrapin {
		case Closed:
			return Match{}, false
		case Unseen:
			doubt(Ciphers)
		case Open:
		}
	}
	return m, true
}
