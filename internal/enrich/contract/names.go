package contract

import (
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

const maxName = 253

var siteName = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$`)

// SiteName reports whether a web server can be asked by a name: it's a whole one in lower case, without a wildcard, and no address.
func SiteName(name string) bool {
	if len(name) > maxName || !siteName.MatchString(name) {
		return false
	}
	_, err := netip.ParseAddr(name)
	return err != nil
}

func checkNames(t *enrichv1.Target) error {
	if len(t.GetNames()) > MaxNames {
		return malformed("a target has %d names", len(t.GetNames()))
	}
	for i, name := range t.GetNames() {
		if !SiteName(name) || slices.Contains(t.GetNames()[:i], name) {
			return malformed("a target has the name %q, or has it twice", name)
		}
	}
	return nil
}

// madeUp are the names in the certificates that Traefik and Kubernetes' ingress show for a site that they don't know.
var madeUp = []string{"TRAEFIK DEFAULT CERT", "Kubernetes Ingress Controller Fake Certificate"}

// HangsUp reports whether it counts on a port if a server hangs up without a word when TLS begins. Elsewhere, it's most likely
// something that doesn't speak TLS.
func HangsUp(port uint32) bool { return port == 443 || port == 8443 }

// WantsName reports whether a port has nothing for whoever only knows its address, and could have something for a name. It ended
// the handshake before it said anything of itself, or says that there's no such site. Many programs have a page for that
// which looks like any other, so nobody can tell there.
func WantsName(s *enrichv1.Service) bool {
	if s.GetUnfinished() {
		return false
	}
	if s.GetHangsUp() {
		return Wordless(s)
	}
	if ssl := s.GetSsl(); ssl != nil && s.GetProtocol() == "ssl" {
		return s.GetData() == "" && ssl.GetCert() == nil && ssl.Ja3S == nil
	}
	switch s.GetHttp().GetStatus() {
	case http.StatusMisdirectedRequest:
		return true
	case http.StatusNotFound:
		// That's how programs in Go answer if they have nothing for a request, and Traefik is one.
		return slices.Contains(madeUp, s.GetSsl().GetCert().GetSubjectCn()) || strings.TrimSpace(s.GetHttp().GetHtml()) == "404 page not found"
	}
	return false
}
