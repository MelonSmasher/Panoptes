// Package proxies tells whether a port passes on what something else answers, going by what a scan has stored of it.
//
// It's about the port, and not about the device: many products have a proxy of their own in front of their own pages. HAProxy,
// and Traefik without TLS or with a certificate of its owner's, leave no sign in what they pass on. Nobody can tell there.
package proxies

import (
	"regexp"
	"slices"
	"strings"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// Level is how sure it is that a port passes on what something else answers.
type Level int

const (
	// No means that nothing says so.
	No Level = iota
	// Can means that its software could, and mostly is just a web server.
	Can
	// Probably means that something was passed on, by a program that products also have in front of their own pages.
	Probably
	// Surely means that something was passed on, by a program that's there for that.
	Surely
)

// Proxy is who passes something on at a port.
type Proxy struct {
	// Key names the software, such as "traefik". It's empty if there's none.
	Key   string
	Level Level
	// Own says that it's a page of the proxy's own, such as its dashboard. So it's the device's.
	Own bool
}

// Behind reports whether what the port says is surely about something behind it. That can be on another machine, or on this one.
func (p Proxy) Behind() bool { return p.Level == Surely && !p.Own }

// software has the vendor and product of those proxies that give their own name in an answer.
var software = map[string][]string{"caddy": {"caddyserver:caddy"}, "ingress-nginx": {"f5:nginx", "nginx:nginx", "openresty:openresty"}}

// PassedOn returns those of a port's CPE names that are surely not the proxy's own software.
func (p Proxy) PassedOn(cpes []string) []string {
	if !p.Behind() {
		return nil
	}
	var out []string
	for _, name := range cpes {
		if !slices.ContainsFunc(software[p.Key], func(own string) bool { return strings.HasPrefix(name, "cpe:2.3:a:"+own+":") }) {
			out = append(out, name)
		}
	}
	return out
}

// can are programs that pass requests on to others if somebody sets them up for that.
var can = regexp.MustCompile(`(?i)\b(nginx|openresty|caddy|traefik|haproxy|envoy|varnish|squid)\b`)

var viaCaddy = regexp.MustCompile(`(?i)(?:^|,)\s*[1-9][0-9]*(?:\.[0-9]+)? caddy\s*(?:,|$)`)

// A cache hit carries two request IDs. Kong gives the upstream time in milliseconds.
var varnishIDs = regexp.MustCompile(`^[0-9]+( [0-9]+)?$`)
var kongTime = regexp.MustCompile(`^[0-9]+$`)

// Of returns who passes something on at a port. Each sign has an answer of the real program in testdata, except for the
// certificate of Kubernetes' ingress, which is from its source code.
func Of(s *enrichv1.Service) Proxy {
	if s.GetProtocol() == "http" { // SIP has a header called Via, too
		if p := page(s); p != (Proxy{}) {
			return p
		}
		if p := sign(headersOf(s.GetData()), s.GetSsl().GetCert().GetSubjectCn()); p != (Proxy{}) {
			// The banner came from the first answer, the page from the last. They can have different owners.
			if p.Level == Surely && len(s.GetHttp().GetRedirects()) != 0 {
				p.Level = Probably
			}
			return p
		}
	}
	for _, said := range []string{s.GetProduct(), s.GetHttp().GetServer()} {
		if name := can.FindString(said); name != "" {
			return Proxy{Key: strings.ToLower(name), Level: Can}
		}
	}
	return Proxy{}
}

// page recognizes the pages that proxies have themselves.
func page(s *enrichv1.Service) Proxy {
	switch h := s.GetHttp(); {
	case strings.HasPrefix(h.GetTitle(), "Statistics Report for HAProxy"),
		h.GetStatus() == 503 && strings.Contains(h.GetHtml(), "No server is available to handle this request."):
		return Proxy{"haproxy", Surely, true}
	case slices.ContainsFunc(s.GetAbout(), func(a *enrichv1.About) bool { return a.GetRule() == "traefik" }):
		return Proxy{"traefik", Surely, true}
	}
	return Proxy{}
}

// sign looks for what a proxy adds to an answer that it passes on, and for the certificate that some make up.
func sign(h headers, certificate string) Proxy {
	switch servers := h["server"]; {
	case certificate == "TRAEFIK DEFAULT CERT":
		return Proxy{Key: "traefik", Level: Surely}
	case certificate == "Kubernetes Ingress Controller Fake Certificate":
		return Proxy{Key: "ingress-nginx", Level: Surely}
	case slices.ContainsFunc(h["x-varnish"], varnishIDs.MatchString):
		return Proxy{Key: "varnish", Level: Surely}
	case slices.ContainsFunc(h["x-kong-upstream-latency"], kongTime.MatchString): // what it answers itself has X-Kong-Response-Latency
		return Proxy{Key: "kong", Level: Surely}
	case slices.ContainsFunc(h["via"], viaCaddy.MatchString),
		len(servers) > 1 && servers[0] == "Caddy": // before 2.10, it put its own name in front of the other one's
		return Proxy{Key: "caddy", Level: Surely}
	case h.has("x-envoy-upstream-service-time"): // VMware has it in front of the pages of vCenter and ESXi
		return Proxy{Key: "envoy", Level: Probably}
	}
	return Proxy{}
}

// headers are those of an answer, by their names in lower case.
type headers map[string][]string

func (h headers) has(name string) bool { return len(h[name]) > 0 }

// headersOf reads them from a banner, which has the status line first.
func headersOf(banner string) headers {
	h := headers{}
	for line := range strings.Lines(banner) {
		if name, value, ok := strings.Cut(line, ":"); ok {
			name = strings.ToLower(name)
			h[name] = append(h[name], strings.TrimSpace(value))
		}
	}
	return h
}
