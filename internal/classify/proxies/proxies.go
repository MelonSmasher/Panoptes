// Package proxies tells whether a port passes on what something else answers, going by what a scan has stored of it.
//
// It's about the port, and not about the device: many products have a proxy of their own in front of their own pages. HAProxy,
// and Traefik without TLS or with a certificate of its owner's, leave no sign in what they pass on. Nobody can tell there.
package proxies

import (
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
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
	// Sign is how it's known: see Why and Seen. It's empty if the software only could.
	Sign string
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

// Elsewhere reports whether the software that a port names may run behind the proxy. It's not so if only the proxy's own is known,
// such as Caddy in front of something that doesn't say what it is.
func Elsewhere(s *enrichv1.Service) bool {
	p := Of(s)
	return p.Behind() && (len(s.GetCpes()) == 0 || len(s.GetAbout()) > 0 || len(p.PassedOn(s.GetCpes())) > 0)
}

// can are programs that pass requests on to others if somebody sets them up for that.
var can = regexp.MustCompile(`(?i)\b(nginx|openresty|caddy|traefik|haproxy|envoy|varnish|squid)\b`)

var viaCaddy = regexp.MustCompile(`(?i)(?:^|,)\s*[1-9][0-9]*(?:\.[0-9]+)? caddy\s*(?:,|$)`)

// A cache hit carries two request IDs. Kong gives the upstream time in milliseconds.
var varnishIDs = regexp.MustCompile(`^[0-9]+( [0-9]+)?$`)
var kongTime = regexp.MustCompile(`^[0-9]+$`)

// sign is something that only somebody who passes requests on leaves, or shows.
type sign struct {
	key   string
	level Level
	own   bool
	// seen is what there is to see, and why says why that's a sign. Each explanation names the program before giving the evidence.
	seen, why string
}

// signs has them by a name that never changes. Each has an answer of the real program in testdata, except for the certificate of
// Kubernetes' ingress, which is from its source code.
var signs = map[string]sign{
	"traefik-certificate": {"traefik", Surely, false, `certificate "TRAEFIK DEFAULT CERT"`, "Traefik answered with its default certificate."},
	"ingress-certificate": {"ingress-nginx", Surely, false, `certificate "Kubernetes Ingress Controller Fake Certificate"`, "Ingress NGINX answered with its default certificate."},
	"varnish-header":      {"varnish", Surely, false, `header "X-Varnish"`, "Varnish marked the answer with a request number."},
	// What Kong answers itself has X-Kong-Response-Latency.
	"kong-header": {"kong", Surely, false, `header "X-Kong-Upstream-Latency"`, "Kong reported how long it waited for another program to answer."},
	"caddy-via":   {"caddy", Surely, false, `"Caddy" in the Via header`, "Caddy put its name on the answer it passed on."},
	// Before 2.10, it put its own name in front of the other one's.
	"caddy-first": {"caddy", Surely, false, `header "Server: Caddy", and another one after it`, "Caddy listed itself before the server that answered."},
	// VMware has it in front of the pages of vCenter and ESXi, so it's no reason to call a device a reverse proxy.
	"envoy-header": {"envoy", Probably, false, `header "X-Envoy-Upstream-Service-Time"`, "Envoy reported how long another service took to answer."},

	"haproxy-statistics": {"haproxy", Surely, true, `title "Statistics Report for HAProxy"`, "HAProxy's own statistics page answers here."},
	"haproxy-no-server":  {"haproxy", Surely, true, `text "No server is available to handle this request."`, "HAProxy had no server available to answer the request."},
	"traefik-dashboard":  {"traefik", Surely, true, `"Traefik" in the page title`, "Traefik's own dashboard answers here."},
	"npm-default-site":   {"nginx-proxy-manager", Surely, true, `title "Default Site" and text "You've successfully started the Nginx Proxy Manager."`, "Nginx Proxy Manager showed its default page for an unknown name."},

	// Its own PHP has the same error page if that's stopped, and whoever closes a site for a while can give the same answer.
	"caddy-error": {"caddy", Probably, true, `an error 502, 503 or 504 of "Caddy" itself, without a page`, "Caddy had no answer from the server behind it."},

	// Each of these takes two ports: see HalfOf.
	NamelessCaddy: {"caddy", Probably, true, `Caddy's redirect to HTTPS on port 80, and no answer without a site's name on port 443`,
		"Caddy answers here for sites that have names. They can be other servers' sites, or its own."},
	TidyTraefik: {"traefik", Probably, true, `a short HTTPS redirect on port 80 and "404 page not found" on port 443`,
		"The redirect to HTTPS and the missing page look like Traefik's. Other programs can give the same answers."},
}

// TidyTraefik is the sign of a Traefik with a certificate of its owner's and no dashboard. It's on two ports of an address.
const TidyTraefik = "traefik-by-two-ports"

// NamelessCaddy is the sign of a Caddy that nobody knows a site's name of. It's on two ports of an address, too.
const NamelessCaddy = "caddy-by-two-ports"

// Known returns the proxy that a sign is of.
func Known(name string) Proxy {
	s := signs[name]
	return Proxy{s.key, s.level, s.own, name}
}

// Seen returns what there is to see of a sign, and Why what follows from that. Both are empty if there's no such sign.
func Seen(name string) string { return signs[name].seen }

// Why is explained with Seen.
func Why(name string) string { return signs[name].why }

// names are what people call them, by their keys. Envoy isn't here: see above.
var names = map[string]string{
	"caddy": "Caddy", "haproxy": "HAProxy", "ingress-nginx": "Ingress NGINX", "kong": "Kong", "nginx-proxy-manager": "Nginx Proxy Manager", "traefik": "Traefik", "varnish": "Varnish",
}

// Keys returns those of the proxies that a device can be known for, in alphabetical order.
func Keys() []string { return slices.Sorted(maps.Keys(names)) }

// Name returns what people call a proxy, or "" for a key that isn't in Keys.
func Name(key string) string { return names[key] }

// Of returns which proxy, if any, passed on the answer.
func Of(s *enrichv1.Service) Proxy {
	p, _ := Inspect(s)
	return p
}

// Signs returns as much of a service as Of needs to say the same of it later, once the service itself is gone. The page is only in
// there if Of went by it, so it's one that a proxy has itself. The headers and what was agreed on within TLS also show whether the port
// speaks HTTP/2. Of SSH, it's what the server has offered, because some vulnerabilities go by that.
func Signs(s *enrichv1.Service) *enrichv1.Service {
	if x := s.GetSsh(); x != nil {
		return &enrichv1.Service{Protocol: s.GetProtocol(), Ssh: &enrichv1.Ssh{KexAlgorithms: x.GetKexAlgorithms(), Ciphers: x.GetCiphers(), Macs: x.GetMacs()}}
	}
	out := &enrichv1.Service{Protocol: s.GetProtocol(), Product: s.GetProduct(), Data: s.GetData()}
	for _, a := range s.GetAbout() {
		out.About = append(out.About, &enrichv1.About{Rule: a.GetRule()})
	}
	if tls := s.GetSsl(); tls != nil {
		out.Ssl = &enrichv1.Ssl{Cert: &enrichv1.Certificate{SubjectCn: tls.GetCert().GetSubjectCn()}, Alpn: tls.GetAlpn()}
	}
	if h := s.GetHttp(); h != nil {
		out.Http = &enrichv1.Http{Status: h.GetStatus(), Title: h.Title, Server: h.Server, Redirects: h.GetRedirects(), FinalProxyHeaders: h.FinalProxyHeaders}
		if Of(out) != Of(s) {
			out.Http.Html = h.GetHtml()
		}
	}
	return out
}

// Inspect also lists each independent sign for the device fact. A page can belong to another proxy behind this one.
func Inspect(s *enrichv1.Service) (Proxy, []Proxy) {
	if s.GetProtocol() == "http" {
		h := s.GetHttp()
		var all []Proxy
		if len(h.GetRedirects()) == 0 {
			all = added(headersOf(s.GetData()), s.GetSsl().GetCert().GetSubjectCn())
		} else {
			// The banner and certificate describe the first reply. They don't establish
			// who supplied the final page, even if both requests went to the same port.
			if h.FinalProxyHeaders != nil {
				all = added(headersOf(h.GetFinalProxyHeaders()), "")
			}
			for _, p := range added(headersOf(s.GetData()), s.GetSsl().GetCert().GetSubjectCn()) {
				if !slices.ContainsFunc(all, func(a Proxy) bool { return a.Sign == p.Sign }) {
					p.Level = Probably
					all = append(all, p)
				}
			}
		}
		if name := page(s); name != "" {
			own := Known(name)
			own.Own = true
			all = append(slices.DeleteFunc(all, func(p Proxy) bool { return p.Sign == name }), own)
			for _, p := range all {
				if p.Key != own.Key && p.Level == Surely {
					return p, all
				}
			}
			return own, all
		}
		if len(all) != 0 {
			return all[0], all
		}
	}
	for _, said := range []string{s.GetProduct(), s.GetHttp().GetServer()} {
		if name := can.FindString(said); name != "" {
			return Proxy{Key: strings.ToLower(name), Level: Can}, nil
		}
	}
	return Proxy{}, nil
}

const noServer = `<html><body><h1>503 Service Unavailable</h1>
No server is available to handle this request.
</body></html>`

// traefikDefault is the name in Traefik's certificate if it has no other, and notFound the page if it has nothing for a request.
const traefikDefault, notFound = "TRAEFIK DEFAULT CERT", "404 page not found"

// page returns the sign if it's a page that a proxy has itself.
func page(s *enrichv1.Service) string {
	switch h := s.GetHttp(); {
	case h.GetTitle() == "Statistics Report for HAProxy":
		return "haproxy-statistics"
	case h.GetStatus() == http.StatusServiceUnavailable && strings.TrimSpace(strings.ReplaceAll(h.GetHtml(), "\r\n", "\n")) == noServer:
		return "haproxy-no-server"
	case (h.GetTitle() == "Traefik" || h.GetTitle() == "Traefik Proxy") && slices.ContainsFunc(s.GetAbout(), func(a *enrichv1.About) bool { return a.GetRule() == "traefik" }):
		return "traefik-dashboard"
	case h.GetTitle() == "Default Site" && strings.Contains(h.GetHtml(), "You've successfully started the Nginx Proxy Manager."):
		return "npm-default-site"
	case (h.GetStatus() == http.StatusBadGateway || h.GetStatus() == http.StatusServiceUnavailable || h.GetStatus() == http.StatusGatewayTimeout) &&
		h.GetServer() == "Caddy" && strings.TrimSpace(h.GetHtml()) == "" && !lastHeaders(s).has("via"): // or it's the error of a server behind it
		return "caddy-error"
	case s.GetSsl().GetCert().GetSubjectCn() == traefikDefault && len(h.GetRedirects()) == 0 && h.GetStatus() == http.StatusNotFound &&
		strings.TrimSpace(h.GetHtml()) == notFound && !headersOf(s.GetData()).has("server"):
		return "traefik-certificate" // it has nothing for this name
	}
	return ""
}

// lastHeaders are those of the answer that the page is from, as far as they're kept.
func lastHeaders(s *enrichv1.Service) headers {
	if len(s.GetHttp().GetRedirects()) > 0 {
		return headersOf(s.GetHttp().GetFinalProxyHeaders())
	}
	return headersOf(s.GetData())
}

// added lists the certificate and headers left by proxies in front of the page.
func added(h headers, certificate string) []Proxy {
	var all []Proxy
	add := func(name string) { all = append(all, Known(name)) }
	switch certificate {
	case traefikDefault:
		add("traefik-certificate")
	case "Kubernetes Ingress Controller Fake Certificate":
		add("ingress-certificate")
	}
	if slices.ContainsFunc(h["x-varnish"], varnishIDs.MatchString) {
		add("varnish-header")
	}
	if slices.ContainsFunc(h["x-kong-upstream-latency"], kongTime.MatchString) {
		add("kong-header")
	}
	if slices.ContainsFunc(h["via"], viaCaddy.MatchString) {
		add("caddy-via")
	} else if servers := h["server"]; len(servers) > 1 && servers[0] == "Caddy" {
		add("caddy-first")
	}
	if h.has("x-envoy-upstream-service-time") {
		add("envoy-header")
	}
	return all
}

// Half is what one of two ports says that only make a sign together.
type Half int

const (
	// Neither of them.
	Neither Half = iota
	// Redirects is a redirect to HTTPS with nothing but its name as the page. Go's own has a link there.
	Redirects
	// KnowsNoName is how programs in Go answer if there's nothing for a request, over HTTPS and without a word about who they are.
	KnowsNoName
	// CaddyRedirects is Caddy's own redirect to HTTPS.
	CaddyRedirects
	// WantsName is a port that has nothing for whoever names no site, and for none of the names that anybody knows either.
	WantsName

	// Halves is how many there are, with Neither.
	Halves
)

// Whole returns the sign that two halves make, or "" if they don't belong together.
func Whole(a, b Half) string {
	switch [2]Half{min(a, b), max(a, b)} {
	case [2]Half{Redirects, KnowsNoName}:
		return TidyTraefik
	case [2]Half{CaddyRedirects, WantsName}:
		return NamelessCaddy
	}
	return ""
}

// HalfOf returns which half of a sign on two ports a port has.
func HalfOf(s *enrichv1.Service, ip string) Half {
	if s.GetTransport() != enrichv1.Transport_TRANSPORT_TCP {
		return Neither
	}
	h, server, text := s.GetHttp(), headersOf(s.GetData())["server"], strings.TrimSpace(s.GetHttp().GetHtml())
	switch {
	case s.GetPort() == 443 && contract.WantsName(s) && s.GetProtocol() == "ssl":
		return WantsName
	case s.GetProtocol() != "http":
	case s.GetPort() == 80 && s.GetSsl() == nil && len(server) == 0 && (h.GetStatus() == http.StatusMovedPermanently && text == "Moved Permanently" || h.GetStatus() == http.StatusFound && text == "Found"):
		if leadsToHTTPS(h.GetLocation(), ip) {
			return Redirects
		}
	case s.GetPort() == 80 && s.GetSsl() == nil && slices.Equal(server, []string{"Caddy"}) && h.GetStatus() == http.StatusPermanentRedirect && text == "":
		if leadsToHTTPS(h.GetLocation(), ip) {
			return CaddyRedirects
		}
	case s.GetPort() == 443 && s.GetSsl() != nil && len(server) == 0 && h.GetStatus() == http.StatusNotFound && text == notFound:
		return KnowsNoName
	}
	return Neither
}

// leadsToHTTPS reports whether a redirect leads to port 443 of the same address, or of a name.
func leadsToHTTPS(location, ip string) bool {
	u, err := url.Parse(location)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Port() != "" && u.Port() != "443" {
		return false
	}
	dst, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return true
	}
	here, err := netip.ParseAddr(ip)
	return err == nil && dst.Unmap() == here.Unmap()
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
