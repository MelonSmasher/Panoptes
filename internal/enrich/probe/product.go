package probe

import (
	"regexp"
	"strings"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// software is what a pattern in a banner stands for. The names are Shodan's where it has one.
type software struct {
	// pattern finds it. Its first group is the version, if there is one.
	pattern *regexp.Regexp
	product string
	// vendor and name are the ones in its CPE. Empty: it has none that we know of.
	vendor, name string
	os           string
}

func sw(pattern, product, vendor, name, os string) software {
	return software{regexp.MustCompile(`(?i)` + pattern), product, vendor, name, os}
}

const version = `[/ _-]?v?(\d[0-9A-Za-z.+~]*)?`

// identify fills in the software that a banner names. The first pattern that fits counts.
func identify(s *enrichv1.Service, banner string, list []software) {
	for _, w := range list {
		m := w.pattern.FindStringSubmatch(banner)
		if m == nil {
			continue
		}
		s.Product = w.product
		if len(m) > 1 {
			s.Version = strings.TrimRight(m[1], ".")
		}
		if s.GetOs() == "" {
			s.Os = w.os
		}
		if w.vendor != "" {
			s.Cpes = append(s.Cpes, cpe("a", w.vendor, w.name, s.GetVersion()))
		}
		break
	}
	if s.GetOs() == "" {
		s.Os = osIn(banner)
	}
}

// cpe returns a CPE 2.3 name.
func cpe(part, vendor, product, version string) string {
	if version == "" {
		version = "*"
	}
	var quoted strings.Builder
	for _, r := range strings.ToLower(version) {
		if r != '*' && r != '.' && r != '-' && r != '_' && (r < '0' || r > '9') && (r < 'a' || r > 'z') {
			quoted.WriteByte('\\')
		}
		quoted.WriteRune(r)
	}
	return "cpe:2.3:" + part + ":" + vendor + ":" + product + ":" + quoted.String() + ":*:*:*:*:*:*:*"
}

// systems are operating systems that banners name.
var systems = []struct {
	pattern *regexp.Regexp
	name    string
}{
	{regexp.MustCompile(`(?i)ubuntu|\bubu\d{4}\b`), "Ubuntu"},
	{regexp.MustCompile(`(?i)raspbian`), "Raspbian"},
	{regexp.MustCompile(`(?i)debian|\+deb\d+u`), "Debian"},
	{regexp.MustCompile(`(?i)alpine`), "Alpine Linux"},
	{regexp.MustCompile(`(?i)centos`), "CentOS"},
	{regexp.MustCompile(`(?i)red ?hat|\bel(?:[789]|1\d)(?:\b|_)|^9\.[\d.]+-RH\b`), "Red Hat Enterprise Linux"}, // the last is what its BIND says
	{regexp.MustCompile(`(?i)fedora`), "Fedora"},
	{regexp.MustCompile(`(?i)freebsd`), "FreeBSD"},
	{regexp.MustCompile(`(?i)openbsd[ _-]?\d`), "OpenBSD"},
	{regexp.MustCompile(`(?i)router ?os|mikrotik`), "MikroTik RouterOS"},
	{regexp.MustCompile(`(?i)synology`), "Synology DSM"},
	{regexp.MustCompile(`(?i)win32|win64|windows|microsoft`), "Windows"},
	{regexp.MustCompile(`(?i)linux`), "Linux"},
}

func osIn(banner string) string {
	for _, s := range systems {
		if s.pattern.MatchString(banner) {
			return s.name
		}
	}
	return ""
}

// webServers are for the Server header.
var webServers = []software{
	sw(`^openresty`+version, "OpenResty", "openresty", "openresty", ""),
	sw(`^nginx`+version, "nginx", "f5", "nginx", ""),
	sw(`^apache-coyote`+version, "Apache Tomcat/Coyote JSP engine", "", "", ""),
	sw(`^apache(?:/(\d[0-9A-Za-z.]*))?`, "Apache httpd", "apache", "http_server", ""),
	sw(`^microsoft-iis`+version, "Microsoft IIS httpd", "microsoft", "internet_information_services", "Windows"),
	sw(`^microsoft-httpapi`+version, "Microsoft HTTPAPI httpd", "", "", "Windows"),
	sw(`^lighttpd`+version, "lighttpd", "lighttpd", "lighttpd", ""),
	sw(`^caddy`+version, "Caddy httpd", "caddyserver", "caddy", ""),
	sw(`^litespeed`+version, "LiteSpeed httpd", "litespeedtech", "litespeed_web_server", ""),
	sw(`^jetty\(?`+version, "Jetty", "eclipse", "jetty", ""),
	sw(`^cherrypy`+version, "CherryPy httpd", "cherrypy", "cherrypy", ""),
	sw(`^tornadoserver`+version, "Tornado httpd", "tornadoweb", "tornado", ""),
	sw(`^werkzeug`+version, "Werkzeug httpd", "palletsprojects", "werkzeug", ""),
	sw(`^gunicorn`+version, "gunicorn", "gunicorn", "gunicorn", ""),
	sw(`^uvicorn`+version, "Uvicorn", "encode", "uvicorn", ""),
	sw(`^python/\S+ aiohttp`+version, "aiohttp", "aiohttp", "aiohttp", ""),
	sw(`^kestrel`, "Microsoft Kestrel httpd", "", "", ""),
	sw(`^envoy`, "Envoy", "envoyproxy", "envoy", ""),
	sw(`^cowboy`+version, "Cowboy httpd", "", "", ""),
	sw(`^miniserv`+version, "MiniServ", "", "", ""),
	sw(`^mini_httpd`+version, "mini_httpd", "acme", "mini-httpd", ""),
	sw(`^thttpd`+version, "thttpd", "acme", "thttpd", ""),
	sw(`^goahead`, "GoAhead WebServer", "embedthis", "goahead", ""),
	sw(`^boa`+version, "Boa HTTPd", "boa", "boa", ""),
	sw(`^uhttpd`+version, "OpenWrt uHTTPd", "", "", ""),
	sw(`^rompager`+version, "Allegro RomPager", "allegrosoft", "rompager", ""),
	sw(`^cups`+version, "CUPS", "openprinting", "cups", ""),
	sw(`^squid`+version, "Squid http proxy", "squid-cache", "squid", ""),
	sw(`^minio`, "MinIO", "minio", "minio", ""),
	sw(`^influxdb`+version, "InfluxDB", "influxdata", "influxdb", ""),
	sw(`\bminidlna`+version, "MiniDLNA", "readymedia_project", "readymedia", ""),
	sw(`^mediamtx`, "MediaMTX", "", "", ""),
	sw(`^gsoap`+version, "gSOAP", "genivia", "gsoap", ""),
}
