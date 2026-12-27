package probe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/technologies"
)

const (
	maxHead      = 64 << 10
	maxBody      = 512 << 10
	maxFavicon   = 256 << 10
	maxRedirects = 5
	userAgent    = "Mozilla/5.0 (compatible; Panoptes)"
)

// page is what a web server answered.
type page struct {
	// head has the status line and the headers, as they came.
	head   []byte
	status int
	header http.Header
	body   []byte
	// broken says that the connection ended before the body did.
	broken bool
}

// errNotHTTP means that something else answered. It comes with what that said.
type errNotHTTP struct{ said []byte }

func (e *errNotHTTP) Error() string { return "the answer isn't HTTP" }

// fetch asks for a page, and reads as much of it as anyone wants to know. It closes the
// connection.
func fetch(conn net.Conn, host, path string, limit int64) (*page, error) {
	return request(conn, http.MethodGet, host, path, "Accept: */*\r\n", limit)
}

// post is fetch for a protocol that puts its questions into a body.
func post(conn net.Conn, host, path, kind string, body []byte, limit int64) (*page, error) {
	return postAccept(conn, host, path, kind, kind, body, limit)
}

func postAccept(conn net.Conn, host, path, accept, kind string, body []byte, limit int64) (*page, error) {
	return request(conn, http.MethodPost, host, path, "Accept: "+accept+"\r\nContent-Type: "+kind+"\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n", limit, body...)
}

func request(conn net.Conn, method, host, path, headers string, limit int64, content ...byte) (*page, error) {
	defer func() { _ = conn.Close() }()
	give(conn, answerWait)
	_, err := conn.Write(append([]byte(method+" "+path+" HTTP/1.1\r\nHost: "+host+"\r\nUser-Agent: "+userAgent+"\r\n"+headers+"Connection: close\r\n\r\n"), content...))
	if err != nil {
		return nil, err
	}
	r := bufio.NewReader(conn)
	for range maxRedirects { // the final answer can come after a few that say to wait for it
		start, err := r.Peek(5)
		if len(start) == 0 {
			return nil, err
		}
		give(conn, 2*answerWait) // it's talking
		if string(start) != "HTTP/" {
			said, _ := r.Peek(r.Buffered())
			said = bytes.Clone(said)
			if len(said) < maxGreeting {
				more, _ := listen(conn, greetingPause, maxGreeting-len(said))
				said = append(said, more...)
			}
			return nil, &errNotHTTP{said}
		}
		head, err := readHead(r)
		if err != nil {
			return nil, err
		}
		resp, err := http.ReadResponse(bufio.NewReader(io.MultiReader(bytes.NewReader(head), r)), &http.Request{Method: method})
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols {
			_ = resp.Body.Close()
			continue
		}
		// A page that breaks off is a page all the same.
		body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
		_ = resp.Body.Close()
		return &page{head: head, status: resp.StatusCode, header: resp.Header, body: body, broken: err != nil}, nil
	}
	return nil, errors.New("the answer never came")
}

func readHead(r *bufio.Reader) ([]byte, error) {
	var head []byte
	for whole := true; len(head) < maxHead; {
		line, err := r.ReadSlice('\n')
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
		head = append(head, line...)
		if s := string(line); whole && (s == "\r\n" || s == "\n") {
			return head, nil
		}
		whole = err == nil // if not, the rest of the line comes next
	}
	return nil, errors.New("the headers don't end")
}

// site is a web server on one port.
type site struct {
	scheme string
	to     netip.AddrPort
	// as is the name that it's asked by first, or empty for its address.
	as string
	// open connects to it. The name is what the last redirect called it, or empty.
	open func(ctx context.Context, name string) (net.Conn, error)
}

// hostFor returns the Host header for a name, or for the address if there's none.
func (s *site) hostFor(name string) string {
	if name == "" {
		name = s.to.Addr().String()
	}
	if s.to.Port() == defaultPort(s.scheme) {
		if strings.Contains(name, ":") {
			return "[" + name + "]"
		}
		return name
	}
	return net.JoinHostPort(name, strconv.Itoa(int(s.to.Port())))
}

func defaultPort(scheme string) uint16 {
	if scheme == "https" {
		return 443
	}
	return 80
}

// hop returns the name and path that a redirect leads to, if that's on the same port of this
// server as far as one can tell from it. Another port or scheme is another service, which has a
// scan of its own.
func (s *site) hop(from *url.URL, location string) (*url.URL, bool) {
	u, err := from.Parse(location)
	if err != nil || u.Scheme != s.scheme || u.Host == "" || u.Opaque != "" {
		return nil, false
	}
	port := strconv.Itoa(int(defaultPort(s.scheme)))
	if p := u.Port(); p != "" {
		port = p
	}
	if port != strconv.Itoa(int(s.to.Port())) {
		return nil, false
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && ip.Unmap() != s.to.Addr().Unmap() {
		return nil, false
	}
	if n := name(u); n != "" && !hostName.MatchString(n) {
		return nil, false
	}
	u.User, u.Fragment = nil, ""
	return u, true
}

var hostName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,253}$`)

// name returns the name in a URL, or "" if it has the address.
func name(u *url.URL) string {
	if _, err := netip.ParseAddr(u.Hostname()); err == nil {
		return ""
	}
	return u.Hostname()
}

// browse gets the page at "/" and follows it to where it leads on the same port.
func (s *site) browse(ctx context.Context, conn net.Conn) (*enrichv1.Service, error) {
	at := &url.URL{Scheme: s.scheme, Host: s.hostFor(s.as), Path: "/"}
	first, err := fetch(conn, s.hostFor(s.as), "/", maxBody)
	if err != nil {
		return nil, err
	}
	out := &enrichv1.Service{Protocol: "http", Data: banner(first.head), Http: &enrichv1.Http{}}
	last, missed := first, false // whether there's something that it didn't get to see
	for range maxRedirects {
		location := last.header.Get("Location")
		if last.status < 300 || last.status > 399 || location == "" {
			break
		}
		next, ok := s.hop(at, location)
		var p *page
		if ok && next.String() != at.String() {
			if conn, err := s.open(ctx, name(next)); err == nil {
				p, _ = fetch(conn, s.hostFor(name(next)), next.RequestURI(), maxBody)
			}
			missed = p == nil
		}
		if p == nil {
			break
		}
		out.Http.Redirects = append(out.GetHttp().GetRedirects(), location)
		at, last = next, p
	}
	if first != last {
		out.Http.FinalProxyHeaders = proto.String(finalProxyHeaders(last.header))
	}
	html := s.describe(out, last)
	if first != last && out.GetProduct() == "" {
		identify(out, first.header.Get("Server"), webServers)
	}
	if s.as != "" && (last.status == http.StatusNotFound || last.status == http.StatusMisdirectedRequest) {
		belongsTo(out, last, html, missed) // there's hardly a site by this name, so its icon isn't worth a connection
		uses(out, last, html)
		return out, nil
	}
	icon, failed := s.favicon(ctx, at, last)
	if icon != nil {
		out.Http.Favicon = icon
	}
	belongsTo(out, last, html, missed || failed)
	uses(out, last, html)
	return out, nil
}

// uses fills in the web technologies of a page. The application that it belongs to is one of them.
func uses(s *enrichv1.Service, p *page, html string) {
	s.GetHttp().Components = technologies.Default().Of(&technologies.Page{Title: s.GetHttp().GetTitle(), HTML: html, Header: p.header, About: s.GetAbout()})
}

// finalProxyHeaders keeps only the fields needed to attribute the final answer.
// Keep complete lines so a value cut short cannot change what the classifier concludes.
func finalProxyHeaders(h http.Header) string {
	var b strings.Builder
	for _, key := range []string{"Via", "Server", "X-Varnish", "X-Kong-Upstream-Latency", "X-Envoy-Upstream-Service-Time"} {
		for _, value := range h.Values(key) {
			line := steady(key+": "+value) + "\n"
			if len(line) > contract.MaxText-b.Len() || contract.Text(value, contract.MaxText) != value || strings.ContainsAny(value, "\r\n") {
				continue
			}
			b.WriteString(line)
		}
	}
	return b.String()
}

// belongsTo fills in which application a page is a part of. If the server has a problem, it's a page about that, and says
// nothing of the application. missed says that something is missing that could have said it: then finding nothing isn't
// an answer either.
func belongsTo(s *enrichv1.Service, p *page, html string, missed bool) {
	if p.status >= http.StatusInternalServerError {
		return
	}
	at := &about.Page{Title: s.GetHttp().GetTitle(), HTML: html, Header: p.header}
	if icon := s.GetHttp().GetFavicon(); icon != nil {
		at.Icon = proto.Int32(icon.GetHash())
	}
	s.About = about.Default().Page(at)
	s.AboutLooked = len(s.GetAbout()) > 0 || !missed
	for _, a := range s.GetAbout() {
		a.ObservedAt = timestamppb.Now()
	}
}

// describe fills in what a page says, and returns it as text.
func (s *site) describe(out *enrichv1.Service, p *page) string {
	h := out.GetHttp()
	h.Status = uint32(p.status) //nolint:gosec // three digits
	html := decode(p.body, p.header.Get("Content-Type"))
	h.Html = contract.Text(html, contract.MaxHTML)
	if len(p.body) > 0 {
		h.HtmlHash = proto.Int32(Hash(p.body))
	}
	if title, ok := titleOf(html); ok {
		h.Title, h.TitleHash = &title, hashOf(title)
	}
	h.HeadersHash = hashOf(headerNames(p.head))
	if server := p.header.Get("Server"); server != "" {
		h.Server, h.ServerHash = &server, hashOf(server)
		identify(out, server, webServers)
	}
	if location := p.header.Get("Location"); location != "" && p.status >= 300 && p.status <= 399 {
		h.Location = &location
	}
	application(out, p, html)
	return html
}

// headerNames lists the headers in the order that they came in. Their values would make the
// hash a different one every time.
func headerNames(head []byte) string {
	var names []string
	for i, line := range strings.Split(string(head), "\n") {
		if name, _, ok := strings.Cut(line, ":"); ok && i > 0 && !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			names = append(names, strings.ToLower(strings.TrimSpace(name)))
		}
	}
	return strings.Join(names, "\n")
}

// fleeting are headers that are different in every answer and say nothing about the server.
var fleeting = regexp.MustCompile(`(?i)^(date|age|expires|x-request-id|x-correlation-id|x-trace-id|traceparent|x-runtime|x-response-time|x-amz-request-id|x-amz-id-2|cf-ray|x-kong-request-id):`)

var (
	cookie = regexp.MustCompile(`(?i)^(set-cookie:\s*[^=;]+=)[^;]*`)
	nonce  = regexp.MustCompile(`'nonce-[^']*'`)

	// requests are a request's number in Varnish, and also that of the one whose answer it had kept.
	requests = regexp.MustCompile(`(?i)^(x-varnish:\s*)[0-9]+( [0-9]+)?\s*$`)
	// took is how many milliseconds a proxy or a server behind it needed.
	took = regexp.MustCompile(`(?i)^(x-kong-(?:upstream|proxy|response)-latency:\s*|x-envoy-upstream-service-time:\s*)[0-9]+\s*$`)
)

// steady writes 1 for the numbers in a header that are different in every answer. That it's there at all says that a proxy
// passed something on: see package proxies.
func steady(line string) string {
	if m := requests.FindStringSubmatch(line); m != nil {
		if m[2] != "" {
			return m[1] + "1 1"
		}
		return m[1] + "1"
	}
	return took.ReplaceAllString(line, "${1}1")
}

// banner returns the status line and headers as text. It leaves out what's different every
// time, so that the same server always has the same banner, and the values of cookies, because
// nobody should be able to use those.
func banner(head []byte) string {
	var lines []string
	for _, line := range strings.Split(strings.TrimRight(string(head), "\r\n"), "\n") {
		line = strings.TrimRight(line, "\r")
		if fleeting.MatchString(line) {
			continue
		}
		line = steady(cookie.ReplaceAllString(line, "${1}..."))
		lines = append(lines, nonce.ReplaceAllString(line, "'nonce-...'"))
	}
	return strings.Join(lines, "\n")
}

// favicon gets the icon of a page.
//
// failed says that it has none, and that it may have one: a request ended in an error, or the server had a problem. A
// page without an icon hasn't failed.
func (s *site) favicon(ctx context.Context, at *url.URL, p *page) (icon *enrichv1.Favicon, failed bool) {
	if p.status >= 500 {
		return nil, true
	}
	places := []string{"/favicon.ico"}
	if href := iconOf(decode(p.body, p.header.Get("Content-Type"))); href != "" {
		places = append([]string{href}, places...)
	}
	for _, place := range places {
		u, ok := s.hop(at, place)
		if !ok {
			continue
		}
		conn, err := s.open(ctx, name(at))
		if err != nil {
			return nil, true
		}
		got, err := fetch(conn, s.hostFor(name(at)), u.RequestURI(), maxFavicon)
		if err != nil || got.status >= http.StatusInternalServerError {
			failed = true
			continue
		}
		if got.status != http.StatusOK || len(got.body) == 0 || len(got.body) == maxFavicon ||
			strings.HasPrefix(http.DetectContentType(got.body), "text/html") {
			continue
		}
		return &enrichv1.Favicon{Hash: FaviconHash(got.body), Location: u.RequestURI()}, false
	}
	return nil, failed
}

// application recognises software by its answer, where the Server header doesn't say it.
func application(out *enrichv1.Service, p *page, html string) {
	set := func(product, version, vendor, name string) {
		out.Product, out.Version = product, version
		if vendor != "" {
			out.Cpes = append(out.Cpes, cpe("a", vendor, name, version))
		}
	}
	if strings.HasPrefix(strings.TrimSpace(html), "{") {
		var doc struct {
			Tagline string `json:"tagline"`
			Version any    `json:"version"`
			CouchDB string `json:"couchdb"`
		}
		if json.Unmarshal([]byte(html), &doc) != nil {
			return
		}
		number := ""
		distribution := ""
		switch v := doc.Version.(type) {
		case string:
			number = v
		case map[string]any:
			number, _ = v["number"].(string)
			distribution, _ = v["distribution"].(string)
		}
		switch {
		case distribution == "opensearch":
			out.Access = enrichv1.Access_ACCESS_OPEN
			set("OpenSearch", number, "amazon", "opensearch")
		case strings.Contains(doc.Tagline, "You Know, for Search"):
			out.Access = enrichv1.Access_ACCESS_OPEN
			set("Elastic", number, "elastic", "elasticsearch")
		case doc.CouchDB != "":
			set("CouchDB", number, "apache", "couchdb")
		}
		return
	}
	for _, a := range []struct {
		header                string
		version               bool // the header's value
		product, vendor, name string
	}{
		{"X-Jenkins", true, "Jenkins", "jenkins", "jenkins"},
		{"X-Influxdb-Version", true, "InfluxDB", "influxdata", "influxdb"},
		{"X-Plex-Protocol", false, "Plex Media Server", "plex", "media_server"},
		{"Kbn-Name", false, "Kibana", "elastic", "kibana"},
	} {
		v := p.header.Get(a.header)
		if v == "" {
			continue
		}
		if !a.version {
			v = ""
		}
		set(a.product, strings.TrimPrefix(v, "v"), a.vendor, a.name)
		return
	}
}

// askHTTP is for web servers without TLS.
func askHTTP(ctx context.Context, s *session) *enrichv1.Service {
	conn, err := s.connect(ctx)
	if err != nil {
		return nil
	}
	web := &site{scheme: "http", to: s.to, as: s.as, open: func(ctx context.Context, name string) (net.Conn, error) { return s.named(ctx, name) }}
	service, err := web.browse(ctx, conn)
	if other, ok := errors.AsType[*errNotHTTP](err); ok {
		if len(other.said) > 1 && other.said[0] == recordAlert && other.said[1] == 3 {
			return nil // it speaks TLS
		}
		return s.notHTTP(ctx, other.said)
	}
	if err != nil {
		return nil
	}
	if service.GetHttp().GetStatus() == http.StatusBadRequest {
		// Many servers with TLS say so in plain HTTP.
		if secure := askTLS(ctx, s); secure != nil {
			return secure
		}
	}
	return service
}

// notHTTP goes on with a service that said something else when it was asked for a page. Those that speak first
// can be slow, so what they said may have been their greeting. Then they get a connection on which nothing is
// asked before they've had their time, and end up the same as if they had been quick.
func (s *session) notHTTP(ctx context.Context, said []byte) *enrichv1.Service {
	if bytes.HasPrefix(said, []byte("RTSP/1.")) {
		if service := askRTSP(ctx, s); service != nil {
			return service
		}
	}
	known := byGreeting(s.to.Port(), said)
	if known == nil && !sshStart.Match(said) {
		return &enrichv1.Service{Data: printable(said)}
	}
	if service := askNothing(ctx, s, answerWait); service.GetProtocol() != "" && service.GetData() != "" {
		return service
	}
	if known == nil {
		known = sshGreeting(said)
	}
	return known
}

// named connects to the port, by a name that a redirect gave. It has to lead to the very same
// place. The name that the port is asked by isn't looked up: that's from the job, and only goes to the job's address.
func (s *session) named(ctx context.Context, name string) (net.Conn, error) {
	if name == "" || name == s.as {
		return s.connect(ctx)
	}
	conn, err := s.dialer.DialContext(ctx, "tcp", net.JoinHostPort(name, strconv.Itoa(int(s.to.Port()))))
	if err != nil {
		return nil, err
	}
	at, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil || at.Port() != s.to.Port() || at.Addr().Unmap() != s.to.Addr().Unmap() {
		_ = conn.Close()
		return nil, errors.New("the name leads somewhere else")
	}
	return guarded(ctx, conn), nil
}
