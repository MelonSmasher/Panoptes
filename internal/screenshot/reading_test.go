package screenshot

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func TestOnlyReading(t *testing.T) {
	t.Parallel()
	const get, head = "GET /a?b=c HTTP/1.1\r\nHost: nas.example.com\r\nCookie: x=y\r\n\r\n", "HEAD / HTTP/1.1\r\nHost: 192.0.2.7\r\n\r\n"
	const hello = "\x16\x03\x01\x00\xc8\x01POST / HTTP/1.1\r\n\r\n"
	for what, tt := range map[string]struct {
		says    string
		through string
		refused bool
		secure  bool
	}{
		"nothing":                      {},
		"a request":                    {says: get, through: get},
		"several":                      {says: get + head + get, through: get + head + get},
		"half of one":                  {says: get + "GET / HTTP/1.1\r\nHo", through: get},
		"written in another way":       {says: "GET / HTTP/1.1\r\nAccept:*/*\r\nRange:   bytes=0-9  \r\nhOST: [2001:db8::7]:81\r\nX-Token: 1\r\n\r\n", through: "GET / HTTP/1.1\r\nHost: [2001:db8::7]:81\r\nAccept: */*\r\nRange: bytes=0-9\r\nX-Token: 1\r\n\r\n"},
		"a cookie with other letters":  {says: "GET / HTTP/1.1\r\nHost: x\r\nCookie: a=\xc3\x85\r\nAccept: */*\r\n\r\n", through: "GET / HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\r\n"},
		"a name that means another":    {says: "GET / HTTP/1.1\r\nHost: x\r\nContent_Length: 9\r\n\r\n", through: "GET / HTTP/1.1\r\nHost: x\r\n\r\n"},
		"one that writes":              {says: "POST /write HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\nx", refused: true},
		"one that writes after a read": {says: get + "DELETE /write HTTP/1.1\r\nHost: x\r\n\r\n", through: get, refused: true},
		"another method in a header":   {says: "GET / HTTP/1.1\r\nHost: x\r\nX-HTTP-Method-Override: DELETE\r\n\r\n", refused: true},
		"a method of its own":          {says: "GETT / HTTP/1.1\r\nHost: x\r\n\r\n", refused: true},
		"small letters":                {says: "get / HTTP/1.1\r\nHost: x\r\n\r\n", refused: true},
		"a WebSocket":                  {says: "GET /socket HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", refused: true},
		"HTTP/2":                       {says: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", refused: true},
		"HTTP/2 from HTTP/1.1":         {says: "GET / HTTP/1.1\r\nHost: x\r\nConnection: HTTP2-Settings\r\nHTTP2-Settings: AAA\r\n\r\n", refused: true},
		"an old version":               {says: "GET / HTTP/1.0\r\nHost: x\r\n\r\n", refused: true},
		"without a version":            {says: "GET /\r\n\r\n", refused: true},
		"without a host":               {says: "GET / HTTP/1.1\r\n\r\n", refused: true},
		"a whole URL":                  {says: "GET http://x/ HTTP/1.1\r\nHost: x\r\n\r\n", refused: true},
		"something else":               {says: "USER root\r\n\r\n", refused: true},
		"very long":                    {says: "GET /" + strings.Repeat("a", maxHead) + " HTTP/1.1\r\n\r\n", refused: true},
		"without an end":               {says: "GET / HTTP/1.1\r\n" + strings.Repeat("A: b\r\n", maxHead), refused: true},
		"what's encrypted":             {says: hello, through: hello, secure: true},
		"what only looks encrypted":    {says: hello, refused: true},
		"half of what's encrypted":     {says: "\x16POST / HTTP/1.1\r\nHost: x\r\n\r\n", secure: true, refused: true},
		"HTTP where TLS is spoken":     {says: get, through: get, secure: true},
	} {
		for how, r := range map[string]io.Reader{"at once": strings.NewReader(tt.says), "byte by byte": iotest.OneByteReader(strings.NewReader(tt.says))} {
			var through bytes.Buffer
			err := onlyReading(&through, r, tt.secure)
			if through.String() != tt.through || errors.Is(err, errWriting) != tt.refused {
				t.Errorf("%s, %s: %.200q gets through, %v", what, how, through.String(), err)
			}
		}
	}
}

// lenient is a web server that's not too particular about what it's sent. There are many like it on
// small devices, and each is careless about something else.
type lenient struct {
	ends       string // the characters that end a line. A line feed after a carriage return belongs to it.
	blanks     bool   // empty lines before a request don't count
	garbage    bool   // it looks for the next line that's a request, after one that isn't
	folds      bool   // a line that starts with a space goes on with the one before
	dashes     bool   // underscores in names are dashes
	trims      bool   // spaces around names don't count
	lastLength bool   // of several lengths, the last one counts
	noChunks   bool   // it has never heard of chunks, and goes by the length
	noBodies   bool   // it doesn't expect that a GET has a body, and takes that for the next request
}

func (l lenient) line(s string) (line, rest string, ok bool) {
	i := 0
	for i < len(s) && strings.IndexByte(l.ends, s[i]) < 0 {
		i++
	}
	if i == len(s) {
		return "", "", false
	}
	line, end := s[:i], 1
	if s[i] == '\r' && strings.HasPrefix(s[i+1:], "\n") {
		end = 2
	}
	return strings.TrimSuffix(line, "\r"), s[i+end:], true
}

// requests returns the methods of the requests that the server sees.
func (l lenient) requests(s string) (methods []string) {
	for s != "" {
		first, rest, ok := l.line(s)
		if !ok {
			return methods
		}
		s = rest
		if first == "" && l.blanks {
			continue
		}
		parts := strings.Fields(first)
		if len(parts) < 2 {
			if l.garbage {
				continue
			}
			return methods
		}
		length, chunked := -1, false
		name, value := "", ""
		take := func() {
			if l.trims {
				name = strings.TrimSpace(name)
			}
			if l.dashes {
				name = strings.ReplaceAll(name, "_", "-")
			}
			switch strings.ToLower(name) {
			case "content-length":
				if n, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && n >= 0 && (length < 0 || l.lastLength) {
					length = n
				}
			case "transfer-encoding":
				chunked = strings.Contains(strings.ToLower(value), "chunked") && !l.noChunks
			case "x-http-method-override":
				parts[0] = strings.TrimSpace(value)
			}
		}
		for {
			line, rest, ok := l.line(s)
			if !ok {
				return methods // it waits for the rest
			}
			s = rest
			if l.folds && line != "" && (line[0] == ' ' || line[0] == '\t') {
				value += line
				continue
			}
			take()
			if line == "" {
				break
			}
			name, value, _ = strings.Cut(line, ":")
		}
		methods = append(methods, parts[0])
		switch {
		case l.noBodies:
		case chunked:
			for {
				size, rest, ok := l.line(s)
				n, err := strconv.ParseUint(strings.TrimSpace(size), 16, 16)
				if !ok || err != nil || int(n) > len(rest) {
					return methods
				}
				s = strings.TrimLeft(rest[n:], "\r\n")
				if n == 0 {
					break
				}
			}
		case length > 0:
			s = s[min(length, len(s)):]
		}
	}
	return methods
}

func lenients() (list []lenient) {
	for _, ends := range []string{"\n", "\r\n", "\r\n\x0b\x0c\x1c\x1d\x1e\x85", "\r\n\x00"} {
		for bits := range 1 << 8 {
			on := func(n int) bool { return bits>>n&1 == 1 }
			list = append(list, lenient{ends, on(0), on(1), on(2), on(3), on(4), on(5), on(6), on(7)})
		}
	}
	return list
}

// passed notes what goes through, one entry for each request.
type passed []string

func (p *passed) Write(b []byte) (int, error) { *p = append(*p, string(b)); return len(b), nil }

// smuggled returns what's wrong with what went through, or "": each server has to see as many requests
// as were let through, and only ones that read.
func smuggled(p passed) string {
	for _, l := range lenients() {
		got := l.requests(strings.Join(p, ""))
		if len(got) != len(p) || slices.ContainsFunc(got, func(m string) bool { return m != "GET" && m != "HEAD" }) {
			return fmt.Sprintf("%d requests are let through, and a server with %+v sees %q", len(p), l, got)
		}
	}
	return ""
}

// The ways that are known to hide a request in another one.
var tricks = map[string]string{
	"bare line feeds":                  "GET / HTTP/1.1\r\nHost: x\r\n\nPOST /reboot HTTP/1.1\r\nHost: x\r\n\r\n",
	"only line feeds":                  "GET / HTTP/1.1\nHost: x\n\nPOST /reboot HTTP/1.1\nHost: x\n\n\r\n\r\n",
	"bare carriage returns":            "GET / HTTP/1.1\r\nHost: x\r\nA: b\r\rPOST /reboot HTTP/1.1\rHost: x\r\r\r\n\r\n",
	"a carriage return in the target":  "GET /\rX: HTTP/1.1\r\nHost: x\r\n\r\n",
	"a line feed in the target":        "GET / HTTP/1.1\nHost: x\n\nPOST /reboot HTTP/1.1\r\nHost: x\r\n\r\n",
	"other ends of a line":             "GET / HTTP/1.1\r\nHost: x\r\nA: \x85\x85POST /reboot HTTP/1.1\x85\x0b\x0b\r\n\r\n",
	"the next line in UTF-8":           "GET / HTTP/1.1\r\nHost: x\r\nA: \xc2\x85Content-Length: 28\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nA: POST /reboot HTTP/1.1\r\n\r\n",
	"a zero byte":                      "GET / HTTP/1.1\r\nHost: x\r\nA: \x00\x00POST /reboot HTTP/1.1\x00\x00\r\n\r\n",
	"a body with a length":             "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 37\r\n\r\nPOST /reboot HTTP/1.1\r\nHost: x\r\nA: b\r\n\r\n",
	"a length of nothing":              "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nContent-Length: 28\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nA: POST /reboot HTTP/1.1\r\n\r\n",
	"a length with a sign":             "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: +28\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nA: POST /reboot HTTP/1.1\r\n\r\n",
	"a length with a space before":     "GET / HTTP/1.1\r\nHost: x\r\nContent-Length : 28\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nA: POST /reboot HTTP/1.1\r\n\r\n",
	"a length with an underscore":      "GET / HTTP/1.1\r\nHost: x\r\nContent_Length: 29\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nA: xPOST /reboot HTTP/1.1\r\nB: c\r\n\r\n",
	"a length in a folded line":        "GET / HTTP/1.1\r\nHost: x\r\nA: b\r\n Content-Length: 28\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nA: POST /reboot HTTP/1.1\r\n\r\n",
	"a folded length":                  "GET / HTTP/1.1\r\nHost: x\r\nContent-Length:\r\n 28\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\nA: POST /reboot HTTP/1.1\r\n\r\n",
	"chunks":                           "GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nPOST /reboot HTTP/1.1\r\nHost: x\r\n\r\n",
	"chunks with a space before":       "GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\nPOST /reboot HTTP/1.1\r\nHost: x\r\n\r\n",
	"chunks with a tab":                "GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding:\tchunked\r\n\r\n0\r\n\r\nPOST /reboot HTTP/1.1\r\nHost: x\r\n\r\n",
	"chunks that aren't quite":         "GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\nPOST /reboot HTTP/1.1\r\nHost: x\r\n\r\n",
	"chunks and a length":              "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nPOST /reboot HTTP/1.1\r\nHost: x\r\n\r\n",
	"chunks behind a line feed":        "GET / HTTP/1.1\r\nHost: x\r\nA: b\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nPOST /reboot HTTP/1.1\r\nHost: x\r\n\r\n",
	"a header that names others":       "GET / HTTP/1.1\r\nHost: x\r\nConnection: close, Host\r\n\r\n",
	"two hosts":                        "GET / HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n",
	"a host with more in it":           "GET / HTTP/1.1\r\nHost: x POST /reboot HTTP/1.1\r\n\r\n",
	"a host with a space before":       "GET / HTTP/1.1\r\nHost : x\r\n\r\n",
	"a header before all":              "GET / HTTP/1.1\r\n Host: x\r\nHost: y\r\n\r\n",
	"a header without a name":          "GET / HTTP/1.1\r\nHost: x\r\n: Content-Length: 5\r\n\r\n",
	"a line without a colon":           "GET / HTTP/1.1\r\nHost: x\r\nPOST /reboot HTTP/1.1\r\n\r\n",
	"an empty line first":              "\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n",
	"two spaces":                       "GET  / HTTP/1.1\r\nHost: x\r\n\r\n",
	"tabs":                             "GET\t/\tHTTP/1.1\r\nHost: x\r\n\r\n",
	"more behind the version":          "GET / HTTP/1.1 POST /reboot HTTP/1.1\r\nHost: x\r\n\r\n",
	"a target with a space":            "GET /a POST /reboot HTTP/1.1\r\nHost: x\r\n\r\n",
	"a target that's an authority":     "GET x:80 HTTP/1.1\r\nHost: x\r\n\r\n",
	"a target that's a star":           "GET * HTTP/1.1\r\nHost: x\r\n\r\n",
	"another method":                   "GET / HTTP/1.1\r\nHost: x\r\nX-HTTP-Method-Override: POST\r\n\r\n",
	"another method, with underscores": "GET / HTTP/1.1\r\nHost: x\r\nX_HTTP_Method_Override: POST\r\n\r\n",
	"TLS that isn't":                   "\x16\x03\x01\x00\x05\x01\r\nPOST /reboot HTTP/1.1\r\nHost: x\r\n\r\n",
}

// harmless are tricks that none of the servers here falls for. Others may.
var harmless = map[string]bool{"more behind the version": true, "a line without a colon": true, "a host with more in it": true, "a target with a space": true}

func TestSmuggling(t *testing.T) {
	t.Parallel()
	for what, says := range tricks {
		for name, s := range map[string]string{what: says, what + ", after a good one": "GET /good HTTP/1.1\r\nHost: x\r\n\r\n" + says} {
			var p passed
			_ = onlyReading(&p, strings.NewReader(s), false)
			if wrong := smuggled(p); wrong != "" {
				t.Errorf("%s: %s", name, wrong)
			}
		}
		// Without the filter, some server would have done it. Or else this doesn't show anything.
		if strings.Contains(says, "POST /") && !harmless[what] && !slices.ContainsFunc(lenients(), func(l lenient) bool { return slices.Contains(l.requests(says), "POST") }) {
			t.Errorf("%s: none of the servers sees a POST in there", what)
		}
	}
}

// Whatever comes in, each request that goes out is exactly one that reads, for every server.
func FuzzOnlyReading(f *testing.F) {
	for _, s := range tricks {
		f.Add([]byte(s))
	}
	f.Add([]byte("GET /a?b=c HTTP/1.1\r\nHost: nas.example.com\r\nCookie: x=y\r\n\r\nHEAD / HTTP/1.1\r\nHost: x\r\nRange: bytes=0-1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, says []byte) {
		var p passed
		_ = onlyReading(&p, bytes.NewReader(says), false)
		for _, one := range p {
			r := bufio.NewReader(strings.NewReader(one))
			q, err := http.ReadRequest(r)
			if err != nil || q.Method != http.MethodGet && q.Method != http.MethodHead || q.ContentLength != 0 || len(q.TransferEncoding) > 0 || r.Buffered() > 0 {
				t.Fatalf("%q goes through: %+v, %v", one, q, err)
			}
		}
		if wrong := smuggled(p); wrong != "" {
			t.Fatal(wrong)
		}
	})
}

// What browsers ask for still works: several requests over one connection, parts of files, compressed
// pages and cookies.
func TestOrdinaryRequests(t *testing.T) {
	t.Parallel()
	seen := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.RemoteAddr]++
		switch r.URL.Path {
		case "/file":
			http.ServeContent(w, r, "x", time.Time{}, strings.NewReader("0123456789"))
		case "/packed":
			if r.Header.Get("Accept-Encoding") != "gzip, deflate" {
				t.Errorf("it's asked for %q", r.Header.Get("Accept-Encoding"))
			}
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			_, _ = z.Write([]byte("packed"))
			_ = z.Close()
		default:
			_, _ = fmt.Fprintf(w, "%s %s %s %s", r.URL.RawQuery, r.Header.Get("Cookie"), r.Header.Get("X-CSRF-Token"), r.Header.Get("Sec-Fetch-Mode"))
		}
	}))
	defer srv.Close()
	device, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = device.Close() }()
	from, browser := io.Pipe()
	filtered := make(chan error, 1)
	go func() { filtered <- onlyReading(device, from, false) }()
	answers := bufio.NewReader(device)
	// As Chromium writes them.
	const common = "Host: nas.example.com:81\r\nConnection: keep-alive\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36\r\nAccept-Language: en-US,en;q=0.9\r\n"
	for _, tt := range []struct {
		method, says, want string
		code               int
	}{
		{"GET", "GET /a%20b/?q=1&x=%C3%A4|{}'\" HTTP/1.1\r\n" + common + "Upgrade-Insecure-Requests: 1\r\nSec-Fetch-Mode: navigate\r\nCookie: sid=a.b-c_d; theme=\"dark\"\r\n\r\n", `q=1&x=%C3%A4|{}'" sid=a.b-c_d; theme="dark"  navigate`, 200},
		{"GET", "GET /file HTTP/1.1\r\n" + common + "Range: bytes=2-4\r\n\r\n", "234", 206},
		{"HEAD", "HEAD /file HTTP/1.1\r\n" + common + "\r\n", "", 200},
		{"GET", "GET /packed HTTP/1.1\r\n" + common + "Accept-Encoding: gzip, deflate\r\n\r\n", "packed", 200},
		{"GET", "GET /api HTTP/1.1\r\n" + common + "X-CSRF-Token: t0ken\r\nReferer: http://nas.example.com:81/\r\nIf-None-Match: \"x\"\r\n\r\n", "  t0ken ", 200},
	} {
		if _, err := io.WriteString(browser, tt.says); err != nil {
			t.Fatalf("%q: %v", tt.says, err)
		}
		resp, err := http.ReadResponse(answers, &http.Request{Method: tt.method})
		if err != nil {
			t.Fatal(err)
		}
		var body io.Reader = resp.Body
		if resp.Header.Get("Content-Encoding") == "gzip" {
			if body, err = gzip.NewReader(body); err != nil {
				t.Fatal(err)
			}
		}
		got, err := io.ReadAll(body)
		if err != nil || resp.StatusCode != tt.code || string(got) != tt.want {
			t.Errorf("%.40q: %d, %q, %v", tt.says, resp.StatusCode, got, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	_ = browser.Close()
	if err := <-filtered; !errors.Is(err, io.EOF) {
		t.Errorf("in the end: %v", err)
	}
	if len(seen) != 1 {
		t.Errorf("it took %d connections", len(seen))
	}
}
