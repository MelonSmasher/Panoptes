package probe

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// elsewhere has a server of the tests on a port that the tests can't have.
type elsewhere struct {
	*loopback
	at netip.AddrPort
}

func (e *elsewhere) TCP(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
	return e.loopback.TCP(ctx, e.at)
}

// services are servers that take some time before they say anything, and what they are.
func services(t *testing.T) map[string]func(wait time.Duration) func(net.Conn) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := must(ssh.NewSignerFromKey(private))
	shell := &ssh.ServerConfig{ServerVersion: "SSH-2.0-OpenSSH_9.6p1", NoClientAuth: true}
	shell.AddHostKey(key)
	cert := selfMade(t, nil)
	web := func(c net.Conn, wait time.Duration) {
		in := bufio.NewReader(c)
		req, err := http.ReadRequest(in)
		time.Sleep(wait)
		if err != nil {
			_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
			return
		}
		body, status := "<title>Lab</title>", "200 OK"
		if req.URL.Path != "/" {
			body, status = "", "404 Not Found"
		}
		_, _ = fmt.Fprintf(c, "HTTP/1.1 %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, len(body), body)
	}
	// reply answers the first thing that it's told, and then waits for the other side to go.
	reply := func(f func(question string) string) func(time.Duration) func(net.Conn) {
		return func(wait time.Duration) func(net.Conn) {
			return func(c net.Conn) {
				buf := make([]byte, 4096)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				time.Sleep(wait)
				answer := f(string(buf[:n]))
				if answer == "" {
					return
				}
				_, _ = io.WriteString(c, answer)
				_, _ = io.Copy(io.Discard, c)
			}
		}
	}
	return map[string]func(time.Duration) func(net.Conn){
		"ssh": func(wait time.Duration) func(net.Conn) {
			return func(c net.Conn) {
				time.Sleep(wait)
				_, _, _, _ = ssh.NewServerConn(c, shell)
			}
		},
		"vnc": func(wait time.Duration) func(net.Conn) {
			return func(c net.Conn) {
				time.Sleep(wait)
				say("RFB 003.008\n")(c)
			}
		},
		"smtp": func(wait time.Duration) func(net.Conn) {
			return func(c net.Conn) {
				time.Sleep(wait)
				dialog("220 mx.example ESMTP Postfix\r\n", map[string]string{"EHLO panoptes.invalid\r\n": "250-mx.example\r\n250 8BITMIME\r\n", "GET / HTTP/1.1\r\n": "221 2.7.0 Error: I can break rules, too.\r\n"}, nil, "", &lines{})(c)
			}
		},
		"http": func(wait time.Duration) func(net.Conn) { return func(c net.Conn) { web(c, wait) } },
		"https": func(wait time.Duration) func(net.Conn) {
			return func(c net.Conn) {
				secure := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				time.Sleep(wait)
				if secure.HandshakeContext(context.Background()) == nil {
					web(secure, 0)
				}
			}
		},
		"rtsp": reply(func(q string) string {
			if strings.HasPrefix(q, "OPTIONS rtsp://") {
				return "RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Example Camera/1.0\r\n\r\n"
			}
			return "RTSP/1.0 400 Bad Request\r\n\r\n"
		}),
		"rdp": reply(func(q string) string { // it hangs up on anything else
			if strings.HasPrefix(q, "\x03\x00\x00\x13\x0e\xe0") {
				return string(recordedAnswer(t, "rdp-negotiation"))
			}
			return ""
		}),
	}
}

// A service is what it is on whatever port, and however long it takes. Only what waits for a question that nobody
// asks there stays unknown.
func TestServicesOnAnyPort(t *testing.T) {
	t.Parallel()
	const quick, slow, slower = 0, 700 * time.Millisecond, 2 * time.Second // than quickWait, and than greetingWait
	want := map[string]struct{ protocol, data string }{
		"ssh": {"ssh", "Fingerprint: SHA256:"}, "vnc": {"vnc", "RFB 003.008"}, "smtp": {"smtp", "8BITMIME"}, "http": {"http", "200 OK"},
		"https": {"http", "200 OK"}, "rtsp": {"rtsp", "Server: Example Camera"}, "rdp": {"rdp", "security: TLS"},
	}
	// They only wait, so all of them can do that at once, and not just as many as there are processors.
	var wg sync.WaitGroup
	defer wg.Wait()
	for name, server := range services(t) {
		for _, port := range []uint16{80, 443, 22, 3389, 40000} {
			for _, wait := range []time.Duration{quick, slow, slower} {
				wg.Go(func() {
					what := fmt.Sprintf("%s on %d after %v", name, port, wait)
					l := &loopback{t: t}
					at := listenOn(t, server(wait))
					conn, err := l.TCP(t.Context(), at)
					if err != nil {
						t.Errorf("%s: %v", what, err)
						return
					}
					s := New(&elsewhere{l, at}).TCP(t.Context(), conn, netip.AddrPortFrom(at.Addr(), port))
					w := want[name]
					if name == "rdp" && port != 3389 {
						w.protocol, w.data = "", ""
					}
					if s.GetProtocol() != w.protocol || !strings.Contains(s.GetData(), w.data) || s.GetUnfinished() {
						t.Errorf("%s: got %v", what, s)
					}
					if (name == "https") != (s.GetSsl().GetCert() != nil) {
						t.Errorf("%s: the certificate is %v", what, s.GetSsl().GetCert())
					}
					if n := l.open.Load(); n != 0 {
						t.Errorf("%s: %d connections are still open", what, n)
					}
				})
			}
		}
	}
}

// PostgreSQL answers with one letter. Many others begin with it.
func TestNotPostgres(t *testing.T) {
	t.Parallel()
	cert := selfMade(t, nil)
	for answer, want := range map[string]bool{"N": true, "S": true, "Syntax error\r\n": false, "NOTICE AUTH :*** Looking up\r\n": false, "No\r\n": false, "SSH-2.0-x\r\n": false} {
		s := put(t, askPostgres, func(c net.Conn) {
			_, _ = c.Read(make([]byte, 8))
			_, _ = io.WriteString(c, answer)
			if answer == "S" {
				_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}).HandshakeContext(context.Background())
				return
			}
			_, _ = io.Copy(io.Discard, c)
		})
		if (s != nil) != want || want && (s.GetSsl() != nil) != (answer == "S") {
			t.Errorf("%q: %v", answer, s)
		}
	}
	if s := put(t, askPostgres, say("S")); s != nil {
		t.Errorf("it says S, and then doesn't speak TLS: %v", s)
	}
}
