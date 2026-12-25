package email

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"html"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/alert/alerttest"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

// mailServer is just enough of an SMTP server. It's in this process, on loopback.
type mailServer struct {
	tls      *tls.Config
	ca       string
	addr     string
	implicit bool
	noTLS    bool              // it doesn't offer STARTTLS
	auth     string            // the mechanisms it offers
	refuse   map[string]string // a command, and what to answer instead

	mu       sync.Mutex
	messages []string
	log      []string // the commands it got, with a * in front if they were encrypted
}

func (m *mailServer) start(t *testing.T) *mailServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	m.ca = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	m.tls = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	m.addr = ln.Addr().String()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go m.serve(conn)
		}
	}()
	return m
}

func (m *mailServer) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	encrypted := m.implicit
	if m.implicit {
		conn = tls.Server(conn, m.tls)
	}
	r := bufio.NewReader(conn)
	say := func(s string) { _, _ = io.WriteString(conn, s+"\r\n") }
	say("220 mail ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		m.mu.Lock()
		if encrypted {
			m.log = append(m.log, "*"+line)
		} else {
			m.log = append(m.log, line)
		}
		m.mu.Unlock()
		verb, _, _ := strings.Cut(strings.ToUpper(line), " ")
		if answer := m.refuse[verb]; answer != "" {
			say(answer)
			continue
		}
		switch verb {
		case "EHLO":
			say("250-mail") // the first line only says hello
			if !encrypted && !m.noTLS {
				say("250-STARTTLS")
			}
			if encrypted && m.auth != "" {
				say("250-AUTH " + m.auth)
			}
			say("250 8BITMIME")
		case "STARTTLS":
			say("220 go ahead")
			conn = tls.Server(conn, m.tls)
			r, encrypted = bufio.NewReader(conn), true
		case "AUTH":
			fields := strings.Fields(line)
			ok := false
			if fields[1] == "PLAIN" {
				got, _ := base64.StdEncoding.DecodeString(fields[2])
				ok = string(got) == "\x00panoptes\x00hunter2"
			} else {
				say("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
				name, _ := r.ReadString('\n')
				say("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
				pass, _ := r.ReadString('\n')
				ok = strings.TrimSpace(name) == base64.StdEncoding.EncodeToString([]byte("panoptes")) &&
					strings.TrimSpace(pass) == base64.StdEncoding.EncodeToString([]byte("hunter2"))
			}
			if ok {
				say("235 welcome")
			} else {
				say("535 no such user or secret password")
			}
		case "DATA":
			say("354 go on")
			var msg strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				msg.WriteString(strings.TrimPrefix(l, "."))
			}
			m.mu.Lock()
			m.messages = append(m.messages, msg.String())
			m.mu.Unlock()
			say("250 got it")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 fine")
		}
	}
}

// to returns a sender that may reach the server, and a channel for it.
func (m *mailServer) to(t *testing.T) (*Sender, Config) {
	t.Helper()
	dest, err := outbound.ParseDestination(m.addr)
	if err != nil {
		t.Fatal(err)
	}
	g, err := outbound.New(outbound.Config{Allow: []outbound.Destination{dest}, CA: m.ca})
	if err != nil {
		t.Fatal(err)
	}
	c := Config{Host: "localhost", Port: int(dest.Port), Security: StartTLS, From: "Panoptes <panoptes@example.com>", Recipients: []string{"ops@example.com"}}
	if m.implicit {
		c.Security = TLS
	}
	return NewSender(g), c
}

// parse reads a message back the way a mail program does.
func parse(t *testing.T, raw string) (h mail.Header, text, page string) {
	t.Helper()
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("%v in:\n%s", err, raw)
	}
	typ, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || typ != "multipart/alternative" {
		t.Fatalf("the type is %s, %v", typ, err)
	}
	parts := multipart.NewReader(msg.Body, params["boundary"])
	var bodies []string
	for {
		p, err := parts.NextRawPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(quotedprintable.NewReader(p))
		if err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, strings.ReplaceAll(string(body), "\r\n", "\n"))
	}
	if len(bodies) != 2 {
		t.Fatalf("the message has %d parts, want text and HTML", len(bodies))
	}
	return msg.Header, bodies[0], bodies[1]
}

func mustPrefix(t *testing.T, addr string) netip.Prefix {
	t.Helper()
	d, err := outbound.ParseDestination(addr)
	if err != nil {
		t.Fatal(err)
	}
	return d.Prefix
}

func TestSend(t *testing.T) {
	t.Parallel()
	for what, m := range map[string]*mailServer{
		"TLS from the start": {implicit: true, auth: "LOGIN PLAIN"},
		"STARTTLS":           {auth: "PLAIN"},
		"LOGIN":              {auth: "LOGIN XOAUTH2"},
	} {
		m.start(t)
		s, c := m.to(t)
		c.Username = "panoptes"
		a := alerttest.NewDevice(1, "Büro .\n.\r\nDrucker")
		code, err := s.Send(t.Context(), c, "hunter2", "ops@example.com", a)
		if err != nil || code != 250 {
			t.Errorf("%s: Send = %d, %v", what, code, err)
			continue
		}
		if len(m.messages) != 1 {
			t.Errorf("%s: the server got %d messages", what, len(m.messages))
			continue
		}
		h, text, page := parse(t, m.messages[0])
		if h.Get("Message-Id") != "<"+a.ID+"@example.com>" || h.Get("To") != "<ops@example.com>" || h.Get("From") != `"Panoptes" <panoptes@example.com>` {
			t.Errorf("%s: the header is %v", what, h)
		}
		if text != a.Plain(0) || !strings.Contains(page, a.HTML(0)) {
			t.Errorf("%s: the message says:\n%s\n%s", what, text, page)
		}
		// Nothing but the greeting may go out before the connection is encrypted.
		for _, line := range m.log {
			if !strings.HasPrefix(line, "*") && line != "EHLO example.com" && line != "STARTTLS" {
				t.Errorf("%s: sent unencrypted: %q", what, line)
			}
		}
		if !slices.Contains(m.log, "*RCPT TO:<ops@example.com>") {
			t.Errorf("%s: the commands were %q", what, m.log)
		}
	}
}

func TestNeverUnencrypted(t *testing.T) {
	t.Parallel()
	m := (&mailServer{noTLS: true, auth: "PLAIN"}).start(t)
	s, c := m.to(t)
	c.Username = "panoptes"
	_, err := s.Send(t.Context(), c, "hunter2", "ops@example.com", alerttest.NewDevice(1, "printer"))
	var f *outbound.Failure
	if !errors.As(err, &f) || !f.Permanent || !strings.Contains(f.Reason, "STARTTLS") {
		t.Errorf("without STARTTLS: %v, want it refused", err)
	}
	if !slices.Equal(m.log, []string{"EHLO example.com"}) || len(m.messages) > 0 {
		t.Errorf("the server got %q", m.log)
	}

	// A certificate that isn't trusted is no better, either way.
	for _, m := range []*mailServer{{}, {implicit: true}} {
		m.start(t)
		s, c := m.to(t)
		g, err := outbound.New(outbound.Config{Allow: []outbound.Destination{{Prefix: mustPrefix(t, m.addr)}}})
		if err != nil {
			t.Fatal(err)
		}
		s.guard = g
		_, err = s.Send(t.Context(), c, "", "ops@example.com", alerttest.NewDevice(1, "printer"))
		if !errors.As(err, &f) || !strings.Contains(f.Reason, "certificate") || len(m.messages) > 0 {
			t.Errorf("with an unknown certificate: %v, and %d messages", err, len(m.messages))
		}
	}
}

// A mail server is where the guard says that it may be, like everything else that alerts go to.
func TestGuarded(t *testing.T) {
	t.Parallel()
	for _, m := range []*mailServer{{}, {implicit: true}} {
		m.start(t)
		s, c := m.to(t)
		var err error
		if s.guard, err = outbound.New(outbound.Config{CA: m.ca}); err != nil { // as before, but it isn't allowed
			t.Fatal(err)
		}
		_, err = s.Send(t.Context(), c, "", "ops@example.com", alerttest.NewDevice(1, "printer"))
		var f *outbound.Failure
		if !errors.As(err, &f) || !f.Permanent || !strings.Contains(f.Reason, "blocked") {
			t.Errorf("a mail server on loopback, with %s: %v, want it blocked", c.Security, err)
		}
		m.mu.Lock()
		if len(m.log) > 0 || len(m.messages) > 0 {
			t.Errorf("with %s, the server got %q", c.Security, m.log)
		}
		m.mu.Unlock()
	}
}

func TestRefusals(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		refuse    map[string]string
		password  string
		code      int
		permanent bool
	}{
		{password: "wrong", code: 535, permanent: true},
		{refuse: map[string]string{"RCPT": "550 internal detail"}, code: 550, permanent: true},
		{refuse: map[string]string{"RCPT": "451 internal detail"}, code: 451},
		{refuse: map[string]string{"MAIL": "421 internal detail"}, code: 421},
		{refuse: map[string]string{"DATA": "554 internal detail"}, code: 554, permanent: true},
	} {
		m := (&mailServer{implicit: true, auth: "PLAIN", refuse: tt.refuse}).start(t)
		s, c := m.to(t)
		if tt.password != "" {
			c.Username = "panoptes"
		}
		code, err := s.Send(t.Context(), c, tt.password, "ops@example.com", alerttest.NewDevice(1, "printer"))
		var f *outbound.Failure
		if !errors.As(err, &f) || f.Code != tt.code || code != tt.code || f.Permanent != tt.permanent {
			t.Errorf("%+v: %d, %+v", tt, code, f)
			continue
		}
		if !strings.Contains(f.Reason, strconv.Itoa(tt.code)) || strings.Contains(f.Reason, "internal") || strings.Contains(f.Reason, "secret") {
			t.Errorf("%+v: the reason is %q, want the status and nothing that the server said", tt, f.Reason)
		}
	}
	m := (&mailServer{implicit: true, auth: "XOAUTH2"}).start(t)
	s, c := m.to(t)
	c.Username = "panoptes"
	_, err := s.Send(t.Context(), c, "hunter2", "ops@example.com", alerttest.NewDevice(1, "printer"))
	if f := outbound.Failed(err); !f.Permanent || !strings.Contains(f.Reason, "sign in") {
		t.Errorf("with no way to sign in: %+v", f)
	}
}

func TestHostileNames(t *testing.T) {
	t.Parallel()
	c := Config{Host: "mail.example.com", Port: 465, Security: TLS, From: "panoptes@example.com", Recipients: []string{"ops@example.com"}}
	want := []string{"Auto-Submitted", "Content-Type", "Date", "From", "Message-Id", "Mime-Version", "Subject", "To"}
	names := append(slices.Clone(alerttest.Hostile), strings.Repeat("ü", 300), strings.Repeat("x", 300), "=?utf-8?b?QGNoYW5uZWw=?=")
	for _, name := range names {
		a := alerttest.NewDevice(1, name)
		raw, err := compose(c, "ops@example.com", a)
		if err != nil {
			t.Fatal(err)
		}
		h, text, page := parse(t, string(raw))
		var got []string
		for k := range h {
			got = append(got, k)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%q: the message has the headers %q", name, got)
		}
		subject, err := new(mime.WordDecoder).DecodeHeader(h.Get("Subject"))
		if plain := shorten("[Panoptes] " + a.Subject()); err != nil || subject != plain {
			t.Errorf("%q: the subject reads %q, %v, want %q", name, subject, err, plain)
		}
		// The title is the one place in the page that isn't made by package alert.
		if title := "<title>" + html.EscapeString(a.Subject()) + "</title>"; !strings.Contains(page, title) || strings.Count(page, "<title>") != 1 {
			t.Errorf("%q: the page has another title than %s:\n%s", name, title, page)
		}
		if text != a.Plain(0) || !strings.Contains(page, a.HTML(0)) || strings.Count(page, "</body>") != 1 {
			t.Errorf("%q: the message says:\n%s\n%s", name, text, page)
		}
		for line := range strings.SplitSeq(string(raw), "\r\n") {
			if len(line) > 200 || strings.ContainsAny(line, "\r\n") {
				t.Errorf("%q: a line of %d bytes: %q", name, len(line), line)
			}
		}
	}
	if a, err := compose(c, "ops@example.com", alerttest.NewDevice(1, "x")); err != nil || !strings.Contains(string(a), "Date: Fri, 15 Jan 2027 08:30:01 +0000\r\n") {
		t.Errorf("the date isn't the alert's: %v", err)
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	good := func() Config {
		return Config{Host: "mail.example.com", Port: 587, Security: StartTLS, From: "Panoptes <panoptes@example.com>", Recipients: []string{"ops@example.com", "a.b+c@example.com"}}
	}
	if err := good().Validate(); err != nil {
		t.Errorf("a good one: %v", err)
	}
	for what, change := range map[string]func(*Config){
		"no host":             func(c *Config) { c.Host = "" },
		"a URL as the host":   func(c *Config) { c.Host = "smtp://mail.example.com" },
		"a host with a port":  func(c *Config) { c.Host = "mail.example.com:25" },
		"port 0":              func(c *Config) { c.Port = 0 },
		"port 65536":          func(c *Config) { c.Port = 65536 },
		"no encryption":       func(c *Config) { c.Security = "none" },
		"nothing said of it":  func(c *Config) { c.Security = "" },
		"no sender":           func(c *Config) { c.From = "" },
		"a sender with CR LF": func(c *Config) { c.From = "Panoptes\r\nBcc: x <panoptes@example.com>" },
		"no recipients":       func(c *Config) { c.Recipients = nil },
		"a list in one":       func(c *Config) { c.Recipients = []string{"a@example.com, b@example.com"} },
		"a recipient's name":  func(c *Config) { c.Recipients = []string{"Ops <ops@example.com>"} },
		"a command":           func(c *Config) { c.Recipients = []string{"ops@example.com>\r\nRCPT TO:<x@example.com"} },
		"the same twice":      func(c *Config) { c.Recipients = []string{"ops@example.com", "ops@example.com"} },
		"too many":            func(c *Config) { c.Recipients = slices.Repeat([]string{"ops@example.com"}, 51) },
	} {
		c := good()
		change(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: it's valid", what)
		}
	}
	c := good()
	if c.ValidatePassword("") != nil || c.ValidatePassword("x") == nil {
		t.Error("without a user name, a password isn't refused, or none is")
	}
	c.Username = "panoptes"
	if c.ValidatePassword("") == nil || c.ValidatePassword("hunter2") != nil {
		t.Error("with a user name, no password is accepted, or one isn't")
	}
}

func TestDigestIsAMessage(t *testing.T) {
	t.Parallel()
	c := Config{From: "panoptes@example.com"}
	a := alerttest.Digest(1, alerttest.Hostile, 400)
	raw, err := compose(c, "ops@example.com", a)
	if err != nil {
		t.Fatal(err)
	}
	if _, text, _ := parse(t, string(raw)); text != a.Plain(0) || a.Type != alert.Digest {
		t.Errorf("the message says:\n%s", text)
	}
}
