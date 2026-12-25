package directory

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

const secret = "only-for-tests"

// hostile is a server that says whatever a test wants. The real ones are in testdata.
type hostile struct {
	t    *testing.T
	ln   net.Listener
	ca   string
	cert tls.Certificate
	// says answers a request, which has its number and what it is. It returns the messages to send.
	says func(id int64, op *ber.Packet) []*ber.Packet

	mu   sync.Mutex
	seen []string // the bytes that came before TLS, and who has bound with what
	cuts int      // how many bytes of an answer get out before it hangs up, or 0 for all
}

// authority makes a certificate for localhost, or whatever else.
func authority(t *testing.T, name string, until time.Time) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "a test"}, DNSNames: []string{name}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: until, IsCA: true, BasicConstraintsValid: true}
	raw, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
}

// serve starts one that begins with TLS, or without for StartTLS.
func serve(t *testing.T, plain bool, says func(id int64, op *ber.Packet) []*ber.Packet) *hostile {
	t.Helper()
	cert, ca := authority(t, "localhost", time.Now().Add(time.Hour))
	return serveWith(t, plain, cert, ca, says)
}

func serveWith(t *testing.T, plain bool, cert tls.Certificate, ca string, says func(id int64, op *ber.Packet) []*ber.Packet) *hostile {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &hostile{t: t, ln: ln, says: says, cert: cert, ca: ca}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go h.talk(c, plain)
		}
	}()
	return h
}

func (h *hostile) talk(c net.Conn, plain bool) {
	defer func() { _ = c.Close() }()
	if !plain {
		c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{h.cert}, MinVersion: tls.VersionTLS12})
	}
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, _ := p.Children[0].Value.(int64)
		op := p.Children[1]
		h.mu.Lock()
		if plain {
			h.seen = append(h.seen, string(p.Bytes()))
		}
		if op.Tag == ldap.ApplicationBindRequest {
			h.seen = append(h.seen, "bind "+string(op.Children[1].ByteValue)+" "+op.Children[2].Data.String())
		}
		h.mu.Unlock()
		h.mu.Lock()
		cuts := h.cuts
		h.mu.Unlock()
		for _, answer := range h.says(id, op) {
			b := answer.Bytes()
			if cuts > 0 {
				_, _ = c.Write(b[:min(cuts, len(b))])
				return
			}
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	}
}

func (h *hostile) all() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.seen, "\n")
}

func message(id int64, op *ber.Packet) *ber.Packet {
	m := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	m.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
	m.AppendChild(op)
	return m
}

func result(id int64, tag ber.Tag, code uint16, text string) *ber.Packet {
	r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), ""))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, text, ""))
	return message(id, r)
}

func entry(id int64, dn string, attributes map[string]string) *ber.Packet {
	e := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
	e.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, ""))
	list := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	for name, value := range attributes {
		one := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		one.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, ""))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, ""))
		one.AppendChild(set)
		list.AppendChild(one)
	}
	e.AppendChild(list)
	return message(id, e)
}

// fine takes everybody, and has these entries for every search.
func fine(entries ...map[string]string) func(int64, *ber.Packet) []*ber.Packet {
	return func(id int64, op *ber.Packet) (all []*ber.Packet) {
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
		case ldap.ApplicationSearchRequest:
			for _, e := range entries {
				all = append(all, entry(id, "dc=example,dc=com", e))
			}
			return append(all, result(id, ldap.ApplicationSearchResultDone, 0, ""))
		}
		return nil
	}
}

// at returns a directory at this server. The guard lets it go to this host, as only an administrator on it could.
func (h *hostile) at(edit ...func(*Settings)) *Directory {
	h.t.Helper()
	_, port, _ := net.SplitHostPort(h.ln.Addr().String())
	s := Settings{Kind: ActiveDirectory, Servers: []string{"localhost:" + port}, CA: h.ca, BindDN: "cn=reader,dc=example,dc=com", Base: "dc=example,dc=com"}
	for _, e := range edit {
		e(&s)
	}
	s, err := s.Clean()
	if err != nil {
		h.t.Fatal(err)
	}
	return New(s, secret, guard(h.t, "127.0.0.1", "::1"))
}

func guard(t *testing.T, allow ...string) *outbound.Guard {
	t.Helper()
	var c outbound.Config
	for _, one := range allow {
		d, err := outbound.ParseDestination(one)
		if err != nil {
			t.Fatal(err)
		}
		c.Allow = append(c.Allow, d)
	}
	g, err := outbound.New(c)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func connected(t *testing.T, d *Directory) *Session {
	t.Helper()
	s, err := d.Connect(t.Context(), "")
	if err != nil {
		t.Fatalf("%v: %v", err, errors.Unwrap(cause(err)))
	}
	t.Cleanup(s.Close)
	return s
}

func cause(err error) error {
	var e *Error
	if errors.As(err, &e) {
		return e.cause
	}
	return err
}

func TestClean(t *testing.T) {
	t.Parallel()
	_, ca := authority(t, "localhost", time.Now().Add(time.Hour))
	good := Settings{Kind: ActiveDirectory, Servers: []string{" dc1.example.com ", "", "dc1.example.com:636", "192.0.2.7:3269", "[2001:db8::7]:636"}, BindDN: " cn=reader,dc=example,dc=com", Base: "dc=example,dc=com", Domain: "ACME", CA: ca}
	s, err := good.Clean()
	if err != nil || strings.Join(s.Servers, " ") != "dc1.example.com 192.0.2.7:3269 2001:db8::7" || s.BindDN != "cn=reader,dc=example,dc=com" {
		t.Errorf("it's %+v, %v", s, err)
	}
	if again, err := s.Clean(); err != nil || strings.Join(again.Servers, " ") != strings.Join(s.Servers, " ") {
		t.Errorf("a second time it's %v, %v", again.Servers, err)
	}
	for field, edits := range map[string][]func(*Settings){
		"kind": {func(s *Settings) { s.Kind = "novell" }},
		"servers": {
			func(s *Settings) { s.Servers = nil }, func(s *Settings) { s.Servers = []string{"ldap://dc1.example.com"} }, func(s *Settings) { s.Servers = []string{"dc1:0"} }, func(s *Settings) { s.Servers = []string{"dc1:70000"} },
			func(s *Settings) { s.Servers = []string{"a b"} }, func(s *Settings) { s.Servers = []string{"dc1/x"} }, func(s *Settings) { s.Servers = strings.Split("a b c d e f", " ") },
		},
		"ca":      {func(s *Settings) { s.CA = "x" }, func(s *Settings) { s.CA = strings.Repeat("x", maxCA+1) }},
		"bind_dn": {func(s *Settings) { s.BindDN = "" }, func(s *Settings) { s.BindDN = "reader@example.com" }},
		"base":    {func(s *Settings) { s.Base = "" }, func(s *Settings) { s.Base = "dc=" + strings.Repeat("x", maxText) }},
		"domain":  {func(s *Settings) { s.Domain = `AC\ME` }, func(s *Settings) { s.Kind = OpenLDAP }},
	} {
		for i, edit := range edits {
			s := good
			edit(&s)
			_, err := s.Clean()
			var bad *InvalidError
			if !errors.As(err, &bad) || bad.Field != field {
				t.Errorf("%s, number %d: %v", field, i, err)
			}
		}
	}
}

// Whatever is in the field for certificates comes back to every administrator, and isn't encrypted.
func TestTwoGroups(t *testing.T) {
	t.Parallel()
	base := Settings{Kind: OpenLDAP, Servers: []string{"x"}, BindDN: "cn=x", Base: "dc=x"}
	for what, tt := range map[string]struct {
		groups []Mapping
		fine   bool
	}{
		"the same name, typed twice":           {[]Mapping{{Name: "IT"}, {Name: "it"}}, false},
		"the same name, and found to be two":   {[]Mapping{{Name: "IT", ID: "1"}, {Name: "IT", ID: "2"}}, true},
		"the same group":                       {[]Mapping{{Name: "IT", ID: "1"}, {Name: "x", ID: "1"}}, false},
		"one that was found, and one that not": {[]Mapping{{Name: "IT", ID: "1"}, {Name: "IT"}}, true},
	} {
		base.Groups = tt.groups
		if _, err := base.Clean(); (err == nil) != tt.fine {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestOnlyCertificates(t *testing.T) {
	t.Parallel()
	_, one := authority(t, "a", time.Now().Add(time.Hour))
	_, two := authority(t, "b", time.Now().Add(time.Hour))
	key := "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
	for what, text := range map[string]string{"one": one, "two": one + "\n\n" + two, "other ends of lines": strings.ReplaceAll(one, "\n", "\r\n")} {
		if got, err := onlyCertificates(text); err != nil || strings.Count(got, "BEGIN CERTIFICATE") != 1+strings.Count(what, "two") || strings.Contains(got, "\r") {
			t.Errorf("%s: %q, %v", what, got, err)
		}
	}
	for what, tt := range map[string]struct{ text, says string }{
		"a key after it":      {one + key, "private key"},
		"a key before it":     {key + one, "private key"},
		"a key in between":    {one + key + two, "private key"},
		"another kind of key": {one + strings.ReplaceAll(key, "PRIVATE", "EC PRIVATE"), "private key"},
		"an encrypted key":    {one + strings.ReplaceAll(key, "PRIVATE", "ENCRYPTED PRIVATE"), "private key"},
		"a broken key":        {one + "-----BEGIN PRIVATE KEY-----\n!!!\n-----END PRIVATE KEY-----\n" + two, "isn't complete"},
		"half a key":          {one + "-----BEGIN PRIVATE KEY-----\nAAAA\n" + two, "isn't complete"},
		"a password":          {"password: hunter2\n" + one, "isn't a certificate"},
		"words after it":      {one + "hunter2", "isn't a certificate"},
		"headers":             {strings.Replace(one, "CERTIFICATE-----\n", "CERTIFICATE-----\nPassword: hunter2\n\n", 1), "isn't a certificate"},
		"a request":           {strings.ReplaceAll(one, "CERTIFICATE", "CERTIFICATE REQUEST"), "CERTIFICATE REQUEST"},
		"not a certificate":   {strings.ReplaceAll(key, "PRIVATE KEY", "CERTIFICATE"), "can't be read"},
	} {
		got, err := onlyCertificates(tt.text)
		if err == nil || !strings.Contains(err.Error(), tt.says) || strings.Contains(err.Error(), "hunter2") || got != "" {
			t.Errorf("%s: %q, %v", what, got, err)
		}
	}
}

// Microsoft's own example of a GUID, and how it's stored (MS-DTYP, 2.3.4).
func TestGUID(t *testing.T) {
	t.Parallel()
	raw, _ := hex.DecodeString("33221100554477668899aabbccddeeff")
	if got := guid(raw); got != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Errorf("it's %s", got)
	}
}

func TestCode(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]uint32{
		"80090308: LdapErr: DSID-0C090447, comment: AcceptSecurityContext error, data 52e, v3839": 0x52e,
		"80090308: LdapErr: DSID-0C090447, comment: AcceptSecurityContext error, data 775, v3839": 0x775,
		"AcceptSecurityContext error, data 999, v1":                                               0,
		"AcceptSecurityContext error, data " + secret + ", v1":                                    0,
		"data 52e": 0, "": 0,
	} {
		err := asking(ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New(text)))
		var e *Error
		if !errors.As(err, &e) || e.Why != Refused || e.Code != want || strings.Contains(err.Error(), secret) {
			t.Errorf("%q: %v, want %x", text, err, want)
		}
		if (Meaning(want) == "") != (want == 0) {
			t.Errorf("%x means %q", want, Meaning(want))
		}
	}
}

func TestSignInAndLook(t *testing.T) {
	t.Parallel()
	raw, _ := hex.DecodeString("33221100554477668899aabbccddeeff")
	h := serve(t, false, fine(
		map[string]string{"defaultNamingContext": "dc=example,dc=com", "objectGUID": string(raw), "userAccountControl": "512", "accountExpires": "0", "pwdLastSet": "1", "lockoutThreshold": "5", "lockOutObservationWindow": "-18000000000"},
	))
	s := connected(t, h.at())
	if err := s.SignIn(); err != nil {
		t.Fatal(err)
	}
	if id, err := s.Root(t.Context()); err != nil || id != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Errorf("the directory is %q, %v", id, err)
	}
	if p, err := s.Look(t.Context()); err != nil || p != (People{Found: 1}) {
		t.Errorf("there are %+v, %v", p, err)
	}
	if l, err := s.Lockout(t.Context()); err != nil || l != (Lockout{true, 5, 30 * time.Minute}) {
		t.Errorf("the domain has %+v, %v", l, err)
	}
	// It takes all of them to know who has left. A rule that never locks anybody has a window that means nothing.
	half := serve(t, false, fine(map[string]string{"defaultNamingContext": "dc=example,dc=com", "objectGUID": string(raw), "userAccountControl": "512", "pwdLastSet": "1", "lockoutThreshold": "0", "lockOutObservationWindow": "-9223372036854775808"}))
	s = connected(t, half.at())
	if p, err := s.Look(t.Context()); err != nil || p != (People{Found: 1, WithoutState: 1}) {
		t.Errorf("with one of two, there are %+v, %v", p, err)
	}
	if l, err := s.Lockout(t.Context()); err != nil || l != (Lockout{Known: true}) {
		t.Errorf("a domain that never locks has %+v, %v", l, err)
	}
	for window, want := range map[string]Lockout{"0": {Known: true, After: 5}, "-9223372036854775808": {Known: true, After: 5}, "1": {}, "x": {}, "-900000000000000000": {}} {
		s := connected(t, serve(t, false, fine(map[string]string{"defaultNamingContext": "dc=example,dc=com", "lockoutThreshold": "5", "lockOutObservationWindow": window})).at())
		if l, err := s.Lockout(t.Context()); err != nil || l != want {
			t.Errorf("with the window %s: %+v, %v", window, l, err)
		}
	}
	other := connected(t, serve(t, false, fine(map[string]string{"defaultNamingContext": "dc=other,dc=org", "objectGUID": string(raw)})).at())
	if id, err := other.Root(t.Context()); WhyOf(err) != WrongBase {
		t.Errorf("a base of another domain: %q, %v", id, err)
	}
	blind := serve(t, false, fine(map[string]string{"cn": "x"}, map[string]string{"cn": "y"}))
	s = connected(t, blind.at())
	if p, err := s.Look(t.Context()); err != nil || p != (People{Found: 2, WithoutID: 2, WithoutState: 2, WithoutChange: 2}) {
		t.Errorf("without rights, there are %+v, %v", p, err)
	}
	if l, err := s.Lockout(t.Context()); err != nil || l.Known {
		t.Errorf("without rights, the domain has %+v, %v", l, err)
	}
}

// Without TLS, nothing about anybody may leave.
func TestStartTLSRefused(t *testing.T) {
	t.Parallel()
	for what, says := range map[string]func(int64, *ber.Packet) []*ber.Packet{
		"refused": func(id int64, _ *ber.Packet) []*ber.Packet {
			return []*ber.Packet{result(id, ldap.ApplicationExtendedResponse, 2, "no")}
		},
		"nonsense": func(id int64, _ *ber.Packet) []*ber.Packet {
			return []*ber.Packet{result(id, ldap.ApplicationExtendedResponse, 0, "")}
		}, // and then no TLS
	} {
		h := serve(t, true, says)
		d := h.at(func(s *Settings) { s.StartTLS = true })
		if _, err := d.Connect(t.Context(), ""); WhyOf(err) != NoTLS {
			t.Errorf("%s: %v", what, err)
		}
		if all := h.all(); strings.Contains(all, "reader") || strings.Contains(all, secret) || strings.Contains(all, "bind") {
			t.Errorf("%s: it was sent %q", what, all)
		}
	}
}

func TestCertificates(t *testing.T) {
	t.Parallel()
	wrong, wrongCA := authority(t, "dc1.example.com", time.Now().Add(time.Hour))
	old, oldCA := authority(t, "localhost", time.Now().Add(-time.Hour))
	good, _ := authority(t, "localhost", time.Now().Add(time.Hour))
	_, other := authority(t, "localhost", time.Now().Add(time.Hour))
	for want, tt := range map[Why]struct {
		cert tls.Certificate
		ca   string
	}{WrongName: {wrong, wrongCA}, Expired: {old, oldCA}, UnknownCA: {good, other}} {
		h := serveWith(t, false, tt.cert, tt.ca, fine())
		if _, err := h.at().Connect(t.Context(), ""); WhyOf(err) != want {
			t.Errorf("%s: %v, %v", want, err, cause(err))
		}
		// With an authority of its own, no other one counts, and without one, the usual ones do.
		if _, err := h.at(func(s *Settings) { s.CA = "" }).Connect(t.Context(), ""); WhyOf(err) == "" {
			t.Errorf("%s: a certificate of nobody's is fine", want)
		}
		if all := h.all(); all != "" {
			t.Errorf("%s: it was sent %q", want, all)
		}
	}
}

func TestWhereItConnects(t *testing.T) {
	t.Parallel()
	h := serve(t, false, fine())
	d := h.at()
	d.guard = guard(t) // nobody has allowed this host
	if _, err := d.Connect(t.Context(), ""); WhyOf(err) != Blocked {
		t.Errorf("this host: %v, %v", err, cause(err))
	}
	d.guard = nil
	if _, err := d.Connect(t.Context(), ""); WhyOf(err) != Blocked {
		t.Errorf("without a guard: %v", err)
	}
	// Not even a try on a port that isn't LDAP's, or the page could find out what's on the network.
	d = New(Settings{Kind: OpenLDAP, Servers: []string{"192.0.2.1:22"}}, secret, guard(t))
	began := time.Now()
	if _, err := d.Connect(t.Context(), ""); WhyOf(err) != Blocked || time.Since(began) > time.Second {
		t.Errorf("another port: %v after %s", err, time.Since(began))
	}
	// One that's dead costs two seconds, and then it's the next one's turn. Whoever answered last comes first.
	d = h.at()
	live := d.Servers[0]
	silent, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	d.Servers = []string{silent.Addr().String(), live}
	began = time.Now()
	if s := connected(t, d); s.Server != live || time.Since(began) > perServer+time.Second {
		t.Errorf("it's %s after %s", s.Server, time.Since(began))
	}
	began = time.Now()
	s, err := d.Connect(t.Context(), live)
	if err != nil || time.Since(began) > time.Second {
		t.Fatalf("the one that answered last: %v after %s", err, time.Since(began))
	}
	s.Close()
}

func TestBadAnswers(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 300<<10)
	for what, tt := range map[string]struct {
		says func(int64, *ber.Packet) []*ber.Packet
		want Why
	}{
		"a referral": {func(id int64, _ *ber.Packet) []*ber.Packet {
			return []*ber.Packet{result(id, ldap.ApplicationSearchResultDone, ldap.LDAPResultReferral, "ldap://evil.example.com")}
		}, Broken},
		"no right": {func(id int64, _ *ber.Packet) []*ber.Packet {
			return []*ber.Packet{result(id, ldap.ApplicationSearchResultDone, 50, secret)}
		}, NoRight},
		"no such entry": {func(id int64, _ *ber.Packet) []*ber.Packet {
			return []*ber.Packet{result(id, ldap.ApplicationSearchResultDone, 32, "")}
		}, NoEntry},
		"a long answer": {fine(map[string]string{"a": long}, map[string]string{"a": long}, map[string]string{"a": long}, map[string]string{"a": long}), Broken},
		"another number": {func(id int64, _ *ber.Packet) []*ber.Packet {
			return []*ber.Packet{result(id+7, ldap.ApplicationSearchResultDone, 0, "")}
		}, Broken},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			s := connected(t, serve(t, false, tt.says).at())
			began := time.Now()
			_, err := s.Look(t.Context())
			if WhyOf(err) != tt.want || time.Since(began) > askFor+2*time.Second {
				t.Errorf("%v, %v, after %s", err, cause(err), time.Since(began))
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "evil") {
				t.Errorf("it says what the server said: %v", err)
			}
		})
	}
	// Each question can have an answer of 1 MiB, however many there were.
	s := connected(t, serve(t, false, fine(map[string]string{"a": long}, map[string]string{"a": long})).at())
	for range 4 {
		if _, err := s.Look(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	// Nobody signs in with an empty password, whatever the server thinks of it.
	h := serve(t, false, fine())
	d := h.at()
	d.password = ""
	if err := connected(t, d).SignIn(); WhyOf(err) != Refused || h.all() != "" {
		t.Errorf("an empty password: %v, and it was sent %q", err, h.all())
	}
	ctx, cancel := context.WithCancel(t.Context())
	s = connected(t, serve(t, false, fine()).at())
	cancel()
	if _, err := s.Look(ctx); err == nil {
		t.Error("it goes on after everybody has left")
	}
}

// signsIn is what comes of the service account's password, and of a person's.
func signsIn(t *testing.T, h *hostile) (reader, person error) {
	t.Helper()
	s := connected(t, h.at(func(s *Settings) { s.Kind = OpenLDAP }))
	return s.SignIn(), s.Prove(t.Context(), &Person{ID: "x", DN: "uid=sam,dc=example,dc=com"}, "Sam's")
}

// Only a success is one. Whatever else comes back lets nobody in, and that includes what isn't a whole answer.
func TestOnlySuccessSignsIn(t *testing.T) {
	t.Parallel()
	if reader, person := signsIn(t, serve(t, false, fine())); reader != nil || person != nil {
		t.Fatalf("with a success, it's %v and %v", reader, person)
	}
	t.Run("codes", func(t *testing.T) {
		t.Parallel()
		// 10 is a referral, and 14 "SASL bind in progress". The others up to 123 are there or could be one day.
		var mu sync.Mutex
		var code uint16
		h := serve(t, false, func(id int64, _ *ber.Packet) []*ber.Packet {
			mu.Lock()
			defer mu.Unlock()
			return []*ber.Packet{result(id, ldap.ApplicationBindResponse, code, "ldap://other.example.com")}
		})
		s := connected(t, h.at(func(s *Settings) { s.Kind = OpenLDAP }))
		for next := uint16(1); next <= 123; next++ {
			mu.Lock()
			code = next
			mu.Unlock()
			if err := s.SignIn(); err == nil {
				t.Errorf("the service account signs in with %d", next)
			}
			if err := s.Prove(t.Context(), &Person{ID: "x", DN: "uid=sam,dc=example,dc=com"}, "Sam's"); err == nil {
				t.Errorf("a person signs in with %d", next)
			}
		}
	})
	whole := len(result(1, ldap.ApplicationBindResponse, 0, "").Bytes())
	for _, cut := range []int{1, 2, whole / 2, whole - 1} {
		t.Run("cut off after "+strconv.Itoa(cut), func(t *testing.T) {
			t.Parallel()
			h := serve(t, false, fine())
			h.mu.Lock()
			h.cuts = cut
			h.mu.Unlock()
			if reader, person := signsIn(t, h); reader == nil || person == nil {
				t.Errorf("it's %v and %v", reader, person)
			}
		})
	}
	for what, says := range map[string]func(int64, *ber.Packet) []*ber.Packet{
		"for another question": func(id int64, _ *ber.Packet) []*ber.Packet {
			return []*ber.Packet{result(id+7, ldap.ApplicationBindResponse, 0, "")}
		},
		"for the one before": func(id int64, _ *ber.Packet) []*ber.Packet {
			return []*ber.Packet{result(id-1, ldap.ApplicationBindResponse, 0, "")}
		},
		"for none": func(int64, *ber.Packet) []*ber.Packet {
			return []*ber.Packet{result(0, ldap.ApplicationBindResponse, 0, "")}
		},
		"without a result": func(id int64, _ *ber.Packet) []*ber.Packet {
			return []*ber.Packet{message(id, ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationBindResponse, nil, ""))}
		},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			if reader, person := signsIn(t, serve(t, false, says)); reader == nil || person == nil {
				t.Errorf("it's %v and %v", reader, person)
			}
		})
	}
}

// with adds a control to an answer, with a value or without one.
func with(m *ber.Packet, oid, value string) *ber.Packet {
	all := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
	one := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	one.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, oid, ""))
	if value != "" {
		one.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, ""))
	}
	all.AppendChild(one)
	m.AppendChild(all)
	return m
}

// The directory takes the password, and means that it has expired or has to be changed. That's no way in.
func TestExpiredPasswords(t *testing.T) {
	t.Parallel()
	at := func(d time.Duration) string { return time.Now().Add(d).UTC().Format("20060102150405Z") }
	const id = "00112233-4455-6677-8899-aabbccddeeff"
	for what, tt := range map[string]struct {
		until, changed, control, value string
		want                           Why
	}{
		"good":                                  {until: at(time.Hour), changed: at(-time.Hour)},
		"nothing about that":                    {},
		"it expires soon":                       {control: "2.16.840.1.113730.3.4.5", value: "3600"},
		"389 Directory Server says so":          {control: "2.16.840.1.113730.3.4.4", value: "0", want: MustChange},
		"the same without a value":              {control: "2.16.840.1.113730.3.4.4", want: MustChange},
		"FreeIPA without a limit says nothing":  {until: at(-time.Hour), changed: at(-48 * time.Hour), want: MustChange},
		"FreeIPA after an administrator's word": {until: at(0), changed: at(0), want: MustChange},
		"the same, and our clock is behind":     {until: at(5 * time.Minute), changed: at(5 * time.Minute), want: MustChange},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			answers := fine(map[string]string{"ipaUniqueID": id, "uid": "sam", "krbPasswordExpiration": tt.until, "krbLastPwdChange": tt.changed})
			s := connected(t, serve(t, false, func(n int64, op *ber.Packet) []*ber.Packet {
				all := answers(n, op)
				if op.Tag == ldap.ApplicationBindRequest && tt.control != "" {
					with(all[0], tt.control, tt.value)
				}
				return all
			}).at(func(s *Settings) { s.Kind = FreeIPA }))
			p, err := s.ByID(t.Context(), id)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Prove(t.Context(), p, "Sam's"); WhyOf(err) != tt.want {
				t.Errorf("it's %v, %v", err, cause(err))
			}
		})
	}
}

// Whoever is in Protected Users can still be locked, and then that's the reason.
func TestWhyRefused(t *testing.T) {
	t.Parallel()
	group := func(rid string) string {
		sid, _ := hex.DecodeString("0105000000000005" + "15000000" + "010000000200000003000000" + rid)
		return string(sid)
	}
	for code, protects := range map[uint32]bool{0: true, 0x52e: true, 0x52f: true, 0x775: false, 0x532: false, 0x533: false, 0x701: false, 0x773: false, 0x530: false} {
		for rid, protected := range map[string]bool{"0d020000": true, "01020000": false} {
			s := connected(t, serve(t, false, fine(map[string]string{"tokenGroups": group(rid)})).at())
			got := s.WhyRefused(t.Context(), &Person{DN: "cn=sam,dc=example,dc=com"}, &Error{Why: Refused, Code: code})
			if want := protects && protected; strings.HasPrefix(got, "the account is in the group") != want || !want && got != Meaning(code) {
				t.Errorf("%x, in the group: %t: %q", code, protected, got)
			}
		}
	}
}

func TestSID(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{
		"010500000000000515000000010000000200000003000000" + "0d020000": "S-1-5-21-1-2-3-525",
		"01020000000000052000000020020000":                              "S-1-5-32-544",
		"0105000000000005150000000100000002000000030000000d0200":        "",
		"0205000000000005150000000100000002000000030000000d020000":      "",
		"": "",
	} {
		b, _ := hex.DecodeString(raw)
		if got, err := sid(b); got != want || (err == nil) != (want != "") {
			t.Errorf("%s is %q, %v", raw, got, err)
		}
	}
}

// That somebody isn't in a group only counts if the directory would have said otherwise, for each of the groups.
func TestInNoGroup(t *testing.T) {
	t.Parallel()
	sam := &Person{ID: "x", DN: "uid=sam,dc=example,dc=com"}
	const admins, viewers, other = "00112233-4455-6677-8899-aabbccddeeff", "00112233-4455-6677-8899-aabbccddee00", "00112233-4455-6677-8899-aabbccddee01"
	// server has one group that Sam is in, and gets to see who's in the others.
	server := func(of string, sees ...string) func(int64, *ber.Packet) []*ber.Packet {
		return func(id int64, op *ber.Packet) []*ber.Packet {
			if op.Tag != ldap.ApplicationSearchRequest {
				return fine()(id, op)
			}
			filter, _ := ldap.DecompileFilter(op.Children[6])
			var all []map[string]string
			switch {
			case filter == "(objectClass=*)":
				all = append(all, map[string]string{"namingContexts": "dc=example,dc=com"})
			case !strings.Contains(filter, "(objectClass=groupOfNames)"):
				all = append(all, map[string]string{"entryUUID": "it isn't a group"})
			case strings.Contains(filter, "(member=*)"):
				for _, one := range sees {
					all = append(all, map[string]string{"entryUUID": one})
				}
			case of != "":
				all = append(all, map[string]string{"entryUUID": of}) // also for the group itself, which is in itself
			}
			return fine(all...)(id, op)
		}
	}
	for what, tt := range map[string]struct {
		of   string
		sees []string
		in   int
		why  Why
	}{
		"in one, and sees both":                 {viewers, []string{admins, viewers}, 1, ""},
		"in another, and sees both":             {other, []string{admins, viewers}, 0, ""},
		"in none, and sees both":                {"", []string{admins, viewers}, 0, ""},
		"in one, and doesn't see the other":     {viewers, []string{viewers}, 0, NoRight},
		"in none, and doesn't see one of them":  {"", []string{viewers}, 0, NoRight},
		"in none, and sees nothing":             {"", nil, 0, NoRight},
		"in one that doesn't say which that is": {"?", []string{admins, viewers}, 0, ""},
	} {
		s := connected(t, serve(t, false, server(tt.of, tt.sees...)).at(func(s *Settings) { s.Kind = OpenLDAP }))
		if in, err := s.In(t.Context(), sam, []string{admins, viewers}); len(in) != tt.in || WhyOf(err) != tt.why {
			t.Errorf("%s: %v, %v, %v", what, in, err, cause(err))
		}
	}
	// FreeIPA's groups can be empty. That's an answer if others show who's in them.
	for what, tt := range map[string]struct {
		there, others bool
		why           Why
	}{
		"empty, and others aren't": {true, true, ""},
		"empty, as all others":     {true, false, NoRight},
		"gone":                     {false, true, NoRight},
	} {
		s := connected(t, serve(t, false, func(id int64, op *ber.Packet) []*ber.Packet {
			if op.Tag != ldap.ApplicationSearchRequest {
				return fine()(id, op)
			}
			filter, _ := ldap.DecompileFilter(op.Children[6])
			byID, withMember := strings.Contains(filter, "(ipaUniqueID="), strings.Contains(filter, "(member=*)")
			switch {
			case filter == "(objectClass=*)":
				return fine(map[string]string{"namingContexts": "dc=example,dc=com"})(id, op)
			case byID && !withMember && tt.there, !byID && withMember && tt.others:
				return fine(map[string]string{"ipaUniqueID": admins, "cn": "Admins"})(id, op)
			}
			return fine()(id, op)
		}).at(func(s *Settings) { s.Kind = FreeIPA }))
		if in, err := s.In(t.Context(), sam, []string{admins}); len(in) != 0 || WhyOf(err) != tt.why {
			t.Errorf("FreeIPA, a group that's %s: %v, %v", what, in, err)
		}
		if tt.there {
			if g, err := s.GroupByID(t.Context(), admins); err != nil || g.Seen != (tt.why == "") {
				t.Errorf("FreeIPA, a group that's %s, in the test: %+v, %v", what, g, err)
			}
		}
	}
	// FreeIPA's roles and privileges have a member as well, and aren't groups of people.
	var asked sync.Map
	s := connected(t, serve(t, false, func(id int64, op *ber.Packet) []*ber.Packet {
		if op.Tag == ldap.ApplicationSearchRequest {
			filter, _ := ldap.DecompileFilter(op.Children[6])
			asked.Store(filter, true)
			if filter == "(objectClass=*)" {
				return fine(map[string]string{"namingContexts": "dc=example,dc=com"})(id, op)
			}
		}
		return fine(map[string]string{"ipaUniqueID": admins})(id, op)
	}).at(func(s *Settings) { s.Kind = FreeIPA }))
	if in, err := s.In(t.Context(), sam, []string{admins}); len(in) != 1 || err != nil {
		t.Errorf("FreeIPA: %v, %v", in, err)
	}
	asked.Range(func(filter, _ any) bool {
		if f := filter.(string); f != "(objectClass=*)" && !strings.Contains(f, "(objectClass=ipaUserGroup)") { //nolint:forcetypeassert // it's what went in
			t.Errorf("it also finds what isn't a group of people: %s", f)
		}
		return true
	})
	raw, _ := hex.DecodeString("0105000000000005150000000100000002000000030000000d020000")
	for what, tt := range map[string]struct {
		tokens string
		id     string
		in     int
		why    Why
	}{
		"in it":          {string(raw), "S-1-5-21-1-2-3-525", 1, ""},
		"in another":     {string(raw), "S-1-5-21-1-2-3-526", 0, ""},
		"nothing said":   {"", "S-1-5-21-1-2-3-525", 0, NoRight},
		"makes no sense": {"x", "S-1-5-21-1-2-3-525", 0, Broken},
	} {
		has := map[string]string{"cn": "sam"}
		if tt.tokens != "" {
			has["tokenGroups"] = tt.tokens
		}
		s := connected(t, serve(t, false, fine(has)).at())
		if in, err := s.In(t.Context(), sam, []string{tt.id}); len(in) != tt.in || WhyOf(err) != tt.why {
			t.Errorf("Active Directory, %s: %v, %v", what, in, err)
		}
	}
}

// Some groups have everybody in them, and some can't be used.
func TestFindGroup(t *testing.T) {
	t.Parallel()
	security, mail := "-2147483646", "2"
	domainUsers, _ := hex.DecodeString("01050000000000051500000001000000020000000300000001020000")
	users, _ := hex.DecodeString("01020000000000052000000021020000")
	it, _ := hex.DecodeString("01050000000000051500000001000000020000000300000050040000")
	for what, tt := range map[string]struct {
		sid       []byte
		kind      string
		why       Why
		everybody bool
	}{
		"Domain Users":       {domainUsers, security, "", true},
		"the built-in Users": {users, security, "", true},
		"IT":                 {it, security, "", false},
		"for mail":           {it, mail, OnlyMail, false},
	} {
		has := map[string]string{"defaultNamingContext": "dc=example,dc=com", "objectSid": string(tt.sid), "groupType": tt.kind, "cn": what}
		g, err := connected(t, serve(t, false, fine(has)).at()).FindGroup(t.Context(), "x")
		if WhyOf(err) != tt.why || err == nil && (g.Everybody != tt.everybody || g.DN != "dc=example,dc=com" || !g.Seen) {
			t.Errorf("%s: %+v, %v, %v", what, g, err, cause(err))
		}
	}
	s := connected(t, serve(t, false, func(id int64, op *ber.Packet) []*ber.Packet {
		if op.Tag != ldap.ApplicationSearchRequest {
			return fine()(id, op)
		}
		switch filter, _ := ldap.DecompileFilter(op.Children[6]); {
		case filter == "(objectClass=*)":
			return fine(map[string]string{"namingContexts": "dc=example,dc=com"})(id, op)
		case strings.Contains(filter, "posixGroup"):
			return fine(map[string]string{"objectClass": "posixGroup"})(id, op)
		}
		return fine()(id, op)
	}).at(func(s *Settings) { s.Kind = OpenLDAP }))
	if g, err := s.FindGroup(t.Context(), "staff"); WhyOf(err) != OtherGroup || g.Class != "posixGroup" {
		t.Errorf("a group of another kind is %+v, %v", g, err)
	}
}

func TestTimes(t *testing.T) {
	t.Parallel()
	if got := fileTime(116444736000000000); !got.Equal(time.Unix(0, 0)) {
		t.Errorf("the beginning of 1970 is %v", got)
	}
	for text, want := range map[string]time.Time{"20261224180000Z": time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC), "20261224180000.123456Z": time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC), "": {}, "000001010000Z": {}, "x": {}} {
		if got := generalized(text); !got.Equal(want) {
			t.Errorf("%q is %v", text, got)
		}
	}
	raw, err := rawGUID("00112233-4455-6677-8899-aabbccddeeff")
	if err != nil || hex.EncodeToString(raw) != "33221100554477668899aabbccddeeff" {
		t.Errorf("it's stored as %x, %v", raw, err)
	}
}

// What one server says about somebody has to add up.
func TestOnePerson(t *testing.T) {
	t.Parallel()
	raw, _ := hex.DecodeString("33221100554477668899aabbccddeeff")
	is := func(more ...string) map[string]string {
		m := map[string]string{"objectGUID": string(raw), "sAMAccountName": "sam", "userAccountControl": "512", "accountExpires": "0"}
		for i := 0; i < len(more); i += 2 {
			m[more[i]] = more[i+1]
		}
		return m
	}
	const id = "00112233-4455-6677-8899-aabbccddeeff"
	for what, tt := range map[string]struct {
		entries    []map[string]string
		why        Why
		off, known bool
	}{
		"one":                     {[]map[string]string{is()}, "", false, true},
		"two":                     {[]map[string]string{is(), is()}, NoEntry, false, false},
		"nobody":                  {nil, NoEntry, false, false},
		"no ID":                   {[]map[string]string{{"sAMAccountName": "sam"}}, NoID, false, false},
		"a short ID":              {[]map[string]string{is("objectGUID", "x")}, NoID, false, false},
		"another ID":              {[]map[string]string{is("objectGUID", strings.Repeat("x", 16))}, Broken, false, false},
		"disabled":                {[]map[string]string{is("userAccountControl", "514")}, "", true, true},
		"never expires":           {[]map[string]string{is("accountExpires", "9223372036854775807")}, "", false, true},
		"expired":                 {[]map[string]string{is("accountExpires", "116444736000000000")}, "", true, true},
		"no word on any of it":    {[]map[string]string{is("userAccountControl", "", "accountExpires", "")}, "", false, false},
		"expired, and no control": {[]map[string]string{is("userAccountControl", "", "accountExpires", "116444736000000000")}, "", true, true},
	} {
		s := connected(t, serve(t, false, fine(tt.entries...)).at())
		p, err := s.ByID(t.Context(), id)
		if WhyOf(err) != tt.why || err == nil && (p.Off != tt.off || p.Known != tt.known) {
			t.Errorf("%s: %+v, %v", what, p, err)
		}
	}
	for value, reset := range map[string]bool{"0": true, "116444736000000000": false, "": false} {
		p, err := connected(t, serve(t, false, fine(is("pwdLastSet", value))).at()).ByID(t.Context(), id)
		if err != nil || p.Reset != reset || p.Changed.IsZero() == (value != "" && !reset) {
			t.Errorf("with a password set at %q: %+v, %v", value, p, err)
		}
	}
	// With only this one person there, that somebody is gone can't be told from a right that's gone.
	alone := connected(t, serve(t, false, fine(is())).at())
	if ok, err := alone.AnybodyElse(t.Context(), id); err != nil || ok {
		t.Errorf("alone: %v, %v", ok, err)
	}
	if ok, err := alone.AnybodyElse(t.Context(), "00000000-0000-0000-0000-000000000001"); err != nil || !ok {
		t.Errorf("somebody else is there: %v, %v", ok, err)
	}
}
