// Package directory asks a directory over LDAP: Active Directory, OpenLDAP or FreeIPA.
//
// It only knows the protocol. What somebody may do here is up to package api, and so is how often anybody may
// try. Nothing that a server says gets out as text: it could have anything in it, also what somebody typed.
//
// Everything goes over TLS. If a server refuses that, nothing secret has been sent yet, and nothing is.
package directory

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

const (
	// MaxServers is how many servers a directory can have here. perServer is how long each has to take a
	// connection, and askFor how long an answer can take.
	MaxServers        = 5
	perServer, askFor = 2 * time.Second, 5 * time.Second
	// AskFor is how long one question can take, for whoever waits for somebody else's.
	AskFor = askFor
	// maxAnswer is the most that's read for one question. The library has no limit of its own.
	maxAnswer = 1 << 20
	maxText   = 1000
	maxCA     = 64 << 10
)

// Kind is what sort of directory it is. That decides which attributes count.
type Kind string

// The kinds of directories.
const (
	ActiveDirectory Kind = "active_directory"
	OpenLDAP        Kind = "openldap"
	FreeIPA         Kind = "freeipa"
)

// names are the attributes of a kind.
type names struct {
	// person finds people. id is what never changes about an entry, and changed is when a password was.
	person, id, changed string
	// login are what somebody can type.
	login []string
	// state says who is disabled or has expired.
	state []string
	// ends is until when a password is good, if the directory itself can take one that isn't any more.
	ends string
}

var kinds = map[Kind]names{
	ActiveDirectory: {"(&(objectCategory=person)(objectClass=user))", "objectGUID", "pwdLastSet", []string{"userPrincipalName", "sAMAccountName"}, []string{"userAccountControl", "accountExpires"}, ""},
	OpenLDAP:        {"(objectClass=person)", "entryUUID", "pwdChangedTime", []string{"uid"}, []string{"pwdAccountLockedTime"}, ""},
	FreeIPA:         {"(objectClass=person)", "ipaUniqueID", "krbLastPwdChange", []string{"uid"}, []string{"nsAccountLock", "krbPrincipalExpiration"}, "krbPasswordExpiration"},
}

// ChangedIn is the attribute that says when a password was changed.
func (k Kind) ChangedIn() string { return kinds[k].changed }

// EndsIn is the one that says until when a password is good, if that has to be asked.
func (k Kind) EndsIn() string { return kinds[k].ends }

// Settings are what an administrator says about a directory.
type Settings struct {
	Kind Kind `json:"kind"`
	// Servers are names or addresses, with a port if it isn't the usual one.
	Servers []string `json:"servers"`
	// StartTLS begins without TLS on port 389, and asks for it before anything else. Otherwise it's LDAPS.
	StartTLS bool `json:"start_tls"`
	// CA has the certificates of the authority, in PEM. If there are any, no other authority counts.
	CA string `json:"ca,omitempty"`
	// BindDN is the service account, which only has to read.
	BindDN string `json:"bind_dn"`
	// Base is below which people are.
	Base string `json:"base"`
	// Domain is what people may type before a backslash. Only Active Directory has that.
	Domain string `json:"domain,omitempty"`
	// Tries is how many wrong passwords an account can have here, and QuietMinutes how long it then has to be quiet
	// until it can have others. 0 stands for the usual.
	Tries        int `json:"tries,omitempty"`
	QuietMinutes int `json:"quiet_minutes,omitempty"`
	// Groups give roles to those who are in them.
	Groups []Mapping `json:"groups,omitempty"`
}

// Mapping is a group that gives a role.
type Mapping struct {
	// Name is what somebody typed, and what the group is called once it was found. ID says which it is from then on.
	Name string `json:"name"`
	ID   string `json:"id,omitempty"`
	Role string `json:"role"`
	// Administrators is whether whoever manages the group may decide who's an administrator here. Without it, a group for
	// administrators gives no role at all.
	Administrators bool `json:"administrators,omitempty"`
}

const (
	// MostTries is the most there can be, and LeastQuiet the shortest pause. Active Directory begins to count anew
	// only once its own window has passed since the last wrong one, and that's often 30 minutes. We count from
	// sending and it counts from receiving, hence one more.
	MostTries  = 3
	LeastQuiet = 31 * time.Minute
	mostQuiet  = 24 * 60
	// MostMappings is how many groups can give a role.
	MostMappings = 30
)

// Limits are how many wrong passwords an account can have, and for how long it has to be quiet after that.
func (s Settings) Limits() (most int, quiet time.Duration) {
	most, quiet = MostTries, LeastQuiet
	if s.Tries > 0 {
		most = min(most, s.Tries)
	}
	return most, max(quiet, time.Duration(s.QuietMinutes)*time.Minute)
}

// InvalidError says what's wrong with settings, in words for whoever has typed them.
type InvalidError struct{ Field, Problem string }

func (e *InvalidError) Error() string { return e.Problem }

func invalid(field, format string, args ...any) error {
	return &InvalidError{field, fmt.Sprintf(format, args...)}
}

// Clean returns the settings without what's only there by mistake, or an InvalidError.
func (s Settings) Clean() (Settings, error) {
	if _, ok := kinds[s.Kind]; !ok {
		return s, invalid("kind", "say which kind of directory it is")
	}
	var servers []string
	for _, one := range s.Servers {
		if one = strings.TrimSpace(one); one == "" {
			continue
		}
		host, port, err := s.split(one)
		if err != nil {
			return s, err
		}
		if one = join(host, port, s.usualPort()); !slices.Contains(servers, one) {
			servers = append(servers, one)
		}
	}
	switch s.Servers = servers; {
	case len(servers) == 0:
		return s, invalid("servers", "it takes at least one server")
	case len(servers) > MaxServers:
		return s, invalid("servers", "it can have up to %d servers", MaxServers)
	}
	if s.CA = strings.TrimSpace(s.CA); s.CA != "" {
		if len(s.CA) > maxCA {
			return s, invalid("ca", "these are too many certificates")
		}
		var err error
		if s.CA, err = onlyCertificates(s.CA); err != nil {
			return s, err
		}
	}
	for _, one := range []struct {
		field, what string
		text        *string
	}{{"bind_dn", "the service account", &s.BindDN}, {"base", "the base", &s.Base}} {
		*one.text = strings.TrimSpace(*one.text)
		if dn, err := ldap.ParseDN(*one.text); err != nil || len(dn.RDNs) == 0 || !fits(*one.text) {
			return s, invalid(one.field, "%s has to be a distinguished name, such as ou=people,dc=example,dc=com", one.what)
		}
	}
	s.Domain = strings.TrimSpace(s.Domain)
	if s.Domain != "" && (s.Kind != ActiveDirectory || len(s.Domain) > 15 || strings.ContainsFunc(s.Domain, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_' && r != '.'
	})) {
		return s, invalid("domain", "the domain's short name has up to 15 letters and digits, and only Active Directory has one")
	}
	if s.Tries < 0 || s.Tries > MostTries {
		return s, invalid("tries", "between 1 and %d wrong passwords are possible", MostTries)
	}
	if s.QuietMinutes != 0 && (s.QuietMinutes < int(LeastQuiet.Minutes()) || s.QuietMinutes > mostQuiet) {
		return s, invalid("quiet_minutes", "the pause can be between %d minutes and a day", int(LeastQuiet.Minutes()))
	}
	if len(s.Groups) > MostMappings {
		return s, invalid("groups", "up to %d groups can give a role", MostMappings)
	}
	groups := slices.Clone(s.Groups)
	for i := range groups {
		g := &groups[i]
		if g.Name = strings.TrimSpace(g.Name); g.Name == "" || !fits(g.Name) || len(g.ID) > 200 || !fits(g.ID) {
			return s, invalid("groups", "every group needs its name, or its distinguished name")
		}
		// Two that were found can have the same name.
		if slices.ContainsFunc(groups[:i], func(o Mapping) bool { return o.ID == g.ID && (g.ID != "" || strings.EqualFold(o.Name, g.Name)) }) {
			return s, invalid("groups", "the group %s is there twice", cut(g.Name, 100))
		}
	}
	s.Groups = groups
	return s, nil
}

func fits(s string) bool {
	return utf8.ValidString(s) && len(s) <= maxText && !strings.ContainsFunc(s, unicode.IsControl)
}

func (s Settings) usualPort() uint16 {
	if s.StartTLS {
		return 389
	}
	return 636
}

func join(host string, port, usual uint16) string {
	if port == usual {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port)))
}

// split returns a server's host and port.
func (s Settings) split(server string) (string, uint16, error) {
	bad := invalid("servers", "%q isn't the name or the address of a server, such as dc1.example.com", cut(server, 100))
	host, port := server, s.usualPort()
	if h, p, err := net.SplitHostPort(server); err == nil {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return "", 0, bad
		}
		host, port = h, uint16(n)
	}
	if host == "" || len(host) > 253 || strings.ContainsFunc(host, func(r rune) bool {
		return r > unicode.MaxASCII || !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("-_.:", r)
	}) || strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return "", 0, bad
	}
	return host, port, nil
}

func cut(s string, most int) string {
	if r := []rune(strings.ToValidUTF8(s, "")); len(r) > most {
		return string(r[:most])
	}
	return s
}

// onlyCertificates returns the certificates in a text, and refuses it if there's anything else in it: every
// administrator gets to see it again, and it isn't encrypted.
func onlyCertificates(text string) (string, error) {
	var out strings.Builder
	for rest := []byte(text); len(bytes.TrimSpace(rest)) > 0; {
		rest = bytes.TrimSpace(rest)
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return "", invalid("ca", "there's something in this that isn't a certificate; paste only what's from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----")
		}
		block, after := pem.Decode(rest)
		// It leaves out what it can't read, and goes on with the next one.
		if block == nil || bytes.Count(rest[:len(rest)-len(after)], []byte("-----BEGIN ")) != 1 {
			return "", invalid("ca", "a certificate in this isn't complete; copy it again")
		}
		if strings.Contains(block.Type, "PRIVATE KEY") {
			return "", invalid("ca", "there's a private key in this, which nobody but its owner should have; it isn't stored. Paste only the certificate")
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) > 0 {
			return "", invalid("ca", "there's something in this that isn't a certificate, called %s; paste only the certificate", cut(shownType(block.Type), 40))
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return "", invalid("ca", "a certificate in this can't be read; copy it again")
		}
		out.Write(pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes}))
		rest = after
	}
	return strings.TrimSpace(out.String()), nil
}

// shownType is what a part of a PEM file calls itself, if that can be said.
func shownType(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return (r < 'A' || r > 'Z') && r != ' ' && (r < '0' || r > '9') }) {
		return "something else"
	}
	return s
}

func (s Settings) roots() (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(s.CA)) {
		return nil, invalid("ca", "there's no certificate in this; it has to begin with -----BEGIN CERTIFICATE-----")
	}
	return roots, nil
}

// Directory is one that can be asked.
type Directory struct {
	Settings
	password string
	guard    *outbound.Guard
}

// New returns a directory with settings that Clean has returned. It doesn't connect yet. All of its connections go
// through the guard, which keeps them from what's nobody's business, such as our own database.
func New(s Settings, password string, guard *outbound.Guard) *Directory {
	return &Directory{s, password, guard}
}

// Why is what went wrong, as one of a few things that can be said to somebody.
type Why string

// What can go wrong.
const (
	NoName       Why = "no_name"       // no server has this name
	Blocked      Why = "blocked"       // the guard doesn't let us go there
	NoConnection Why = "no_connection" // nothing takes the connection
	NoTLS        Why = "no_tls"        // the server doesn't do TLS, or not like this
	UnknownCA    Why = "unknown_ca"    // the certificate is from an authority that nobody here knows
	WrongName    Why = "wrong_name"    // the certificate is for another server
	Expired      Why = "expired"       // the certificate isn't good any more, or not yet
	Refused      Why = "refused"       // the name or the password is wrong, or the account can't sign in
	MustChange   Why = "must_change"   // the password is right, but has expired or has to be changed
	NoRight      Why = "no_right"      // the service account may not do that
	WrongBase    Why = "wrong_base"    // the base isn't in this directory
	NoEntry      Why = "no_entry"      // there's no such entry
	NoID         Why = "no_id"         // the directory doesn't say what never changes about an entry
	OnlyMail     Why = "only_mail"     // it's a group for mail, which gives nobody any rights
	OtherGroup   Why = "other_group"   // it's a kind of group that doesn't say who's in it with member
	Unsupported  Why = "unsupported"   // this kind of directory doesn't support this operation yet
	Broken       Why = "broken"        // the server's answer made no sense, was too long, or never came
)

// Error is a failure. Code is Active Directory's own number for why it refused somebody, or 0.
type Error struct {
	Why  Why
	Code uint32
	// cause is for tests. It isn't part of the text, which could have a server's words in it.
	cause error
}

func (e *Error) Error() string {
	if e.Code != 0 {
		return fmt.Sprintf("directory: %s (%x)", e.Why, e.Code)
	}
	return "directory: " + string(e.Why)
}

// WhyOf returns why something failed, or "" for nil.
func WhyOf(err error) Why {
	var e *Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &e):
		return e.Why
	}
	return Broken
}

// limited cuts a connection once a question has got too long an answer.
type limited struct {
	net.Conn
	left atomic.Int64
}

var errLong = errors.New("directory: the answer is too long")

func newLimited(c net.Conn) *limited {
	l := &limited{Conn: c}
	l.next()
	return l
}

// Read implements net.Conn.
func (l *limited) Read(b []byte) (int, error) {
	n, err := l.Conn.Read(b)
	if l.left.Add(-int64(n)) < 0 {
		_ = l.Close()
		return 0, errLong
	}
	return n, err //nolint:wrapcheck // it's a net.Conn
}

// next is for the next question.
func (l *limited) next() { l.nextLimit(maxAnswer) }

// nextLimit sets the wire byte limit for one larger read, such as a paged computer search.
func (l *limited) nextLimit(n int64) { l.left.Store(n) }

// Session is a connection to one server, on which the service account has signed in or nobody has.
type Session struct {
	d *Directory
	// Server is the one of the settings, and address the very address that it had.
	Server, address string
	conn            *ldap.Conn
	limit           *limited
}

// Close ends it.
func (s *Session) Close() { _ = s.conn.Close() }

// Connect connects to the first server that takes it, beginning with the one called first if that's one of them.
// Nothing about anybody has been sent then.
func (d *Directory) Connect(ctx context.Context, first string) (*Session, error) {
	servers := slices.Clone(d.Servers)
	if i := slices.Index(servers, first); i > 0 {
		servers[0], servers[i] = servers[i], servers[0]
	}
	var problem error
	for _, server := range servers {
		s, err := d.connectTo(ctx, server, "")
		if err == nil {
			return s, nil
		}
		// What's most worth knowing is what the first one said.
		if problem == nil {
			problem = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, problem
}

// ConnectTo connects to one server.
func (d *Directory) ConnectTo(ctx context.Context, server string) (*Session, error) {
	return d.connectTo(ctx, server, "")
}

// connectTo connects to a server, at a certain address of its name if that isn't empty.
func (d *Directory) connectTo(ctx context.Context, server, address string) (*Session, error) {
	host, port, err := d.split(server)
	if err != nil {
		return nil, err
	}
	if address == "" {
		address = net.JoinHostPort(host, strconv.Itoa(int(port)))
	}
	if d.guard == nil {
		return nil, &Error{Why: Blocked} // nothing says where we may go, so it's nowhere
	}
	ctx, cancel := context.WithTimeout(ctx, perServer)
	defer cancel()
	raw, err := d.guard.DialOnly(ctx, address, 389, 636)
	if err != nil {
		return nil, connecting(err)
	}
	if until, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(until)
	}
	config := d.guard.TLS(host).Clone()
	if d.CA != "" {
		if config.RootCAs, err = d.roots(); err != nil {
			_ = raw.Close()
			return nil, err
		}
	}
	s := &Session{d: d, Server: server, address: raw.RemoteAddr().String(), limit: newLimited(raw)}
	if d.StartTLS {
		s.conn = ldap.NewConn(s.limit, false)
		s.conn.SetTimeout(perServer)
		s.conn.Start()
		if err := s.conn.StartTLS(config); err != nil {
			s.Close()
			return nil, securing(err)
		}
	} else {
		over := tls.Client(s.limit, config)
		if err := over.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, securing(err)
		}
		s.conn = ldap.NewConn(over, true)
		s.conn.Start()
	}
	_ = raw.SetDeadline(time.Time{})
	s.conn.SetTimeout(askFor)
	return s, nil
}

func connecting(err error) error {
	var dns *net.DNSError
	var blocked *outbound.BlockedError
	switch {
	case errors.As(err, &dns) && dns.IsNotFound:
		return &Error{Why: NoName, cause: err}
	case errors.As(err, &blocked):
		return &Error{Why: Blocked, cause: err}
	}
	return &Error{Why: NoConnection, cause: err}
}

// securing says why there's no TLS. The library wraps what crypto/tls says, but not always so that it can be
// unwrapped.
func securing(err error) error {
	why := NoTLS
	var unknown x509.UnknownAuthorityError
	var name x509.HostnameError
	var bad x509.CertificateInvalidError
	inner := err
	var l *ldap.Error
	if errors.As(err, &l) && l.Err != nil {
		inner = l.Err
	}
	switch {
	case errors.As(inner, &unknown):
		why = UnknownCA
	case errors.As(inner, &name):
		why = WrongName
	case errors.As(inner, &bad) && bad.Reason == x509.Expired:
		why = Expired
	case errors.As(inner, &bad):
		why = UnknownCA
	// go-ldap's StartTLS formats the handshake error with %v instead of %w, losing error unwrapping.
	case strings.Contains(inner.Error(), "certificate signed by unknown authority"):
		why = UnknownCA
	case strings.Contains(inner.Error(), "certificate is valid for"):
		why = WrongName
	case strings.Contains(inner.Error(), "certificate has expired or is not yet valid"):
		why = Expired
	}
	return &Error{Why: why, cause: err}
}

// asking turns what the library says into one of ours.
func asking(err error) error {
	why := Broken
	switch {
	case err == nil:
		return nil
	case ldap.IsErrorAnyOf(err, ldap.LDAPResultInvalidCredentials, ldap.LDAPResultInappropriateAuthentication, ldap.LDAPResultUnwillingToPerform, ldap.LDAPResultConstraintViolation, ldap.LDAPResultStrongAuthRequired, ldap.LDAPResultConfidentialityRequired, ldap.ErrorEmptyPassword):
		why = Refused
	case ldap.IsErrorAnyOf(err, ldap.LDAPResultInsufficientAccessRights, ldap.LDAPResultOperationsError):
		// Active Directory says the second one to somebody who isn't signed in.
		why = NoRight
	case ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject):
		why = NoEntry
	}
	return &Error{Why: why, Code: codeIn(err), cause: err}
}

// codes are Active Directory's numbers for why somebody can't sign in: Windows' own error codes.
var codes = map[uint32]string{
	0x525: "there's no such account", 0x52e: "the name or the password is wrong, or the account is in the group Protected Users, whose members can't sign in like this", 0x52f: "the account isn't allowed to sign in like this", 0x530: "it's outside of the hours", 0x531: "it isn't allowed from here",
	0x532: "the password has expired", 0x533: "the account is disabled", 0x701: "the account has expired", 0x773: "the password has to be changed", 0x775: "the account is locked",
}

// Meaning says what a code means, or "" for one that isn't on the list.
func Meaning(code uint32) string { return codes[code] }

// codeIn finds the number after "data" in what Active Directory says. The rest of that text is nobody's business.
func codeIn(err error) uint32 {
	var l *ldap.Error
	if !errors.As(err, &l) || l.ResultCode != ldap.LDAPResultInvalidCredentials || l.Err == nil {
		return 0
	}
	_, after, found := strings.Cut(l.Err.Error(), ", data ")
	if !found {
		return 0
	}
	digits, _, _ := strings.Cut(after, ",")
	n, problem := strconv.ParseUint(strings.TrimSpace(digits), 16, 32)
	if problem != nil || codes[uint32(n)] == "" {
		return 0
	}
	return uint32(n)
}

// SignIn signs the service account in.
func (s *Session) SignIn() error {
	if s.d.password == "" {
		return &Error{Why: Refused} // an empty one can be answered with success, and means nobody
	}
	s.limit.next()
	return asking(s.conn.Bind(s.d.BindDN, s.d.password))
}

// search asks one question. More than most entries are a mistake. It never follows a referral to another server.
func (s *Session) search(ctx context.Context, base string, scope, most int, filter string, attributes ...string) ([]*ldap.Entry, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, &Error{Why: Broken, cause: err}
	}
	s.limit.next()
	r, err := s.conn.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, most, int(askFor/time.Second), false, filter, attributes, nil))
	if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) && r != nil {
		return r.Entries, true, nil
	}
	if err != nil {
		return nil, false, asking(err)
	}
	return r.Entries, false, nil
}

// suffix returns the top entry of the part of the directory that the base is in.
func (s *Session) suffix(ctx context.Context) (string, error) {
	list, _, err := s.search(ctx, "", ldap.ScopeBaseObject, 1, "(objectClass=*)", "defaultNamingContext", "namingContexts")
	if err != nil {
		return "", err
	}
	if len(list) != 1 {
		return "", &Error{Why: NoID}
	}
	suffix := list[0].GetAttributeValue("defaultNamingContext")
	if s.d.Base == "" {
		if suffix == "" {
			return "", &Error{Why: NoEntry}
		}
		if dn, err := ldap.ParseDN(suffix); err != nil || len(dn.RDNs) == 0 || !fits(suffix) {
			return "", &Error{Why: Broken}
		}
		return suffix, nil
	}
	suffixes := []string{suffix}
	if suffix == "" {
		suffixes = list[0].GetAttributeValues("namingContexts")
	}
	if suffix = suffixOf(s.d.Base, suffixes); suffix == "" {
		if !slices.ContainsFunc(suffixes, func(one string) bool { return one != "" }) {
			return "", &Error{Why: NoEntry}
		}
		return "", &Error{Why: WrongBase}
	}
	return suffix, nil
}

// Root returns the permanent ID of the directory itself, by which people of different ones are told apart. All of
// its servers say the same.
func (s *Session) Root(ctx context.Context) (string, error) {
	suffix, err := s.suffix(ctx)
	if err != nil {
		return "", err
	}
	if s.d.Kind == FreeIPA {
		// Its suffix has no ID that everybody may read. Those of people are unique by themselves.
		return strings.ToLower(suffix), nil
	}
	list, _, err := s.search(ctx, suffix, ldap.ScopeBaseObject, 1, "(objectClass=*)", kinds[s.d.Kind].id)
	if err != nil {
		return "", err
	}
	if len(list) != 1 {
		return "", &Error{Why: NoEntry}
	}
	return s.idOf(list[0])
}

// suffixOf returns the longest of the suffixes that the base is in.
func suffixOf(base string, suffixes []string) (best string) {
	in, err := ldap.ParseDN(base)
	if err != nil {
		return ""
	}
	for _, one := range suffixes {
		dn, err := ldap.ParseDN(one)
		if err == nil && len(dn.RDNs) > 0 && (dn.EqualFold(in) || dn.AncestorOfFold(in)) && len(one) > len(best) {
			best = one
		}
	}
	return best
}

// idOf returns what never changes about an entry.
func (s *Session) idOf(e *ldap.Entry) (string, error) {
	raw := e.GetRawAttributeValues(kinds[s.d.Kind].id)
	if len(raw) != 1 {
		return "", &Error{Why: NoID}
	}
	if s.d.Kind == ActiveDirectory {
		if len(raw[0]) != 16 {
			return "", &Error{Why: NoID}
		}
		return guid(raw[0]), nil
	}
	id := strings.ToLower(string(raw[0]))
	if id == "" || len(id) > 64 || strings.ContainsFunc(id, func(r rune) bool { return !strings.ContainsRune("0123456789abcdef-", r) }) {
		return "", &Error{Why: NoID}
	}
	return id, nil
}

// guid writes 16 bytes as Microsoft does: the first three parts have their last byte first (MS-DTYP, 2.3.4.2).
func guid(b []byte) string {
	var out [16]byte
	copy(out[:], b)
	binary.BigEndian.PutUint32(out[0:], binary.LittleEndian.Uint32(b[0:]))
	binary.BigEndian.PutUint16(out[4:], binary.LittleEndian.Uint16(b[4:]))
	binary.BigEndian.PutUint16(out[6:], binary.LittleEndian.Uint16(b[6:]))
	h := hex.EncodeToString(out[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// People says what the service account gets to see of the people below the base.
type People struct {
	// Found is how many of them it looked at, and More whether there are others.
	Found int
	More  bool
	// WithoutID, WithoutState and WithoutChange are how many of those it sees no permanent ID of, nothing that says
	// whether they're disabled, and not when their password was changed.
	WithoutID, WithoutState, WithoutChange int
	// WithoutEnd is how many it doesn't see of until when their password is good. It's only for FreeIPA.
	WithoutEnd int
}

// looked is how many people Look looks at.
const looked = 20

// Look looks at a few people below the base.
func (s *Session) Look(ctx context.Context) (People, error) {
	k := kinds[s.d.Kind]
	list, more, err := s.search(ctx, s.d.Base, ldap.ScopeWholeSubtree, looked, k.person, append(slices.DeleteFunc([]string{k.id, k.changed, k.ends}, func(name string) bool { return name == "" }), k.state...)...)
	if err != nil {
		return People{}, err
	}
	p := People{Found: len(list), More: more}
	for _, e := range list {
		if _, err := s.idOf(e); err != nil {
			p.WithoutID++
		}
		missing := func(name string) bool { return e.GetAttributeValue(name) == "" }
		// Everybody in Active Directory has all of them. In the others, they're only there if there's something to say.
		if s.d.Kind == ActiveDirectory && slices.ContainsFunc(k.state, missing) || !slices.ContainsFunc(k.state, func(name string) bool { return !missing(name) }) {
			p.WithoutState++
		}
		if e.GetAttributeValue(k.changed) == "" {
			p.WithoutChange++
		}
		if k.ends != "" && missing(k.ends) {
			p.WithoutEnd++
		}
	}
	return p, nil
}

// Lockout is what a domain does about wrong passwords. Known is false if it doesn't say.
type Lockout struct {
	Known bool
	// After is how many lock an account, and 0 means never. Window is how long it has to be quiet before it
	// counts from the beginning again, and 0 means that it never does by itself.
	After  int
	Window time.Duration
}

// Lockout asks Active Directory. The other kinds have that in a policy that can be anywhere.
func (s *Session) Lockout(ctx context.Context) (Lockout, error) {
	if s.d.Kind != ActiveDirectory {
		return Lockout{}, nil
	}
	list, _, err := s.search(ctx, "", ldap.ScopeBaseObject, 1, "(objectClass=*)", "defaultNamingContext")
	if err != nil || len(list) != 1 {
		return Lockout{}, err
	}
	if list, _, err = s.search(ctx, list[0].GetAttributeValue("defaultNamingContext"), ldap.ScopeBaseObject, 1, "(objectClass=*)", "lockoutThreshold", "lockOutObservationWindow"); err != nil || len(list) != 1 {
		return Lockout{}, err
	}
	after, err := strconv.Atoi(list[0].GetAttributeValue("lockoutThreshold"))
	if err != nil || after < 0 {
		return Lockout{}, nil //nolint:nilerr // it doesn't say, or nobody may read it
	}
	if after == 0 {
		return Lockout{Known: true}, nil // it never does, whatever the window says
	}
	// It's a negative number of 100 nanoseconds. The smallest there is means never.
	ticks, err := strconv.ParseInt(list[0].GetAttributeValue("lockOutObservationWindow"), 10, 64)
	if err == nil && ticks == math.MinInt64 {
		ticks = 0
	}
	if err != nil || ticks > 0 || ticks < -int64(10*365*24*time.Hour/100) {
		return Lockout{}, nil //nolint:nilerr // the same
	}
	return Lockout{true, after, time.Duration(-ticks) * 100}, nil
}
