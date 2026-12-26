package directory

import (
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"
)

// Reading computer entries from a directory, paged and bounded. Nothing is written there, and no
// passwords, LAPS attributes, groups or people are ever requested with them. Active Directory is implemented
// first behind ComputerReader; other directory kinds can join later.

const (
	// DefaultComputerPageSize is how many computers each RFC 2696 page asks for: safely below
	// Active Directory's default MaxPageSize of 1,000.
	DefaultComputerPageSize = 500
	// MaxComputerPageSize is the largest page size a caller can ask for.
	MaxComputerPageSize = 1000
	// MaxComputers is the most computers a single read returns, to bound memory and run time.
	MaxComputers = 50_000
	// DefaultComputerPagePause keeps large paged reads gentle on a domain controller.
	DefaultComputerPagePause = 50 * time.Millisecond

	computerPageTimeout  = 15 * time.Second
	maxComputerPageBytes = 4 << 20
	maxCookieBytes       = 4 << 10
	maxEmptyPages        = 3

	maxHostName     = 253
	maxComputerName = 128
	maxOS           = 128
)

// ComputerReader reads computer entries from a directory.
type ComputerReader interface {
	ReadComputers(ctx context.Context, opts ComputerOptions, fn func(Computer) error) (ComputerRead, error)
}

var _ ComputerReader = (*Session)(nil)

// computerKind holds the search filter and explicit attribute allow-list for a supported directory kind.
// Every list names only the attributes needed for computer inventory: never '*', '+', LAPS,
// passwords, keys, delegation, groups, people or mS-DS-CreatorSID.
type computerKind struct {
	filter     string
	attributes []string
}

var computerKinds = map[Kind]computerKind{
	ActiveDirectory: {
		// Keep the LDAP filter indexed; interdomain trust accounts (0x800) are filtered in Go.
		filter: "(objectCategory=computer)",
		attributes: []string{
			"objectGUID", "objectSid", "dNSHostName", "cn", "sAMAccountName",
			"operatingSystem", "operatingSystemVersion", "lastLogonTimestamp",
			"pwdLastSet", "whenCreated", "userAccountControl",
		},
	},
}

// ComputerAttributes returns a copy of the exact attributes requested when reading computers
// from a directory of this kind, or nil if that kind isn't supported yet.
func ComputerAttributes(k Kind) []string { return slices.Clone(computerKinds[k].attributes) }

// CleanForComputers validates settings for reading computer entries. Unlike Settings.Clean for
// signing in, Active Directory accepts a UPN (name@domain) as well as a distinguished name, and
// Base may be empty to read the whole domain (defaultNamingContext).
func (s Settings) CleanForComputers() (Settings, error) {
	if _, ok := computerKinds[s.Kind]; !ok {
		return s, invalid("kind", "only Active Directory directories can be read for computers right now")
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
	s.BindDN = strings.TrimSpace(s.BindDN)
	if !isValidBindLogin(s.BindDN) {
		return s, invalid("bind_dn", "the login has to be name@domain (such as panoptes@example.com) or a distinguished name")
	}
	s.Base = strings.TrimSpace(s.Base)
	if s.Base != "" {
		if dn, err := ldap.ParseDN(s.Base); err != nil || len(dn.RDNs) == 0 || !fits(s.Base) {
			return s, invalid("base", "the base has to be a distinguished name, such as OU=Workstations,DC=example,DC=com")
		}
	}
	return s, nil
}

func isValidBindLogin(s string) bool {
	if s == "" || !fits(s) {
		return false
	}
	if dn, err := ldap.ParseDN(s); err == nil && len(dn.RDNs) > 0 {
		return true
	}
	return isUPN(s)
}

// isUPN reports whether s looks like an Active Directory userPrincipalName (name@domain).
func isUPN(s string) bool {
	if !fits(s) || strings.ContainsFunc(s, unicode.IsSpace) || strings.ContainsRune(s, '\\') {
		return false
	}
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || len(local) > 256 || domain == "" || len(domain) > 253 || strings.Contains(domain, "@") {
		return false
	}
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return false
	}
	return !strings.ContainsFunc(domain, func(r rune) bool {
		return r > unicode.MaxASCII || !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '.'
	})
}

// Computer is one computer entry read from a directory. Only ID never changes.
type Computer struct {
	// ID is the directory's permanent ID (objectGUID on Active Directory).
	ID string
	// SID is Active Directory's objectSid (S-1-5-21-...).
	SID string
	// DN is the entry's distinguished name, cleaned and bounded.
	DN string
	// HostName is dNSHostName, lowercased and without a trailing dot, or empty if invalid or >253 bytes.
	HostName string
	// CN is the canonical short name, cleaned and bounded.
	CN string
	// Account is sAMAccountName without its trailing '$', cleaned and bounded.
	Account string
	// OS and OSVersion are what the computer told the directory it runs.
	OS, OSVersion string
	// LastLogon is Active Directory's replicated lastLogonTimestamp, or zero when absent.
	LastLogon time.Time
	// PwdLastSet is when the computer last rotated its machine account password, or zero when unset.
	PwdLastSet time.Time
	// Created is whenCreated, or zero when absent.
	Created time.Time
	// Disabled reports whether the computer account is disabled in the directory. StateUnknown is that it doesn't say.
	Disabled, StateUnknown bool
}

// ComputerOptions tunes a paged read of computers. Zero values pick safe defaults.
type ComputerOptions struct {
	// PageSize is entries per RFC 2696 page (default DefaultComputerPageSize, capped at MaxComputerPageSize).
	PageSize int
	// Limit stops after this many computers (default MaxComputers, capped at MaxComputers).
	Limit int
	// Pause waits between pages. Zero uses DefaultComputerPagePause; any negative value disables pausing.
	Pause time.Duration
}

// ComputerRead summarizes one paged read of computers.
type ComputerRead struct {
	// Count is how many distinct valid computers were delivered.
	Count int
	// Skipped is how many entries were skipped in total (TrustSkipped + InvalidSkipped).
	Skipped int
	// TrustSkipped is how many entries were interdomain trust accounts (0x800), which are expected.
	TrustSkipped int
	// InvalidSkipped is how many entries lacked a valid permanent ID or DN; a non-zero value makes the read incomplete.
	InvalidSkipped int
	// Duplicates is how many entries repeated an already-delivered permanent ID in this read.
	Duplicates int
	// Pages is how many paged search round-trips completed.
	Pages int
	// Truncated is true when the directory had more computers than Limit or the page cap.
	// Callers must treat a truncated read as incomplete and never mark unseen computers gone.
	Truncated bool
}

// ReadComputers streams every computer below the session's base using RFC 2696 Simple Paged Results,
// delivering each distinct valid entry to fn. It never buffers the whole result set in memory.
func (s *Session) ReadComputers(ctx context.Context, opts ComputerOptions, fn func(Computer) error) (ComputerRead, error) {
	var read ComputerRead
	ck, ok := computerKinds[s.d.Kind]
	if !ok {
		return read, &Error{Why: Unsupported}
	}
	if err := ctx.Err(); err != nil {
		return read, &Error{Why: Broken, cause: err}
	}
	base := s.d.Base
	if base == "" {
		var err error
		base, err = s.suffix(ctx)
		if err != nil {
			return read, err
		}
	}
	pageSize := opts.PageSize
	switch {
	case pageSize <= 0:
		pageSize = DefaultComputerPageSize
	case pageSize > MaxComputerPageSize:
		pageSize = MaxComputerPageSize
	}
	limit := opts.Limit
	if limit <= 0 || limit > MaxComputers {
		limit = MaxComputers
	}
	pause := opts.Pause
	switch {
	case pause == 0:
		pause = DefaultComputerPagePause
	case pause < 0:
		pause = 0
	}

	s.conn.SetTimeout(computerPageTimeout)
	defer s.conn.SetTimeout(askFor)
	stop := context.AfterFunc(ctx, s.Close)
	defer stop()

	paging := ldap.NewControlPaging(uint32(pageSize)) //nolint:gosec // bounded to MaxComputerPageSize
	seenIDs := map[string]struct{}{}
	emptyPages := 0
	rawSeen := 0
	maxRaw := limit + max(limit, 1000)
	maxPages := limit/max(1, pageSize) + 200
	if maxPages < 200 {
		maxPages = 200
	}

	for {
		if err := ctx.Err(); err != nil {
			return read, &Error{Why: Broken, cause: err}
		}
		if read.Pages > 0 && pause > 0 {
			timer := time.NewTimer(pause)
			select {
			case <-ctx.Done():
				timer.Stop()
				return read, &Error{Why: Broken, cause: ctx.Err()}
			case <-timer.C:
			}
		}
		s.limit.nextLimit(maxComputerPageBytes)
		req := ldap.NewSearchRequest(
			base,
			ldap.ScopeWholeSubtree,
			ldap.NeverDerefAliases,
			0, // RFC 2696 paging controls each page; Limit caps the whole read.
			int(computerPageTimeout/time.Second),
			false,
			ck.filter,
			ck.attributes,
			[]ldap.Control{paging},
		)
		res, err := s.conn.Search(req)
		if err != nil {
			if ctx.Err() != nil {
				return read, &Error{Why: Broken, cause: ctx.Err()}
			}
			a := asking(err)
			if WhyOf(a) == NoEntry {
				return read, &Error{Why: WrongBase, cause: err}
			}
			return read, a
		}
		read.Pages++
		var nextCookie []byte
		paged := false
		if pc, ok := ldap.FindControl(res.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging); ok {
			nextCookie, paged = pc.Cookie, true
		}
		if !paged && (read.Pages > 1 || len(res.Entries) >= pageSize) {
			// Only an empty cookie says that this was the last page. Without one, there could be others.
			return read, &Error{Why: Broken}
		}
		if len(res.Entries) == 0 {
			emptyPages++
			if len(nextCookie) > 0 && emptyPages > maxEmptyPages {
				s.abandonPaging(base, ck.filter, ck.attributes, nextCookie)
				return read, &Error{Why: Broken}
			}
		} else {
			emptyPages = 0
		}
		for _, e := range res.Entries {
			rawSeen++
			if rawSeen > maxRaw {
				s.abandonPaging(base, ck.filter, ck.attributes, nextCookie)
				return read, &Error{Why: Broken}
			}
			c, skip := s.computer(e)
			if skip != skipNone {
				read.Skipped++
				if skip == skipTrust {
					read.TrustSkipped++
				} else {
					read.InvalidSkipped++
				}
				continue
			}
			if _, dup := seenIDs[c.ID]; dup {
				read.Duplicates++
				continue
			}
			if read.Count >= limit {
				read.Truncated = true
				s.abandonPaging(base, ck.filter, ck.attributes, nextCookie)
				return read, nil
			}
			seenIDs[c.ID] = struct{}{}
			read.Count++
			if fn != nil {
				if err := fn(c); err != nil {
					s.abandonPaging(base, ck.filter, ck.attributes, nextCookie)
					return read, err
				}
			}
		}
		if len(nextCookie) == 0 {
			return read, nil
		}
		// Stateful LDAP servers (including Samba AD DC) reuse the same opaque cursor GUID cookie
		// across pages, so loop protection relies on emptyPages, rawSeen (including duplicates),
		// maxPages, and maxCookieBytes rather than assuming cookies change every page.
		if len(nextCookie) > maxCookieBytes {
			return read, &Error{Why: Broken}
		}
		if read.Pages >= maxPages {
			read.Truncated = true
			s.abandonPaging(base, ck.filter, ck.attributes, nextCookie)
			return read, nil
		}
		paging.SetCookie(nextCookie)
	}
}

// abandonPaging tells the server to drop its RFC 2696 search cursor when we stop early.
func (s *Session) abandonPaging(base, filter string, attributes []string, cookie []byte) {
	if len(cookie) == 0 {
		return
	}
	ctrl := ldap.NewControlPaging(0)
	ctrl.SetCookie(cookie)
	s.limit.next()
	s.conn.SetTimeout(askFor)
	_, _ = s.conn.Search(ldap.NewSearchRequest(
		base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, int(askFor/time.Second), false,
		filter, attributes, []ldap.Control{ctrl},
	))
}

type skipReason uint8

const (
	skipNone skipReason = iota
	skipTrust
	skipInvalid
)

func (s *Session) computer(e *ldap.Entry) (Computer, skipReason) {
	const (
		accountDisable          = 2
		interdomainTrustAccount = 2048
	)
	disabled, unknown := false, true
	if control, err := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64); err == nil {
		if control&interdomainTrustAccount != 0 {
			return Computer{}, skipTrust
		}
		disabled, unknown = control&accountDisable != 0, false
	}
	id, err := s.idOf(e)
	if err != nil {
		return Computer{}, skipInvalid
	}
	dn := cleanText(e.DN, maxText)
	if dn == "" {
		return Computer{}, skipInvalid
	}
	c := Computer{ID: id, DN: dn, Disabled: disabled, StateUnknown: unknown}
	if raw := e.GetRawAttributeValues("objectSid"); len(raw) == 1 {
		if parsed, err := sid(raw[0]); err == nil {
			c.SID = parsed
		}
	}
	c.HostName = cleanHostName(e.GetAttributeValue("dNSHostName"))
	c.CN = cleanText(e.GetAttributeValue("cn"), maxComputerName)
	c.Account = cleanAccount(e.GetAttributeValue("sAMAccountName"))
	c.OS = cleanText(e.GetAttributeValue("operatingSystem"), maxOS)
	c.OSVersion = cleanText(e.GetAttributeValue("operatingSystemVersion"), maxOS)
	c.LastLogon = dropFuture(adTimestamp(e.GetAttributeValue("lastLogonTimestamp")), time.Now())
	c.PwdLastSet = dropFuture(adTimestamp(e.GetAttributeValue("pwdLastSet")), time.Now())
	c.Created = dropFuture(generalized(e.GetAttributeValue("whenCreated")), time.Now())
	return c, skipNone
}

// dropFuture rejects timestamps more than 24 hours ahead of now so skewed or hostile AD
// attributes cannot poison version dates or display.
func dropFuture(t, now time.Time) time.Time {
	if t.IsZero() || t.After(now.Add(24*time.Hour)) {
		return time.Time{}
	}
	return t
}

// cleanText strips invalid UTF-8, control characters and bidi controls, trims space, and caps runes.
func cleanText(s string, most int) string {
	return cut(strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) && !unicode.Is(unicode.Bidi_Control, r) {
			return r
		}
		return -1
	}, strings.ToValidUTF8(s, ""))), most)
}

// cleanHostName normalizes a DNS hostname and enforces strict ASCII DNS label rules:
// dot-separated 1–63 byte labels of [a-z0-9-_], no empty labels, <=253 bytes total.
// Non-ASCII homoglyphs or malformed names are dropped rather than truncated.
func cleanHostName(s string) string {
	s = strings.TrimSpace(s)
	if !utf8.ValidString(s) {
		return ""
	}
	s = strings.TrimRight(s, ".")
	if s == "" || len(s) > maxHostName {
		return ""
	}
	s = strings.ToLower(s)
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for i := range len(label) {
			b := label[i]
			if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '-' && b != '_' {
				return ""
			}
		}
	}
	return s
}

// cleanAccount cleans sAMAccountName and strips the single trailing '$' of a machine account.
func cleanAccount(s string) string {
	cleaned := cleanText(s, maxComputerName+1)
	cleaned = strings.TrimSuffix(cleaned, "$")
	return cut(strings.TrimSpace(cleaned), maxComputerName)
}

// adTimestamp decodes a Windows FILETIME attribute (lastLogonTimestamp or pwdLastSet) into UTC,
// returning zero for unset, sentinel, or out-of-range values.
func adTimestamp(raw string) time.Time {
	const (
		minTicks = 11644473600 * 1e7 // 1970-01-01T00:00:00Z
		maxTicks = 18902592000 * 1e7 // 2200-01-01T00:00:00Z
	)
	n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || n < minTicks || n > maxTicks || n == math.MaxInt64 {
		return time.Time{}
	}
	return fileTime(n)
}
