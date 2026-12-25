package directory

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-ldap/ldap/v3"
)

const (
	// maxTyped is how long a name can be that somebody signs in with.
	maxTyped = 256
	// maxPassword is how much of a password goes to a directory. None takes more.
	maxPassword = 1000
)

// Person is somebody in the directory. Only the ID says who it is. The others can change, and somebody else can
// have them later.
type Person struct {
	ID, DN string
	// Username, Name and Email are only for showing.
	Username, Name, Email string
	// Off means that the directory says that they're disabled or have expired. Known is false if it doesn't say
	// either way, which can mean that the service account may not read it.
	Off, Known bool
	// Changed is when their password was changed last, or zero if nobody knows.
	Changed time.Time
	// Reset means that somebody else has set their password, and they have to choose another one at the next sign-in.
	// Only Active Directory says it like this, and it doesn't say since when.
	Reset bool
	// expired means that their password isn't good any more.
	expired bool
}

func (k names) wanted() []string {
	all := append([]string{k.id, k.changed, "displayName", "cn", "mail"}, append(slices.Clone(k.login), k.state...)...)
	if k.ends != "" {
		all = append(all, k.ends)
	}
	return all
}

// Find looks for whoever signs in with a name. It's NoEntry if there's nobody, or more than one: a name of one
// person can be another's in another attribute.
func (s *Session) Find(ctx context.Context, typed string) (*Person, error) {
	typed = strings.TrimSpace(typed)
	if domain, name, found := strings.Cut(typed, `\`); found {
		if s.d.Domain == "" || !strings.EqualFold(domain, s.d.Domain) {
			return nil, &Error{Why: NoEntry}
		}
		typed = name
	}
	if typed == "" || len(typed) > maxTyped || !fits(typed) {
		return nil, &Error{Why: NoEntry}
	}
	k := kinds[s.d.Kind]
	var any strings.Builder
	for _, name := range k.login {
		any.WriteString("(" + name + "=" + ldap.EscapeFilter(typed) + ")")
	}
	return s.one(ctx, "(|"+any.String()+")")
}

// ByID looks for whoever has a permanent ID, whatever they're called by now. It's NoEntry if nobody below the base
// has it.
func (s *Session) ByID(ctx context.Context, id string) (*Person, error) {
	value := ldap.EscapeFilter(id)
	if s.d.Kind == ActiveDirectory {
		raw, err := rawGUID(id)
		if err != nil {
			return nil, err
		}
		var escaped strings.Builder
		for _, b := range raw {
			escaped.WriteString(`\` + hex.EncodeToString([]byte{b}))
		}
		value = escaped.String()
	}
	p, err := s.one(ctx, "("+kinds[s.d.Kind].id+"="+value+")")
	if err != nil {
		return nil, err
	}
	if p.ID != id {
		return nil, &Error{Why: Broken}
	}
	return p, nil
}

// rawGUID is the opposite of guid.
func rawGUID(id string) ([]byte, error) {
	b, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	if err != nil || len(b) != 16 {
		return nil, &Error{Why: NoEntry}
	}
	binary.LittleEndian.PutUint32(b[0:], binary.BigEndian.Uint32(bytes.Clone(b[0:4])))
	binary.LittleEndian.PutUint16(b[4:], binary.BigEndian.Uint16(bytes.Clone(b[4:6])))
	binary.LittleEndian.PutUint16(b[6:], binary.BigEndian.Uint16(bytes.Clone(b[6:8])))
	return b, nil
}

// one returns the only person below the base that a filter finds.
func (s *Session) one(ctx context.Context, filter string) (*Person, error) {
	k := kinds[s.d.Kind]
	list, more, err := s.search(ctx, s.d.Base, ldap.ScopeWholeSubtree, 2, "(&"+k.person+filter+")", k.wanted()...)
	switch {
	case err != nil:
		if WhyOf(err) == NoEntry {
			// It's the base that isn't there. That says nothing about anybody.
			return nil, &Error{Why: Broken, cause: err}
		}
		return nil, err
	case len(list) != 1 || more:
		return nil, &Error{Why: NoEntry}
	}
	return s.person(list[0])
}

func (s *Session) person(e *ldap.Entry) (*Person, error) {
	id, err := s.idOf(e)
	if err != nil {
		return nil, err
	}
	if e.DN == "" || !fits(e.DN) {
		return nil, &Error{Why: Broken}
	}
	p := &Person{ID: id, DN: e.DN, Name: shown(e.GetAttributeValue("displayName")), Email: shown(e.GetAttributeValue("mail"))}
	if p.Name == "" {
		p.Name = shown(e.GetAttributeValue("cn"))
	}
	// The last one is the short name.
	for _, name := range kinds[s.d.Kind].login {
		if v := shown(e.GetAttributeValue(name)); v != "" {
			p.Username = v
		}
	}
	now := time.Now()
	switch s.d.Kind {
	case ActiveDirectory:
		const accountDisable = 2
		control, err := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64)
		ends, problem := strconv.ParseInt(e.GetAttributeValue("accountExpires"), 10, 64)
		p.Off = err == nil && control&accountDisable != 0 || problem == nil && ends != 0 && ends != math.MaxInt64 && !fileTime(ends).After(now)
		p.Known = p.Off || err == nil && problem == nil
		if n, err := strconv.ParseInt(e.GetAttributeValue("pwdLastSet"), 10, 64); err == nil {
			// 0 stands for "has to be changed at the next sign-in".
			// https://learn.microsoft.com/windows/win32/adschema/a-pwdlastset
			if p.Reset = n == 0; n > 0 {
				p.Changed = fileTime(n)
			}
		}
	case OpenLDAP:
		p.Off = e.GetAttributeValue("pwdAccountLockedTime") == "000001010000Z" // for good, by an administrator
		p.Known = true                                                         // it's only there if there's something to say
		p.Changed = generalized(e.GetAttributeValue("pwdChangedTime"))
	case FreeIPA:
		ends := generalized(e.GetAttributeValue("krbPrincipalExpiration"))
		p.Off = strings.EqualFold(e.GetAttributeValue("nsAccountLock"), "TRUE") || !ends.IsZero() && !ends.After(now)
		p.Known = true
		p.Changed = generalized(e.GetAttributeValue("krbLastPwdChange"))
		until := generalized(e.GetAttributeValue("krbPasswordExpiration"))
		// One that somebody else has set is good until the moment when it was set. By a clock of ours that's behind, that
		// moment could still be ahead.
		p.expired = !until.IsZero() && (!until.After(now) || !until.After(p.Changed))
	}
	return p, nil
}

// fileTime reads Windows' time: how many 100 nanoseconds have passed since 1601.
func fileTime(n int64) time.Time {
	const until1970 = 11644473600
	return time.Unix(n/1e7-until1970, n%1e7*100).UTC()
}

// generalized reads a time such as 20261224180000Z, or returns zero.
func generalized(s string) time.Time {
	s, _, _ = strings.Cut(strings.TrimSuffix(s, "Z"), ".")
	t, err := time.Parse("20060102150405", s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// shown makes a line out of what a directory says, which can be anything.
func shown(s string) string {
	return cut(strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, strings.ToValidUTF8(s, ""))), 200)
}

// AnybodyElse reports whether the same question that didn't find somebody finds anybody else below the base. If it
// doesn't, that somebody isn't there says nothing: the service account may have lost its rights.
func (s *Session) AnybodyElse(ctx context.Context, id string) (bool, error) {
	list, _, err := s.search(ctx, s.d.Base, ldap.ScopeWholeSubtree, 2, kinds[s.d.Kind].person, kinds[s.d.Kind].wanted()...)
	if err != nil {
		return false, err
	}
	for _, e := range list {
		if p, err := s.person(e); err == nil && p.ID != id {
			return true, nil
		}
	}
	return false, nil
}

// Prove asks whether a password is somebody's, by signing in with it: on a connection of its own, to the very
// address that this session is at. Nothing else is asked there. Whoever calls it has counted the try before.
//
// Afterwards, ByID has to say that the ID still has that DN: in between, it could have become somebody else's.
func (s *Session) Prove(ctx context.Context, p *Person, password string) error {
	// Some directories answer an empty password with success, and mean that nobody has signed in.
	if password == "" || p.DN == "" || len(password) > maxPassword || strings.ContainsRune(password, 0) {
		return &Error{Why: Refused}
	}
	c, err := s.d.connectTo(ctx, s.Server, s.address)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, c.Close)
	defer stop()
	r := ldap.NewSimpleBindRequest(p.DN, password, nil)
	if s.d.Kind != ActiveDirectory {
		r.Controls = []ldap.Control{ldap.NewControlBeheraPasswordPolicy()}
	}
	c.limit.next()
	answer, err := c.conn.SimpleBind(r)
	if err != nil {
		return asking(err)
	}
	if said, ok := ldap.FindControl(answer.Controls, ldap.ControlTypeBeheraPasswordPolicy).(*ldap.ControlBeheraPasswordPolicy); ok && (said.Error >= 0 || said.Grace >= 0) {
		// The password is right, and it has expired or has to be changed. That's no way in.
		return &Error{Why: MustChange}
	}
	// 389 Directory Server, which FreeIPA is made of, says the same with this older one, also next to a success:
	// need_new_pw in https://github.com/389ds/389-ds-base/blob/main/ldap/servers/slapd/pw_mgmt.c
	if ldap.FindControl(answer.Controls, ldap.ControlTypeVChuPasswordMustChange) != nil {
		return &Error{Why: MustChange}
	}
	// And FreeIPA says nothing at all unless its policy has a grace limit. By default, it takes an expired password any
	// number of times. One that an administrator has set has always expired.
	// https://github.com/freeipa/freeipa/blob/master/doc/designs/ldap_grace_period.md
	if p.expired {
		return &Error{Why: MustChange}
	}
	return nil
}

// WhyRefused says why the directory has refused somebody's password in Prove, as well as that can be known, or "".
func (s *Session) WhyRefused(ctx context.Context, p *Person, refusal *Error) string {
	// Active Directory doesn't say that it's because of the group. It looks like a wrong password, or like an account that
	// may not sign in like this. If it does have another reason, such as a lock, then that's the one.
	if slices.Contains([]uint32{0, 0x52e, 0x52f}, refusal.Code) {
		if protected, err := s.Protected(ctx, p); err == nil && protected {
			return "the account is in the group Protected Users, whose members can't sign in like this. They can use single sign-on, or a password here"
		}
	}
	return Meaning(refusal.Code)
}

// Protected reports whether somebody is in Active Directory's group Protected Users, also through other groups. The group
// has the same last number in every domain. It's NoRight if the service account may not read that.
func (s *Session) Protected(ctx context.Context, p *Person) (bool, error) {
	if s.d.Kind != ActiveDirectory {
		return false, nil
	}
	list, _, err := s.search(ctx, p.DN, ldap.ScopeBaseObject, 1, "(objectClass=*)", "tokenGroups")
	if err != nil {
		return false, err
	}
	if len(list) != 1 || len(list[0].GetRawAttributeValues("tokenGroups")) == 0 {
		return false, &Error{Why: NoRight}
	}
	const protectedUsers = 525
	return slices.ContainsFunc(list[0].GetRawAttributeValues("tokenGroups"), func(sid []byte) bool {
		// A domain's group: S-1-5-21, three numbers of the domain, and its own, each in four bytes.
		return len(sid) == 28 && sid[1] == 5 && binary.LittleEndian.Uint32(sid[8:]) == 21 && binary.LittleEndian.Uint32(sid[24:]) == protectedUsers
	}), nil
}
