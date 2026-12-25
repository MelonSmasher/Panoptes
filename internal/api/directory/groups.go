package directory

import (
	"context"
	"encoding/binary"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// Groups, only to tell which of a few that an administrator has chosen somebody is in. A group is known by its
// permanent ID: Active Directory's is its SID, because that's what a person's entry has. One that was deleted and made
// again is another one.

const (
	// upwards is how many groups can be in one another. Active Directory follows them itself, however many there are.
	upwards = 5
	// maxGroups is how many groups of one person count. With more, there's no answer.
	maxGroups = 500
	// atOnce is how many groups one question is about.
	atOnce = 50
)

// Group is one in the directory. Only the ID says which. The others are for showing.
type Group struct {
	ID, Name, DN string
	// Seen means that the service account gets to see who's in it, as far as that can be told: see seesAll. Active Directory
	// says it at the person instead.
	Seen bool
	// Everybody means that it's one which normally has everybody in it.
	Everybody bool
	// Class is what it is instead, with OtherGroup.
	Class string
}

// groupsOf says which entries count as groups. FreeIPA also has roles and privileges with a member, which have no permanent
// ID and aren't groups of people: those only have the first of the two classes.
// https://github.com/freeipa/freeipa/blob/master/install/share/bootstrap-template.ldif (ipaGroupObjectClasses)
var groupsOf = map[Kind]string{
	OpenLDAP: "(objectClass=groupOfNames)",
	FreeIPA:  "(&(objectClass=groupOfNames)(objectClass=ipaUserGroup))",
}

// groupFilter says which entries are groups, and what has their permanent ID.
func (s *Session) groupFilter() (filter, id string) {
	if s.d.Kind == ActiveDirectory {
		return "(objectCategory=group)", "objectSid"
	}
	return groupsOf[s.d.Kind], kinds[s.d.Kind].id
}

// FindGroup looks for a group by its name or its distinguished name, in the whole directory: groups are often elsewhere
// than people. It's NoEntry if there's none, or more than one with that name.
func (s *Session) FindGroup(ctx context.Context, typed string) (*Group, error) {
	typed = strings.TrimSpace(typed)
	if typed == "" || !fits(typed) {
		return nil, &Error{Why: NoEntry}
	}
	filter, id := s.groupFilter()
	base, scope, named := typed, ldap.ScopeBaseObject, ""
	if dn, err := ldap.ParseDN(typed); err != nil || len(dn.RDNs) == 0 {
		if base, err = s.suffix(ctx); err != nil {
			return nil, err
		}
		scope = ldap.ScopeWholeSubtree
		name := ldap.EscapeFilter(typed)
		if named = "(cn=" + name + ")"; s.d.Kind == ActiveDirectory {
			named = "(|(sAMAccountName=" + name + ")(cn=" + name + "))"
		}
	}
	g, err := s.group(ctx, base, scope, "(&"+filter+named+")", id)
	if WhyOf(err) == NoEntry && s.d.Kind != ActiveDirectory {
		// Whoever has entered one of another kind should hear that, and not that there's none.
		list, _, problem := s.search(ctx, base, scope, 1, "(&(|(objectClass=posixGroup)(objectClass=groupOfUniqueNames)(objectClass=groupOfURLs))"+named+")", "objectClass")
		if problem == nil && len(list) == 1 {
			for _, class := range []string{"posixGroup", "groupOfUniqueNames", "groupOfURLs"} {
				if slices.ContainsFunc(list[0].GetAttributeValues("objectClass"), func(c string) bool { return strings.EqualFold(c, class) }) {
					return &Group{Class: class}, &Error{Why: OtherGroup}
				}
			}
		}
	}
	return g, err
}

// GroupByID looks for a group by its permanent ID, whatever it's called by now.
func (s *Session) GroupByID(ctx context.Context, id string) (*Group, error) {
	base, err := s.suffix(ctx)
	if err != nil {
		return nil, err
	}
	filter, attribute := s.groupFilter()
	// Active Directory also takes a SID as it's written: MS-ADTS, 3.1.1.3.1.3.
	return s.group(ctx, base, ldap.ScopeWholeSubtree, "(&"+filter+"("+attribute+"="+ldap.EscapeFilter(id)+"))", attribute)
}

func (s *Session) group(ctx context.Context, base string, scope int, filter, id string) (*Group, error) {
	list, more, err := s.search(ctx, base, scope, 2, filter, id, "cn", "groupType")
	if err != nil {
		return nil, err
	}
	if len(list) != 1 || more {
		return nil, &Error{Why: NoEntry}
	}
	g := &Group{Name: shown(list[0].GetAttributeValue("cn")), DN: shown(list[0].DN)}
	if g.ID, err = s.groupID(list[0]); err != nil {
		return nil, err
	}
	// Those for mail only aren't in what Active Directory says about a person. A security group has the highest bit, which
	// makes the number negative. https://learn.microsoft.com/windows/win32/adschema/a-grouptype
	if kind, err := strconv.ParseInt(list[0].GetAttributeValue("groupType"), 10, 64); s.d.Kind == ActiveDirectory && (err != nil || kind >= 0) {
		return nil, &Error{Why: OnlyMail}
	}
	if g.Seen = true; s.d.Kind != ActiveDirectory {
		// Not by reading who's in it, which can be tens of thousands.
		suffix, err := s.suffix(ctx)
		if err != nil {
			return nil, err
		}
		switch err := s.seesAll(ctx, suffix, []string{g.ID}); {
		case WhyOf(err) == NoRight:
			g.Seen = false
		case err != nil:
			return nil, err
		}
	}
	switch s.d.Kind {
	case ActiveDirectory:
		// Domain Users of any domain, and the built-in Users that has them in it:
		// https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-identifiers
		g.Everybody = strings.HasPrefix(g.ID, "S-1-5-21-") && strings.HasSuffix(g.ID, "-513") || g.ID == "S-1-5-32-545"
	case FreeIPA:
		g.Everybody = strings.HasPrefix(strings.ToLower(list[0].DN), "cn=ipausers,cn=groups,cn=accounts,")
	}
	return g, nil
}

func (s *Session) groupID(e *ldap.Entry) (string, error) {
	if s.d.Kind != ActiveDirectory {
		return s.idOf(e)
	}
	raw := e.GetRawAttributeValues("objectSid")
	if len(raw) != 1 {
		return "", &Error{Why: NoID}
	}
	return sid(raw[0])
}

// sid writes a security identifier as Microsoft does (MS-DTYP, 2.4.2): S-1-5-21-1-2-3-513.
func sid(b []byte) (string, error) {
	if len(b) < 8 || b[0] != 1 || b[1] > 15 || len(b) != 8+4*int(b[1]) {
		return "", &Error{Why: NoID}
	}
	authority := binary.BigEndian.Uint64(append([]byte{0, 0}, b[2:8]...))
	out := "S-1-" + strconv.FormatUint(authority, 10)
	for rest := b[8:]; len(rest) > 0; rest = rest[4:] {
		out += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(rest)), 10)
	}
	return out, nil
}

// In returns which of these groups somebody is in, also through other groups. "None" is a clear answer. If it can't be
// told, because the service account doesn't get to see enough, that's NoRight.
func (s *Session) In(ctx context.Context, p *Person, ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if s.d.Kind == ActiveDirectory {
		return s.inTokens(ctx, p, ids)
	}
	return s.inMembers(ctx, p, ids)
}

// inTokens asks Active Directory, which follows nested groups and knows the primary one.
func (s *Session) inTokens(ctx context.Context, p *Person, ids []string) (in []string, err error) {
	list, _, err := s.search(ctx, p.DN, ldap.ScopeBaseObject, 1, "(objectClass=*)", "tokenGroups")
	if err != nil {
		return nil, err
	}
	// Everybody has a primary group at least. So with none, it's that nobody may read it.
	if len(list) != 1 || len(list[0].GetRawAttributeValues("tokenGroups")) == 0 {
		return nil, &Error{Why: NoRight}
	}
	for _, raw := range list[0].GetRawAttributeValues("tokenGroups") {
		id, err := sid(raw)
		if err != nil {
			return nil, &Error{Why: Broken}
		}
		if slices.Contains(ids, id) && !slices.Contains(in, id) {
			in = append(in, id)
		}
	}
	return in, nil
}

// inMembers goes upwards from the person, one level of groups after the other.
func (s *Session) inMembers(ctx context.Context, p *Person, ids []string) (in []string, err error) {
	base, err := s.suffix(ctx)
	if err != nil {
		return nil, err
	}
	// Whoever may not read who's in a group gets the same answer as for a person who isn't in it. So it takes all of them,
	// before "not in it" says anything about any.
	if err := s.seesAll(ctx, base, ids); err != nil {
		return nil, err
	}
	filter, attribute := s.groupFilter()
	seen := map[string]bool{} // by name, or groups that are in one another would never end
	level := []string{p.DN}
	for range upwards {
		var next []string
		for some := range slices.Chunk(level, atOnce) {
			var any strings.Builder
			for _, dn := range some {
				any.WriteString("(member=" + ldap.EscapeFilter(dn) + ")")
			}
			list, more, err := s.search(ctx, base, ldap.ScopeWholeSubtree, maxGroups, "(&"+filter+"(|"+any.String()+"))", attribute)
			if err != nil {
				return nil, err
			}
			if more {
				return nil, &Error{Why: Broken}
			}
			for _, e := range list {
				if e.DN == "" || seen[strings.ToLower(e.DN)] {
					continue
				}
				if seen[strings.ToLower(e.DN)] = true; len(seen) > maxGroups {
					return nil, &Error{Why: Broken}
				}
				next = append(next, e.DN)
				// One without an ID isn't one of those, which all have one. It can still be in one of them.
				if id, err := s.idOf(e); err == nil && slices.Contains(ids, id) && !slices.Contains(in, id) {
					in = append(in, id)
				}
			}
		}
		if level = next; len(level) == 0 {
			break
		}
	}
	return in, nil
}

// seesAll makes sure that the service account gets to see who's in each of these groups. Without anybody in it, a group looks the
// same as one that nobody may read. In OpenLDAP, that's what it is then: groupOfNames has to have a member. FreeIPA's can be
// empty. So if one of them is there without a member, and others do show theirs, that one is empty.
func (s *Session) seesAll(ctx context.Context, base string, ids []string) error {
	filter, attribute := s.groupFilter()
	found := func(which string, some []string) (int, error) {
		var any strings.Builder
		for _, id := range some {
			any.WriteString("(" + attribute + "=" + ldap.EscapeFilter(id) + ")")
		}
		list, _, err := s.search(ctx, base, ldap.ScopeWholeSubtree, len(some)+1, "(&"+filter+which+"(|"+any.String()+"))", attribute)
		return len(list), err
	}
	for some := range slices.Chunk(ids, atOnce) {
		n, err := found("(member=*)", some)
		if err != nil {
			return err
		}
		if n == len(some) {
			continue
		}
		if s.d.Kind != FreeIPA {
			return &Error{Why: NoRight}
		}
		if n, err = found("", some); err != nil {
			return err
		}
		if n != len(some) {
			return &Error{Why: NoRight} // one of them is gone, or isn't to be seen at all
		}
		others, more, err := s.search(ctx, base, ldap.ScopeWholeSubtree, 1, "(&"+filter+"(member=*))", attribute)
		if err != nil {
			return err
		}
		if len(others) == 0 && !more {
			return &Error{Why: NoRight}
		}
	}
	return nil
}
