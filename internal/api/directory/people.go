package directory

import (
	"context"
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

const (
	// peopleAtOnce is of how many people one question is.
	peopleAtOnce = 50
	// maxPersonText is how long a full name or a department can be, in characters.
	maxPersonText = 256
)

// personAttributes are all that's ever asked for about people: never '*', a group, a telephone number, an address or a picture.
var personAttributes = []string{"objectSid", "displayName", "department"}

// PersonAttributes returns a copy of the exact attributes requested about people.
func PersonAttributes() []string { return slices.Clone(personAttributes) }

// KnownPerson is what a directory says about somebody whose permanent ID was known already. Both texts can be empty: the directory has
// none, or the login may not read it.
type KnownPerson struct{ SID, FullName, Department string }

// ReadPeople asks the directory for the people with these permanent IDs, and for nobody else. It asks in the whole domain, wherever the
// computers are read. fn hears of a few at a time: who was asked for, and whom of them the directory has. Those are complete answers, also
// if a later question fails.
func (s *Session) ReadPeople(ctx context.Context, sids []string, pause time.Duration, fn func(asked []string, found []KnownPerson) error) error {
	if s.d.Kind != ActiveDirectory {
		return &Error{Why: Unsupported}
	}
	if len(sids) == 0 {
		return nil
	}
	root, err := s.suffix(ctx)
	if err != nil {
		return err
	}
	first := true
	for some := range slices.Chunk(sids, peopleAtOnce) {
		if !first && pause > 0 {
			select {
			case <-ctx.Done():
				return &Error{Why: Broken, cause: ctx.Err()}
			case <-time.After(pause):
			}
		}
		first = false
		var asked []string
		var which strings.Builder
		for _, one := range some {
			raw, ok := sidBytes(one)
			if !ok {
				continue
			}
			asked = append(asked, one)
			which.WriteString("(objectSid=")
			for _, b := range raw {
				fmt.Fprintf(&which, `\%02x`, b)
			}
			which.WriteByte(')')
		}
		if len(asked) == 0 {
			continue
		}
		list, more, err := s.search(ctx, root, ldap.ScopeWholeSubtree, len(asked)+1, "(&(objectClass=user)(|"+which.String()+"))", personAttributes...)
		if err != nil {
			return err
		}
		if more {
			return &Error{Why: Broken} // more than there can be, so it isn't an answer to this
		}
		var found []KnownPerson
		for _, e := range list {
			raw := e.GetRawAttributeValues("objectSid")
			if len(raw) != 1 {
				continue
			}
			id, err := sid(raw[0])
			if err != nil || !slices.Contains(asked, id) || slices.ContainsFunc(found, func(p KnownPerson) bool { return p.SID == id }) {
				continue
			}
			found = append(found, KnownPerson{id, cleanText(e.GetAttributeValue("displayName"), maxPersonText), cleanText(e.GetAttributeValue("department"), maxPersonText)})
		}
		if err := fn(asked, found); err != nil {
			return err
		}
	}
	return nil
}

// IsID reports whether something is the permanent ID of an account or a domain, as Microsoft writes it.
func IsID(s string) bool {
	_, ok := sidBytes(s)
	return ok
}

// sidBytes is the other way round from sid.
func sidBytes(s string) ([]byte, bool) {
	parts := strings.Split(s, "-")
	if len(parts) < 4 || len(parts) > 3+15 || parts[0] != "S" || parts[1] != "1" {
		return nil, false
	}
	authority, err := strconv.ParseUint(parts[2], 10, 48)
	if err != nil {
		return nil, false
	}
	out := binary.BigEndian.AppendUint64(nil, authority)
	out[0], out[1] = 1, byte(len(parts)-3) //nolint:gosec // 15 at most
	for _, one := range parts[3:] {
		n, err := strconv.ParseUint(one, 10, 32)
		if err != nil {
			return nil, false
		}
		out = binary.LittleEndian.AppendUint32(out, uint32(n))
	}
	return out, true
}

// DomainOf returns the permanent ID of the domain that most of these computers are in, or "" if none says. That of an account begins with it.
func DomainOf(list []Computer) (domain string) {
	in := map[string]int{}
	for _, c := range list {
		if at := strings.LastIndexByte(c.SID, '-'); at > 0 {
			in[c.SID[:at]]++
			if one := c.SID[:at]; in[one] > in[domain] || in[one] == in[domain] && one < domain {
				domain = one
			}
		}
	}
	return domain
}
