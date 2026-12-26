package directory

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// On the wire, there's a question for each few people, by their permanent IDs. It asks for three attributes, in the whole domain, and for
// nobody besides.
func TestReadPeople(t *testing.T) {
	t.Parallel()
	const domain = "S-1-5-21-1001-2002-3003-"
	var mu sync.Mutex
	var questions []string
	breaks := 0
	h := serve(t, false, func(id int64, op *ber.Packet) []*ber.Packet {
		if op.Tag == ldap.ApplicationBindRequest {
			return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
		}
		done := result(id, ldap.ApplicationSearchResultDone, 0, "")
		if op.Children[0].Data.String() == "" {
			return []*ber.Packet{entry(id, "", map[string]string{"defaultNamingContext": "DC=example,DC=test"}), done}
		}
		filter, err := ldap.DecompileFilter(op.Children[6])
		if err != nil {
			t.Error(err)
		}
		mu.Lock()
		defer mu.Unlock()
		questions = append(questions, op.Children[0].Data.String()+" "+strings.Join(searchAttributes(op), ",")+" "+filter)
		if len(questions) == breaks {
			return []*ber.Packet{result(id, ldap.ApplicationSearchResultDone, ldap.LDAPResultBusy, "")}
		}
		if len(questions) > 1 {
			return []*ber.Packet{done}
		}
		return []*ber.Packet{
			entry(id, "CN=Jane,DC=example,DC=test", map[string]string{"objectSid": makeSIDBytes(5000), "displayName": " Jane\u202e Doe\x00 ", "department": "Library"}),
			entry(id, "CN=Jane2,DC=example,DC=test", map[string]string{"objectSid": makeSIDBytes(5000), "displayName": "Another"}),
			entry(id, "CN=Stranger,DC=example,DC=test", map[string]string{"objectSid": makeSIDBytes(9999), "displayName": "Nobody asked for them"}),
			entry(id, "CN=Hidden,DC=example,DC=test", map[string]string{"displayName": "No ID"}),
			entry(id, "CN=Plain,DC=example,DC=test", map[string]string{"objectSid": makeSIDBytes(5001)}),
			done,
		}
	})
	var sids []string
	for i := range 120 {
		sids = append(sids, domain+fmt.Sprint(5000+i))
	}
	workstations := func(s *Settings) { s.Base = "OU=Workstations,DC=example,DC=test" }
	read := func() (asked []string, found []KnownPerson, err error) {
		s := connected(t, h.at(workstations))
		err = s.ReadPeople(t.Context(), append(slices.Clone(sids), "S-1-5-x", "nobody"), 0, func(a []string, f []KnownPerson) error {
			asked, found = append(asked, a...), append(found, f...)
			return nil
		})
		return asked, found, err
	}
	asked, found, err := read()
	if err != nil || !slices.Equal(asked, sids) {
		t.Fatalf("it asked for %d people, %v", len(asked), err)
	}
	if want := []KnownPerson{{domain + "5000", "Jane Doe", "Library"}, {domain + "5001", "", ""}}; !slices.Equal(found, want) {
		t.Errorf("it found %q, want %q", found, want)
	}
	if len(questions) != 3 {
		t.Fatalf("there were %d questions", len(questions))
	}
	for i, q := range questions {
		if !strings.HasPrefix(q, "DC=example,DC=test objectSid,displayName,department (&(objectClass=user)(|(objectSid=") {
			t.Errorf("a question: %.120s", q)
		}
		if n := strings.Count(q, "(objectSid="); n != min(50, 120-50*i) || strings.Contains(q, "*") {
			t.Errorf("question %d is about %d people: %.200s", i+1, n, q)
		}
	}
	// If a later one fails, what was answered before that counts, and nothing is said about the others.
	questions, breaks = nil, 2
	if asked, _, err := read(); err == nil || !slices.Equal(asked, sids[:50]) {
		t.Errorf("after the second question failed, it's %d people, %v", len(asked), err)
	}
	if err := connected(t, h.at(func(s *Settings) { s.Kind = OpenLDAP })).ReadPeople(t.Context(), sids, 0, nil); WhyOf(err) != Unsupported {
		t.Errorf("another kind of directory: %v", err)
	}
	questions, breaks = nil, 0
	stop := errors.New("stop")
	if err := connected(t, h.at(workstations)).ReadPeople(t.Context(), sids, 0, func([]string, []KnownPerson) error { return stop }); !errors.Is(err, stop) || len(questions) != 1 {
		t.Errorf("whoever listens can't stop it: %v after %d questions", err, len(questions))
	}
}

// About people, nothing else is ever asked for.
func TestPersonAttributes(t *testing.T) {
	t.Parallel()
	if got := strings.Join(PersonAttributes(), " "); got != "objectSid displayName department" {
		t.Errorf("it asks for %s", got)
	}
}

func TestSIDBytes(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"S-1-5-21-1001-2002-3003-1107", "S-1-5-18", "S-1-5-21-4294967295-1-2-3", "S-1-281474976710655-7"} {
		raw, ok := sidBytes(s)
		if back, err := sid(raw); !ok || err != nil || back != s {
			t.Errorf("%s becomes %q, %v", s, back, err)
		}
	}
	for _, s := range []string{"", "S-1-5", "S-2-5-21-1", "s-1-5-21-1", "S-1-5-21-4294967296", "S-1-5-21--1", "S-1-5-21-1*)", "S-1-5" + strings.Repeat("-1", 16)} {
		if _, ok := sidBytes(s); ok {
			t.Errorf("%q is taken for one", s)
		}
	}
}

func TestDomainOf(t *testing.T) {
	t.Parallel()
	list := []Computer{{SID: ""}, {SID: "S-1-5-21-9-9-9-1"}, {SID: "S-1-5-21-1-2-3-1101"}, {SID: "S-1-5-21-1-2-3-1102"}}
	if got := DomainOf(list); got != "S-1-5-21-1-2-3" {
		t.Errorf("they're in %q", got)
	}
	if got := DomainOf(list[:1]); got != "" {
		t.Errorf("without an ID, they're in %q", got)
	}
}
