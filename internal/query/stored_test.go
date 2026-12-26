package query

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

func TestUpdate(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"":                                       "",
		"port:22":                                "port:22",
		"nas":                                    "service.text:nas",
		"-nas":                                   "-service.text:nas",
		`"remote desktop"`:                       `service.text:"remote desktop"`,
		"  nas   OR (ssh -port:22 )  ":           "  service.text:nas   OR (service.text:ssh -port:22 )  ",
		"AND AND":                                "AND AND", // it has a mistake, and stays as it is
		"nas port:x":                             "nas port:x",
		"a,b":                                    `service.text:"a,b"`,
		"<html>":                                 `service.text:"<html>"`,
		`"say \"hi\""`:                           `service.text:"say \"hi\""`,
		`"OR" or`:                                "service.text:OR service.text:or",
		"AT&T é":                                 `service.text:"AT&T" service.text:é`,
		"192.0.2.1 00:00:5e:00:53:01 cafe 53:01": "192.0.2.1 00:00:5e:00:53:01 service.text:cafe 53:01",
		"service.text:nas all:x name:y":          "service.text:nas all:x name:y",
		`TYPE:"Camera",ups nas`:                  `TYPE:"Camera",ups service.text:nas`,
	} {
		got := Update(text, 1)
		if got != want {
			t.Errorf("%q becomes %q, want %q", text, got, want)
		}
		if again := Update(got, Meaning); again != got {
			t.Errorf("%q, which is up to date, becomes %q", got, again)
		}
	}
}

// A filter that comes to mean something else is written with the name that means what it did.
func TestUpdateRenames(t *testing.T) {
	t.Parallel()
	if got, want := Update("os:windows -OS:linux", 2), "service.os:windows -service.os:linux"; got != want {
		t.Errorf("what services say they run becomes %q, want %q", got, want)
	}
	later := append(slices.Clone(changes), change{meaning: 4, renamed: map[string]string{"product": "service.os", "title": "data"}})
	for text, want := range map[string]string{
		"product:windows nas -PRODUCT:linux,bsd": "service.os:windows service.text:nas -service.os:linux,bsd",
		`port:22 (TITLE:"a b" OR x)`:             `port:22 (data:"a b" OR service.text:x)`,
	} {
		if got := upToDate(text, 1, later); got != want {
			t.Errorf("%q becomes %q, want %q", text, got, want)
		}
	}
	// Both changes count from where the query was.
	if got := upToDate("product:x nas", 2, later); got != "service.os:x nas" {
		t.Errorf("what was stored in between becomes %q", got)
	}
}

// A filter that took anything once, and only takes some values now, goes on finding nothing with the others.
func TestStoredValuesStay(t *testing.T) {
	t.Parallel()
	for text, typed := range map[string]string{
		"port:8333 OR protocol:bitcoin": "", "-protocol:nonsense": "", // mistakes, if they're typed now
		"protocol:https": "protocol:http+ssl", "protocol:http,https": "protocol:http,http+ssl", "protocol:mail": "protocol:imap,pop3,smtp",
	} {
		if q := ParseStored(text, lastPhase); q.Err() != nil || q.Normalized != text {
			t.Errorf("%s, which was stored, is %q now, %v", text, q.Normalized, q.Err())
		}
		if q := Parse(text, Options{Phase: lastPhase}); q.Normalized != typed || (q.Err() == nil) != (typed != "") {
			t.Errorf("%s, typed now, is %q, %v, want %q", text, q.Normalized, q.Err(), typed)
		}
		if got := Update(text+" nas", 1); got != text+" service.text:nas" {
			t.Errorf("%s nas becomes %q", text, got)
		}
	}
	if q := ParseStored(`protocol:SSH protocol:HTTP+ssl device.type:"voip phone"`, lastPhase); q.Normalized != `protocol:ssh protocol:http+ssl device.type:"VoIP phone"` {
		t.Errorf("a value in another case is %q", q.Normalized)
	}
	if ParseStored("port:x", lastPhase).Err() == nil {
		t.Error("a port that's no number can be stored")
	}
}

// Whatever somebody has saved, it can still be read, and says the same as it did, also if it gets longer than anybody could type.
func TestPropertyUpdatedQueriesWork(t *testing.T) {
	t.Parallel()
	terms := []string{"nas", "-ssh", `"remote desktop"`, "a,b", "AT&T", "or", "port:22", "-port:80", "tag:a", "vuln.kev:true", "192.0.2.1", "x*", "·5301", `"\\"`, "last_seen:<7d"}
	property(t, 3000, func(t *testing.T, r *rand.Rand) {
		var parts []string
		for range 1 + r.IntN(8) {
			part := terms[r.IntN(len(terms))]
			if r.IntN(4) == 0 {
				part = "(" + part + " OR " + terms[r.IntN(len(terms))] + ")"
			}
			parts = append(parts, part)
		}
		text := strings.Join(parts, " ")
		updated := Update(text, 1)
		q := ParseStored(updated, 7)
		if Parse(text, Options{Phase: 7}).Err() == nil && q.Err() != nil {
			t.Errorf("%s, as %s: %v", text, updated, q.Err())
		}
		for _, a := range q.Alternatives {
			if slices.ContainsFunc(a.Device, func(t Term) bool { return t.Field.IsFreeText() }) {
				t.Errorf("%s, as %s, looks for names", text, updated)
			}
		}
		if again := ParseStored(q.Normalized, 7); again.Normalized != q.Normalized {
			t.Errorf("%s isn't stable: %s", q.Normalized, again.Normalized)
		}
	})
	long := strings.TrimSpace(strings.Repeat("ab ", 390))
	if q := ParseStored(Update(long, 1), 7); q.Err() != nil || len(q.Normalized) <= MaxLength {
		t.Errorf("a long query is %d bytes now: %v", len(q.Normalized), q.Err())
	}
}
