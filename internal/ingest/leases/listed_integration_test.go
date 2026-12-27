//go:build integration

package leases

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/ingest/nps"
)

// asWhole is what's known of a server's networks, and since when that's all of it.
const asWhole = `SELECT concat_ws(' ', network, 'without', coalesce(array_to_string(excluded_firsts, ',') || '-' || array_to_string(excluded_lasts, ','), 'unknown'), 'with', coalesce(array_to_string(kept, ','), 'unknown'),
	coalesce('at ' || extract(epoch FROM complete_at - timestamptz '%s')::integer / 60, 'half')) FROM dhcp_scopes WHERE server_id = 'one' ORDER BY network`

func without(s Scope, excluded string) Scope {
	s.Excluded = json.RawMessage(excluded)
	return s
}

func setsAside(ip, mac, state string) Lease {
	l := says(ip, mac, "x")
	l.State = state
	return l
}

// What a server leaves out comes with a network. What it sets aside is in its leases: also for somebody that nobody knows, and in
// whichever part it comes. Only when all of that is there, it has said everything.
func TestIntegrationWhatServersLeaveOutAndSetAside(t *testing.T) {
	t.Parallel()
	w := pair(t)
	const a, b = "192.0.2.0/24", "198.51.100.0/24"
	send := func(minute, part, parts int, unread []string, scopes []Scope, list ...Lease) {
		t.Helper()
		p := Post{Form: 1, Snapshot: fmt.Sprint("s", minute), Part: part, Parts: parts, SentAt: at(minute), Unread: unread, Leases: list, Scopes: scopes}
		if err := Import(t.Context(), w.app, nps.Hash(key), p, at(minute)); err != nil {
			t.Fatal(err)
		}
	}
	all := fmt.Sprintf(asWhole, at(0).Format(time.RFC3339Nano))

	send(0, 1, 1, nil, []Scope{without(gives(a, 1, 9, false), `[{"from": "192.0.2.20", "to": "192.0.2.250"}]`), gives(b, 1, 9, false)},
		says("192.0.2.12", macA, "pc"), setsAside("192.0.2.5", macA, reservedInactive), setsAside("192.0.2.6", "00:00:5e:00:53:77", reservedActive), setsAside("192.0.2.7", "not a MAC address", reservedActive))
	w.want("a list", all, a+" without 192.0.2.20-192.0.2.250 with 192.0.2.5,192.0.2.6,192.0.2.7 at 0", b+" without unknown with  at 0")

	// It stops to say what it leaves out, and one network can't be read.
	send(15, 1, 1, []string{a}, []Scope{gives(a, 1, 9, false), gives(b, 1, 9, true)}, setsAside("198.51.100.5", macA, reservedActive))
	w.want("a list without the first network", all, a+" without unknown with 192.0.2.5,192.0.2.6,192.0.2.7 half", b+" without unknown with 198.51.100.5 at 15")

	// In two parts, and the networks are in the first one. It changes the first network, so that one is only whole again with the second part.
	parts := []Scope{without(gives(a, 1, 9, false), `[]`), gives(b, 1, 9, true)}
	send(30, 1, 2, nil, parts, setsAside("192.0.2.8", "00:00:5e:00:53:77", reservedActive))
	w.want("half of a list", all, a+" without - with 192.0.2.5,192.0.2.6,192.0.2.7 half", b+" without unknown with 198.51.100.5 at 15")
	send(30, 2, 2, nil, nil, setsAside("192.0.2.9", "00:00:5e:00:53:78", reservedActive), says("198.51.100.5", macA, "pc"))
	w.want("a list in two parts", all, a+" without - with 192.0.2.8,192.0.2.9 at 30", b+" without unknown with  at 30")

	// Something in the second half of the next one can't be read, and that takes back what was said before.
	send(45, 1, 2, []string{b}, parts, says("192.0.2.12", macA, "pc"))
	w.want("a part without a network", all, a+" without - with 192.0.2.8,192.0.2.9 at 30", b+" without unknown with  half")

	// It's switched off, and on again in the first part of a list that never gets whole.
	off := gives(a, 0, 0, false)
	off.Active = false
	send(60, 1, 1, nil, []Scope{without(off, `[]`), gives(b, 1, 9, true)}, says("198.51.100.12", macA, "pc"))
	w.want("a network that's switched off", all, a+" without - with  at 60", b+" without unknown with  at 60")
	send(75, 1, 2, nil, parts, says("198.51.100.12", macA, "pc"))
	w.want("a network that's on again", all, a+" without - with  half", b+" without unknown with  at 60")

	// Nobody can read which address it sets aside, or it doesn't say how full a network is, or nothing about networks at all.
	bad := setsAside("192.0.2.300", macA, reservedActive)
	send(90, 1, 1, nil, parts, says("192.0.2.12", macA, "pc"), bad)
	w.want("an address that isn't one", all, a+" without - with  half", b+" without unknown with  half")
	send(95, 1, 1, nil, parts, says("192.0.2.12", macA, "pc"))
	send(100, 1, 1, nil, parts, says("192.0.2.12", macA, "pc"), setsAside("192.0.2.5", macA, "reserved"))
	w.want("a lease in a state that nobody knows", all, a+" without - with  half", b+" without unknown with  half")
	send(105, 1, 1, nil, parts, says("192.0.2.12", macA, "pc"))
	w.want("the next list", all, a+" without - with  at 105", b+" without unknown with  at 105")
	empty := parts[0]
	empty.InUse = nil
	send(120, 1, 1, nil, []Scope{empty, parts[1]}, says("192.0.2.12", macA, "pc"))
	w.want("a network that it says little about", all, a+" without - with  half", b+" without unknown with  at 120")
	send(135, 1, 1, nil, nil, says("192.0.2.12", macA, "pc"))
	w.want("a list without networks", all, a+" without - with  half", b+" without unknown with  half")

	// During an update, an older version can take in the first part. It doesn't know which addresses are set aside.
	send(150, 1, 2, nil, parts, setsAside("192.0.2.5", macA, reservedActive))
	w.exec(`UPDATE lease_parts SET kept = NULL, described = NULL`)
	send(150, 2, 2, nil, nil, says("192.0.2.12", macA, "pc"))
	w.want("a part that an older version has taken in", all, a+" without - with  half", b+" without unknown with  half")
	send(165, 1, 1, nil, parts, says("192.0.2.12", macA, "pc"))
	w.exec(`UPDATE dhcp_scopes SET last_ip = '192.0.2.199', read_at = read_at + interval '1 minute' WHERE network = '192.0.2.0/24'`)
	w.exec(`UPDATE dhcp_scopes SET read_at = read_at + interval '1 minute', in_use = 2 WHERE network <> '192.0.2.0/24'`)
	w.want("a list that an older version has taken in", all, a+" without - with  half", b+" without unknown with  at 165")
}

// If the first part of a list says anything else about a network than the last whole list, and the rest never comes, nobody knows what else has
// changed there.
func TestIntegrationAnyChangeTakesBackThatItsWhole(t *testing.T) {
	t.Parallel()
	w := pair(t)
	const a, b = "192.0.2.0/24", "198.51.100.0/24"
	usual := func() Scope { return without(gives(a, 1, 9, false), `[{"from": "192.0.2.60", "to": "192.0.2.69"}]`) }
	minute := 0
	send := func(parts int, first Scope) {
		t.Helper()
		minute += 5
		p := Post{Form: 1, Snapshot: fmt.Sprint("s", minute), Part: 1, Parts: parts, SentAt: at(minute), Scopes: []Scope{first, gives(b, 1, 9, true)}, Leases: []Lease{says("192.0.2.12", macA, "pc")}}
		if err := Import(t.Context(), w.app, nps.Hash(key), p, at(minute)); err != nil {
			t.Fatal(err)
		}
	}
	const whole = `SELECT concat(network, ' ', complete_at IS NOT NULL) FROM dhcp_scopes WHERE server_id = 'one' ORDER BY network`
	for what, c := range map[string]struct {
		change func(*Scope)
		stays  bool
	}{
		"nothing":                            {func(*Scope) {}, true},
		"how full it is":                     {func(s *Scope) { *s.InUse, *s.Free = 7, 3 }, true},
		"its first address":                  {func(s *Scope) { s.From = "192.0.2.11" }, false},
		"its last address":                   {func(s *Scope) { s.To = "192.0.2.249" }, false},
		"that it's on":                       {func(s *Scope) { s.Active = false }, false},
		"its partner":                        {func(s *Scope) { s.Failover = true }, false},
		"what it leaves out":                 {func(s *Scope) { s.Excluded = json.RawMessage(`[{"from": "192.0.2.60", "to": "192.0.2.68"}]`) }, false},
		"from where it leaves something out": {func(s *Scope) { s.Excluded = json.RawMessage(`[{"from": "192.0.2.61", "to": "192.0.2.69"}]`) }, false},
		"that it says what it leaves out":    {func(s *Scope) { s.Excluded = nil }, false},
		"how many addresses are set aside":   {func(s *Scope) { *s.Reserved++ }, false},
	} {
		send(1, usual())
		w.want("a whole list before "+what, whole, a+" t", b+" t")
		first := usual()
		c.change(&first)
		send(2, first)
		w.want("the first part changes "+what, whole, a+map[bool]string{true: " t", false: " f"}[c.stays], b+" t")
	}
}

// Random lists arrive in random parts, some of which get lost. Whatever counts as all that a server says about a network has to be from one
// list that has arrived whole, and nothing since may say otherwise.
func TestIntegrationOnlyAWholeListSaysEverything(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	nets := []string{"192.0.2.0/24", "198.51.100.0/24"}
	type truth struct {
		content [2]string // what the list says of each network, or "" if that's not all of it
		within  [2]string // only the range and what's left out
		unread  [2]bool
	}
	const seeds = 60
	whole, half := 0, 0
	for seed := range uint64(seeds) {
		rnd := rand.New(rand.NewPCG(seed, 7)) //nolint:gosec // a test
		id := fmt.Sprint("random", seed)
		w.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id, key_hash) VALUES ('acme', $1, $1, 'lan', $2)`, id, nps.Hash(key+id))
		var last *truth   // the last list that has arrived whole
		var since []truth // what has arrived in parts after it
		wholeAt := 0
		for n := range 8 {
			minute := 20 * n
			var now truth
			var scopes []Scope
			var unread []string
			var lists [3][]Lease
			parts := 1 + rnd.IntN(3)
			bad := rnd.IntN(12) == 0
			silent := rnd.IntN(10) == 0
			for i, net := range nets {
				p := strings.TrimSuffix(net, "0/24")
				s := gives(net, 1, 9, rnd.IntN(5) == 0)
				s.Active, s.To = rnd.IntN(5) != 0, p+[]string{"250", "250", "250", "99"}[rnd.IntN(4)]
				if rnd.IntN(5) == 0 {
					s.From = p + "40"
				}
				if rnd.IntN(5) == 0 {
					*s.Reserved++ // it says how many, and which ones come in another part
				}
				left := ""
				switch rnd.IntN(4) {
				case 0:
					s.Excluded, left = json.RawMessage(`[{"from": "`+p+`60", "to": "`+p+`69"}]`), p+"60-"+p+"69"
				case 1:
					s.Excluded, left = json.RawMessage(`[]`), "-"
				}
				said := rnd.IntN(10) != 0
				if !said {
					s.Free = nil
				}
				if scopes = append(scopes, s); rnd.IntN(10) == 0 {
					unread, now.unread[i] = append(unread, net), true
				}
				var kept []string
				for _, host := range []string{"5", "65", "77"} {
					if rnd.IntN(3) == 0 {
						kept = append(kept, p+host)
						part := rnd.IntN(parts)
						lists[part] = append(lists[part], setsAside(p+host, "00:00:5e:00:53:77", reservedActive))
					}
				}
				now.within[i] = fmt.Sprint(s.From, " ", s.To, " ", *s.Reserved, " ", s.Active, " ", s.Failover, " ", left)
				if said && !silent && !bad && !now.unread[i] {
					now.content[i] = now.within[i] + " " + strings.Join(kept, ",")
				}
				if !said || silent {
					now.within[i] = "" // nothing of it gets stored
				}
			}
			if bad {
				lists[0] = append(lists[0], []Lease{setsAside("192.0.2.300", macA, reservedActive), setsAside("192.0.2.88", macA, "reserved")}[rnd.IntN(2)])
			}
			if silent {
				scopes = nil
			}
			order := rnd.Perm(parts)
			arrive := parts
			if rnd.IntN(3) == 0 {
				arrive = rnd.IntN(parts + 1)
			}
			older := false
			for k, part := range order[:arrive] {
				post := Post{Form: 1, Snapshot: fmt.Sprint(id, n), Part: part + 1, Parts: parts, SentAt: at(minute), Leases: lists[part]}
				post.Leases = append(post.Leases, says(fmt.Sprintf("192.0.2.%d", 200+part), macA, "pc"))
				if part == 0 {
					post.Scopes, post.Unread = scopes, unread
				}
				// It counts from when its first part was here.
				if err := Import(t.Context(), w.app, nps.Hash(key+id), post, at(minute+3*k)); err != nil {
					t.Fatalf("seed %d, list %d: %v", seed, n, err)
				}
				if part == 0 && (k < parts-1) {
					since = append(since, now)
				}
				if k < parts-1 && rnd.IntN(12) == 0 {
					older = true
					w.exec(`UPDATE lease_parts SET kept = NULL, described = NULL WHERE server_id = $1`, id)
				}
			}
			if arrive == parts {
				if since = nil; older {
					now.content = [2]string{}
				}
				last, wholeAt = &now, minute
			}
			for i, net := range nets {
				want := "half"
				if last != nil && last.content[i] != "" && !slices.ContainsFunc(since, func(s truth) bool { return s.unread[i] || s.within[i] != "" && s.within[i] != last.within[i] }) {
					want = fmt.Sprintf("%s at %d", last.content[i], wholeAt)
				}
				got := "half"
				rows, err := w.seen.Query(t.Context(), `SELECT concat(host(first_ip), ' ', host(last_ip), ' ', reserved, ' ', active::text, ' ', paired::text, ' ', coalesce(array_to_string(excluded_firsts, ',') || '-' || array_to_string(excluded_lasts, ','), ''), ' ', array_to_string(kept, ','),
					' at ', extract(epoch FROM complete_at - $3)::integer / 60) FROM dhcp_scopes WHERE server_id = $1 AND network = $2::cidr AND complete_at IS NOT NULL`, id, net, at(0))
				if err != nil {
					t.Fatal(err)
				}
				for rows.Next() {
					if err := rows.Scan(&got); err != nil {
						t.Fatal(err)
					}
				}
				if rows.Err() != nil {
					t.Fatal(rows.Err())
				}
				if got != want {
					t.Fatalf("seed %d, after list %d, %s: got %q, want %q", seed, n, net, got, want)
				}
				if got == "half" {
					half++
				} else {
					whole++
				}
			}
		}
	}
	if whole < seeds*3 || half < seeds {
		t.Errorf("%d times whole and %d times half, so this shows little", whole, half)
	}
}
