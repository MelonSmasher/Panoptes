package nps

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
)

// knownFor is how long the names of the accounts are good that were read from the database. Until then, somebody who has just been let in
// for the first time can still be an unknown name.
const knownFor = 30 * time.Second

// account is somebody who has been let in before, or whom a server has found in its directory.
type account struct {
	key  string // the permanent ID
	name string // as it's called there, and never as somebody has typed it
	last time.Time
	// signed says that somebody was let in under that name, and not only refused.
	signed bool
}

// before reports whether a says better than b what its owner is called. NPS writes an account as EXAMPLE\sam for one reason, and as a path in the
// directory for another, whose last part is another name.
func (a account) before(b account) bool {
	if a.signed != b.signed {
		return a.signed
	}
	if x, y := strings.Contains(a.name, `\`), strings.Contains(b.name, `\`); x != y {
		return x
	}
	return a.last.After(b.last)
}

// Importer takes in what servers send. Between two posts it remembers which names belong to somebody.
type Importer struct {
	pool *pgxpool.Pool
	// secret is what names are counted with. It's made up anew by each program, and is nowhere else: with what's in the database or in a backup,
	// nobody can find out by trying which names those were.
	secret []byte

	mu    sync.Mutex
	known map[string]accounts // by organization
}

type accounts struct {
	at     time.Time
	byName map[string]account // in small letters
	byKey  map[string]account
}

func (k *accounts) add(name string, a account) {
	if k.byName == nil {
		k.byName, k.byKey = map[string]account{}, map[string]account{}
	}
	k.byName[name] = a
	if have, ok := k.byKey[a.key]; !ok || a.before(have) {
		k.byKey[a.key] = a
	}
}

// NewImporter returns one.
func NewImporter(pool *pgxpool.Pool) *Importer {
	secret := make([]byte, sha256.Size)
	_, _ = rand.Read(secret) // never fails
	return &Importer{pool: pool, secret: secret, known: map[string]accounts{}}
}

// accounts are those that have a name in an organization.
//
// What somebody typed can be their password. So it's compared with these in memory. It isn't in a query either, because Postgres can
// be told to write those that take long into its log, with their values.
func (n *Importer) accounts(ctx context.Context, q db.Querier, org string, now time.Time) (*accounts, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if have, ok := n.known[org]; ok && now.Sub(have.at).Abs() < knownFor {
		return &have, nil
	}
	// Two accounts can have had one name, and then it's whoever used it last, as on the page about a person.
	rows, _ := q.Query(ctx, `SELECT DISTINCT ON (lower(account)) lower(account), identity_key, account, last_at, bool_or(signed) OVER (PARTITION BY lower(account), identity_key) FROM (
			SELECT account, identity_key, last_at, true AS signed FROM signin_seen WHERE org_id = $1 AND kind = 'person'
			UNION ALL SELECT account, identity_key, last_at, true FROM signin_let_in WHERE org_id = $1
			UNION ALL SELECT account, identity_key, last_at, false FROM signin_refusals WHERE org_id = $1 AND kind = 'person') x
		ORDER BY lower(account), last_at DESC, identity_key`, org)
	known := accounts{at: now}
	var name string
	var a account
	if _, err := pgx.ForEachRow(rows, []any{&name, &a.key, &a.name, &a.last, &a.signed}, func() error { known.add(name, a); return nil }); err != nil {
		return nil, fmt.Errorf("nps: reading which accounts are known: %w", err)
	}
	n.known[org] = known
	return &known, nil
}

// realm is what can stand behind the @ of an account. What doesn't look like this is a part of a password.
var realm = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)

// spellings are the names that an account could have which somebody typed like this. resolved is what the server made of it: often it only
// puts its own domain in front.
//
// whole says that this server knows nobody of that name. Then nothing is cut off, or sam@mail.example would be our sam.
func spellings(typed, resolved string, whole bool) []string {
	typed, resolved = strings.ToLower(strings.TrimSpace(typed)), strings.ToLower(strings.TrimSpace(resolved))
	all := []string{typed}
	domain, name, qualified := strings.Cut(resolved, `\`)
	if whole {
		if qualified && name == typed {
			all = append(all, resolved)
		}
		return all
	}
	all = append(all, resolved)
	if local, behind, ok := strings.Cut(name, "@"); qualified && ok && realm.MatchString(behind) {
		all = append(all, domain+`\`+local)
	}
	typed = typed[strings.LastIndexAny(typed, `\/`)+1:]
	if local, behind, ok := strings.Cut(typed, "@"); ok && realm.MatchString(behind) {
		typed = local
	}
	return append(all, typed)
}

// bare is a name without its domain, in small letters: sam, EXAMPLE\sam and sam@example.net are one person who tries it in different ways.
func bare(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = name[strings.LastIndexAny(name, `\/`)+1:]
	name, _, _ = strings.Cut(name, "@")
	return name
}

// find returns whose name it is, if it's somebody's.
func (k *accounts) find(names []string) (account, bool) {
	for _, name := range names {
		if a, ok := k.byName[name]; ok && name != "" {
			return a, true
		}
	}
	return account{}, false
}

// number stands for a name that was tried on a device.
func (n *Importer) number(org, mac, name string) int32 {
	return numberOf(append(n.secret[:len(n.secret):len(n.secret)], org+"\x00"+mac+"\x00"+name...))
}

// deviceNumber stands for a device on which somebody's name was tried.
func deviceNumber(mac string) int32 { return numberOf([]byte(mac)) }

// numberOf is one of 65,536, and never 0. Of ten names, two have the same one less than once in a thousand times.
func numberOf(b []byte) int32 {
	sum := sha256.Sum256(b)
	return 1 + int32(binary.BigEndian.Uint16(sum[:]))
}
