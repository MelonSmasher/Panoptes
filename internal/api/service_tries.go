package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/go-ldap/ldap/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/melonsmasher/panoptes/internal/api/directory"
	"github.com/melonsmasher/panoptes/internal/db"
)

// Tries of a service account's password. The directory could lock that account too, and then nobody could sign in. What
// people do with it and tests of drafts count together, but not alike:
//
//   - A refusal stops people for the quiet window. It's the same password every time, so a second one tells nothing.
//   - A test of a draft never takes the last try. Whatever somebody mistypes there, people get in.
//   - An answer that never came, because a server restarted or a connection broke, counts for tests of drafts. It doesn't
//     stop people: nobody has said that the password is wrong.
//   - A password that goes out by itself, with nobody waiting for it, isn't counted at all. It only goes if nothing speaks against
//     it. See sendByItself.
//
// Each try is written down before the password goes out, and what became of it after that. One that's open for longer
// than an answer can take is lost: whichever server of ours it was has ended.

const (
	// answered is by when every try has its answer.
	answered = directory.AskFor + time.Second
	// writing is how long writing down a try can take. Whoever hangs up meanwhile doesn't stop it.
	writing = 3 * time.Second
)

// serviceTry is one that's about to be sent.
type serviceTry struct {
	orgID, bindDN string
	// settings says whose it is: a directory's at one revision, which all send the same password. Empty is a draft's.
	settings string
	most     int
	quiet    time.Duration
	// all counts every try that could be this account's, whoever made it and whatever became of it. It's for everybody but people who
	// sign in.
	all bool
	// also is written down together with what became of it. If it can't be, that's written down alone. nil for nothing.
	also alsoWritten
}

type alsoWritten func(ctx context.Context, tx pgx.Tx, why directory.Why) error

// itsTries are the tries that could be a service account's. $2 is what they're kept under, and $4 says that the login is no distinguished
// name, so that it could be anybody's. Each try remembers that about its own. So it counts whatever has been changed or deleted since.
//
// Without $6, it's for people who sign in with a directory: what another directory's people have sent under another name doesn't count
// for them, or one with a wrong password would keep everybody out of all of them.
const itsTries = `org_id = $1 AND (account = $2 OR (login = 'any' OR $4 AND (login <> '' OR settings <> '')) AND ($6 OR settings = ''))`

// isOpen are the tries whose answer can still come. $3 is answered. One that's later than now isn't: the clock was set back since, and
// nobody can tell when that was.
const isOpen = `(state = 'open' AND tried_at > clock_timestamp() - $3::interval AND tried_at <= clock_timestamp())`

// used counts the tries that a service account has had since it was last quiet for $5. People's refusals are forgotten by themselves as
// well, unless $6. $3 is answered.
const used = `
	WITH t AS (SELECT state, settings <> '' AS peoples, tried_at, tried_at - lag(tried_at) OVER (ORDER BY tried_at) AS pause FROM sign_on_tries WHERE ` + itsTries + `),
	p AS (SELECT tried_at, tried_at - lag(tried_at) OVER (ORDER BY tried_at) AS pause FROM t WHERE peoples AND state = 'refused'),
	since AS (SELECT CASE WHEN max(tried_at) > clock_timestamp() - $5::interval THEN coalesce(max(tried_at) FILTER (WHERE pause >= $5::interval), '-infinity') ELSE 'infinity' END AS at FROM t),
	theirs AS (SELECT CASE WHEN max(tried_at) > clock_timestamp() - $5::interval THEN coalesce(max(tried_at) FILTER (WHERE pause >= $5::interval), '-infinity') ELSE 'infinity' END AS at FROM p)
	SELECT count(*) FILTER (WHERE state = 'refused' AND peoples AND ($6 OR tried_at >= (SELECT at FROM theirs))),
	count(*) FILTER (WHERE state = 'refused' AND NOT peoples),
	count(*) FILTER (WHERE ` + isOpen + `),
	count(*) FILTER (WHERE state = 'lost' OR state = 'open' AND NOT ` + isOpen + `),
	clock_timestamp() - max(tried_at)
	FROM t WHERE tried_at >= (SELECT at FROM since)`

// takeServiceTry waits for its turn, and writes a try down. sent has to be called with what became of it.
func (s *Server) takeServiceTry(ctx context.Context, t serviceTry) (sent func(directory.Why) error, err error) {
	hash, id := sha256.Sum256([]byte(accountOf(t.bindDN))), db.NewID()
	for {
		wait, open, err := s.reserve(ctx, t, hash, id)
		switch {
		case err != nil:
			return nil, err
		case wait == 0:
			return func(why directory.Why) error { return s.wasSent(ctx, t, hash, id, why) }, nil
		case !open:
			return nil, errors.Join(refuse(connect.CodeResourceExhausted, "too many wrong passwords for this account; wait %s, or the directory could lock it", wait.Round(time.Minute)+time.Minute), errSpent)
		}
		// Somebody else is just asking, and may give theirs back.
		select {
		case <-time.After(50 * time.Millisecond):
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for the service account: %w", ctx.Err())
		}
	}
}

// reserve writes a try down, if there's one left. Otherwise it says for how long there's none, and whether that depends
// on one that's on its way.
func (s *Server) reserve(ctx context.Context, t serviceTry, hash [sha256.Size]byte, id string) (wait time.Duration, open bool, err error) {
	// Whoever asks can hang up at any moment. A try that's half written down would count, though nothing was sent.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writing)
	defer cancel()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		accounts := [][]byte{hash[:]}
		if t.all {
			var err error
			if accounts, err = couldBe(ctx, tx, t.orgID, t.bindDN); err != nil {
				return err
			}
		}
		if err := lockAccounts(ctx, tx, t.orgID, accounts); err != nil {
			return err
		}
		if since, err := sinceRestore(ctx, tx, t.orgID); err != nil {
			return err
		} else if since != nil && *since < t.quiet {
			return justRestored(max(t.quiet-*since, time.Second))
		}
		if err := forgetOld(ctx, tx, t.orgID, hash); err != nil {
			return err
		}
		var peoples, drafts, going, lost int
		var ago *time.Duration
		if err := tx.QueryRow(ctx, used, t.orgID, hash[:], answered, !isDN(t.bindDN), t.quiet, t.all).Scan(&peoples, &drafts, &going, &lost, &ago); err != nil {
			return fmt.Errorf("counting tries: %w", err)
		}
		have := peoples + drafts + lost
		if t.settings != "" && !t.all {
			have = peoples + min(drafts, t.most-1)
		}
		if have+going >= t.most {
			wait, open = max(t.quiet-*ago, time.Second), have < t.most
			return nil
		}
		return writeTry(ctx, tx, t.orgID, id, hash, t.bindDN, t.settings)
	})
	return wait, open, err
}

// wasSent writes down what became of a try.
func (s *Server) wasSent(ctx context.Context, t serviceTry, hash [sha256.Size]byte, id string, why directory.Why) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writing)
	defer cancel()
	if t.also != nil {
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if err := wasSentIn(ctx, tx, t, hash, id, why); err != nil {
				return err
			}
			return t.also(ctx, tx, why)
		})
		if err == nil {
			return nil
		}
		// Whatever the rest waited for, the directory has counted the password.
		alone, cancel := context.WithTimeout(context.WithoutCancel(ctx), writing)
		defer cancel()
		return errors.Join(err, wasSentIn(alone, s.pool, t, hash, id, why))
	}
	return wasSentIn(ctx, s.pool, t, hash, id, why)
}

func wasSentIn(ctx context.Context, q interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}, t serviceTry, hash [sha256.Size]byte, id string, why directory.Why) (err error) {
	switch why {
	case "", directory.MustChange:
		// It was right. So were the lost ones with the same settings, which sent the same password. One that still waits for its
		// answer gets its own, and a refusal stays one: the directory has counted it. What's later than now is from a clock that was ahead,
		// and would count until then.
		_, err = q.Exec(ctx, `
			DELETE FROM sign_on_tries WHERE org_id = $1 AND account = $2 AND (try_id = $3 OR tried_at > clock_timestamp()
				OR settings <> '' AND settings = $4 AND (state = 'lost' OR state = 'open' AND tried_at <= clock_timestamp() - $5::interval))`,
			t.orgID, hash[:], id, t.settings, answered)
	case directory.Refused:
		_, err = q.Exec(ctx, `UPDATE sign_on_tries SET state = 'refused' WHERE org_id = $1 AND try_id = $2`, t.orgID, id)
	default:
		_, err = q.Exec(ctx, `UPDATE sign_on_tries SET state = 'lost' WHERE org_id = $1 AND try_id = $2`, t.orgID, id)
	}
	if err != nil {
		return fmt.Errorf("writing down what became of a try: %w", err)
	}
	return nil
}

// sendLive is for the service account of a directory that people sign in with.
func (s *Server) sendLive(ctx context.Context, d *liveDirectory, most int, quiet time.Duration) (func(directory.Why) error, error) {
	sent, err := s.takeServiceTry(ctx, serviceTry{d.orgID, d.config.BindDN, d.id + " " + strconv.FormatInt(d.revision, 10), most, quiet, false, nil})
	if connect.CodeOf(err) == connect.CodeResourceExhausted {
		return nil, errWaiting
	}
	return sent, err
}

// errSpent means that there were as many tries as there can be.
var errSpent = errors.New("the service account has no tries left")

// errKept means that the last try is for people who sign in.
var errKept = errors.New("the last try is kept for people")

// sendDraft is for the service account of a draft, and for a login that only reads computers, when somebody saves it. If people sign
// in with that account, or could, one of their tries is left for them, whatever the draft itself allows.
func (s *Server) sendDraft(ctx context.Context, orgID string, c directory.Settings, also alsoWritten) (func(directory.Why) error, error) {
	most, quiet, spare, err := s.limitsFor(ctx, orgID, c)
	if err != nil {
		return nil, err
	}
	if spare < 1 {
		return nil, errKept
	}
	sent, err := s.takeServiceTry(ctx, serviceTry{orgID, c.BindDN, "", min(most, spare), quiet, true, also})
	if spare < nobodyElse && errors.Is(err, errSpent) {
		return nil, errors.Join(errKept, errSpent)
	}
	return sent, err
}

// nobodyElse is what limitsFor has to spare if people don't sign in with an account.
const nobodyElse = math.MaxInt

// limitsFor returns the strictest limits that count for a login. Whoever has set up a directory knows how many wrong passwords its
// domain allows, and it allows no other account there more. That's so too if the directory is off. spare is how many of them can go to
// something else than people's sign-ins, if they use that very account, or could: all but one of what their directory has.
func (s *Server) limitsFor(ctx context.Context, orgID string, c directory.Settings) (most int, quiet time.Duration, spare int, err error) {
	most, quiet = c.Limits()
	spare = nobodyElse
	rows, _ := s.pool.Query(ctx, `SELECT `+directoryColumns+` FROM sign_on_providers WHERE org_id = $1 AND kind = 'ldap' AND removed_at IS NULL`, orgID)
	all, err := pgx.CollectRows(rows, scanDirectory)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("listing the directories: %w", err)
	}
	for _, d := range all {
		// Which directory the login's is isn't known before it has signed in. The account and the server say it well enough.
		same := mayBeTheSame(d.config.BindDN, c.BindDN)
		m, q := d.config.Limits()
		if same || sharesServer(d.config.Servers, c.Servers) {
			most, quiet = min(most, m), max(quiet, q)
		}
		if same && !d.off {
			spare = min(spare, m-1)
		}
	}
	return most, quiet, spare, nil
}

func serverHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return strings.ToLower(h)
	}
	return strings.ToLower(strings.Trim(raw, "[]"))
}

func sharesServer(a, b []string) bool {
	return slices.ContainsFunc(a, func(one string) bool {
		return slices.ContainsFunc(b, func(other string) bool { return serverHost(one) == serverHost(other) })
	})
}

// mayBeTheSame reports whether two logins could be one account. Two distinguished names that differ are two accounts. Whose a
// name@domain is only the directory knows, so it could be anybody's, also at a server that's called something else.
func mayBeTheSame(a, b string) bool {
	return accountOf(a) == accountOf(b) || !isDN(a) || !isDN(b)
}

func isDN(login string) bool {
	dn, err := ldap.ParseDN(login)
	return err == nil && len(dn.RDNs) > 0
}

// couldBe returns what the tries are kept under of every login here that could be the same account, in the order in which everybody
// locks them. Whether they're on or off doesn't matter.
func couldBe(ctx context.Context, tx pgx.Tx, orgID, login string) ([][]byte, error) {
	hash := sha256.Sum256([]byte(accountOf(login)))
	accounts := [][]byte{hash[:]}
	rows, _ := tx.Query(ctx, `
		SELECT config ->> 'bind_dn' FROM sign_on_providers WHERE org_id = $1 AND kind = 'ldap' AND removed_at IS NULL
		UNION SELECT config ->> 'bind_dn' FROM directory_computer_sources WHERE org_id = $1 AND NOT reuse_login
		UNION SELECT config ->> 'bind_dn' FROM sign_on_drafts WHERE org_id = $1`, orgID)
	var other string
	if _, err := pgx.ForEachRow(rows, []any{&other}, func() error {
		if known := sha256.Sum256([]byte(accountOf(other))); mayBeTheSame(login, other) && known != hash {
			accounts = append(accounts, known[:])
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("listing the logins that could be one account: %w", err)
	}
	slices.SortFunc(accounts, bytes.Compare)
	return accounts, nil
}

func lockAccounts(ctx context.Context, tx pgx.Tx, orgID string, accounts [][]byte) error {
	for _, account := range accounts {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('sign_on_tries ' || $1 || encode($2, 'hex'), 0))`, orgID, account); err != nil {
			return fmt.Errorf("waiting for a turn: %w", err)
		}
	}
	return nil
}

func sinceRestore(ctx context.Context, tx pgx.Tx, orgID string) (since *time.Duration, err error) {
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp() - `+lastRestore+` WHERE $2::bytea IS NOT NULL`, orgID, everyAccount[:], everyAccount[:]).Scan(&since); err != nil {
		return nil, fmt.Errorf("looking for a restore: %w", err)
	}
	return since, nil
}

// forgetOld forgets what no rule asks about any more. A refusal says for a day that a password doesn't go out by itself, whatever has
// happened since, and the longest quiet window is a day too.
func forgetOld(ctx context.Context, tx pgx.Tx, orgID string, hash [sha256.Size]byte) error {
	if _, err := tx.Exec(ctx, `DELETE FROM sign_on_tries WHERE org_id = $1 AND (account = $2 OR login <> '' OR settings <> '') AND tried_at <= clock_timestamp() - interval '2 days'`, orgID, hash[:]); err != nil {
		return fmt.Errorf("forgetting tries: %w", err)
	}
	return nil
}

func writeTry(ctx context.Context, tx pgx.Tx, orgID, id string, hash [sha256.Size]byte, login, settings string) error {
	kind := "dn"
	if !isDN(login) {
		kind = "any"
	}
	if _, err := tx.Exec(ctx, `INSERT INTO sign_on_tries (org_id, try_id, account, tried_at, settings, login) VALUES ($1, $2, $3, clock_timestamp(), $4, $5)`, orgID, id, hash[:], settings, kind); err != nil {
		return fmt.Errorf("counting a try: %w", err)
	}
	return nil
}

// notYetError says that a password doesn't go out by itself, and for how long.
type notYetError struct{ wait time.Duration }

func (e *notYetError) Error() string {
	return fmt.Sprintf("a password was refused, or its answer never came; none goes out by itself for %s", e.wait)
}

// refusalKeeps is for how long a refusal keeps passwords from going out by themselves.
const refusalKeeps = 24 * time.Hour

// unasked is a password that would go out though nobody waits for it.
type unasked struct {
	orgID, login string
	// settings is as in serviceTry.
	settings string
	quiet    time.Duration
	// still makes sure that it's wanted, and returns when the directory last took this very password.
	still func(ctx context.Context, tx pgx.Tx) (accepted *time.Time, err error)
	also  alsoWritten
}

// sendByItself lets a password go out for which nobody waits. There's one rule for that, whoever else uses the account, and nothing to
// count: in the quiet window, no try of this account, or of one that could be it, was refused or is without an answer, and none was
// refused within a day. Whatever was before the directory last took this very password doesn't count. If that was later than now, the clock
// was wrong then, and nobody can tell what was before it.
//
// So a wrong password never goes out twice in one window without a person's hand, however few of them a domain allows.
func (s *Server) sendByItself(ctx context.Context, u unasked) (sent func(directory.Why) error, err error) {
	hash, id := sha256.Sum256([]byte(accountOf(u.login))), db.NewID()
	// Whoever waits here has the turn that people's sign-ins need.
	enough := time.After(2 * answered)
	for {
		wait, open, err := s.reserveByItself(ctx, u, hash, id)
		switch {
		case err != nil:
			return nil, err
		case open: // somebody else is just asking, and that takes a few seconds at most
			select {
			case <-time.After(50 * time.Millisecond):
				continue
			case <-enough:
				return nil, &notYetError{u.quiet}
			case <-ctx.Done():
				return nil, fmt.Errorf("waiting for the service account: %w", ctx.Err())
			}
		case wait > 0:
			return nil, &notYetError{wait}
		}
		return func(why directory.Why) error {
			return s.wasSent(ctx, serviceTry{orgID: u.orgID, bindDN: u.login, settings: u.settings, also: u.also}, hash, id, why)
		}, nil
	}
}

func (s *Server) reserveByItself(ctx context.Context, u unasked, hash [sha256.Size]byte, id string) (wait time.Duration, open bool, err error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writing)
	defer cancel()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		accounts, err := couldBe(ctx, tx, u.orgID, u.login)
		if err != nil {
			return err
		}
		if err := lockAccounts(ctx, tx, u.orgID, accounts); err != nil {
			return err
		}
		accepted, err := u.still(ctx, tx)
		if err != nil {
			return err
		}
		if since, err := sinceRestore(ctx, tx, u.orgID); err != nil {
			return err
		} else if since != nil && *since < u.quiet {
			wait = max(u.quiet-*since, time.Second)
			return nil
		}
		if err := forgetOld(ctx, tx, u.orgID, hash); err != nil {
			return err
		}
		var now time.Time
		var last, refused *time.Time
		if err := tx.QueryRow(ctx, `
			SELECT clock_timestamp(), coalesce(bool_or(`+isOpen+`), false),
				max(tried_at) FILTER (WHERE NOT `+isOpen+`), max(tried_at) FILTER (WHERE state = 'refused')
			FROM sign_on_tries WHERE `+itsTries+` AND tried_at > coalesce(CASE WHEN $5::timestamptz <= clock_timestamp() THEN $5::timestamptz END, '-infinity')`,
			u.orgID, hash[:], answered, !isDN(u.login), accepted, true).Scan(&now, &open, &last, &refused); err != nil {
			return fmt.Errorf("looking at the tries of an account: %w", err)
		}
		if last != nil {
			wait = max(wait, u.quiet-now.Sub(*last))
		}
		if refused != nil {
			wait = max(wait, refusalKeeps-now.Sub(*refused))
		}
		if open || wait > 0 {
			return nil
		}
		return writeTry(ctx, tx, u.orgID, id, hash, u.login, u.settings)
	})
	return wait, open, err
}
