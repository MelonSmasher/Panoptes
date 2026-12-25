package api

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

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
}

// used counts the tries that a service account has had. The arguments are the organization, the account, and answered.
const used = `
	count(*) FILTER (WHERE state = 'refused' AND settings <> ''),
	count(*) FILTER (WHERE state = 'refused' AND settings = ''),
	count(*) FILTER (WHERE state = 'open' AND tried_at > clock_timestamp() - $3::interval),
	count(*) FILTER (WHERE state = 'lost' OR state = 'open' AND tried_at <= clock_timestamp() - $3::interval),
	clock_timestamp() - max(tried_at)
	FROM sign_on_tries WHERE org_id = $1 AND account = $2`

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
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('sign_on_tries ' || $1 || encode($2, 'hex'), 0))`, t.orgID, hash[:]); err != nil {
			return fmt.Errorf("waiting for a turn: %w", err)
		}
		var since *time.Duration
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp() - `+lastRestore+` WHERE $2::bytea IS NOT NULL`, t.orgID, hash[:], everyAccount[:]).Scan(&since); err != nil {
			return fmt.Errorf("looking for a restore: %w", err)
		}
		if since != nil && *since < t.quiet {
			return justRestored(max(t.quiet-*since, time.Second))
		}
		// What's old enough goes: refusals of people's password by themselves, and all others once it was quiet.
		if _, err := tx.Exec(ctx, `
			DELETE FROM sign_on_tries t WHERE org_id = $1 AND account = $2 AND (
				(SELECT max(tried_at) FROM sign_on_tries o WHERE o.org_id = $1 AND o.account = $2) <= clock_timestamp() - $3::interval
				OR settings <> '' AND (SELECT max(tried_at) FROM sign_on_tries o WHERE o.org_id = $1 AND o.account = $2 AND o.state = 'refused' AND o.settings <> '') <= clock_timestamp() - $3::interval AND state = 'refused')`,
			t.orgID, hash[:], t.quiet); err != nil {
			return fmt.Errorf("forgetting tries: %w", err)
		}
		var peoples, drafts, going, lost int
		var ago *time.Duration
		if err := tx.QueryRow(ctx, `SELECT `+used, t.orgID, hash[:], answered).Scan(&peoples, &drafts, &going, &lost, &ago); err != nil {
			return fmt.Errorf("counting tries: %w", err)
		}
		have := peoples + drafts + lost
		if t.settings != "" {
			have = peoples + min(drafts, t.most-1)
		}
		if have+going >= t.most {
			wait, open = max(t.quiet-*ago, time.Second), have < t.most
			return nil
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sign_on_tries (org_id, try_id, account, tried_at, settings) VALUES ($1, $2, $3, clock_timestamp(), $4)`, t.orgID, id, hash[:], t.settings); err != nil {
			return fmt.Errorf("counting a try: %w", err)
		}
		return nil
	})
	return wait, open, err
}

// wasSent writes down what became of a try.
func (s *Server) wasSent(ctx context.Context, t serviceTry, hash [sha256.Size]byte, id string, why directory.Why) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writing)
	defer cancel()
	var err error
	switch why {
	case "", directory.MustChange:
		// It was right. So were the lost ones with the same settings, which sent the same password. One that still waits for its
		// answer gets its own, and a refusal stays one: the directory has counted it.
		_, err = s.pool.Exec(ctx, `
			DELETE FROM sign_on_tries WHERE org_id = $1 AND account = $2 AND (try_id = $3
				OR settings <> '' AND settings = $4 AND (state = 'lost' OR state = 'open' AND tried_at <= clock_timestamp() - $5::interval))`,
			t.orgID, hash[:], id, t.settings, answered)
	case directory.Refused:
		_, err = s.pool.Exec(ctx, `UPDATE sign_on_tries SET state = 'refused' WHERE org_id = $1 AND try_id = $2`, t.orgID, id)
	default:
		_, err = s.pool.Exec(ctx, `UPDATE sign_on_tries SET state = 'lost' WHERE org_id = $1 AND try_id = $2`, t.orgID, id)
	}
	if err != nil {
		return fmt.Errorf("writing down what became of a try: %w", err)
	}
	return nil
}

// sendLive is for the service account of a directory that people sign in with.
func (s *Server) sendLive(ctx context.Context, d *liveDirectory, most int, quiet time.Duration) (func(directory.Why) error, error) {
	sent, err := s.takeServiceTry(ctx, serviceTry{d.orgID, d.config.BindDN, d.id + " " + strconv.FormatInt(d.revision, 10), most, quiet})
	if connect.CodeOf(err) == connect.CodeResourceExhausted {
		return nil, errWaiting
	}
	return sent, err
}

// errSpent means that there were as many tries as there can be.
var errSpent = errors.New("the service account has no tries left")

// errKept means that the last try is for people who sign in.
var errKept = errors.New("the last try is kept for people")

// sendDraft is for the service account of a draft. If people sign in with that account, the strictest limit of all counts,
// and one less, whatever the draft itself allows.
func (s *Server) sendDraft(ctx context.Context, orgID string, c directory.Settings) (func(directory.Why) error, error) {
	most, quiet := c.Limits()
	shared := false
	rows, _ := s.pool.Query(ctx, `SELECT `+directoryColumns+` FROM sign_on_providers WHERE org_id = $1 AND kind = 'ldap' AND off_since IS NULL AND removed_at IS NULL`, orgID)
	live, err := pgx.CollectRows(rows, scanDirectory)
	if err != nil {
		return nil, fmt.Errorf("listing the directories: %w", err)
	}
	for _, d := range live {
		// Which directory the draft's is isn't known before this has signed in. The account says it well enough.
		if accountOf(d.config.BindDN) == accountOf(c.BindDN) {
			m, q := d.config.Limits()
			shared, most, quiet = true, min(most, m-1), max(quiet, q)
		}
	}
	if most < 1 {
		return nil, errKept
	}
	sent, err := s.takeServiceTry(ctx, serviceTry{orgID, c.BindDN, "", most, quiet})
	if shared && errors.Is(err, errSpent) {
		return nil, errors.Join(errKept, errSpent)
	}
	return sent, err
}
