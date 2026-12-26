package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/directory"
	"github.com/melonsmasher/panoptes/internal/api/signon"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
)

// Signing in with an account of a directory. Who somebody is is the directory's own permanent ID and theirs in it:
// never what they typed, nor what they're called there.

const (
	// directoryIssuer comes before a directory's permanent ID, where a provider of single sign-on has its address.
	directoryIssuer = "ldap:"
	// directoryTime is how long signing in through one can take, with all that's asked.
	directoryTime = 10 * time.Second
	// wrongAfter is how long it takes until somebody hears that it's wrong, or twice that, and so on. A name that nobody
	// has takes no password to a directory, and would be faster otherwise.
	wrongAfter = 2 * time.Second
)

func isDirectory(issuer string) bool { return strings.HasPrefix(issuer, directoryIssuer) }

var (
	errDirectoryDown  = refuse(connect.CodeUnavailable, "the directory can't be asked right now; the server's log says why. Whoever has a password here can sign in with that")
	errDirectoryWrong = refuse(connect.CodeUnauthenticated, "the username or the password is wrong, or this account can't sign in right now")
	errNoDirectory    = refuse(connect.CodeFailedPrecondition, "nobody can sign in through this directory any more")
)

// liveDirectory is one that people sign in with.
type liveDirectory struct {
	orgID, id, name, issuer string
	config                  directory.Settings
	sealed                  []byte
	revision                int64
	lastServer              string
	waitsUntil              *time.Time
	// off is only for whoever reads something else with its login: nobody signs in through it.
	off bool
}

const directoryColumns = `org_id, provider_id, name, issuer, config, secret, revision, coalesce(last_server, ''), waits_until, off_since IS NOT NULL`

func scanDirectory(row pgx.CollectableRow) (*liveDirectory, error) {
	d := &liveDirectory{}
	var raw []byte
	if err := row.Scan(&d.orgID, &d.id, &d.name, &d.issuer, &raw, &d.sealed, &d.revision, &d.lastServer, &d.waitsUntil, &d.off); err != nil {
		return nil, err
	}
	return d, json.Unmarshal(raw, &d.config)
}

// directories returns those that are on, by name.
func (s *Server) directories(ctx context.Context) ([]*liveDirectory, error) {
	rows, _ := s.pool.Query(ctx, `SELECT `+directoryColumns+` FROM sign_on_providers WHERE kind = 'ldap' AND off_since IS NULL AND removed_at IS NULL ORDER BY lower(name), provider_id`)
	all, err := pgx.CollectRows(rows, scanDirectory)
	if err != nil {
		return nil, fmt.Errorf("listing the directories: %w", err)
	}
	return all, nil
}

// directoryWhere returns the one that's on with this ID or this issuer.
func (s *Server) directoryWhere(ctx context.Context, orgID, column, value string) (*liveDirectory, error) {
	rows, _ := s.pool.Query(ctx, `SELECT `+directoryColumns+` FROM sign_on_providers WHERE org_id = $1 AND `+column+` = $2 AND kind = 'ldap' AND off_since IS NULL AND removed_at IS NULL`, orgID, value)
	d, err := pgx.CollectExactlyOneRow(rows, scanDirectory)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNoDirectory
	}
	if err != nil {
		return nil, fmt.Errorf("looking up a directory: %w", err)
	}
	return d, nil
}

// still makes sure, in a transaction, that a directory is on and as it was when it was asked. Whatever it said doesn't
// count otherwise.
//
// Everybody locks the directory before any user: here, in lockDirectories, and in ConfirmLink. The other way round, two of
// them could wait for each other.
func (d *liveDirectory) still(ctx context.Context, tx pgx.Tx) error {
	var same bool
	err := tx.QueryRow(ctx, `SELECT revision = $3 AND off_since IS NULL AND removed_at IS NULL FROM sign_on_providers WHERE org_id = $1 AND provider_id = $2 FOR SHARE`, d.orgID, d.id, d.revision).Scan(&same)
	if err != nil {
		return fmt.Errorf("looking up a directory: %w", err)
	}
	if !same {
		return errNoDirectory
	}
	return nil
}

// readers has one turn for each service account: at most one of these is at a directory at a time. Otherwise, many
// people at once would send a password that's old by now many times, before the first refusal is known.
type readers struct {
	mu    sync.Mutex
	turns map[string]chan struct{}
}

func (r *readers) take(ctx context.Context, id string) (done func(), err error) {
	r.mu.Lock()
	if r.turns == nil {
		r.turns = map[string]chan struct{}{}
	}
	turn := r.turns[id]
	if turn == nil {
		turn = make(chan struct{}, 1)
		r.turns[id] = turn
	}
	r.mu.Unlock()
	select {
	case turn <- struct{}{}:
		return func() { <-turn }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("waiting for the service account: %w", ctx.Err())
	}
}

// errOtherDirectory means that a server belongs to another directory than the one that people are linked to.
var errOtherDirectory = errors.New("it has another permanent ID")

// errChanged means that the settings are others by now, or that the directory is off.
var errChanged = errors.New("somebody has changed the directory in the meantime")

// errWaiting means that the directory has refused the service account a moment ago.
var errWaiting = errors.New("the directory has refused the service account, and mustn't be asked again yet")

// openDirectory connects to a directory, and signs its service account in. After a refusal, nobody tries again for the
// quiet window: the password was changed there, and more tries would lock the account.
func (s *Server) openDirectory(ctx context.Context, d *liveDirectory) (*directory.Session, error) {
	if s.cfg.Outbound == nil {
		return nil, errors.New("there's no guard for connections to directories")
	}
	password, err := s.directoryBox().Open(d.sealed, d.orgID, d.id)
	if err != nil {
		return nil, fmt.Errorf("the password of the service account: %w", err)
	}
	session, err := s.directoryWith(d.config, string(password)).Connect(ctx, d.lastServer)
	if err != nil {
		return nil, fmt.Errorf("connecting to the directory: %w", err)
	}
	if err := s.readerSignsIn(ctx, d, session); err != nil {
		session.Close()
		return nil, err
	}
	// Behind a server's name, there can be another directory by now. Its people are others, whatever IDs and passwords
	// they have. So nobody is looked up before this.
	if root, err := session.Root(ctx); err != nil || directoryIssuer+root != d.issuer {
		session.Close()
		return nil, fmt.Errorf("the server %s isn't of the directory that it was: %w", session.Server, errors.Join(err, errOtherDirectory))
	}
	// Only now: whichever is written down is the first that's asked the next time.
	if session.Server != d.lastServer {
		if _, err := s.pool.Exec(ctx, `UPDATE sign_on_providers SET last_server = $3 WHERE org_id = $1 AND provider_id = $2 AND revision = $4`, d.orgID, d.id, session.Server, d.revision); err != nil {
			s.log.WarnContext(ctx, "couldn't write down which server of a directory answers", "error", err)
		}
	}
	return session, nil
}

func (s *Server) readerSignsIn(ctx context.Context, d *liveDirectory, session *directory.Session) error {
	done, err := s.readers.take(ctx, d.id)
	if err != nil {
		return err
	}
	defer done()
	_, quiet := d.config.Limits()
	var wait bool
	err = s.pool.QueryRow(ctx, `SELECT coalesce(waits_until > clock_timestamp(), false) FROM sign_on_providers WHERE org_id = $1 AND provider_id = $2 AND revision = $3`, d.orgID, d.id, d.revision).Scan(&wait)
	if errors.Is(err, pgx.ErrNoRows) {
		return errChanged
	}
	if err != nil {
		return fmt.Errorf("looking whether a directory can be asked: %w", err)
	}
	if wait {
		return errWaiting
	}
	most, _ := d.config.Limits()
	sent, err := s.sendLive(ctx, d, most, quiet)
	if err != nil {
		return err
	}
	// From here on, nobody who hangs up can keep this from hearing the answer, and from writing it down.
	err = session.SignIn()
	why := directory.WhyOf(err)
	if err := sent(why); err != nil {
		s.log.ErrorContext(ctx, "couldn't write down what became of the service account's password", "error", err)
	}
	switch {
	case why == directory.Refused:
		// Only for the password that was refused. There may be a new one by now, and that one is asked right away.
		write, cancel := context.WithTimeout(context.WithoutCancel(ctx), writing)
		defer cancel()
		done, problem := s.pool.Exec(write, `UPDATE sign_on_providers SET waits_until = clock_timestamp() + $3::interval WHERE org_id = $1 AND provider_id = $2 AND revision = $4`, d.orgID, d.id, quiet, d.revision)
		if problem != nil {
			return fmt.Errorf("writing down that a directory refused the service account: %w", problem)
		}
		if done.RowsAffected() == 0 {
			return errChanged
		}
		s.log.ErrorContext(ctx, "the directory refuses the service account, so nobody can sign in through it; its password may have changed. It's asked again after a pause", "directory", d.name, "pause", quiet, "error", err)
		return errWaiting
	case err != nil:
		return fmt.Errorf("signing the service account in: %w", err)
	}
	return nil
}

// directoryBox encrypts the passwords of service accounts of those that are on.
func (s *Server) directoryBox() *secrets.Box { return s.cfg.Secrets.For("directories") }

// proof is what came of asking a directory about somebody's password.
type proof struct {
	d      *liveDirectory
	person *directory.Person
	role   groupRole
}

func (p proof) identity(now time.Time) *signon.Identity {
	return &signon.Identity{Issuer: p.d.issuer, Subject: p.person.ID, Username: p.person.Username, Name: p.person.Name, Email: p.person.Email, SignedInAt: now}
}

// prove asks a directory whether a password is that of whoever find finds. errDirectoryWrong is for whatever is wrong with
// the person, and errDirectoryDown if it can't be asked. It takes as long for a name that nobody has.
//
// If somebody changes the directory meanwhile, it begins again, once. The proof says with which settings it went.
func (s *Server) prove(ctx context.Context, d *liveDirectory, password string, find func(context.Context, *directory.Session) (*directory.Person, error)) (proof, error) {
	began := time.Now()
	p, err := s.proveNow(ctx, d, password, find)
	if errors.Is(err, errChanged) {
		if d, err = s.directoryWhere(ctx, d.orgID, "provider_id", d.id); err == nil {
			p, err = s.proveNow(ctx, d, password, find)
		}
		if errors.Is(err, errChanged) {
			err = errDirectoryDown
		}
	}
	if errors.Is(err, errDirectoryWrong) {
		// Up to the next full round, or a slow directory would still tell which names there are.
		select {
		case <-time.After(s.cfg.wrongAfter - time.Since(began)%s.cfg.wrongAfter):
		case <-ctx.Done():
		}
	}
	return p, err
}

func (s *Server) proveNow(ctx context.Context, d *liveDirectory, password string, find func(context.Context, *directory.Session) (*directory.Person, error)) (proof, error) {
	ctx, cancel := context.WithTimeout(ctx, directoryTime)
	defer cancel()
	down := func(err error) (proof, error) {
		s.log.ErrorContext(ctx, "somebody couldn't sign in, because the directory can't be asked", "directory", d.name, "error", err)
		return proof{}, errDirectoryDown
	}
	wrong := func(why string, id string) (proof, error) {
		// Not what they typed: people type their password there by mistake.
		s.log.WarnContext(ctx, "somebody couldn't sign in through a directory", "directory", d.name, "why", why, "person", id)
		return proof{}, errDirectoryWrong
	}
	if password == "" {
		return wrong("the password is empty", "")
	}
	session, err := s.openDirectory(ctx, d)
	if errors.Is(err, errChanged) {
		return proof{}, errChanged
	}
	if err != nil {
		return down(err)
	}
	defer session.Close()
	person, err := find(ctx, session)
	switch directory.WhyOf(err) {
	case "":
	case directory.NoEntry, directory.NoID:
		return wrong("there's nobody like that, or more than one", "")
	default:
		return down(err)
	}
	if person.Off {
		return wrong("the account is disabled or has expired", person.ID)
	}
	most, quiet, err := s.strictest(ctx, d)
	if err != nil {
		return proof{}, err
	}
	giveBack, err := s.takeTry(ctx, d.orgID, personAccount(d.issuer, person.ID), most, quiet)
	if connect.CodeOf(err) == connect.CodeResourceExhausted {
		return wrong("there were too many wrong passwords for this account, and another one could lock it", person.ID)
	}
	if err != nil {
		return proof{}, err
	}
	err = session.Prove(ctx, person, password)
	var e *directory.Error
	switch {
	case errors.As(err, &e) && (e.Why == directory.Refused || e.Why == directory.MustChange):
		why := directory.Meaning(e.Code)
		if e.Why == directory.MustChange {
			why = "the password has expired, or has to be changed"
			// It was the right one.
			s.uncount(ctx, giveBack)
		}
		return wrong("the directory refuses it: "+why, person.ID)
	case err != nil:
		return down(err) // the try stays: nobody knows whether the password arrived
	}
	s.uncount(ctx, giveBack)
	// In between, that entry could have become somebody else's.
	again, err := session.ByID(ctx, person.ID)
	switch {
	case directory.WhyOf(err) == directory.NoEntry, err == nil && (again.DN != person.DN || again.Off):
		return wrong("the account changed in the meantime", person.ID)
	case err != nil:
		return down(err)
	}
	return proof{d, again, s.roleThere(ctx, session, d, again)}, nil
}

func (s *Server) uncount(ctx context.Context, giveBack func(context.Context) error) {
	if err := giveBack(context.WithoutCancel(ctx)); err != nil {
		s.log.ErrorContext(ctx, "couldn't uncount a try at a directory", "error", err)
	}
}

func personAccount(issuer, id string) string { return "person " + issuer + " " + id }

// strictest returns the limits on wrong passwords. Of the drafts for the same directory and what's live, the strictest
// counts, whoever asks.
func (s *Server) strictest(ctx context.Context, d *liveDirectory) (most int, quiet time.Duration, err error) {
	most, quiet = d.config.Limits()
	rows, _ := s.pool.Query(ctx, `
		SELECT config FROM sign_on_drafts WHERE org_id = $1 AND (directory = $2 OR provider_id = $3)
		UNION ALL SELECT config FROM sign_on_providers WHERE org_id = $1 AND issuer = $4 AND kind = 'ldap' AND removed_at IS NULL`,
		d.orgID, strings.TrimPrefix(d.issuer, directoryIssuer), d.id, d.issuer)
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c directory.Settings, err error) {
		var raw []byte
		if err := row.Scan(&raw); err != nil {
			return c, err
		}
		return c, json.Unmarshal(raw, &c)
	})
	if err != nil {
		return 0, 0, fmt.Errorf("looking up the limits of a directory: %w", err)
	}
	for _, c := range all {
		m, q := c.Limits()
		most, quiet = min(most, m), max(quiet, q)
	}
	return most, quiet, nil
}

// SignInWithDirectory implements the service.
func (s sessionService) SignInWithDirectory(ctx context.Context, req *connect.Request[apiv1.SignInWithDirectoryRequest]) (*connect.Response[apiv1.SignInWithDirectoryResponse], error) {
	name, client := strings.TrimSpace(req.Msg.GetUsername()), clientKey(req.Peer().Addr)
	giveBack, err := s.try(client, client+" "+req.Msg.GetProviderId()+" "+strings.ToLower(name))
	if err != nil {
		s.failed.add(nil, 1)
		return nil, err
	}
	if on, err := s.singleSignOn(ctx); err != nil {
		return nil, err
	} else if len(on) == 0 {
		return nil, errNoDirectory
	}
	orgID, err := onlyOrganization(ctx, s.pool)
	if err != nil {
		return nil, err
	}
	d, err := s.directoryWhere(ctx, orgID, "provider_id", req.Msg.GetProviderId())
	if err != nil {
		return nil, err
	}
	p, err := s.prove(ctx, d, req.Msg.GetPassword(), func(ctx context.Context, session *directory.Session) (*directory.Person, error) {
		return session.Find(ctx, name)
	})
	if errors.Is(err, errDirectoryWrong) {
		s.signInFailed(ctx, account{org: orgID}, client)
	}
	if err != nil {
		return nil, err
	}
	giveBack()
	end, cookies, err := s.signInAs(ctx, orgID, p.identity(s.now()), client, p.d.still, p.role)
	if err != nil {
		return nil, err
	}
	resp := connect.NewResponse(&apiv1.SignInWithDirectoryResponse{Result: end})
	setCookies(resp.Header(), cookies...)
	return resp, nil
}

// provesAgain is for somebody who's signed in and linked to a directory. It's the linked person who has to know the
// password, whatever they're called by now.
func (s *Server) provesAgain(ctx context.Context, who user, client, password string) (proof, error) {
	giveBack, err := s.try(client, "session "+who.sessionID)
	if err != nil {
		s.failed.add(map[account]int{{who.orgID, who.id, who.name, true}: 1}, 0)
		return proof{}, err
	}
	d, err := s.directoryWhere(ctx, who.orgID, "issuer", who.issuer)
	if err != nil {
		return proof{}, err
	}
	var id string
	if err := s.pool.QueryRow(ctx, `SELECT coalesce(link_subject, '') FROM users WHERE org_id = $1 AND user_id = $2 AND link_issuer = $3`, who.orgID, who.id, d.issuer).Scan(&id); err != nil {
		return proof{}, fmt.Errorf("looking up a link: %w", err)
	}
	p, err := s.prove(ctx, d, password, func(ctx context.Context, session *directory.Session) (*directory.Person, error) {
		return session.ByID(ctx, id)
	})
	if err != nil {
		if errors.Is(err, errDirectoryWrong) {
			s.signInFailed(ctx, account{who.orgID, who.id, who.name, true}, client)
			return proof{}, refuse(connect.CodePermissionDenied, "that isn't your password in the directory, or the account can't sign in right now")
		}
		return proof{}, err
	}
	giveBack()
	return p, nil
}

// StartDirectoryLink implements the service.
func (s sessionService) StartDirectoryLink(ctx context.Context, req *connect.Request[apiv1.StartDirectoryLinkRequest]) (*connect.Response[apiv1.StartDirectoryLinkResponse], error) {
	who, client := caller(ctx), clientKey(req.Peer().Addr)
	switch {
	case who.owner:
		return nil, errOwnerLink
	case who.issuer != "":
		return nil, errLinked
	}
	d, err := s.directoryWhere(ctx, who.orgID, "provider_id", req.Msg.GetProviderId())
	if err != nil {
		return nil, err
	}
	stored, giveBack, err := s.checkPassword(ctx, client, req.Msg.GetCurrentPassword())
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(req.Msg.GetUsername())
	p, err := s.prove(ctx, d, req.Msg.GetPassword(), func(ctx context.Context, session *directory.Session) (*directory.Person, error) {
		return session.Find(ctx, name)
	})
	if err != nil {
		return nil, err
	}
	giveBack()
	end, err := s.holdLink(ctx, trip{orgID: who.orgID, sessionID: who.sessionID}, p.identity(s.now()), p.d)
	if err != nil {
		return nil, err
	}
	confirmed, err := s.confirmedWith(ctx, stored)
	if err != nil {
		return nil, err
	}
	resp := connect.NewResponse(&apiv1.StartDirectoryLinkResponse{Result: end})
	setCookies(resp.Header(), confirmed)
	return resp, nil
}

// lockDirectoriesAndGrouped is lockDirectories for a change that can also take everybody's roles from their groups: these
// people and whoever makes the call are locked together, in the order that every change to users keeps.
func lockDirectoriesAndGrouped(ctx context.Context) func(pgx.Tx) error {
	return func(tx pgx.Tx) error {
		who := caller(ctx)
		if _, err := tx.Exec(ctx, `SELECT FROM sign_on_providers WHERE org_id = $1 ORDER BY provider_id FOR UPDATE`, who.orgID); err != nil {
			return fmt.Errorf("waiting for the directories: %w", err)
		}
		if _, err := tx.Exec(ctx, `SELECT FROM users WHERE org_id = $1 AND (user_id = $2 OR role_by = 'group') ORDER BY user_id FOR NO KEY UPDATE`, who.orgID, who.id); err != nil {
			return fmt.Errorf("looking up a directory's people: %w", err)
		}
		return nil
	}
}

// lockDirectories is for changes to directories: it locks them all, and then whoever makes the call. That's the order
// that everybody keeps.
func lockDirectories(ctx context.Context) func(pgx.Tx) error {
	return func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT FROM sign_on_providers WHERE org_id = $1 ORDER BY provider_id FOR UPDATE`, caller(ctx).orgID); err != nil {
			return fmt.Errorf("waiting for the directories: %w", err)
		}
		return lockCaller(ctx)(tx)
	}
}
