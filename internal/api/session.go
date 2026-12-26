package api

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"

	"github.com/melonsmasher/panoptes/internal/db"
)

const (
	// cookieName starts with __Host-, so browsers only take the cookie over HTTPS (or from
	// localhost), from this very host, and for all of its paths.
	cookieName = "__Host-panoptes-session"
	// confirmedCookie is for whoever has just confirmed who they are. The session's cookie can have been
	// copied before that, so it isn't enough.
	confirmedCookie = "__Host-panoptes-confirmed"

	// A session ends after sessionLife, or sooner if it isn't used for sessionIdle.
	sessionLife = 30 * 24 * time.Hour
	sessionIdle = 7 * 24 * time.Hour
	// touchEvery is how far behind last_used_at may be. It saves a write for most calls.
	touchEvery = 5 * time.Minute
)

// The roles of users.
const (
	roleViewer = "viewer"
	roleMember = "member"
	roleAdmin  = "admin"
)

var roleNames = map[string]apiv1.Role{roleViewer: apiv1.Role_ROLE_VIEWER, roleMember: apiv1.Role_ROLE_MEMBER, roleAdmin: apiv1.Role_ROLE_ADMIN}

// roleCalled returns the role that a request means, or "".
func roleCalled(r apiv1.Role) string {
	for role, number := range roleNames {
		if number == r {
			return role
		}
	}
	return ""
}

// user is somebody who's signed in.
type user struct {
	orgID, id, name, role string
	organization          string
	sessionID             string
	// owner is somebody whom no administrator can shut out.
	owner bool
	// issuer is the provider through which they sign in, or empty for a password.
	issuer   string
	linkedAt *time.Time
	// confirmedAt is when whoever makes this request last confirmed who they are. It's zero for somebody who
	// has the session's cookie, and not the one that came with confirming.
	confirmedAt time.Time
}

func (s *Server) session(u user) *apiv1.Session {
	release := &apiv1.Release{Version: cmp.Or(s.cfg.Version, "dev"), StartedAt: timestamppb.New(s.started)}
	if u.role == roleAdmin {
		release.Revision = s.cfg.Revision
	}
	return &apiv1.Session{Release: release, Username: u.name, Role: roleNames[u.role], Organization: u.organization, Owner: u.owner, Link: linkOf(u.issuer, u.linkedAt), SearchOff: s.cfg.Search == nil}
}

func linkOf(issuer string, at *time.Time) *apiv1.Link {
	if issuer == "" {
		return nil
	}
	return &apiv1.Link{Issuer: issuer, LinkedAt: timestamp(at)}
}

// errNoPassword is for somebody who signs in through a provider.
var errNoPassword = refuse(connect.CodeFailedPrecondition, "whoever signs in through a provider of single sign-on has no password here")

var errSignedOut = connect.NewError(connect.CodeUnauthenticated, errors.New("nobody is signed in"))

// authenticate finds out who sent a request, by its cookie.
func (s *Server) authenticate(ctx context.Context, header http.Header) (user, error) {
	hash, ok := tokenHash(header, cookieName)
	if !ok {
		return user{}, errSignedOut
	}
	var u user
	var used, confirmed time.Time
	var confirmedBy []byte
	now := s.now()
	err := s.pool.QueryRow(ctx, `
		SELECT s.org_id, s.session_id, s.last_used_at, u.user_id, u.username, u.role, u.owner, coalesce(u.link_issuer, ''), u.linked_at, s.confirmed_at, s.confirmed_by, o.name
		FROM sessions s JOIN users u USING (org_id, user_id) JOIN organizations o USING (org_id)
		WHERE s.token_hash = $1 AND s.expires_at > $2 AND s.last_used_at > $3 AND u.disabled_at IS NULL`,
		hash, now, now.Add(-sessionIdle)).Scan(&u.orgID, &u.sessionID, &used, &u.id, &u.name, &u.role, &u.owner, &u.issuer, &u.linkedAt, &confirmed, &confirmedBy, &u.organization)
	if errors.Is(err, pgx.ErrNoRows) {
		return user{}, errSignedOut
	}
	if err != nil {
		return user{}, fmt.Errorf("looking up a session: %w", err)
	}
	if here, ok := tokenHash(header, confirmedCookie); ok && subtle.ConstantTimeCompare(here, confirmedBy) == 1 {
		u.confirmedAt = confirmed
	}
	if now.Sub(used) > touchEvery {
		if _, err := s.pool.Exec(ctx, `UPDATE sessions SET last_used_at = $3 WHERE org_id = $1 AND session_id = $2`,
			u.orgID, u.sessionID, now); err != nil {
			if ctx.Err() != nil {
				return user{}, fmt.Errorf("keeping a session alive: %w", err)
			}
			s.cantTouch(ctx, "a session", err)
		}
	}
	return u, nil
}

// cantTouch says that it can't be written down when something was used last. That's no reason not to let
// somebody in: when the disk is full, people can still read. The session ends a little sooner, if anything.
func (s *Server) cantTouch(ctx context.Context, what string, err error) {
	if _, ok := s.untouched.take("", 1); ok { // it's the same for every call
		s.log.ErrorContext(ctx, "couldn't write down when "+what+" was used", "error", err)
	}
}

// newToken returns something that nobody can guess, for a cookie, and the hash of it, for the database.
func newToken() (value string, hash []byte) {
	token := make([]byte, 32)
	_, _ = rand.Read(token) // never fails
	sum := sha256.Sum256(token)
	return base64.RawURLEncoding.EncodeToString(token), sum[:]
}

// tokenHash returns the hash of the token in one of the request's cookies.
func tokenHash(header http.Header, name string) ([]byte, bool) {
	c, err := (&http.Request{Header: header}).Cookie(name)
	if err != nil {
		return nil, false
	}
	token, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(token) != 32 {
		return nil, false
	}
	hash := sha256.Sum256(token)
	return hash[:], true
}

// startSession signs a user in for some time, and returns the cookies for it. confirmed is when they proved who
// they are.
func (s *Server) startSession(ctx context.Context, tx pgx.Tx, orgID, userID string, life time.Duration, confirmed time.Time) ([]*http.Cookie, error) {
	token, hash := newToken()
	now, id := s.now(), db.NewID()
	if _, err := tx.Exec(ctx, `
		INSERT INTO sessions (org_id, session_id, user_id, token_hash, created_at, last_used_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $5, $6)`, orgID, id, userID, hash, now, now.Add(life)); err != nil {
		return nil, fmt.Errorf("starting a session: %w", err)
	}
	cookies := []*http.Cookie{cookie(cookieName, token, life)}
	if now.Sub(confirmed) < confirmedFor {
		c, err := s.nowConfirmed(ctx, tx, orgID, id, confirmed)
		if err != nil {
			return nil, err
		}
		cookies = append(cookies, c)
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET last_signed_in_at = $3 WHERE org_id = $1 AND user_id = $2`, orgID, userID, now); err != nil {
		return nil, fmt.Errorf("starting a session: %w", err)
	}
	// This is as good a time as any to forget the old ones.
	if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE expires_at <= $1 OR last_used_at <= $2`, now, now.Add(-sessionIdle)); err != nil {
		return nil, fmt.Errorf("removing old sessions: %w", err)
	}
	return cookies, nil
}

func setCookies(header http.Header, cookies ...*http.Cookie) {
	for _, c := range cookies {
		header.Add("Set-Cookie", c.String())
	}
}

func cookie(name, value string, life time.Duration) *http.Cookie {
	c := &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: int(life / time.Second),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	}
	if life <= 0 {
		c.MaxAge = -1 // delete it
	}
	return c
}

type sessionService struct{ *Server }

// GetSession implements the service.
func (s sessionService) GetSession(ctx context.Context, req *connect.Request[apiv1.GetSessionRequest]) (*connect.Response[apiv1.GetSessionResponse], error) {
	u, err := s.authenticate(ctx, req.Header())
	if err == nil {
		resp := &apiv1.GetSessionResponse{Session: s.session(u)}
		if err := s.addSignOns(ctx, resp); err != nil {
			return nil, err
		}
		return connect.NewResponse(resp), nil
	}
	if !errors.Is(err, errSignedOut) {
		return nil, err
	}
	needed, err := s.setupNeeded(ctx, s.pool)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.GetSessionResponse{SetupNeeded: needed}
	if err := s.addSignOns(ctx, resp); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

func (s *Server) addSignOns(ctx context.Context, resp *apiv1.GetSessionResponse) (err error) {
	resp.Providers, err = s.singleSignOn(ctx)
	// A directory has no address to go to.
	if i := slices.IndexFunc(resp.GetProviders(), func(p *apiv1.SingleSignOn) bool { return !p.GetDirectory() }); i >= 0 {
		resp.SingleSignOn = resp.GetProviders()[i]
	}
	return err
}

// SignIn implements the service.
func (s sessionService) SignIn(ctx context.Context, req *connect.Request[apiv1.SignInRequest]) (*connect.Response[apiv1.SignInResponse], error) {
	name := strings.TrimSpace(req.Msg.GetUsername())
	client := clientKey(req.Peer().Addr)
	// Taking these before looking means that many tries at the same time count too.
	giveBack, err := s.try(client, client+" "+strings.ToLower(name))
	if err != nil {
		s.failed.add(nil, 1)
		return nil, err
	}

	var u user
	var stored string // empty for somebody without a password, which is like nobody: it takes as long, and says the same
	err = s.pool.QueryRow(ctx, `
		SELECT u.org_id, u.user_id, u.username, u.role, u.owner, coalesce(u.password_hash, ''), o.name
		FROM users u JOIN organizations o USING (org_id)
		WHERE lower(u.username) = lower($1) AND u.disabled_at IS NULL`, name).
		Scan(&u.orgID, &u.id, &u.name, &u.role, &u.owner, &stored, &u.organization)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("looking up a user: %w", err)
	}
	ok, outdated, err := s.passwords.verify(ctx, req.Msg.GetPassword(), stored)
	if err != nil {
		return nil, fmt.Errorf("checking a password: %w", err)
	}
	wrong := func() error {
		// Not the name: people type their password there by mistake.
		s.log.WarnContext(ctx, "somebody couldn't sign in", "from", client, "user", u.id)
		s.signInFailed(ctx, account{org: u.orgID, id: u.id, name: u.name}, client)
		return refuse(connect.CodeUnauthenticated, "the username or the password is wrong")
	}
	if !ok {
		return nil, wrong()
	}
	if err := often(s.signIns, u, "sign-ins"); err != nil {
		giveBack()
		return nil, err
	}

	hash := stored
	if outdated {
		if hash, err = s.passwords.hash(ctx, req.Msg.GetPassword()); err != nil {
			return nil, err
		}
	}
	var cookies []*http.Cookie
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) (err error) {
		if err := lockPassword(ctx, tx, u.orgID, u.id, stored); err != nil {
			return err
		}
		if outdated {
			if err := setPassword(ctx, tx, u.orgID, u.id, hash); err != nil {
				return err
			}
		}
		if cookies, err = s.startSession(ctx, tx, u.orgID, u.id, sessionLife, s.now()); err != nil {
			return err
		}
		_ = s.writeIfPossible(ctx, tx, u.orgID, "user", u.id, client, logged{"user.signed_in", u.id, u.name, nil})
		return nil
	})
	if errors.Is(err, errOldPassword) {
		return nil, wrong()
	}
	giveBack()
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "signed in", "user", u.id, "from", client)
	resp := connect.NewResponse(&apiv1.SignInResponse{Session: s.session(u)})
	setCookies(resp.Header(), cookies...)
	return resp, nil
}

// try counts an attempt to get in. giveBack uncounts it, for one that was right.
func (s *Server) try(client, who string) (giveBack func(), err error) {
	tooMany := func(wait time.Duration) error {
		return refuse(connect.CodeResourceExhausted, "too many tries; wait %s", wait.Round(time.Second)+time.Second)
	}
	// The client comes first: once it has had too many, the names that it tries aren't remembered.
	if wait, ok := s.clientTries.take(client, 1); !ok {
		return nil, tooMany(wait)
	}
	if wait, ok := s.userTries.take(who, 1); !ok {
		s.clientTries.giveBack(client, 1) // others can come from the same address
		return nil, tooMany(wait)
	}
	return func() {
		s.userTries.giveBack(who, 1)
		s.clientTries.giveBack(client, 1)
	}, nil
}

// errOldPassword means that a password was changed, or its user disabled, while it was being checked.
var errOldPassword = errors.New("the password isn't the user's any more")

// lockPassword makes sure that a password that was checked is still the user's, and stays so until the
// transaction ends. Checking takes a while, and there can be a queue, so it's done before: by now,
// somebody could have reset it. checked is the hash that it was checked against.
func lockPassword(ctx context.Context, tx pgx.Tx, orgID, userID, checked string) error {
	var same bool
	err := tx.QueryRow(ctx, `SELECT coalesce(password_hash = $3, false) AND disabled_at IS NULL FROM users WHERE org_id = $1 AND user_id = $2 FOR NO KEY UPDATE`,
		orgID, userID, checked).Scan(&same)
	if err != nil {
		return fmt.Errorf("looking up a user: %w", err)
	}
	if !same {
		return errOldPassword
	}
	return nil
}

// setPassword gives a user a password. If they had a link, that goes. Whoever calls this makes sure that it's
// meant to.
func setPassword(ctx context.Context, tx pgx.Tx, orgID, userID, hash string) error {
	if _, err := tx.Exec(ctx, `UPDATE users SET password_hash = $3, link_issuer = NULL, link_subject = NULL, linked_at = NULL WHERE org_id = $1 AND user_id = $2`, orgID, userID, hash); err != nil {
		return fmt.Errorf("changing a password: %w", err)
	}
	return nil
}

// SignOut implements the service.
func (s sessionService) SignOut(ctx context.Context, req *connect.Request[apiv1.SignOutRequest]) (*connect.Response[apiv1.SignOutResponse], error) {
	if hash, ok := tokenHash(req.Header(), cookieName); ok {
		if _, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, hash); err != nil {
			return nil, fmt.Errorf("signing out: %w", err)
		}
	}
	resp := connect.NewResponse(&apiv1.SignOutResponse{})
	forget(resp.Header())
	return resp, nil
}

// forget has a browser forget a session.
func forget(header http.Header) {
	setCookies(header, cookie(cookieName, "", 0), cookie(confirmedCookie, "", 0))
	// Pictures of other people's pages, for one, are still in the browser's cache. Anything more than
	// that would take the chosen theme along.
	header.Set("Clear-Site-Data", `"cache"`)
}

// SignOutEverywhere implements the service. It takes no password, because somebody else may be using up the
// tries right now. This session ends too: a copy of its cookie may be what they have.
func (s sessionService) SignOutEverywhere(ctx context.Context, _ *connect.Request[apiv1.SignOutEverywhereRequest]) (*connect.Response[apiv1.SignOutEverywhereResponse], error) {
	who := caller(ctx)
	if err := s.write(ctx, func(tx pgx.Tx) error {
		if err := s.record(ctx, tx, logged{"user.signed_out_everywhere", who.id, who.name, nil}); err != nil {
			return err
		}
		return endSessions(ctx, tx, who.orgID, who.id)
	}); err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "signed out everywhere", "user", who.id)
	resp := connect.NewResponse(&apiv1.SignOutEverywhereResponse{})
	forget(resp.Header())
	return resp, nil
}

// ChangePassword implements the service.
func (s sessionService) ChangePassword(ctx context.Context, req *connect.Request[apiv1.ChangePasswordRequest]) (*connect.Response[apiv1.ChangePasswordResponse], error) {
	who := caller(ctx)
	if err := checkNew(req.Msg.GetNewPassword()); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	stored, giveBack, err := s.checkPassword(ctx, clientKey(req.Peer().Addr), req.Msg.GetCurrentPassword())
	if err != nil {
		return nil, err
	}
	hash, err := s.passwords.hash(ctx, req.Msg.GetNewPassword())
	if err != nil {
		return nil, err
	}
	var c *http.Cookie
	err = s.writeLocked(ctx, func(tx pgx.Tx) error { return lockPassword(ctx, tx, who.orgID, who.id, stored) }, func(tx pgx.Tx) (err error) {
		if err := setPassword(ctx, tx, who.orgID, who.id, hash); err != nil {
			return err
		}
		if err := s.record(ctx, tx, logged{"user.password_changed", who.id, who.name, nil}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE org_id = $1 AND user_id = $2 AND session_id <> $3`, who.orgID, who.id, who.sessionID); err != nil {
			return fmt.Errorf("ending the other sessions: %w", err)
		}
		c, err = s.nowConfirmed(ctx, tx, who.orgID, who.sessionID, s.now())
		return err
	})
	if errors.Is(err, errOldPassword) {
		return nil, errWrongPassword
	}
	giveBack()
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed a password", "user", who.id)
	resp := connect.NewResponse(&apiv1.ChangePasswordResponse{})
	setCookies(resp.Header(), c)
	return resp, nil
}

// setupCode checks the code from the settings, or makes one up.
func setupCode(given string) (string, error) {
	if given == "" {
		return rand.Text(), nil
	}
	if code := cleanCode(given); len(code) >= 16 {
		return code, nil
	}
	return "", errors.New("api: the setup code needs at least 16 letters and digits")
}

// cleanCode drops what's only there to make a code easier to read or to type.
func cleanCode(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToUpper(r)
		}
		return -1
	}, s)
}

func (s *Server) setupNeeded(ctx context.Context, q db.Querier) (bool, error) {
	var needed bool
	if err := q.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM users)`).Scan(&needed); err != nil {
		return false, fmt.Errorf("looking for users: %w", err)
	}
	return needed, nil
}

// AnnounceSetup writes the setup code to the log, if there's nobody yet who could sign in.
func (s *Server) AnnounceSetup(ctx context.Context) error {
	needed, err := s.setupNeeded(ctx, s.pool)
	if err != nil {
		return err
	}
	if needed {
		s.log.WarnContext(ctx, "this installation has no users yet; open the web UI and enter the setup code", "setup_code", s.setupCode)
		return nil
	}
	var owned bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE owner)`).Scan(&owned); err != nil {
		return fmt.Errorf("looking for the owner: %w", err)
	}
	if !owned {
		s.log.WarnContext(ctx, "this installation has no owner, whom nobody could shut out; an administrator can become the owner under Settings, People")
	}
	return nil
}

// setupLock makes attempts to set up take turns.
const setupLock int64 = 0x70616e6f_00000201

// SetUp implements the service.
func (s sessionService) SetUp(ctx context.Context, req *connect.Request[apiv1.SetUpRequest]) (*connect.Response[apiv1.SetUpResponse], error) {
	r := req.Msg
	client := clientKey(req.Peer().Addr)
	giveBack, err := s.try(client, client+" setup")
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(cleanCode(r.GetCode())), []byte(s.setupCode)) != 1 {
		s.log.WarnContext(ctx, "somebody entered a wrong setup code", "from", client)
		return nil, refuse(connect.CodePermissionDenied, "that isn't the setup code; the server's log has it")
	}
	giveBack()
	organization := strings.TrimSpace(r.GetOrganization())
	if !printable(organization, 100) {
		return nil, refuse(connect.CodeInvalidArgument, "the organization needs a name, of up to 100 characters")
	}
	name, err := checkUsername(r.GetUsername())
	if err != nil {
		return nil, err
	}
	if err := checkNew(r.GetPassword()); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	hash, err := s.passwords.hash(ctx, r.GetPassword())
	if err != nil {
		return nil, err
	}

	u := user{id: db.NewID(), name: name, role: roleAdmin, organization: organization, owner: true}
	var cookies []*http.Cookie
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, setupLock); err != nil {
			return err
		}
		if needed, err := s.setupNeeded(ctx, tx); err != nil {
			return err
		} else if !needed {
			return refuse(connect.CodeFailedPrecondition, "this installation is set up already")
		}
		if u.orgID, err = ensureOrganization(ctx, tx, organization); err != nil {
			return err
		}
		if err := addUser(ctx, tx, u, hash, s.now()); err != nil {
			return err
		}
		if err := s.writeLogged(ctx, tx, u.orgID, "user", u.id, client, logged{"user.set_up", u.id, u.name, nil}); err != nil {
			return err
		}
		if err := s.addFirstSearches(ctx, tx, u.orgID); err != nil {
			return err
		}
		cookies, err = s.startSession(ctx, tx, u.orgID, u.id, sessionLife, s.now())
		return err
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "set up the installation", "organization", u.orgID, "user", u.id, "from", client)
	resp := connect.NewResponse(&apiv1.SetUpResponse{Session: s.session(u)})
	setCookies(resp.Header(), cookies...)
	return resp, nil
}

// ensureOrganization returns the ID of the installation's one organization. It creates it,
// unless something else has done that already.
func ensureOrganization(ctx context.Context, tx pgx.Tx, name string) (string, error) {
	rows, err := tx.Query(ctx, `SELECT org_id FROM organizations LIMIT 2`)
	if err != nil {
		return "", err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	switch {
	case err != nil:
		return "", err
	case len(ids) > 1:
		return "", refuse(connect.CodeFailedPrecondition, "there are several organizations, so this can't tell which one is meant")
	case len(ids) == 1:
		_, err := tx.Exec(ctx, `UPDATE organizations SET name = $2 WHERE org_id = $1`, ids[0], name)
		return ids[0], err
	}
	id := db.NewID()
	_, err = tx.Exec(ctx, `INSERT INTO organizations (org_id, name) VALUES ($1, $2)`, id, name)
	return id, err
}

func addUser(ctx context.Context, tx pgx.Tx, u user, passwordHash string, now time.Time) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO users (org_id, user_id, username, role, password_hash, created_at, owner) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		u.orgID, u.id, u.name, u.role, passwordHash, now, u.owner)
	if isDuplicate(err) {
		return refuse(connect.CodeAlreadyExists, "there's already a user called %q", u.name)
	}
	if err != nil {
		return fmt.Errorf("adding a user: %w", err)
	}
	return nil
}

func checkUsername(s string) (string, error) {
	s = strings.TrimSpace(s)
	ok := s != "" && utf8.RuneCountInString(s) <= 64 && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("._-@+", r)
	})
	if !ok {
		return "", refuse(connect.CodeInvalidArgument, "a username has up to 64 letters, digits, and any of . _ - @ +")
	}
	return s, nil
}

// printable reports whether s is a line of text that's neither empty nor longer than most.
func printable(s string, most int) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= most && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}
