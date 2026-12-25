package api

import (
	"cmp"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/signon"
	"github.com/melonsmasher/panoptes/internal/db"
)

// Signing in through a provider of single sign-on. People are known by the issuer and the subject, and never
// by a name or an address. Whom nobody here knows gets no account: they wait for an administrator.

const (
	// tripCookie has the state of a trip to the provider. It has to come along when the provider sends the
	// browser back, so it's Lax, unlike the session's.
	tripCookie = "__Host-panoptes-trip"
	tripLife   = 10 * time.Minute
	// maxTrips is how many can be on their way at the same time.
	maxTrips = 10_000
	// signOnLife is how long a session through the provider lasts. Somebody who's shut out there still gets
	// in here until it's over.
	signOnLife = 12 * time.Hour
	// maxPeople is how many people can wait, and peopleWait for how long after their last try.
	maxPeople  = 50
	peopleWait = 14 * 24 * time.Hour
	// peopleLock makes whoever comes back and whoever lets people in take turns. Lock users before it.
	peopleLock int64 = 0x70616e6f_00000202

	signInPage, accountPage, signInSettingsPage = "/sign-in", "/settings/account", "/settings/sign-in"
)

// How a trip can end, for the page that the browser comes back to. See session.proto.
const (
	endLink, endWaiting, endFull, endDisabled = "link", "waiting", "full", "disabled"
	// None of their groups gives them a role any more.
	endNoGroup = "no_group"
	// Their role is by group, and the provider hasn't said which groups they're in.
	endUnclear = "unclear_groups"
	// The provider left their groups out, or they're from another domain. fewer is for whoever confirms and has fewer rights by now.
	endTooManyGroups, endOtherDomain, endFewer = "too_many_groups", "other_domain", "fewer_rights"
	// Somebody came back from a test.
	endTested                             = "tested"
	endCancelled, endExpired, endFailed   = "cancelled", "expired", "failed"
	endBusy, endTaken, endSignedOut       = "busy", "taken", "signed_out"
	endConfirmed, endNotFresh, endAnother = "confirmed", "not_fresh", "another_person"
)

var (
	errNoProvider   = refuse(connect.CodeFailedPrecondition, "there's no provider of single sign-on here, or the installation has no owner yet")
	errProviderDown = refuse(connect.CodeUnavailable, "the provider of single sign-on can't be reached right now; the server's log says why")
	errNoPerson     = refuse(connect.CodeNotFound, "there's nobody like that waiting any more")
	errLinked       = refuse(connect.CodeFailedPrecondition, "you're linked already")
	errOwnerLink    = refuse(connect.CodeFailedPrecondition, "the owner always signs in with a password, so that somebody gets in without the provider")
	errTaken        = refuse(connect.CodeAlreadyExists, "somebody here is linked to that identity already")
)

// signOn is a provider that people can sign in through. Its ID only picks the settings: people are known by the
// issuer, so they stay who they are when its settings move to another ID.
type signOn struct {
	// id is empty for the one from files. Its ID in the database is another one for each issuer.
	id, name string
	*signon.Provider
	// settings are only there for one from the page.
	settings *ssoSettings
	// row is its ID in the database, with its organization, and revision what it was like when somebody left, or when this was read.
	// For one from files, they're only there once somebody is back.
	orgID, row string
	revision   int64
}

// signOnList returns the providers that are on, the one from files first. There's one at most for an issuer. If
// somebody has set up the same as in the files here, that one counts, whether it's on or off.
func (s *Server) signOnList(ctx context.Context) ([]signOn, error) {
	own, issuers, err := s.ownSignOns(ctx)
	if err != nil {
		return nil, err
	}
	all := append(slices.Clone(s.cfg.signOns), own...)
	if p := s.cfg.SignOn; p != nil && !slices.Contains(issuers, p.Issuer()) && !slices.ContainsFunc(all, func(o signOn) bool { return o.Issuer() == p.Issuer() }) {
		all = append([]signOn{{name: s.cfg.SignOnName, Provider: p}}, all...)
	}
	return all, nil
}

// signOnCalled returns the provider with this ID, or nil. Empty stands for the one from files.
func (s *Server) signOnCalled(ctx context.Context, id string) (*signOn, error) {
	return s.firstSignOn(ctx, func(p signOn) bool { return p.id == id })
}

// signOnAt returns the provider with this issuer, or nil.
func (s *Server) signOnAt(ctx context.Context, issuer string) (*signOn, error) {
	return s.firstSignOn(ctx, func(p signOn) bool { return p.Issuer() == issuer })
}

// signOnChosen returns the provider that somebody wants to go to, which is the first if they don't say.
func (s *Server) signOnChosen(ctx context.Context, id string) (*signOn, error) {
	return s.firstSignOn(ctx, func(p signOn) bool { return id == "" || p.id == id })
}

func (s *Server) firstSignOn(ctx context.Context, is func(signOn) bool) (*signOn, error) {
	all, err := s.signOnList(ctx)
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(all, is); i >= 0 {
		return &all[i], nil
	}
	return nil, nil //nolint:nilnil // see above
}

// rowOf returns a provider's ID in the database, and its revision. The one from files gets its row when somebody first goes
// there: before that, there may be no organization that it could belong to.
func (s *Server) rowOf(ctx context.Context, orgID string, p *signOn) (id string, revision int64, err error) {
	if p.settings != nil {
		return p.id, p.revision, nil // as it was read, and not as it may be by now
	}
	if p.id != "" {
		if err := s.pool.QueryRow(ctx, `SELECT provider_id, revision FROM sign_on_providers WHERE org_id = $1 AND provider_id = $2 AND removed_at IS NULL`, orgID, p.id).Scan(&id, &revision); err != nil {
			return "", 0, fmt.Errorf("looking up a provider: %w", err)
		}
		return id, revision, nil
	}
	const find = `SELECT provider_id, revision FROM sign_on_providers WHERE org_id = $1 AND issuer = $2 AND from_files AND removed_at IS NULL`
	err = s.pool.QueryRow(ctx, find, orgID, p.Issuer()).Scan(&id, &revision)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err := s.pool.Exec(ctx, `INSERT INTO sign_on_providers (org_id, provider_id, issuer, from_files, created_at) VALUES ($1, $2, $3, true, $4) ON CONFLICT (org_id, issuer) WHERE removed_at IS NULL DO NOTHING`, orgID, db.NewID(), p.Issuer(), s.now()); err != nil {
			return "", 0, fmt.Errorf("adding the provider from the settings: %w", err)
		}
		err = s.pool.QueryRow(ctx, find, orgID, p.Issuer()).Scan(&id, &revision)
	}
	if err != nil {
		return "", 0, fmt.Errorf("looking up a provider: %w", err)
	}
	return id, revision, nil
}

// singleSignOn returns the providers that people can sign in through, or none if nobody can. Without an owner, a
// mistake at the provider could lock everybody out.
func (s *Server) singleSignOn(ctx context.Context) ([]*apiv1.SingleSignOn, error) {
	all, err := s.signOnList(ctx)
	if err != nil {
		return nil, err
	}
	directories, err := s.directories(ctx)
	if err != nil {
		return nil, err
	}
	if len(all)+len(directories) == 0 {
		return nil, nil
	}
	var owned bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE owner)`).Scan(&owned); err != nil {
		return nil, fmt.Errorf("looking for the owner: %w", err)
	}
	if !owned {
		return nil, nil
	}
	list := make([]*apiv1.SingleSignOn, len(all))
	for i, p := range all {
		list[i] = &apiv1.SingleSignOn{Name: cmp.Or(p.name, p.Host()), ProviderId: p.id, Issuer: p.Issuer()}
	}
	for _, d := range directories {
		list = append(list, &apiv1.SingleSignOn{Name: d.name, ProviderId: d.id, Issuer: d.issuer, Directory: true})
	}
	return list, nil
}

// pathHere returns where in the web UI to go, or the start page if that's not what it is. A link that leads
// away from here, after somebody has signed in here, would be a good trick.
func pathHere(s string) string {
	u, err := url.Parse(s)
	if err != nil || len(s) > 2000 || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.Contains(s, `\`) || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || r == ' ' }) ||
		u.Scheme != "" || u.Host != "" || u.User != nil || strings.HasPrefix(u.Path, "//") {
		return "/"
	}
	return (&url.URL{Path: u.Path, RawPath: u.RawPath, RawQuery: u.RawQuery}).String()
}

// purpose is what somebody goes to the provider for.
type purpose int

const (
	toSignIn purpose = iota
	toLink
	toConfirm
)

// setOut begins a trip to a provider, which is nil if there's none like that. who is whoever is signed in, unless
// it's to sign in.
func (s *Server) setOut(ctx context.Context, client, returnTo string, what purpose, who user, p *signOn) (address string, c *http.Cookie, err error) {
	if on, err := s.singleSignOn(ctx); err != nil {
		return "", nil, err
	} else if len(on) == 0 || p == nil {
		return "", nil, errNoProvider
	}
	// Each session has a limit of its own. A stranger at the same address could use it up otherwise, or a thief
	// who has another session of the same user.
	from := client
	if what != toSignIn {
		from = "session " + who.sessionID
	}
	if wait, ok := s.trips.take(from, 1); !ok {
		return "", nil, refuse(connect.CodeResourceExhausted, "too many tries; wait %s", wait.Round(time.Second)+time.Second)
	}
	var orgID string
	var sessionID *string
	if what != toSignIn {
		orgID, sessionID = who.orgID, &who.sessionID
	} else if orgID, err = onlyOrganization(ctx, s.pool); err != nil {
		return "", nil, err
	} else if orgID == "" {
		return "", nil, errNoProvider // nobody could tell where they'd belong
	}
	providerID, revision, err := s.rowOf(ctx, orgID, p)
	if err != nil {
		return "", nil, err
	}
	address, trip, err := p.Start(ctx, what == toConfirm)
	if err != nil {
		if ctx.Err() != nil {
			return "", nil, err
		}
		s.log.ErrorContext(ctx, "nobody can sign in through the provider", "issuer", p.Issuer(), "error", err)
		return "", nil, errProviderDown
	}
	now := s.now()
	// The browser only knows the way back of the newest trip. The others of a session are lost already, and somebody
	// with many sessions could take everybody's room with them.
	if _, err := s.pool.Exec(ctx, `DELETE FROM sign_on_trips WHERE expires_at <= $1 OR session_id = $2`, now, sessionID); err != nil {
		return "", nil, fmt.Errorf("removing old trips: %w", err)
	}
	done, err := s.pool.Exec(ctx, `
		INSERT INTO sign_on_trips (state_hash, nonce_hash, verifier, return_to, org_id, session_id, expires_at, confirms, provider_id, provider_revision)
		SELECT $1, $2, $3, $4, $5, $6, $7, $9, $10, $11 WHERE (SELECT count(*) FROM sign_on_trips) < $8`,
		signon.Hash(trip.State), signon.Hash(trip.Nonce), trip.Verifier, returnTo, orgID, sessionID, now.Add(tripLife), maxTrips, what == toConfirm, providerID, revision)
	if err != nil {
		return "", nil, fmt.Errorf("beginning a trip: %w", err)
	}
	if done.RowsAffected() == 0 {
		return "", nil, refuse(connect.CodeResourceExhausted, "too many people are signing in right now; wait a few minutes")
	}
	return address, onTheWay(trip.State, tripLife), nil
}

func onTheWay(state string, life time.Duration) *http.Cookie {
	c := &http.Cookie{Name: tripCookie, Value: state, Path: "/", MaxAge: int(life / time.Second), Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if life <= 0 {
		c.MaxAge = -1 // delete it
	}
	return c
}

// StartSignIn implements the service.
func (s sessionService) StartSignIn(ctx context.Context, req *connect.Request[apiv1.StartSignInRequest]) (*connect.Response[apiv1.StartSignInResponse], error) {
	p, err := s.signOnChosen(ctx, req.Msg.GetProviderId())
	if err != nil {
		return nil, err
	}
	address, c, err := s.setOut(ctx, clientKey(req.Peer().Addr), pathHere(req.Msg.GetReturnTo()), toSignIn, user{}, p)
	if err != nil {
		return nil, err
	}
	resp := connect.NewResponse(&apiv1.StartSignInResponse{Url: address})
	setCookies(resp.Header(), c)
	return resp, nil
}

// StartLink implements the service.
func (s sessionService) StartLink(ctx context.Context, req *connect.Request[apiv1.StartLinkRequest]) (*connect.Response[apiv1.StartLinkResponse], error) {
	who, client := caller(ctx), clientKey(req.Peer().Addr)
	switch {
	case who.owner:
		return nil, errOwnerLink
	case who.issuer != "":
		return nil, errLinked
	}
	p, err := s.signOnChosen(ctx, req.Msg.GetProviderId())
	if err != nil {
		return nil, err
	}
	stored, giveBack, err := s.checkPassword(ctx, client, req.Msg.GetCurrentPassword())
	if err != nil {
		return nil, err
	}
	// This comes first. If they can't go, the confirmation that they may have already is still good: a new one
	// would replace it, and an error doesn't take its cookie to the browser.
	address, c, err := s.setOut(ctx, client, accountPage, toLink, who, p)
	if err != nil {
		giveBack()
		return nil, err
	}
	confirmed, err := s.confirmedWith(ctx, stored)
	if err != nil {
		return nil, err
	}
	giveBack()
	resp := connect.NewResponse(&apiv1.StartLinkResponse{Url: address})
	setCookies(resp.Header(), c, confirmed)
	return resp, nil
}

// trip is one that somebody has come back from.
type trip struct {
	nonce              []byte
	verifier, returnTo string
	orgID              string
	sessionID          string // only if somebody was signed in
	confirms           bool   // and not to be linked
	provider           string // its ID in the database
	revision           int64
}

// cameBack is where the provider sends the browser. Whatever happens, it ends on a page of the web UI, and
// nothing that the provider said is in its address.
func (s *Server) cameBack(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), maxTime)
	defer cancel()
	http.SetCookie(w, onTheWay("", 0))
	page, end, cookies, err := s.arrive(ctx, r)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			s.log.ErrorContext(ctx, "somebody couldn't sign in through the provider", "from", clientKey(r.RemoteAddr), "error", err)
		}
		end = cmp.Or(end, endFailed)
	}
	setCookies(w.Header(), cookies...)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")                          // the code is in this address
	http.Redirect(w, r, withResult(pathHere(page), end), http.StatusSeeOther) //nolint:gosec // pathHere never leads away from here
}

// withResult adds how a trip ended to an address, which can have a query of its own.
func withResult(page, end string) string {
	u, err := url.Parse(page)
	if err != nil || end == "" {
		return page
	}
	q := u.Query()
	q.Set("result", end)
	u.RawQuery = q.Encode()
	return u.String()
}

// arrive finds out who has come back, and what becomes of it: the page to go to, and unless it has all
// worked, how it ended. The cookies are for the browser.
func (s *Server) arrive(ctx context.Context, r *http.Request) (page, end string, cookies []*http.Cookie, err error) {
	page = signInPage
	client := clientKey(r.RemoteAddr)
	q := r.URL.Query()
	state := q.Get("state")
	went := false
	if c, err := r.Cookie(tripCookie); err == nil {
		went = subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) == 1
	}
	if !went || !signon.Looks(state) {
		return page, endExpired, nil, nil // another browser's, or it's been here before
	}
	// There's no limit here. The provider is only asked about a trip that has begun, once, and setOut counts those.
	if end, ours, err := s.arriveFromTest(ctx, state, q, r.PathValue("provider")); ours {
		return signInSettingsPage, end, nil, err
	}
	p, err := s.signOnCalled(ctx, r.PathValue("provider"))
	if err != nil {
		return page, "", nil, err
	}
	if p == nil {
		return page, endFailed, nil, nil
	}
	t := trip{}
	var fits bool
	// Whoever a provider sends back has to come to its own address, from a trip to that very one. Otherwise one
	// provider could pass off what another one said as its own, or get to see it: RFC 9700, 4.4. And it has to be as it was when they
	// left: somebody may have turned it off since, or changed what its groups give.
	err = s.pool.QueryRow(ctx, `
		DELETE FROM sign_on_trips t WHERE state_hash = $1 AND expires_at > $2 RETURNING nonce_hash, verifier, return_to, org_id, coalesce(session_id, ''), confirms, coalesce(provider_id, ''), coalesce(provider_revision, 0),
			EXISTS (SELECT 1 FROM sign_on_providers p WHERE p.org_id = t.org_id AND p.provider_id = t.provider_id AND p.revision = t.provider_revision AND p.off_since IS NULL AND p.removed_at IS NULL AND p.issuer = $3 AND (p.provider_id = $4 OR $4 = '' AND p.from_files))`,
		signon.Hash(state), s.now(), p.Issuer(), p.id).Scan(&t.nonce, &t.verifier, &t.returnTo, &t.orgID, &t.sessionID, &t.confirms, &t.provider, &t.revision, &fits)
	if errors.Is(err, pgx.ErrNoRows) {
		return page, endExpired, nil, nil
	}
	if err != nil {
		return page, "", nil, fmt.Errorf("looking up a trip: %w", err)
	}
	if t.sessionID != "" {
		page = t.returnTo
	}
	if !fits || p.settings != nil && p.revision != t.revision {
		return page, endExpired, nil, nil
	}
	p.orgID, p.row, p.revision = t.orgID, t.provider, t.revision
	if said := q.Get("error"); said != "" {
		if said == "access_denied" {
			return page, endCancelled, nil, nil
		}
		return page, "", nil, fmt.Errorf("the provider says %q", cutTo(said, 100))
	}
	if said := q.Get("iss"); said != "" && said != p.Issuer() {
		return page, "", nil, errors.New("another provider has sent them back")
	}
	code := q.Get("code")
	if code == "" || len(code) > 4096 {
		return page, "", nil, errors.New("the provider has sent them back without a code")
	}
	id, err := p.Finish(ctx, code, t.nonce, t.verifier)
	switch signon.WhyOf(err) {
	case signon.TooMany:
		s.log.ErrorContext(ctx, "somebody couldn't sign in, because the provider left out their groups: there are too many. With app roles, or with only the groups that are assigned to Panoptes there, it says them", "issuer", p.Issuer())
		return page, endTooManyGroups, nil, nil
	case signon.OtherDomain:
		s.log.WarnContext(ctx, "somebody from another domain tried to sign in", "issuer", p.Issuer(), "from", client)
		return page, endOtherDomain, nil, nil
	}
	if err != nil {
		return page, "", nil, err
	}
	switch {
	case t.confirms:
		end, c, err := s.confirmThere(ctx, t, id, client, p)
		if c != nil {
			cookies = append(cookies, c)
		}
		return page, end, cookies, err
	case t.sessionID != "":
		end, err = s.holdLink(ctx, t, id, p)
		return page, end, nil, err
	}
	if end, cookies, err = s.signInAs(ctx, t.orgID, id, client, p.still, p.role(id)); cookies == nil {
		return page, end, nil, err
	}
	return t.returnTo, "", cookies, nil
}

// inNoGroup is why somebody is out, for the log.
const inNoGroup = "in none of the groups"

var errAgain = errors.New("somebody was let in just now")

// signInAs signs in whoever has this identity, or has them wait. still can make sure that what said who it is still counts.
// said is what their groups there give them.
func (s *Server) signInAs(ctx context.Context, orgID string, id *signon.Identity, client string, still func(context.Context, pgx.Tx) error, said groupRole) (end string, cookies []*http.Cookie, err error) {
	for range 3 {
		var u user
		err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			var disabled, shutOut, byGroup bool
			end = ""
			if err := still(ctx, tx); err != nil {
				return err
			}
			err := tx.QueryRow(ctx, `SELECT org_id, user_id, username, role, role_by = 'group', disabled_at IS NOT NULL, `+shutOutByProvider+` FROM users WHERE link_issuer = $1 AND link_subject = $2 AND org_id = $3 FOR NO KEY UPDATE`, id.Issuer, id.Subject, orgID).
				Scan(&u.orgID, &u.id, &u.name, &u.role, &byGroup, &disabled, &shutOut)
			switch {
			case errors.Is(err, pgx.ErrNoRows) && said.role != "":
				if u, err = s.letInByGroup(ctx, tx, orgID, id, said, client); err != nil {
					return err
				}
			case errors.Is(err, pgx.ErrNoRows):
				end, err = s.haveWait(ctx, tx, orgID, id)
				return err
			case err != nil:
				return fmt.Errorf("looking up a user: %w", err)
			case disabled && !shutOut:
				end = endDisabled
				return nil
			case byGroup && said.mapped && said.clear && said.role == "":
				end = endNoGroup
				if disabled || isDirectory(id.Issuer) {
					return nil // for a directory, the check takes two answers in a row
				}
				// Nobody can ask a provider later. So what it has just said counts, for whatever else they have here too.
				return s.shutOutUser(ctx, tx, &u, true, s.now(), inNoGroup, id.Issuer, doer{"user", u.id, client})
			case byGroup && said.mapped && !said.clear && !isDirectory(id.Issuer):
				// What the provider is asked for goes through their own browser. So whoever has lost a group could take the question out,
				// and keep their role for as long as they like.
				end = endUnclear
				return nil
			case byGroup && said.mapped && !said.clear && disabled:
				// The directory had shut them out, and doesn't say now that it wouldn't.
				return errDirectoryDown
			}
			if tooOften := often(s.signIns, u, "sign-ins"); tooOften != nil {
				end = endBusy
				return nil //nolint:nilerr // it's not a mistake, and the page says so
			}
			if disabled {
				if err := s.letBackIn(ctx, tx, &u, id, client); err != nil {
					return err
				}
			}
			if byGroup && said.clear {
				if err := s.giveRole(ctx, tx, &u, said, "user", u.id, client); err != nil {
					return err
				}
			}
			if !byGroup || !said.mapped || said.clear {
				if err := s.isBack(ctx, tx, u, client); err != nil {
					return err
				}
			}
			if cookies, err = s.startSession(ctx, tx, u.orgID, u.id, signOnLife, provedAt(id, s.now())); err != nil {
				return err
			}
			_ = s.writeIfPossible(ctx, tx, u.orgID, "user", u.id, client, logged{"user.signed_in", u.id, u.name, compare(nil, facts{"provider": link(id.Issuer)})})
			return nil
		})
		if errors.Is(err, errAgain) {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		switch {
		case cookies != nil:
			s.log.InfoContext(ctx, "signed in through the provider", "user", u.id, "from", client)
		case end == endUnclear:
			s.log.WarnContext(ctx, "the provider didn't say which groups somebody is in, so they can't sign in: their role is by group. Look at the claim and the scopes, and test the provider", "from", client, "user", u.id)
		case end == endNoGroup:
			s.log.WarnContext(ctx, "somebody who's in none of the groups any more tried to sign in", "from", client, "user", u.id)
			s.signInFailed(ctx, account{org: u.orgID, id: u.id, name: u.name}, client)
		case end == endDisabled:
			s.log.WarnContext(ctx, "somebody who's disabled tried to sign in through the provider", "from", client, "user", u.id)
			s.signInFailed(ctx, account{org: u.orgID, id: u.id, name: u.name}, client)
		}
		return end, cookies, nil
	}
	return "", nil, err
}

// shutOutByProvider is SQL for whether it was the provider that disabled a user, and not an administrator. See the
// column's comment for why it compares times.
const shutOutByProvider = `disabled_at IS NOT NULL AND shut_out_at IS NOT DISTINCT FROM disabled_at`

// letBackIn enables somebody whom only the provider had shut out, now that it has let them in again. If somebody
// else has their name by now, they get another one.
func (s *Server) letBackIn(ctx context.Context, tx pgx.Tx, u *user, id *signon.Identity, client string) error {
	var taken bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE lower(username) = lower($1) AND disabled_at IS NULL)`, u.name).Scan(&taken); err != nil {
		return fmt.Errorf("looking up a name: %w", err)
	}
	was := u.name
	if taken {
		var err error
		if u.name, err = freeName(ctx, tx, &apiv1.Identity{Username: u.name}); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `UPDATE users SET disabled_at = NULL, shut_out_at = NULL, username = $3 WHERE org_id = $1 AND user_id = $2`, u.orgID, u.id, u.name)
	if isDuplicate(err) {
		return errAgain // somebody has got that name just now
	}
	if err != nil {
		return fmt.Errorf("enabling a user: %w", err)
	}
	now := facts{"role": u.role, "provider": link(id.Issuer)}
	if taken {
		now["before"] = was
	}
	// Unlike a sign-in, this changes something, so it isn't done without a row in the log.
	return s.writeLogged(ctx, tx, u.orgID, "user", u.id, client, logged{"user.enabled", u.id, u.name, compare(nil, now)})
}

// isBack is for somebody whom a directory or a provider has just let in: there's no clearer yes. Their keys go on.
func (s *Server) isBack(ctx context.Context, tx pgx.Tx, u user, client string) error {
	if err := forgetAnswer(ctx, tx, u.orgID, u.id); err != nil {
		return err
	}
	n, err := goOn(ctx, tx, u.orgID, u.id, u.role)
	if err != nil || n == 0 {
		return err
	}
	return s.writeLogged(ctx, tx, u.orgID, "user", u.id, client, logged{"user.keys_resumed", u.id, u.name, compare(nil, facts{"keys": number(n)})})
}

// haveWait notes somebody whom nobody here knows.
func (s *Server) haveWait(ctx context.Context, tx pgx.Tx, orgID string, id *signon.Identity) (end string, err error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, peopleLock); err != nil {
		return "", fmt.Errorf("waiting for a turn: %w", err)
	}
	// An administrator may have let them in while this waited. It can't wait for a user now: whoever holds
	// that could be waiting for this.
	var known, owned bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE link_issuer = $1 AND link_subject = $2 AND org_id = $3), EXISTS (SELECT 1 FROM users WHERE owner AND org_id = $3)`, id.Issuer, id.Subject, orgID).Scan(&known, &owned); err != nil {
		return "", fmt.Errorf("looking up a user: %w", err)
	}
	if known {
		return "", errAgain
	}
	if !owned {
		return "", errors.New("there's nobody who could let them in")
	}
	now := s.now()
	if _, err := tx.Exec(ctx, `DELETE FROM sign_on_waiting WHERE last_seen <= $1`, now.Add(-peopleWait)); err != nil {
		return "", fmt.Errorf("removing people who don't wait any more: %w", err)
	}
	done, err := tx.Exec(ctx, `
		INSERT INTO sign_on_waiting AS w (org_id, waiting_id, issuer, subject, username, name, email, email_confirmed, first_seen, last_seen)
		SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $9
		WHERE (SELECT count(*) FROM sign_on_waiting) < $10 OR EXISTS (SELECT 1 FROM sign_on_waiting WHERE issuer = $3 AND subject = $4)
		ON CONFLICT (issuer, subject) DO UPDATE SET username = $5, name = $6, email = $7, email_confirmed = $8, last_seen = $9`,
		orgID, db.NewID(), id.Issuer, id.Subject, id.Username, id.Name, id.Email, id.EmailConfirmed, now, maxPeople)
	if err != nil {
		return "", fmt.Errorf("noting somebody who waits: %w", err)
	}
	if done.RowsAffected() == 0 {
		s.log.WarnContext(ctx, "too many people wait to be let in, so there's no room for another one", "waiting", maxPeople)
		return endFull, nil
	}
	return endWaiting, nil
}

// vouches is what says who somebody is: a directory, or a provider of single sign-on.
type vouches interface {
	// still makes sure, in a transaction, that it's on, and as it was when it was asked.
	still(ctx context.Context, tx pgx.Tx) error
	// asOf is its ID in the database, and what it was like then.
	asOf() (id string, revision int64)
}

func (d *liveDirectory) asOf() (id string, revision int64) { return d.id, d.revision }
func (p *signOn) asOf() (id string, revision int64)        { return p.row, p.revision }

// holdLink keeps who came back until the session that began it says that it's right. at is the directory or the provider
// that said so.
func (s *Server) holdLink(ctx context.Context, t trip, id *signon.Identity, at vouches) (end string, err error) {
	now := s.now()
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := at.still(ctx, tx); err != nil {
			return err
		}
		providerID, revision := at.asOf()
		// Disable and password reset lock the user before deleting sessions.
		// Wait for the user first, then check the session in a fresh snapshot.
		if _, err := tx.Exec(ctx, `SELECT FROM users WHERE org_id = $1 AND user_id =
			(SELECT user_id FROM sessions WHERE org_id = $1 AND session_id = $2) FOR SHARE`, t.orgID, t.sessionID); err != nil {
			return fmt.Errorf("locking the user of a session: %w", err)
		}
		var fine, taken bool
		err := tx.QueryRow(ctx, `
			SELECT u.disabled_at IS NULL AND NOT u.owner AND u.password_hash IS NOT NULL, EXISTS (SELECT 1 FROM users o WHERE o.link_issuer = $5 AND o.link_subject = $6)
			FROM sessions s JOIN users u USING (org_id, user_id) WHERE s.org_id = $1 AND s.session_id = $2 AND s.expires_at > $3 AND s.last_used_at > $4 FOR SHARE OF s, u`,
			t.orgID, t.sessionID, now, now.Add(-sessionIdle), id.Issuer, id.Subject).Scan(&fine, &taken)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			end = endSignedOut
			return nil
		case err != nil:
			return fmt.Errorf("looking up a session: %w", err)
		case taken:
			end = endTaken
			return nil
		case !fine:
			return errors.New("whoever began to link this can't be linked any more")
		}
		end = endLink
		if _, err := tx.Exec(ctx, `
			INSERT INTO sign_on_links (org_id, session_id, issuer, subject, username, name, email, email_confirmed, expires_at, provider_id, provider_revision) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			ON CONFLICT (org_id, session_id) DO UPDATE SET issuer = $3, subject = $4, username = $5, name = $6, email = $7, email_confirmed = $8, expires_at = $9, provider_id = $10, provider_revision = $11`,
			t.orgID, t.sessionID, id.Issuer, id.Subject, id.Username, id.Name, id.Email, id.EmailConfirmed, now.Add(tripLife), providerID, revision); err != nil {
			return fmt.Errorf("keeping a link to confirm: %w", err)
		}
		return nil
	})
	return end, err
}

const identityColumns = `issuer, subject, username, name, email, email_confirmed`

func scanIdentity(id *apiv1.Identity) []any {
	return []any{&id.Issuer, &id.Subject, &id.Username, &id.Name, &id.Email, &id.EmailConfirmed}
}

// GetPendingLink implements the service.
func (s sessionService) GetPendingLink(ctx context.Context, _ *connect.Request[apiv1.GetPendingLinkRequest]) (*connect.Response[apiv1.GetPendingLinkResponse], error) {
	who, id := caller(ctx), &apiv1.Identity{}
	err := s.pool.QueryRow(ctx, `SELECT `+identityColumns+` FROM sign_on_links WHERE org_id = $1 AND session_id = $2 AND expires_at > $3`, who.orgID, who.sessionID, s.now()).Scan(scanIdentity(id)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return connect.NewResponse(&apiv1.GetPendingLinkResponse{}), nil
	}
	if err != nil {
		return nil, fmt.Errorf("looking up a link to confirm: %w", err)
	}
	return connect.NewResponse(&apiv1.GetPendingLinkResponse{Identity: id}), nil
}

// CancelLink implements the service.
func (s sessionService) CancelLink(ctx context.Context, _ *connect.Request[apiv1.CancelLinkRequest]) (*connect.Response[apiv1.CancelLinkResponse], error) {
	who := caller(ctx)
	if _, err := s.pool.Exec(ctx, `DELETE FROM sign_on_links WHERE org_id = $1 AND session_id = $2`, who.orgID, who.sessionID); err != nil {
		return nil, fmt.Errorf("forgetting a link: %w", err)
	}
	return connect.NewResponse(&apiv1.CancelLinkResponse{}), nil
}

// isLinkTaken reports whether something wasn't stored because an identity is linked already.
func isLinkTaken(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.ConstraintName == "users_link"
}

// dropLinks forgets who was about to link their account to a directory or a provider, once that one isn't what it was. ConfirmLink
// would refuse them too, and the version before only does so for directories.
func dropLinks(ctx context.Context, tx pgx.Tx, orgID, issuer string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM sign_on_links WHERE org_id = $1 AND issuer = $2`, orgID, issuer); err != nil {
		return fmt.Errorf("forgetting links to confirm: %w", err)
	}
	return nil
}

// ConfirmLink implements the service.
func (s sessionService) ConfirmLink(ctx context.Context, _ *connect.Request[apiv1.ConfirmLinkRequest]) (*connect.Response[apiv1.ConfirmLinkResponse], error) {
	who, now := caller(ctx), s.now()
	id := &apiv1.Identity{}
	err := s.writeLocked(ctx, func(tx pgx.Tx) error {
		// The directory or the provider before the users, as everywhere.
		if _, err := tx.Exec(ctx, `SELECT FROM sign_on_providers p JOIN sign_on_links l USING (org_id, provider_id) WHERE l.org_id = $1 AND l.session_id = $2 FOR SHARE OF p`, who.orgID, who.sessionID); err != nil {
			return fmt.Errorf("looking up a directory or a provider: %w", err)
		}
		return s.lockUsers(ctx, tx, who.id)
	}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, peopleLock); err != nil {
			return fmt.Errorf("waiting for a turn: %w", err)
		}
		var still, inFiles bool
		err := tx.QueryRow(ctx, `DELETE FROM sign_on_links l WHERE org_id = $1 AND session_id = $2 AND expires_at > $3 RETURNING `+identityColumns+`,
			EXISTS (SELECT 1 FROM sign_on_providers p WHERE p.org_id = l.org_id AND p.provider_id = l.provider_id AND p.revision = l.provider_revision AND p.issuer = l.issuer AND p.off_since IS NULL AND p.removed_at IS NULL),
			EXISTS (SELECT 1 FROM sign_on_providers p WHERE p.org_id = l.org_id AND p.provider_id = l.provider_id AND p.from_files)`,
			who.orgID, who.sessionID, now).Scan(append(scanIdentity(id), &still, &inFiles)...)
		if errors.Is(err, pgx.ErrNoRows) {
			return refuse(connect.CodeNotFound, "there's nothing to confirm any more; begin again")
		}
		if err != nil {
			return fmt.Errorf("looking up a link to confirm: %w", err)
		}
		// Nothing in the database says that one from files isn't in there any more.
		if p := s.cfg.SignOn; !still || inFiles && (p == nil || p.Issuer() != id.GetIssuer()) {
			// Their password would be gone, and nothing would take its place.
			return refuse(connect.CodeFailedPrecondition, "the directory or the provider was turned off or changed in the meantime; begin again")
		}
		// Neither can have been so when this began, but somebody could have changed it since.
		var owner, linked bool
		if err := tx.QueryRow(ctx, `SELECT owner, password_hash IS NULL FROM users WHERE org_id = $1 AND user_id = $2`, who.orgID, who.id).Scan(&owner, &linked); err != nil {
			return fmt.Errorf("looking up a user: %w", err)
		}
		switch {
		case owner:
			return errOwnerLink
		case linked:
			return errLinked
		}
		_, err = tx.Exec(ctx, `UPDATE users SET password_hash = NULL, link_issuer = $3, link_subject = $4, linked_at = $5 WHERE org_id = $1 AND user_id = $2`, who.orgID, who.id, id.GetIssuer(), id.GetSubject(), now)
		if isLinkTaken(err) {
			return errTaken
		}
		if err != nil {
			return fmt.Errorf("linking a user: %w", err)
		}
		for _, one := range []struct {
			sql  string
			args []any
		}{
			{`DELETE FROM sign_on_waiting WHERE issuer = $1 AND subject = $2`, []any{id.GetIssuer(), id.GetSubject()}},
			{`DELETE FROM sessions WHERE org_id = $1 AND user_id = $2 AND session_id <> $3`, []any{who.orgID, who.id, who.sessionID}},
			{`UPDATE sessions SET expires_at = least(expires_at, $3) WHERE org_id = $1 AND session_id = $2`, []any{who.orgID, who.sessionID, now.Add(signOnLife)}},
		} {
			if _, err := tx.Exec(ctx, one.sql, one.args...); err != nil {
				return fmt.Errorf("linking a user: %w", err)
			}
		}
		return s.record(ctx, tx, logged{"user.linked", who.id, who.name, compare(nil, facts{"provider": link(id.GetIssuer())})})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "linked a user", "user", who.id)
	who.issuer, who.linkedAt = id.GetIssuer(), &now
	return connect.NewResponse(&apiv1.ConfirmLinkResponse{Session: s.session(who)}), nil
}

// waitingPeople lists who waits to be let in.
func (s *Server) waitingPeople(ctx context.Context, orgID string) ([]*apiv1.WaitingPerson, error) {
	rows, _ := s.pool.Query(ctx, `SELECT waiting_id, first_seen, last_seen, `+identityColumns+` FROM sign_on_waiting WHERE org_id = $1 AND last_seen > $2 ORDER BY last_seen DESC, waiting_id`, orgID, s.now().Add(-peopleWait))
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.WaitingPerson, error) {
		p := &apiv1.WaitingPerson{Identity: &apiv1.Identity{}}
		var first, last time.Time
		err := row.Scan(append([]any{&p.WaitingId, &first, &last}, scanIdentity(p.GetIdentity())...)...)
		end := last.Add(peopleWait)
		p.FirstSeenAt, p.LastSeenAt, p.ExpiresAt = timestamp(&first), timestamp(&last), timestamp(&end)
		return p, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing who waits: %w", err)
	}
	for _, p := range list {
		if p.Username, err = freeName(ctx, s.pool, p.GetIdentity()); err != nil {
			return nil, err
		}
	}
	return list, nil
}

// longestName is how many characters a username can have.
const longestName = 64

// nameFor makes a username out of what a provider calls somebody. It can be any text.
func nameFor(id *apiv1.Identity) string {
	mailbox, _, _ := strings.Cut(id.GetEmail(), "@")
	for _, name := range []string{id.GetUsername(), mailbox, id.GetName()} {
		name = strings.Trim(strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("._-@+", r) {
				return r
			}
			return '-'
		}, strings.ToValidUTF8(name, "-")), "-")
		if name != "" {
			return shorter(name, longestName)
		}
	}
	return "user"
}

func shorter(s string, most int) string {
	if utf8.RuneCountInString(s) <= most {
		return s
	}
	return string([]rune(s)[:most])
}

// freeName is nameFor with a number, if somebody has that name, or had it before they were disabled: whoever
// reads the log mustn't take one for the other.
func freeName(ctx context.Context, q db.Querier, id *apiv1.Identity) (string, error) {
	base := nameFor(id)
	names := []string{base}
	for n := 2; n <= 1000; n++ {
		end := "-" + strconv.Itoa(n)
		names = append(names, shorter(base, longestName-len(end))+end)
	}
	var free string
	err := q.QueryRow(ctx, `
		SELECT c.name FROM unnest($1::text[]) WITH ORDINALITY c (name, n) WHERE NOT EXISTS (SELECT 1 FROM users u WHERE lower(u.username) = lower(c.name)) ORDER BY c.n LIMIT 1`, names).Scan(&free)
	if err != nil {
		return "", fmt.Errorf("looking for a name: %w", err)
	}
	return free, nil
}

// LetIn implements the service.
func (s userService) LetIn(ctx context.Context, req *connect.Request[apiv1.LetInRequest]) (*connect.Response[apiv1.LetInResponse], error) {
	who, role := caller(ctx), roleCalled(req.Msg.GetRole())
	if role == "" {
		return nil, errNoRole
	}
	resp := &apiv1.LetInResponse{}
	err := s.writeUsers(ctx, "", func(tx pgx.Tx) error {
		id, err := s.noLonger(ctx, tx, who.orgID, req.Msg.GetWaitingId())
		if err != nil {
			return err
		}
		name, err := freeName(ctx, tx, id)
		if err != nil {
			return err
		}
		now := s.now()
		resp.User, err = scanUser(tx.QueryRow(ctx, `
			INSERT INTO users (org_id, user_id, username, role, link_issuer, link_subject, linked_at, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $7) RETURNING `+userColumns,
			who.orgID, db.NewID(), name, role, id.GetIssuer(), id.GetSubject(), now))
		switch {
		case isLinkTaken(err):
			return errTaken
		case isDuplicate(err):
			return refuse(connect.CodeAborted, "somebody has got the same name just now; try again")
		case err != nil:
			return fmt.Errorf("letting somebody in: %w", err)
		}
		return s.record(ctx, tx, logged{"user.let_in", resp.GetUser().GetUserId(), name, compare(nil, facts{"role": role, "provider": link(id.GetIssuer())})})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "let somebody in", "user", resp.GetUser().GetUserId(), "role", role, "by", who.id)
	return connect.NewResponse(resp), nil
}

// noLonger takes somebody off the list of those who wait.
func (s *Server) noLonger(ctx context.Context, tx pgx.Tx, orgID, waitingID string) (*apiv1.Identity, error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, peopleLock); err != nil {
		return nil, fmt.Errorf("waiting for a turn: %w", err)
	}
	id := &apiv1.Identity{}
	err := tx.QueryRow(ctx, `DELETE FROM sign_on_waiting WHERE org_id = $1 AND waiting_id = $2 AND last_seen > $3 RETURNING `+identityColumns, orgID, waitingID, s.now().Add(-peopleWait)).Scan(scanIdentity(id)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNoPerson
	}
	if err != nil {
		return nil, fmt.Errorf("looking up who waits: %w", err)
	}
	return id, nil
}

// TurnAway implements the service.
func (s userService) TurnAway(ctx context.Context, req *connect.Request[apiv1.TurnAwayRequest]) (*connect.Response[apiv1.TurnAwayResponse], error) {
	who, waitingID := caller(ctx), req.Msg.GetWaitingId()
	err := s.write(ctx, func(tx pgx.Tx) error {
		id, err := s.noLonger(ctx, tx, who.orgID, waitingID)
		if err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"user.turned_away", waitingID, nameFor(id), compare(nil, facts{"provider": link(id.GetIssuer())})})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "turned somebody away", "waiting", waitingID, "by", who.id)
	return connect.NewResponse(&apiv1.TurnAwayResponse{}), nil
}

// forgetTrips removes what nobody can use any more.
func (s *Server) forgetTrips(ctx context.Context) error {
	now := s.now()
	for sql, before := range map[string]time.Time{
		`DELETE FROM sign_on_trips WHERE expires_at <= $1`: now, `DELETE FROM sign_on_links WHERE expires_at <= $1`: now, `DELETE FROM sign_on_waiting WHERE last_seen <= $1`: now.Add(-peopleWait),
	} {
		if _, err := s.pool.Exec(ctx, sql, before); err != nil {
			return fmt.Errorf("removing what's left of single sign-on: %w", err)
		}
	}
	return nil
}
