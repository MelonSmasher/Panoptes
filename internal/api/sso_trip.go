package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/signon"
	"github.com/melonsmasher/panoptes/internal/db"
)

// Testing a provider of single sign-on takes two steps. The first is ours: does it answer, and as the one that it should be.
// For the second one, whoever tests signs in there, in a window of its own. What comes back is only shown. Nobody gets a
// session by it, and nobody is let in.

// askSlack is how far a provider's clock can be behind ours when a test looks whether it has just asked somebody.
const askSlack = time.Minute

// testStep is a step as it's stored with its draft. Person marks those of the second half.
type testStep struct {
	Name    string `json:"name"`
	Outcome int32  `json:"outcome"`
	Text    string `json:"text"`
	Person  bool   `json:"person,omitempty"`
}

func stepsOf(t *signInTest, person bool) []testStep {
	var all []testStep
	for _, s := range t.steps {
		all = append(all, testStep{s.GetName(), int32(s.GetOutcome()), s.GetText(), person})
	}
	return all
}

// providerProblem says what's wrong with a provider, in our own words.
func providerProblem(err error) string {
	switch signon.WhyOf(err) {
	case signon.NoName:
		return "There's nothing with that name. Look for a typing mistake, and whether this host's DNS knows it."
	case signon.Blocked:
		return "Panoptes doesn't connect there: it's this host, or one of its own services. A setting on the host can allow an address: see the guide."
	case signon.NoConnection:
		return "Nothing answers there in time. Look at the address, and whether a firewall is in between."
	case signon.UnknownCA:
		return "Panoptes doesn't know the authority of its certificate. The host has to know it: see the guide, under \"Single sign-on\"."
	case signon.WrongName:
		return "Its certificate is for another name. Enter the address as it's called in there."
	case signon.Expired:
		return "Its certificate has expired, or isn't valid yet."
	case signon.NoProvider:
		return "Something answers, but not as a provider that speaks OpenID Connect. Look at the address: with /.well-known/openid-configuration behind it, a browser has to show the provider's settings."
	case signon.OtherIssuer:
		return "It answers, and calls itself something else. Enter the address exactly as it's there under \"issuer\", also with or without the slash at the end."
	case signon.Elsewhere:
		var e *signon.ElsewhereError
		if errors.As(err, &e) {
			return "It has its " + e.What + " on another host, " + e.Host + ". If that's right, add it to the other hosts."
		}
	case signon.BadSecret:
		return "The provider doesn't know this client ID, or its secret is wrong or has expired."
	case signon.TooMany:
		return "The provider has left out your groups, because there are too many. In Entra ID, use app roles, with the claim roles, or have it send only the groups that are assigned to the application."
	case signon.OtherDomain:
		return "You came back with an account that isn't in the domain of these settings."
	case "":
		return "It works."
	}
	return "Its answer didn't make sense. The server's log says more."
}

// checkProvider is the first half. It also takes away whatever the second one has shown before.
func (s signInSettingsService) checkProvider(ctx context.Context, d *draft, secret string) (*connect.Response[apiv1.TestSignInDraftResponse], error) {
	who := caller(ctx)
	test, cancel := context.WithTimeout(ctx, maxTestTime)
	defer cancel()
	t := &signInTest{Server: s.Server, orgID: who.orgID}
	issuer, err := url.Parse(d.sso.Issuer)
	if err != nil {
		return nil, fmt.Errorf("reading a provider's address: %w", err)
	}
	p, err := s.provider(d.sso, secret, d.returnID)
	if err == nil {
		err = p.Look(test)
	}
	if name := "Ask " + issuer.Hostname() + " about itself"; err != nil {
		s.log.WarnContext(ctx, "a provider can't be used in a test", "draft", d.id, "error", err)
		t.fail(name, providerProblem(err))
	} else {
		t.root = d.sso.Issuer
		t.good(name, "It answers, and it's the one that it should be.")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := s.now()
	d.steps, d.testID = stepsOf(t, false), db.NewID()
	raw, err := json.Marshal(d.steps)
	if err != nil {
		return nil, fmt.Errorf("writing how a test went: %w", err)
	}
	if err := s.write(ctx, func(tx pgx.Tx) error {
		leaveOut(ctx) // it's in the log already
		done, err := tx.Exec(ctx, `UPDATE sign_on_provider_drafts SET tested_revision = $3, tested_at = $4, passed = $5, test_id = $6, proved_revision = NULL, last_test = $7 WHERE org_id = $1 AND draft_id = $2 AND revision = $3`,
			who.orgID, d.id, d.revision, now, t.passed(), d.testID, raw)
		if err != nil {
			return fmt.Errorf("writing down how a test went: %w", err)
		}
		if done.RowsAffected() == 0 {
			return errOtherDraft
		}
		return nil
	}); err != nil {
		return nil, err
	}
	d.tested, d.testedRevision, d.passed, d.provedRevision = &now, &d.revision, t.passed(), nil
	return connect.NewResponse(&apiv1.TestSignInDraftResponse{Steps: t.steps, Draft: s.describe(d)}), nil
}

// StartSignInTest implements the service.
func (s signInSettingsService) StartSignInTest(ctx context.Context, req *connect.Request[apiv1.StartSignInTestRequest]) (*connect.Response[apiv1.StartSignInTestResponse], error) {
	who := caller(ctx)
	var d *draft
	if err := s.write(ctx, func(tx pgx.Tx) (err error) {
		if d, err = oneDraft(ctx, tx, who.orgID, req.Msg.GetDraftId()); err != nil {
			return err
		}
		switch {
		case d.revision != req.Msg.GetRevision():
			return errOtherDraft
		case d.sso == nil:
			return refuse(connect.CodeFailedPrecondition, "a directory is tested with a name and a password")
		case d.testedRevision == nil || *d.testedRevision != d.revision || !d.passed || s.now().Sub(*d.tested) >= provedFor:
			return refuse(connect.CodeFailedPrecondition, "test first whether the provider answers")
		}
		if err := takeTest(ctx, tx, who.orgID); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"sign_in_draft.tested", d.id, d.name, nil})
	}); err != nil {
		return nil, err
	}
	p, err := s.providerOf(who.orgID, d)
	if err != nil {
		return nil, err
	}
	address, trip, err := p.Start(ctx, d.sso.confirms())
	if err != nil {
		s.log.WarnContext(ctx, "a provider can't be used in a test", "draft", d.id, "error", err)
		return nil, refuse(connect.CodeUnavailable, "%s", providerProblem(err))
	}
	now := s.now()
	if _, err := s.pool.Exec(ctx, `DELETE FROM sign_on_trips WHERE expires_at <= $1 OR session_id = $2`, now, who.sessionID); err != nil {
		return nil, fmt.Errorf("removing old trips: %w", err)
	}
	done, err := s.pool.Exec(ctx, `
		INSERT INTO sign_on_trips (state_hash, nonce_hash, verifier, return_to, org_id, session_id, expires_at, confirms, draft_id, draft_test)
		SELECT $1, $2, $3, $4, $5, $6, $7, false, $9, $10 WHERE (SELECT count(*) FROM sign_on_trips) < $8`,
		signon.Hash(trip.State), signon.Hash(trip.Nonce), trip.Verifier, signInSettingsPage, who.orgID, who.sessionID, now.Add(tripLife), maxTrips, d.id, d.testID)
	if err != nil {
		return nil, fmt.Errorf("beginning a test: %w", err)
	}
	if done.RowsAffected() == 0 {
		return nil, refuse(connect.CodeResourceExhausted, "too many people are signing in right now; wait a few minutes")
	}
	resp := connect.NewResponse(&apiv1.StartSignInTestResponse{Url: address})
	setCookies(resp.Header(), onTheWay(trip.State, tripLife))
	return resp, nil
}

// providerOf makes the provider of a draft.
func (s *Server) providerOf(orgID string, d *draft) (*signon.Provider, error) {
	secret, err := s.draftBox().Open(d.sealed, orgID, d.id)
	if err != nil {
		return nil, refuse(connect.CodeFailedPrecondition, "the client's secret can't be read with this server's key any more; enter it again")
	}
	return s.provider(d.sso, string(secret), d.returnID)
}

// arriveFromTest is for whoever comes back from the second half of a test. ours is false if it's any other trip.
func (s *Server) arriveFromTest(ctx context.Context, state string, q url.Values, at string) (end string, ours bool, err error) {
	var t trip
	var draftID, testID string
	var over time.Time
	err = s.pool.QueryRow(ctx, `DELETE FROM sign_on_trips WHERE state_hash = $1 AND draft_id IS NOT NULL AND expires_at > $2 RETURNING nonce_hash, verifier, org_id, coalesce(session_id, ''), draft_id, draft_test, expires_at`,
		signon.Hash(state), s.now()).Scan(&t.nonce, &t.verifier, &t.orgID, &t.sessionID, &draftID, &testID, &over)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", true, fmt.Errorf("looking up a test: %w", err)
	}
	if may, err := s.stillAdministrator(ctx, s.pool, t, ""); err != nil || !may {
		return endSignedOut, true, err
	}
	rows, _ := s.pool.Query(ctx, ssoDraft+` WHERE org_id = $1 AND draft_id = $2 AND test_id = $3 AND passed`, t.orgID, draftID, testID)
	d, err := pgx.CollectExactlyOneRow(rows, scanDraft)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && d.returnID != at {
		return endExpired, true, nil // somebody has changed it since, or it's another one's address
	}
	if err != nil {
		return "", true, fmt.Errorf("looking up a draft: %w", err)
	}
	p, err := s.providerOf(t.orgID, d)
	if err != nil {
		return "", true, err
	}
	test := &signInTest{Server: s, orgID: t.orgID, root: d.sso.Issuer}
	s.whoCameBack(ctx, test, d, p, t, q, over.Add(-tripLife))
	d.steps = append(slices.DeleteFunc(d.steps, func(s testStep) bool { return s.Person }), stepsOf(test, true)...)
	raw, err := json.Marshal(d.steps)
	if err != nil {
		return "", true, fmt.Errorf("writing how a test went: %w", err)
	}
	end = endTested
	if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The provider has taken its time. Whoever tests can have been shut out since, and somebody else can have begun another test.
		// The person first and then the session, as whoever shuts somebody out does.
		if _, err := tx.Exec(ctx, `SELECT FROM users WHERE org_id = $1 AND user_id = (SELECT user_id FROM sessions WHERE org_id = $1 AND session_id = $2) FOR SHARE`, t.orgID, t.sessionID); err != nil {
			return fmt.Errorf("locking the user of a session: %w", err)
		}
		if may, err := s.stillAdministrator(ctx, tx, t, " FOR SHARE OF s, u"); err != nil || !may {
			end = endSignedOut
			return err
		}
		done, err := tx.Exec(ctx, `UPDATE sign_on_provider_drafts SET last_test = $4, tested_at = $5, proved_revision = CASE WHEN $6 THEN revision END WHERE org_id = $1 AND draft_id = $2 AND test_id = $3 AND passed`,
			t.orgID, draftID, testID, raw, s.now(), test.passed())
		if err != nil {
			return fmt.Errorf("writing down how a test went: %w", err)
		}
		if done.RowsAffected() == 0 {
			end = endExpired
		}
		return nil
	}); err != nil {
		return "", true, err
	}
	return end, true, nil
}

// stillAdministrator reports whether whoever began a trip is signed in as an administrator, in the same session. lock is SQL that
// can hold that.
func (s *Server) stillAdministrator(ctx context.Context, q db.Querier, t trip, lock string) (may bool, err error) {
	now := s.now()
	err = q.QueryRow(ctx, `SELECT u.role = 'admin' AND u.disabled_at IS NULL FROM sessions s JOIN users u USING (org_id, user_id) WHERE s.org_id = $1 AND s.session_id = $2 AND s.expires_at > $3 AND s.last_used_at > $4`+lock,
		t.orgID, t.sessionID, now, now.Add(-sessionIdle)).Scan(&may)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("looking up a session: %w", err)
	}
	return may, nil
}

// whoCameBack says who the provider says that somebody is, and what they'd get here. left is when they went there.
func (s *Server) whoCameBack(ctx context.Context, t *signInTest, d *draft, p *signon.Provider, trip trip, q url.Values, left time.Time) {
	const name = "Sign you in there"
	if said := q.Get("error"); said != "" {
		s.log.WarnContext(ctx, "a provider refused somebody in a test", "draft", d.id, "error", cutTo(strings.ToValidUTF8(said, ""), 100))
		if said == "access_denied" {
			t.fail(name, "You didn't finish it, or the provider doesn't let you use Panoptes.")
			return
		}
		t.fail(name, "The provider refused it. The server's log has its word for why. Often, a scope is wrong, or the client isn't set up for the authorization code flow.")
		return
	}
	code := q.Get("code")
	if iss := q.Get("iss"); code == "" || len(code) > 4096 || iss != "" && iss != p.Issuer() {
		t.fail(name, "The provider has sent you back without what it takes.")
		return
	}
	id, err := p.Finish(ctx, code, trip.nonce, trip.verifier)
	if err != nil {
		s.log.WarnContext(ctx, "a provider's answer can't be used in a test", "draft", d.id, "error", err)
		t.fail(name, providerProblem(err))
		return
	}
	who := cmp.Or(id.Name, id.Username, "somebody without a name")
	if id.Email != "" {
		who += ", " + id.Email
	}
	t.good(name, "It works. The provider says that this is "+who+". Nobody was signed in here by that.")

	t.providersGroups(d.sso, id)

	const again = "Ask you again who you are"
	switch at := provedAt(id, s.now()); {
	case !d.sso.confirms():
		t.warn(again, "Google can't do that. So whoever signs in like this can't confirm changes that need it, such as making a key. Administrators need a password here.")
	case !at.Before(left.Add(-askSlack)): // whoever has signed in there before that wasn't asked now
		t.good(again, "It has asked, and says so. That's how people confirm changes that need it.")
	default:
		t.warn(again, "It has let you through without asking, or doesn't say when you signed in (auth_time). Then people who sign in like this can't confirm changes that need it, such as making a key.")
	}
}

// providersGroups says which groups the provider has named, and which role these give.
func (t *signInTest) providersGroups(c *ssoSettings, id *signon.Identity) {
	const name = "Look which groups you're in"
	const mostNames = 30
	all := "Your ID token has these claims: " + strings.Join(id.Claims, ", ") + "."
	if c.GroupsClaim == "" {
		if len(c.Groups) == 0 {
			t.good(name, "These settings don't ask. "+all)
		}
		return
	}
	g := id.Groups
	if g.Known && g.Missing {
		// From here on, a missing claim takes the role from whoever had one. So it has to have been there once.
		t.fail(name, "Nobody can tell yet whether the claim "+c.GroupsClaim+" is set up: Entra ID leaves it out for whoever has nothing in it, and you have nothing. Test with an account that's in one of these groups, or has one of these app roles. "+all)
		return
	}
	if !g.Known {
		text := "The provider doesn't say: the claim " + c.GroupsClaim + " isn't there. It has to be set up at the provider. Until then, nobody gets a role by it, and whoever has one can't sign in. " + all
		if len(c.Groups) > 0 {
			t.fail(name, text)
		} else {
			t.warn(name, text)
		}
		return
	}
	in := "The provider names none."
	if n := len(g.Names); n > 0 {
		in = "The provider names " + strings.Join(g.Names[:min(n, mostNames)], ", ")
		if n > mostNames {
			in += fmt.Sprintf(", and %d others", n-mostNames)
		}
		in += "."
	}
	switch role, group, _ := highest(c.Groups, g.Names); {
	case len(c.Groups) == 0:
		t.good(name, in)
	case role == "":
		t.warn(name, "You're in none that gives a role. Somebody like that waits until an administrator lets them in. "+in)
	default:
		t.good(name, "You'd be "+roleWords[role]+", because of "+group+". "+in)
	}
}
