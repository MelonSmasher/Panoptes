package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/go-ldap/ldap/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/directory"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

const (
	maxDrafts = 20
	// maxSecret is how long the password of a service account can be.
	maxSecret = 1000
	// maxTestTime is how long a test can take.
	maxTestTime = 20 * time.Second
)

type signInSettingsService struct{ *Server }

var (
	errNoDraft      = refuse(connect.CodeNotFound, "there's no such draft any more")
	errOtherDraft   = refuse(connect.CodeAborted, "somebody has changed this draft in the meantime; look at it again")
	errSecretAgain  = refuse(connect.CodeInvalidArgument, "with another server, encryption, authority or service account, enter its password again")
	errSecretLost   = refuse(connect.CodeInvalidArgument, "its secret can't be read any more, because this server has another key for secrets now; enter it again")
	errClientAgain  = refuse(connect.CodeInvalidArgument, "with another address, client ID or host, enter the client's secret again")
	errNoSecret     = refuse(connect.CodeInvalidArgument, "the service account needs its password, or the client its secret")
	errNoSecretsKey = refuse(connect.CodeFailedPrecondition, "this server can't keep secrets: its setting PANOPTES_SECRETS_KEY is missing")
)

// draft is one, as it's in the database.
type draft struct {
	id, name       string
	config         directory.Settings
	sealed         []byte
	revision       int64
	testedRevision *int64
	provedRevision *int64
	// providerID is the directory that it would take the place of, and basedOn its revision when the draft began.
	providerID *string
	basedOn    *int64
	directory  string
	updated    time.Time
	tested     *time.Time
	passed     bool
	// sso is set instead of config for a provider of single sign-on, and returnID is the ID that it will have. steps are what its
	// last test has shown.
	sso              *ssoSettings
	returnID, testID string
	steps            []testStep
}

// raw is what's stored, and groups what gives roles.
func (d *draft) raw() ([]byte, error) {
	if d.sso != nil {
		return json.Marshal(d.sso)
	}
	return json.Marshal(d.config)
}

func (d *draft) groups() []directory.Mapping {
	if d.sso != nil {
		return d.sso.Groups
	}
	return d.config.Groups
}

// table is where it's stored. The two have most columns in common.
func (d *draft) table() string {
	if d.sso != nil {
		return ssoDrafts
	}
	return ldapDrafts
}

func (d *draft) kind() string {
	if d.sso != nil {
		return kindOIDC
	}
	return kindLDAP
}

const (
	ldapDrafts, ssoDrafts = "sign_on_drafts", "sign_on_provider_drafts"

	commonDraft = `SELECT draft_id, name, config, secret, revision, tested_revision, updated_at, tested_at, passed, proved_revision, provider_id, based_on, `
	ldapDraft   = commonDraft + `coalesce(directory, ''), 'ldap', '', NULL::jsonb, '' FROM sign_on_drafts`
	ssoDraft    = commonDraft + `'', 'oidc', return_id, last_test, coalesce(test_id, '') FROM sign_on_provider_drafts`
)

func scanDraft(row pgx.CollectableRow) (*draft, error) {
	d := &draft{}
	var raw, steps []byte
	var kind string
	if err := row.Scan(&d.id, &d.name, &raw, &d.sealed, &d.revision, &d.testedRevision, &d.updated, &d.tested, &d.passed, &d.provedRevision, &d.providerID, &d.basedOn, &d.directory, &kind, &d.returnID, &steps, &d.testID); err != nil {
		return nil, err
	}
	if steps != nil {
		if err := json.Unmarshal(steps, &d.steps); err != nil {
			return nil, err
		}
	}
	if kind == kindOIDC {
		d.sso = &ssoSettings{}
		return d, json.Unmarshal(raw, d.sso)
	}
	return d, json.Unmarshal(raw, &d.config)
}

var directoryKinds = map[directory.Kind]apiv1.LdapSettings_Kind{
	directory.ActiveDirectory: apiv1.LdapSettings_KIND_ACTIVE_DIRECTORY,
	directory.OpenLDAP:        apiv1.LdapSettings_KIND_OPENLDAP,
	directory.FreeIPA:         apiv1.LdapSettings_KIND_FREEIPA,
}

func describeGroups(all []directory.Mapping) (groups []*apiv1.LdapGroup) {
	for _, m := range all {
		groups = append(groups, &apiv1.LdapGroup{Name: m.Name, GroupId: m.ID, Role: roleNames[m.Role], Administrators: m.Administrators})
	}
	return groups
}

func describeSettings(name string, c directory.Settings) *apiv1.SignInDraftSettings {
	return &apiv1.SignInDraftSettings{Name: name, Kind: &apiv1.SignInDraftSettings_Ldap{Ldap: &apiv1.LdapSettings{
		Directory: directoryKinds[c.Kind], Servers: c.Servers, StartTls: c.StartTLS, Ca: c.CA, ServiceAccount: c.BindDN, Base: c.Base, Domain: c.Domain,
		Tries: uint32(c.Tries), QuietMinutes: uint32(c.QuietMinutes), //nolint:gosec // Clean has looked at them
		Groups: describeGroups(c.Groups),
	}}}
}

func (s *Server) describe(d *draft) *apiv1.SignInDraft {
	out := &apiv1.SignInDraft{DraftId: d.id, Revision: d.revision, UpdatedAt: timestamp(&d.updated)}
	if d.sso != nil {
		out.Settings, out.ReturnAddress = d.sso.describe(d.name), s.returnAddress(d.returnID)
		for _, step := range d.steps {
			out.LastTest = append(out.LastTest, &apiv1.SignInTestStep{Name: step.Name, Outcome: apiv1.SignInTestStep_Outcome(step.Outcome), Text: step.Text})
		}
	} else {
		out.Settings = describeSettings(d.name, d.config)
	}
	if d.providerID != nil {
		out.DirectoryId = *d.providerID
	}
	if d.testedRevision != nil && *d.testedRevision == d.revision {
		out.TestedAt, out.Passed, out.SignedIn = timestamp(d.tested), d.passed, d.proved()
	}
	return out
}

func (d *draft) proved() bool { return d.provedRevision != nil && *d.provedRevision == d.revision }

// facts are what the log says about a draft. The authority and the names in the directory are only said to change.
func (d *draft) facts() facts {
	if d.sso != nil {
		return d.sso.facts(d.name)
	}
	return directoryFacts(d.name, d.config)
}

// groupFacts are about the groups that give roles.
func groupFacts(f facts, all []directory.Mapping) {
	var groups listOf
	var admins []string // these decide who runs Panoptes, so the log says which they are
	for _, m := range all {
		one := m.Name + ": " + m.Role
		if !givesRole(m) {
			one += ", not allowed"
		}
		groups = append(groups, one)
		if m.Role == roleAdmin && givesRole(m) {
			admins = append(admins, m.Name)
		}
	}
	f["groups"], f["groups_of_administrators"] = groups, strings.Join(admins, ", ")
}

func directoryFacts(name string, c directory.Settings) facts {
	most, quiet := c.Limits()
	f := facts{
		"name": name, "tries": number(most), "quiet_minutes": number(int(quiet.Minutes())), "kind": string(c.Kind), "servers": listOf(c.Servers), "start_tls": yesOrNo(c.StartTLS), "authority": long(c.CA), "service_account": long(c.BindDN), "base": long(c.Base), "domain": c.Domain,
	}
	groupFacts(f, c.Groups)
	return f
}

// readDraft reads what somebody has sent.
func readDraft(r *apiv1.SignInDraftSettings) (*draft, error) {
	if o := r.GetOidc(); o != nil {
		name := strings.TrimSpace(r.GetName())
		if !printable(name, 40) {
			return nil, refuse(connect.CodeInvalidArgument, "it needs a name for the button, of up to 40 characters")
		}
		c, err := readSSO(o)
		return &draft{name: name, sso: c}, err
	}
	name, c, err := readDirectory(r)
	return &draft{name: name, config: c}, err
}

func readDirectory(r *apiv1.SignInDraftSettings) (string, directory.Settings, error) {
	name := strings.TrimSpace(r.GetName())
	if !printable(name, 40) {
		return "", directory.Settings{}, refuse(connect.CodeInvalidArgument, "it needs a name for the button, of up to 40 characters")
	}
	l := r.GetLdap()
	if l == nil {
		return "", directory.Settings{}, refuse(connect.CodeInvalidArgument, "say what kind of provider it is")
	}
	c := directory.Settings{Servers: l.GetServers(), StartTLS: l.GetStartTls(), CA: l.GetCa(), BindDN: l.GetServiceAccount(), Base: l.GetBase(), Domain: l.GetDomain(), Tries: int(l.GetTries()), QuietMinutes: int(l.GetQuietMinutes())}
	for kind, number := range directoryKinds {
		if number == l.GetDirectory() {
			c.Kind = kind
		}
	}
	for _, g := range l.GetGroups() {
		role := roleCalled(g.GetRole())
		if role == "" {
			return "", c, errNoRole
		}
		c.Groups = append(c.Groups, directory.Mapping{Name: g.GetName(), ID: g.GetGroupId(), Role: role, Administrators: role == roleAdmin && g.GetAdministrators()})
	}
	c, err := c.Clean()
	var bad *directory.InvalidError
	if errors.As(err, &bad) {
		return "", c, refuse(connect.CodeInvalidArgument, "%s", bad.Problem)
	}
	return name, c, err
}

// directoryWith is the only way to a directory: through the guard, which keeps connections away from what's nobody's
// business.
func (s *Server) directoryWith(c directory.Settings, password string) *directory.Directory {
	return directory.New(c, password, s.cfg.Outbound)
}

// draftBox encrypts the passwords of service accounts.
func (s *Server) draftBox() *secrets.Box { return s.cfg.Secrets.For("sign-in drafts") }

func (s *Server) sealDraft(orgID, id, secret string) ([]byte, error) {
	if secret == "" {
		return nil, errNoSecret
	}
	if len(secret) > maxSecret {
		return nil, refuse(connect.CodeInvalidArgument, "a password can have up to %d characters", maxSecret)
	}
	sealed, err := s.draftBox().Seal([]byte(secret), orgID, id)
	if errors.Is(err, secrets.ErrNoKey) {
		return nil, errNoSecretsKey
	}
	return sealed, err
}

func isDraftName(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && (pe.ConstraintName == "sign_on_drafts_name" || pe.ConstraintName == "sign_on_provider_drafts_name")
}

// add stores a new draft.
func (d *draft) add(ctx context.Context, tx pgx.Tx, orgID string) error {
	raw, err := d.raw()
	if err != nil {
		return fmt.Errorf("writing a draft: %w", err)
	}
	args := []any{orgID, d.id, d.name, raw, d.sealed, d.updated, maxDrafts, d.providerID, d.basedOn, kindLDAP}
	column := "kind"
	if d.sso != nil {
		column, args[9] = "return_id", d.returnID
	}
	done, err := tx.Exec(ctx, `
		INSERT INTO `+d.table()+` (org_id, draft_id, name, config, secret, created_at, updated_at, provider_id, based_on, `+column+`)
		SELECT $1, $2, $3, $4, $5, $6, $6, $8, $9, $10 WHERE (SELECT count(*) FROM sign_on_drafts WHERE org_id = $1) + (SELECT count(*) FROM sign_on_provider_drafts WHERE org_id = $1) < $7`, args...)
	switch {
	case isDraftName(err):
		return refuse(connect.CodeAlreadyExists, "another draft has that name")
	case err != nil:
		return fmt.Errorf("adding a draft: %w", err)
	case done.RowsAffected() == 0:
		return refuse(connect.CodeFailedPrecondition, "there are %d drafts already; delete one first", maxDrafts)
	}
	return nil
}

// oneDraft reads a draft and holds it until the transaction ends.
func oneDraft(ctx context.Context, tx pgx.Tx, orgID, id string) (*draft, error) {
	for _, from := range []string{ldapDraft, ssoDraft} {
		rows, _ := tx.Query(ctx, from+` WHERE org_id = $1 AND draft_id = $2 FOR UPDATE`, orgID, id)
		d, err := pgx.CollectExactlyOneRow(rows, scanDraft)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("looking up a draft: %w", err)
		}
		return d, nil
	}
	return nil, errNoDraft
}

// GetSignInSettings implements the service.
func (s signInSettingsService) GetSignInSettings(ctx context.Context, _ *connect.Request[apiv1.GetSignInSettingsRequest]) (*connect.Response[apiv1.GetSignInSettingsResponse], error) {
	resp := &apiv1.GetSignInSettingsResponse{}
	if p := s.cfg.SignOn; p != nil {
		resp.FromFiles = &apiv1.SignInFromFiles{Name: cmp.Or(s.cfg.SignOnName, p.Host()), Issuer: p.Issuer(), ReturnAddress: p.ReturnURL()}
	}
	rows, _ := s.pool.Query(ctx, `SELECT * FROM (`+ldapDraft+` WHERE org_id = $1 UNION ALL `+ssoDraft+` WHERE org_id = $1) d ORDER BY lower(name), draft_id`, caller(ctx).orgID)
	all, err := pgx.CollectRows(rows, scanDraft)
	if err != nil {
		return nil, fmt.Errorf("listing the drafts: %w", err)
	}
	for _, d := range all {
		out := s.describe(d)
		out.SecretLost = cantOpen(s.draftBox(), d.sealed, caller(ctx).orgID, d.id)
		if err := s.foresee(ctx, d, out); err != nil {
			return nil, err
		}
		resp.Drafts = append(resp.Drafts, out)
	}
	if resp.Directories, err = s.allDirectories(ctx, caller(ctx).orgID); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// CreateSignInDraft implements the service.
func (s signInSettingsService) CreateSignInDraft(ctx context.Context, req *connect.Request[apiv1.CreateSignInDraftRequest]) (*connect.Response[apiv1.CreateSignInDraftResponse], error) {
	who := caller(ctx)
	d, err := readDraft(req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	if d.sso != nil && s.cfg.ReturnURL == "" {
		return nil, errNoReturn
	}
	if err := d.sso.freshSecret(s.now()); err != nil {
		return nil, err
	}
	d.id, d.revision, d.updated = db.NewID(), 1, s.now()
	if d.sso != nil {
		d.returnID = db.NewID()
	}
	if d.sealed, err = s.sealDraft(who.orgID, d.id, req.Msg.GetSecret()); err != nil {
		return nil, err
	}
	if err := s.write(ctx, func(tx pgx.Tx) error {
		if err := d.add(ctx, tx, who.orgID); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"sign_in_draft.created", d.id, d.name, compare(nil, d.facts())})
	}); err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "added a draft for signing in", "draft", d.id, "by", who.id)
	return connect.NewResponse(&apiv1.CreateSignInDraftResponse{Draft: s.describe(d)}), nil
}

// elsewhere reports whether the password of the service account would go anywhere else than before, or less
// safely.
func elsewhere(was, is directory.Settings) bool {
	for _, server := range is.Servers {
		if !slices.Contains(was.Servers, server) {
			return true
		}
	}
	return was.StartTLS != is.StartTLS || was.CA != is.CA || was.BindDN != is.BindDN || was.Kind != is.Kind
}

// UpdateSignInDraft implements the service.
func (s signInSettingsService) UpdateSignInDraft(ctx context.Context, req *connect.Request[apiv1.UpdateSignInDraftRequest]) (*connect.Response[apiv1.UpdateSignInDraftResponse], error) {
	who := caller(ctx)
	given, err := readDraft(req.Msg.GetSettings())
	if err != nil {
		return nil, err
	}
	raw, err := given.raw()
	if err != nil {
		return nil, fmt.Errorf("writing a draft: %w", err)
	}
	var d *draft
	if err := s.write(ctx, func(tx pgx.Tx) error {
		old, err := oneDraft(ctx, tx, who.orgID, req.Msg.GetDraftId())
		if err != nil {
			return err
		}
		if given.kind() != old.kind() {
			return refuse(connect.CodeInvalidArgument, "a draft can't become one of another kind; add another one")
		}
		if req.Msg.Secret == nil && cantOpen(s.draftBox(), old.sealed, who.orgID, old.id) {
			return errSecretLost
		}
		if given.name == old.name && req.Msg.Secret == nil && reflect.DeepEqual(given.config, old.config) && reflect.DeepEqual(given.sso, old.sso) {
			// Nothing changes, so what a test has shown still counts.
			leaveOut(ctx)
			d = old
			return nil
		}
		if old.revision != req.Msg.GetRevision() {
			return errOtherDraft
		}
		d = &draft{id: old.id, name: given.name, config: given.config, sso: given.sso, returnID: old.returnID, sealed: old.sealed, revision: old.revision + 1, updated: s.now(), providerID: old.providerID, basedOn: old.basedOn}
		if d.sso != nil && d.providerID != nil && d.sso.Issuer != old.sso.Issuer {
			// They have the same return address. With two issuers there, one could pass off what the other said as its own.
			return refuse(connect.CodeInvalidArgument, "these are changes to a provider that's here already, so its address stays. Add another provider for another address")
		}
		before, after := old.facts(), d.facts()
		before["password"], after["password"] = long("as it was"), long("as it was")
		switch {
		case req.Msg.Secret != nil:
			if err := d.sso.freshSecret(s.now()); err != nil {
				return err
			}
			if d.sealed, err = s.sealDraft(who.orgID, d.id, req.Msg.GetSecret()); err != nil {
				return err
			}
			after["password"] = long("entered again")
		case d.sso != nil && d.sso.elsewhere(old.sso):
			return errClientAgain
		case d.sso == nil && elsewhere(old.config, d.config):
			return errSecretAgain
		}
		found := "directory = NULL"
		if d.sso != nil {
			found = "test_id = NULL, last_test = NULL"
		}
		_, err = tx.Exec(ctx, `UPDATE `+d.table()+` SET name = $3, config = $4, secret = $5, revision = $6, updated_at = $7, tested_revision = NULL, tested_at = NULL, passed = false, proved_revision = NULL, `+found+` WHERE org_id = $1 AND draft_id = $2`,
			who.orgID, d.id, d.name, raw, d.sealed, d.revision, d.updated)
		if isDraftName(err) {
			return refuse(connect.CodeAlreadyExists, "another draft has that name")
		}
		if err != nil {
			return fmt.Errorf("changing a draft: %w", err)
		}
		return s.record(ctx, tx, logged{"sign_in_draft.changed", d.id, old.name, compare(before, after)})
	}); err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed a draft for signing in", "draft", d.id, "by", who.id)
	return connect.NewResponse(&apiv1.UpdateSignInDraftResponse{Draft: s.describe(d)}), nil
}

// DeleteSignInDraft implements the service.
func (s signInSettingsService) DeleteSignInDraft(ctx context.Context, req *connect.Request[apiv1.DeleteSignInDraftRequest]) (*connect.Response[apiv1.DeleteSignInDraftResponse], error) {
	who := caller(ctx)
	if err := s.write(ctx, func(tx pgx.Tx) error {
		d, err := oneDraft(ctx, tx, who.orgID, req.Msg.GetDraftId())
		if err != nil {
			return err
		}
		if d.revision != req.Msg.GetRevision() {
			return errOtherDraft
		}
		if _, err := tx.Exec(ctx, `DELETE FROM `+d.table()+` WHERE org_id = $1 AND draft_id = $2`, who.orgID, d.id); err != nil {
			return fmt.Errorf("deleting a draft: %w", err)
		}
		return s.record(ctx, tx, logged{"sign_in_draft.deleted", d.id, d.name, compare(d.facts(), nil)})
	}); err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "deleted a draft for signing in", "draft", req.Msg.GetDraftId(), "by", who.id)
	return connect.NewResponse(&apiv1.DeleteSignInDraftResponse{}), nil
}

// TestSignInDraft implements the service.
func (s signInSettingsService) TestSignInDraft(ctx context.Context, req *connect.Request[apiv1.TestSignInDraftRequest]) (*connect.Response[apiv1.TestSignInDraftResponse], error) {
	who := caller(ctx)
	if s.cfg.Outbound == nil {
		return nil, refuse(connect.CodeFailedPrecondition, "this server isn't set up to connect to a directory or a provider")
	}
	var d *draft
	// The row in the log comes before the first connection: without one, there's no test.
	if err := s.write(ctx, func(tx pgx.Tx) (err error) {
		if d, err = oneDraft(ctx, tx, who.orgID, req.Msg.GetDraftId()); err != nil {
			return err
		}
		if d.revision != req.Msg.GetRevision() {
			return errOtherDraft
		}
		if err := takeTest(ctx, tx, who.orgID); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"sign_in_draft.tested", d.id, d.name, nil})
	}); err != nil {
		return nil, err
	}
	secret, err := s.draftBox().Open(d.sealed, who.orgID, d.id)
	if errors.Is(err, secrets.ErrNoKey) {
		return nil, errNoSecretsKey
	}
	if err != nil {
		return nil, refuse(connect.CodeFailedPrecondition, "the password can't be read with this server's key any more; enter it again")
	}
	if d.sso != nil {
		return s.checkProvider(ctx, d, string(secret))
	}
	test, cancel := context.WithTimeout(ctx, maxTestTime)
	defer cancel()
	t := &signInTest{Server: s.Server, orgID: who.orgID, d: s.directoryWith(d.config, string(secret))}
	t.username, t.password = strings.TrimSpace(req.Msg.GetUsername()), req.Msg.GetPassword()
	t.run(test)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// It only counts for what was tested. Somebody can have changed it since, or shut out whoever tests.
	now := s.now()
	var found *string
	tested := d.revision
	if t.passed() {
		found = &t.root
		// The groups are known by their permanent IDs from now on. That's another draft than before: somebody else could be testing
		// that one at this moment, and find others.
		if !slices.Equal(d.config.Groups, t.found) {
			d.config.Groups = t.found
			tested++
		}
	}
	raw, err := json.Marshal(d.config)
	if err != nil {
		return nil, fmt.Errorf("writing a draft: %w", err)
	}
	err = s.write(ctx, func(tx pgx.Tx) error {
		leaveOut(ctx) // it's in the log already
		done, err := tx.Exec(ctx, `UPDATE sign_on_drafts SET revision = $9, tested_revision = $9, tested_at = $4, passed = $5, directory = $6, proved_revision = CASE WHEN $7 THEN $9::bigint END, config = $8 WHERE org_id = $1 AND draft_id = $2 AND revision = $3`,
			who.orgID, d.id, d.revision, now, t.passed(), found, t.proved && t.passed(), raw, tested)
		if err != nil {
			return fmt.Errorf("writing down how a test went: %w", err)
		}
		if done.RowsAffected() == 0 {
			return errOtherDraft
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	d.revision = tested
	d.tested, d.testedRevision, d.passed = &now, &d.revision, t.passed()
	// It's always this very test that somebody has to have signed in with. One without that takes an older proof away.
	if d.provedRevision = nil; t.proved && t.passed() {
		d.provedRevision = &d.revision
	}
	return connect.NewResponse(&apiv1.TestSignInDraftResponse{Steps: t.steps, Draft: s.describe(d)}), nil
}

// signInTest goes through a directory's settings one by one, and says in our own words what it finds.
type signInTest struct {
	*Server
	orgID string
	d     *directory.Directory
	steps []*apiv1.SignInTestStep
	// root is the directory's permanent ID, once it's known.
	root string
	// Somebody who signs in as a part of the test, and whether that worked.
	username, password string
	proved             bool
	// found are the groups, with their permanent IDs.
	found []directory.Mapping
}

func (t *signInTest) say(name string, outcome apiv1.SignInTestStep_Outcome, text string) {
	t.steps = append(t.steps, &apiv1.SignInTestStep{Name: name, Outcome: outcome, Text: text})
}

func (t *signInTest) good(name, text string) {
	t.say(name, apiv1.SignInTestStep_OUTCOME_GOOD, text)
}

func (t *signInTest) warn(name, text string) {
	t.say(name, apiv1.SignInTestStep_OUTCOME_WARNING, text)
}

func (t *signInTest) fail(name, text string) {
	t.say(name, apiv1.SignInTestStep_OUTCOME_FAILED, text)
}

func (t *signInTest) passed() bool {
	return t.root != "" && !slices.ContainsFunc(t.steps, func(s *apiv1.SignInTestStep) bool {
		return s.GetOutcome() == apiv1.SignInTestStep_OUTCOME_FAILED
	})
}

func (t *signInTest) run(ctx context.Context) {
	session := t.connect(ctx)
	if session == nil {
		return
	}
	defer session.Close()
	if !t.signIn(ctx, session) {
		return
	}
	const root = "Tell which directory it is"
	var err error
	if t.root, err = session.Root(ctx); err != nil {
		t.fail(root, directoryProblem(err, "The directory doesn't say what tells it apart from others. Look whether the base is right, and whether the service account may read the top entry."))
		return
	}
	t.good(root, "It has a permanent ID, which Panoptes remembers.")
	t.people(ctx, session)
	t.lockout(ctx, session)
	t.groups(ctx, session)
	if t.username != "" && t.passed() {
		t.somebody(ctx, session)
	}
}

// connect connects to every server, and returns the first that works. One that doesn't is only a warning then.
func (t *signInTest) connect(ctx context.Context) *directory.Session {
	sessions, problems := make([]*directory.Session, len(t.d.Servers)), make([]error, len(t.d.Servers))
	var all sync.WaitGroup
	for i, server := range t.d.Servers {
		all.Go(func() {
			// Nothing else would catch it here, and it would take the whole server down.
			defer func() {
				if p := recover(); p != nil {
					t.log.ErrorContext(ctx, "a mistake in Panoptes while connecting to a directory", "panic", fmt.Sprintf("%T", p), "stack", string(debug.Stack()))
					sessions[i], problems[i] = nil, errors.New("a mistake in Panoptes")
				}
			}()
			sessions[i], problems[i] = t.d.ConnectTo(ctx, server)
		})
	}
	all.Wait()
	var first *directory.Session
	works := slices.Contains(problems, nil)
	for i, server := range t.d.Servers {
		name := "Connect to " + server
		switch {
		case problems[i] == nil:
			t.good(name, "It answers, and the connection is encrypted.")
			if first == nil {
				first = sessions[i]
				continue
			}
			sessions[i].Close()
		case works:
			t.warn(name, directoryProblem(problems[i], ""))
		default:
			t.fail(name, directoryProblem(problems[i], ""))
		}
	}
	return first
}

// accountOf is what the tries of a service account count for. A name can be written in several ways.
func accountOf(dn string) string {
	parsed, err := ldap.ParseDN(dn)
	if err != nil {
		return "service " + strings.ToLower(dn)
	}
	// Before it's written anew: that makes numbers out of letters like É, and nobody can tell any more that it's an é.
	for _, rdn := range parsed.RDNs {
		for _, part := range rdn.Attributes {
			part.Value = strings.ToLower(part.Value)
		}
	}
	return "service " + strings.ToLower(parsed.String())
}

func (t *signInTest) signIn(ctx context.Context, session *directory.Session) bool {
	const name = "Sign the service account in"
	sent, err := t.sendDraft(ctx, t.orgID, t.d.Settings, nil)
	if errors.Is(err, errKept) {
		text := "People sign in with the same service account, and the last wrong password that it may have is kept for them. So Panoptes didn't try. Turn the directory off first"
		if errors.Is(err, errSpent) {
			text += ", or wait until there was no wrong one for a while"
		}
		t.fail(name, text+".")
		return false
	}
	if err != nil {
		var said *connect.Error
		if errors.As(err, &said) && said.Code() == connect.CodeResourceExhausted {
			t.fail(name, capitalized(said.Message())+".")
		} else {
			t.log.ErrorContext(ctx, "couldn't count a try at a directory", "error", err)
			t.fail(name, "Panoptes couldn't count this try, so it didn't make it. Its log says why.")
		}
		return false
	}
	err = session.SignIn()
	if problem := sent(directory.WhyOf(err)); problem != nil {
		t.log.ErrorContext(ctx, "couldn't write down what became of a try at a directory", "error", problem)
	}
	if err != nil {
		text := directoryProblem(err, "")
		var e *directory.Error
		if errors.As(err, &e) {
			if why := directory.Meaning(e.Code); why != "" {
				text = "The directory refuses it: " + why + "."
			}
			t.log.WarnContext(ctx, "a directory refused the service account in a test", "why", e.Why, "code", fmt.Sprintf("%x", e.Code))
		}
		t.fail(name, text)
		return false
	}
	t.good(name, "Its name and password are right.")
	return true
}

func capitalized(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

func (t *signInTest) people(ctx context.Context, session *directory.Session) {
	const name = "Find people below the base"
	p, err := session.Look(ctx)
	switch {
	case err != nil:
		t.fail(name, directoryProblem(err, "The base doesn't exist, or the service account may not see it."))
		return
	case p.Found == 0:
		t.fail(name, "There's nobody. Either the base is wrong, or the service account may not see who's there.")
		return
	case p.WithoutID == p.Found:
		t.fail(name, "The service account may not read the permanent IDs of people. Without them, nobody could sign in.")
		return
	}
	some := fmt.Sprintf("It sees %d people.", p.Found)
	if p.Found == 1 {
		some = "It sees one person."
	}
	if p.More {
		some = "It sees people. Panoptes looked at the first " + number(p.Found) + "."
	}
	if p.WithoutID > 0 {
		t.warn(name, some+" Of "+number(p.WithoutID)+" of them, it may not read the permanent ID. Those couldn't sign in.")
	} else {
		t.good(name, some)
	}
	const state = "Read who is disabled"
	switch {
	case t.d.Kind == directory.ActiveDirectory && p.WithoutState > 0:
		t.fail(state, "The service account may not read both userAccountControl and accountExpires of everybody. Then Panoptes couldn't tell who has left.")
	case p.WithoutState == p.Found:
		// The others only have these attributes on people of whom there's something to say.
		t.warn(state, "None of these people has an attribute for that, which can be right: only somebody who's disabled has one. If the service account may not read it, Panoptes can't tell. "+stateNames[t.d.Kind])
	default:
		t.good(state, "It can tell.")
	}
	const changed = "Read when passwords were changed"
	if p.WithoutChange == p.Found {
		t.warn(changed, "It can't tell: nobody has "+t.d.Kind.ChangedIn()+", or the service account may not read it. So a new password in the directory wouldn't end anybody's sessions here.")
	} else {
		t.good(changed, "It can tell.")
	}
	if ends := t.d.Kind.EndsIn(); ends != "" {
		const expired = "Read when passwords expire"
		if p.WithoutEnd == p.Found {
			t.warn(expired, "It can't tell: the service account may not read "+ends+". The directory itself can take a password that has expired, and then Panoptes would too.")
		} else {
			t.good(expired, "It can tell.")
		}
	}
}

var stateNames = map[directory.Kind]string{
	directory.OpenLDAP: "It's pwdAccountLockedTime, and it takes the password policy overlay.",
	directory.FreeIPA:  "They are nsAccountLock and krbPrincipalExpiration.",
}

func (t *signInTest) lockout(ctx context.Context, session *directory.Session) {
	const name = "Compare the limits on wrong passwords"
	most, quiet := t.d.Limits()
	ours := fmt.Sprintf("Panoptes stops after %d for an account, until there was none for %d minutes.", most, int(quiet.Minutes()))
	l, err := session.Lockout(ctx)
	switch {
	case err != nil || !l.Known:
		t.warn(name, ours+" The directory doesn't say when it locks an account. If that's after "+number(most)+" or fewer, or if it never forgets wrong ones, strangers could lock accounts through this page.")
	case l.After == 0:
		t.good(name, ours+" This domain never locks accounts.")
	case l.After <= most:
		t.fail(name, fmt.Sprintf("%s This domain locks an account after %d, so strangers could lock people out of the whole domain through this page. Allow fewer here.", ours, l.After))
	case l.Window == 0:
		t.fail(name, ours+" This domain never forgets wrong passwords by itself, so ours would add up there.")
	case l.Window+time.Minute > quiet:
		t.fail(name, fmt.Sprintf("%s This domain only forgets them after %d minutes, so ours would add up there. Make the pause here longer than that.", ours, int(l.Window.Minutes())))
	default:
		t.good(name, fmt.Sprintf("%s This domain locks an account after %d in %d minutes. Rules for single people can be stricter, and don't show here.", ours, l.After, int(l.Window.Minutes())))
	}
}

// directoryProblem says what went wrong with a directory. missing is what it means if an entry isn't there.
func directoryProblem(err error, missing string) string {
	switch directory.WhyOf(err) {
	case directory.NoName:
		return "There's no server with that name. Look for a typing mistake, and whether this host's DNS knows it."
	case directory.Blocked:
		return "Panoptes doesn't connect there: it's this host, one of its own services, or another port than 636 and 389. The setting " + outbound.AllowSetting + " on the host can allow an address."
	case directory.NoConnection:
		return "Nothing answers there within two seconds. Look at the name and the port, and whether a firewall is in between."
	case directory.NoTLS:
		return "It doesn't offer encryption like this. Panoptes never sends a password without it. Try the other kind of encryption, or give the server a certificate."
	case directory.UnknownCA:
		return "Panoptes doesn't know the authority of its certificate. Paste the authority's certificate into the settings. If it's there already, the server doesn't send the certificates in between: have it send them, or paste those too."
	case directory.WrongName:
		return "Its certificate is for another name. Enter the server as it's called in there."
	case directory.Expired:
		return "Its certificate has expired, or isn't valid yet."
	case directory.Refused:
		return "The directory refuses it: the name or the password is wrong, or the account can't sign in."
	case directory.MustChange:
		return "The password is right, but it has expired or has to be changed first."
	case directory.NoRight:
		return "The service account may not read this."
	case directory.WrongBase:
		return "The base isn't in this directory. It has to end like the domain that the server is for, such as dc=example,dc=com."
	case directory.NoEntry, directory.NoID:
		return cmp.Or(missing, "What this needs isn't there.")
	case directory.Unsupported:
		return "This kind of directory isn't supported for this yet."
	case directory.Broken:
		return "The answer didn't come, was too long, or made no sense."
	}
	return "It works."
}

// somebody signs a person in, as the sign-in page would, and says who that is. They get no session.
func (t *signInTest) somebody(ctx context.Context, session *directory.Session) {
	const name = "Sign somebody in"
	p, err := session.Find(ctx, t.username)
	if directory.WhyOf(err) == directory.NoEntry {
		t.fail(name, "There's nobody with this name below the base, or more than one.")
		return
	}
	if err != nil {
		t.fail(name, directoryProblem(err, ""))
		return
	}
	if p.Off {
		t.fail(name, "This account is disabled there, or has expired.")
		return
	}
	d := &liveDirectory{orgID: t.orgID, issuer: directoryIssuer + t.root, config: t.d.Settings}
	most, quiet, err := t.strictest(ctx, d)
	var giveBack func(context.Context) error
	if err == nil {
		giveBack, err = t.takeTry(ctx, t.orgID, personAccount(d.issuer, p.ID), most, quiet)
	}
	if err != nil {
		var said *connect.Error
		if errors.As(err, &said) && said.Code() == connect.CodeResourceExhausted {
			t.fail(name, capitalized(said.Message())+".")
			return
		}
		t.log.ErrorContext(ctx, "couldn't count a try at a directory", "error", err)
		t.fail(name, "Panoptes couldn't count this try, so it didn't make it. Its log says why.")
		return
	}
	if err := session.Prove(ctx, p, t.password); err != nil {
		text := directoryProblem(err, "")
		var e *directory.Error
		if errors.As(err, &e) && e.Why == directory.Refused {
			if why := session.WhyRefused(ctx, p, e); why != "" {
				text = "The directory refuses it: " + why + "."
			}
		}
		if errors.As(err, &e) && e.Why == directory.MustChange {
			t.uncount(ctx, giveBack)
		}
		t.fail(name, text)
		return
	}
	t.uncount(ctx, giveBack)
	if again, err := session.ByID(ctx, p.ID); err != nil || again.DN != p.DN {
		t.fail(name, "The account changed in the meantime. Try again.")
		return
	}
	t.proved = true
	who := cmp.Or(p.Name, p.Username)
	if p.Email != "" {
		who += ", " + p.Email
	}
	t.good(name, "It works. The directory says that this is "+who+". Nobody was signed in here by that.")
	t.theirGroups(ctx, session, p)
}

// ---------------------------------------------------------------- those that people sign in with

var errNoSuchDirectory = refuse(connect.CodeNotFound, "there's no such directory any more")

const allDirectoryColumns = `p.provider_id, p.name, p.config, p.off_since IS NULL, p.asked_at, p.unasked_since, CASE WHEN p.waits_until > clock_timestamp() THEN p.waits_until END,
	(SELECT count(*) FROM users u WHERE u.org_id = p.org_id AND u.link_issuer = p.issuer),
	(SELECT count(*) FROM users u JOIN lookup_keys k ON k.org_id = u.org_id AND k.created_by = u.user_id WHERE u.org_id = p.org_id AND u.link_issuer = p.issuer AND u.disabled_at IS NULL AND k.paused_hash IS NULL AND k.admin_hash IS NULL AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now()))
	+ (SELECT count(*) FROM users u JOIN enrollment_tokens t ON t.org_id = u.org_id AND t.created_by = u.user_id WHERE u.org_id = p.org_id AND u.link_issuer = p.issuer AND u.disabled_at IS NULL AND t.paused_hash IS NULL AND t.admin_hash IS NULL AND t.revoked_at IS NULL AND t.used_at IS NULL AND t.expires_at > now())
	+ (SELECT count(*) FROM users u JOIN worker_tokens t ON t.org_id = u.org_id AND t.created_by = u.user_id WHERE u.org_id = p.org_id AND u.link_issuer = p.issuer AND u.disabled_at IS NULL AND t.paused_hash IS NULL AND t.admin_hash IS NULL AND t.revoked_at IS NULL AND t.used_at IS NULL AND t.expires_at > now()), p.kind, p.org_id, p.secret
	FROM sign_on_providers p WHERE p.org_id = $1 AND NOT p.from_files AND p.config IS NOT NULL AND p.removed_at IS NULL`

func (s *Server) scanAnyDirectory(row pgx.CollectableRow) (*apiv1.Directory, error) {
	d := &apiv1.Directory{}
	var name, kind, orgID string
	var raw, sealed []byte
	var asked, unasked, waits *time.Time
	if err := row.Scan(&d.DirectoryId, &name, &raw, &d.On, &asked, &unasked, &waits, &d.People, &d.Keys, &kind, &orgID, &sealed); err != nil {
		return nil, err
	}
	d.SecretLost = cantOpen(s.directoryBox(), sealed, orgID, d.GetDirectoryId())
	if kind == kindOIDC {
		c := &ssoSettings{}
		if err := json.Unmarshal(raw, c); err != nil {
			return nil, err
		}
		d.Settings, d.ReturnAddress = c.describe(name), s.returnAddress(d.GetDirectoryId())
		return d, nil
	}
	var c directory.Settings
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	d.Settings, d.AskedAt, d.UnaskedSince, d.WaitsUntil = describeSettings(name, c), timestamp(asked), timestamp(unasked), timestamp(waits)
	return d, nil
}

func (s *Server) allDirectories(ctx context.Context, orgID string) ([]*apiv1.Directory, error) {
	rows, _ := s.pool.Query(ctx, `SELECT `+allDirectoryColumns+` ORDER BY lower(p.name), p.provider_id`, orgID)
	all, err := pgx.CollectRows(rows, s.scanAnyDirectory)
	if err != nil {
		return nil, fmt.Errorf("listing the directories: %w", err)
	}
	return all, nil
}

// heldDirectory is one that this transaction holds, on or off.
type heldDirectory struct {
	name, issuer string
	sealed       []byte
	revision     int64
	on           bool
	// kind, and one of these two.
	kind   string
	raw    []byte
	config directory.Settings
	sso    *ssoSettings
}

func (d *heldDirectory) facts() facts {
	if d.sso != nil {
		return d.sso.facts(d.name)
	}
	return directoryFacts(d.name, d.config)
}

func holdDirectory(ctx context.Context, tx pgx.Tx, orgID, id string) (*heldDirectory, error) {
	d := &heldDirectory{}
	err := tx.QueryRow(ctx, `SELECT name, issuer, config, secret, revision, off_since IS NULL, kind FROM sign_on_providers WHERE org_id = $1 AND provider_id = $2 AND NOT from_files AND config IS NOT NULL AND removed_at IS NULL FOR UPDATE`, orgID, id).
		Scan(&d.name, &d.issuer, &d.raw, &d.sealed, &d.revision, &d.on, &d.kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNoSuchDirectory
	}
	if err != nil {
		return nil, fmt.Errorf("looking up a directory: %w", err)
	}
	if d.kind == kindOIDC {
		d.sso = &ssoSettings{}
		return d, json.Unmarshal(d.raw, d.sso)
	}
	return d, json.Unmarshal(d.raw, &d.config)
}

// provedFor is how long a test counts.
const provedFor = time.Hour

// TurnOnDirectory implements the service.
func (s signInSettingsService) TurnOnDirectory(ctx context.Context, req *connect.Request[apiv1.TurnOnDirectoryRequest]) (*connect.Response[apiv1.TurnOnDirectoryResponse], error) {
	who := caller(ctx)
	id := db.NewID()
	if err := s.writeLocked(ctx, lockDirectoriesAndGrouped(ctx), func(tx pgx.Tx) error {
		var owned bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE org_id = $1 AND owner)`, who.orgID).Scan(&owned); err != nil {
			return fmt.Errorf("looking for the owner: %w", err)
		}
		if !owned {
			return refuse(connect.CodeFailedPrecondition, "this installation has no owner, who could always get in with a password; become the owner under Settings, People first")
		}
		d, err := oneDraft(ctx, tx, who.orgID, req.Msg.GetDraftId())
		if err != nil {
			return err
		}
		switch age := time.Duration(0); {
		case d.revision != req.Msg.GetRevision():
			return errOtherDraft
		case d.testedRevision == nil || *d.testedRevision != d.revision || !d.passed || !d.proved() || d.sso == nil && d.directory == "":
			return refuse(connect.CodeFailedPrecondition, "test it first, and sign in as somebody while you do")
		default:
			if age = s.now().Sub(*d.tested); age >= provedFor || age < -clocksApart {
				return refuse(connect.CodeFailedPrecondition, "that test was too long ago; test it again")
			}
		}
		issuer := directoryIssuer + d.directory
		if d.sso != nil {
			issuer, id = d.sso.Issuer, d.returnID
		}
		secret, err := s.draftBox().Open(d.sealed, who.orgID, d.id)
		if err != nil {
			return fmt.Errorf("the password of the service account: %w", err)
		}
		raw, err := d.raw()
		if err != nil {
			return fmt.Errorf("writing a directory: %w", err)
		}
		action, before := "directory.turned_on", facts(nil)
		if d.providerID != nil {
			id = *d.providerID
			old, err := holdDirectory(ctx, tx, who.orgID, id)
			if err != nil {
				return err
			}
			if old.revision != *d.basedOn {
				return refuse(connect.CodeAborted, "somebody has changed this directory since the draft began; begin another one")
			}
			if old.issuer != issuer {
				return refuse(connect.CodeFailedPrecondition, "that's another directory or provider, whose people are others; add it as one of its own")
			}
			if before = old.facts(); old.on {
				action = "directory.changed"
			}
		}
		sealed, err := s.directoryBox().Seal(secret, who.orgID, id)
		if errors.Is(err, secrets.ErrNoKey) {
			return errNoSecretsKey
		}
		if err != nil {
			return fmt.Errorf("encrypting a password: %w", err)
		}
		if d.sso != nil {
			// It takes the place of the one from files. People stay who they are: that's by the issuer.
			if _, err := tx.Exec(ctx, `UPDATE sign_on_providers SET removed_at = $3 WHERE org_id = $1 AND issuer = $2 AND from_files AND removed_at IS NULL`, who.orgID, issuer, s.now()); err != nil {
				return fmt.Errorf("replacing the provider from the files: %w", err)
			}
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO sign_on_providers (org_id, provider_id, issuer, from_files, created_at, kind, name, config, secret) VALUES ($1, $2, $3, false, $4, $8, $5, $6, $7)
			ON CONFLICT (org_id, provider_id) DO UPDATE SET name = $5, config = $6, secret = $7, revision = sign_on_providers.revision + 1, off_since = NULL, waits_until = NULL, last_server = NULL, asked_at = NULL, unasked_since = NULL`,
			who.orgID, id, issuer, s.now(), d.name, raw, sealed, d.kind())
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.ConstraintName == "sign_on_providers_issuer" {
			return refuse(connect.CodeAlreadyExists, "this one is here already; edit that")
		}
		if err != nil {
			return fmt.Errorf("turning on a directory: %w", err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM `+d.table()+` WHERE org_id = $1 AND draft_id = $2`, who.orgID, d.id); err != nil {
			return fmt.Errorf("deleting a draft: %w", err)
		}
		if err := sharedLoginTaken(ctx, tx, who.orgID, id, s.now(), *d.tested); err != nil {
			return err
		}
		if err := dropLinks(ctx, tx, who.orgID, issuer); err != nil {
			return err
		}
		if err := s.lostGroups(ctx, tx, who.orgID, issuer, d.groups()); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{action, id, d.name, compare(before, d.facts())})
	}); err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "people can sign in through a directory", "directory", id, "by", who.id)
	rows, _ := s.pool.Query(ctx, `SELECT `+allDirectoryColumns+` AND p.provider_id = $2`, who.orgID, id)
	d, err := pgx.CollectExactlyOneRow(rows, s.scanAnyDirectory)
	if err != nil {
		return nil, fmt.Errorf("looking up a directory: %w", err)
	}
	return connect.NewResponse(&apiv1.TurnOnDirectoryResponse{Directory: d}), nil
}

// EditDirectory implements the service.
func (s signInSettingsService) EditDirectory(ctx context.Context, req *connect.Request[apiv1.EditDirectoryRequest]) (*connect.Response[apiv1.EditDirectoryResponse], error) {
	who := caller(ctx)
	d := &draft{id: db.NewID(), revision: 1, updated: s.now()}
	if err := s.writeLocked(ctx, lockDirectories(ctx), func(tx pgx.Tx) error {
		old, err := holdDirectory(ctx, tx, who.orgID, req.Msg.GetDirectoryId())
		if err != nil {
			return err
		}
		id := req.Msg.GetDirectoryId()
		d.name, d.config, d.sso, d.providerID, d.basedOn = old.name, old.config, old.sso, &id, &old.revision
		if d.sso != nil {
			d.returnID = id
		}
		secret, err := s.directoryBox().Open(old.sealed, who.orgID, id)
		switch {
		case errors.Is(err, secrets.ErrCantOpen):
			d.sealed = []byte{} // the draft is where somebody enters it again
		case err != nil:
			return errNoSecretsKey
		default:
			if d.sealed, err = s.sealDraft(who.orgID, d.id, string(secret)); err != nil {
				return err
			}
		}
		if err := d.add(ctx, tx, who.orgID); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"sign_in_draft.created", d.id, d.name, compare(nil, d.facts())})
	}); err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.EditDirectoryResponse{Draft: s.describe(d)}), nil
}

// TurnOffDirectory implements the service.
func (s signInSettingsService) TurnOffDirectory(ctx context.Context, req *connect.Request[apiv1.TurnOffDirectoryRequest]) (*connect.Response[apiv1.TurnOffDirectoryResponse], error) {
	who, id := caller(ctx), req.Msg.GetDirectoryId()
	if err := s.writeLocked(ctx, lockDirectories(ctx), func(tx pgx.Tx) error {
		d, err := holdDirectory(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if !d.on {
			leaveOut(ctx)
			return nil
		}
		if d.sso != nil && req.Msg.GetPauseKeys() {
			return refuse(connect.CodeInvalidArgument, "nothing would have these keys go on: a provider only says something about people when they sign in. Disable who has left, under People")
		}
		if _, err := tx.Exec(ctx, `UPDATE sign_on_providers SET off_since = $3, revision = revision + 1 WHERE org_id = $1 AND provider_id = $2`, who.orgID, id, s.now()); err != nil {
			return fmt.Errorf("turning off a directory: %w", err)
		}
		if err := dropLinks(ctx, tx, who.orgID, d.issuer); err != nil {
			return err
		}
		done, err := tx.Exec(ctx, `DELETE FROM sessions s USING users u WHERE u.org_id = $1 AND u.link_issuer = $2 AND s.org_id = u.org_id AND s.user_id = u.user_id`, who.orgID, d.issuer)
		if err != nil {
			return fmt.Errorf("ending the sessions of a directory's people: %w", err)
		}
		about := facts{"sessions": number(done.RowsAffected())}
		if req.Msg.GetPauseKeys() {
			// Not of those whom an administrator has disabled: they decided about these keys then, and nobody asks the
			// directory about disabled people, so nothing would have them go on.
			rows, _ := tx.Query(ctx, `SELECT user_id FROM users WHERE org_id = $1 AND link_issuer = $2 AND disabled_at IS NULL ORDER BY user_id`, who.orgID, d.issuer)
			people, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return fmt.Errorf("listing a directory's people: %w", err)
			}
			var paused int
			for _, person := range people {
				n, err := pauseKeys(ctx, tx, who.orgID, person)
				if err != nil {
					return err
				}
				paused += n
			}
			about["keys"] = number(paused)
		}
		return s.record(ctx, tx, logged{"directory.turned_off", id, d.name, compare(nil, about)})
	}); err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "turned off a directory", "directory", id, "by", who.id)
	return connect.NewResponse(&apiv1.TurnOffDirectoryResponse{}), nil
}

// RemoveDirectory implements the service.
func (s signInSettingsService) RemoveDirectory(ctx context.Context, req *connect.Request[apiv1.RemoveDirectoryRequest]) (*connect.Response[apiv1.RemoveDirectoryResponse], error) {
	who, id := caller(ctx), req.Msg.GetDirectoryId()
	if err := s.writeLocked(ctx, lockDirectories(ctx), func(tx pgx.Tx) error {
		d, err := holdDirectory(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		// Nobody new can be linked to it meanwhile: whoever does that holds its row first, and then looks whether it's still there.
		var people int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE org_id = $1 AND link_issuer = $2`, who.orgID, d.issuer).Scan(&people); err != nil {
			return fmt.Errorf("counting a directory's people: %w", err)
		}
		if people > 0 {
			return refuse(connect.CodeFailedPrecondition, "%d people are still linked to it; give them passwords first, under People", people)
		}
		if _, err := tx.Exec(ctx, `UPDATE sign_on_providers SET removed_at = $3, off_since = coalesce(off_since, $3), secret = '' WHERE org_id = $1 AND provider_id = $2`, who.orgID, id, s.now()); err != nil {
			return fmt.Errorf("removing a directory: %w", err)
		}
		if err := dropLinks(ctx, tx, who.orgID, d.issuer); err != nil {
			return err
		}
		for _, table := range []string{ldapDrafts, ssoDrafts} {
			if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE org_id = $1 AND provider_id = $2`, who.orgID, id); err != nil {
				return fmt.Errorf("deleting its drafts: %w", err)
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM sign_on_waiting WHERE org_id = $1 AND issuer = $2`, who.orgID, d.issuer); err != nil {
			return fmt.Errorf("forgetting who waits: %w", err)
		}
		return s.record(ctx, tx, logged{"directory.removed", id, d.name, compare(d.facts(), nil)})
	}); err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "removed a directory", "directory", id, "by", who.id)
	return connect.NewResponse(&apiv1.RemoveDirectoryResponse{}), nil
}
