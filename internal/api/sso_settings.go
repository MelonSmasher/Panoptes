package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/directory"
	"github.com/melonsmasher/panoptes/internal/api/signon"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

// Providers of single sign-on that an administrator has set up on the page. They're drafts first, like directories, and
// live in the same tables.

const (
	kindLDAP, kindOIDC = "ldap", "oidc"
	// maxHosts is how many other hosts, or scopes, there can be.
	maxHosts = 5
)

// ssoSettings are what an administrator says about a provider.
type ssoSettings struct {
	Preset      string              `json:"preset"`
	Issuer      string              `json:"issuer"`
	ClientID    string              `json:"client_id"`
	Hosts       []string            `json:"hosts,omitempty"`
	Scopes      []string            `json:"scopes,omitempty"`
	GroupsClaim string              `json:"groups_claim,omitempty"`
	Domain      string              `json:"domain,omitempty"`
	Groups      []directory.Mapping `json:"groups,omitempty"`
	// SecretEnds is the last day on which the client's secret works, if somebody has said so. The notifier reads it, too.
	SecretEnds string `json:"secret_ends,omitempty"`
}

const presetEntra, presetGoogle = "entra", "google"

var presets = map[string]apiv1.OidcSettings_Preset{
	"other": apiv1.OidcSettings_PRESET_OTHER, presetEntra: apiv1.OidcSettings_PRESET_ENTRA, presetGoogle: apiv1.OidcSettings_PRESET_GOOGLE, "okta": apiv1.OidcSettings_PRESET_OKTA,
	"keycloak": apiv1.OidcSettings_PRESET_KEYCLOAK, "authentik": apiv1.OidcSettings_PRESET_AUTHENTIK, "adfs": apiv1.OidcSettings_PRESET_ADFS,
}

// googleHosts are where Google has the rest: https://accounts.google.com/.well-known/openid-configuration
var googleHosts = []string{"oauth2.googleapis.com", "www.googleapis.com", "openidconnect.googleapis.com"}

func badSetting(format string, args ...any) error {
	return refuse(connect.CodeInvalidArgument, format, args...)
}

// readSSO reads what somebody has sent.
func readSSO(o *apiv1.OidcSettings) (*ssoSettings, error) {
	c := &ssoSettings{Issuer: strings.TrimSpace(o.GetIssuer()), ClientID: strings.TrimSpace(o.GetClientId()), GroupsClaim: strings.TrimSpace(o.GetGroupsClaim()), Domain: strings.ToLower(strings.TrimSpace(o.GetDomain()))}
	for name, number := range presets {
		if number == o.GetPreset() {
			c.Preset = name
		}
	}
	if c.Preset == "" {
		return nil, badSetting("say which provider it is")
	}
	issuer, err := url.Parse(c.Issuer)
	switch {
	case err != nil, issuer.Scheme != "https", issuer.Hostname() == "", issuer.User != nil, issuer.RawQuery != "", issuer.Fragment != "", len(c.Issuer) > 500:
		return nil, badSetting("the provider's address has to be like https://login.example.com, exactly as the provider says it itself")
	case isDirectory(c.Issuer):
		return nil, badSetting("that's a directory's address")
	case c.ClientID == "" || len(c.ClientID) > 300 || strings.ContainsFunc(c.ClientID, unicode.IsControl):
		return nil, badSetting("it takes the client ID that the provider has given out")
	case c.Preset == presetEntra && slices.ContainsFunc(strings.Split(issuer.Path, "/"), func(p string) bool {
		return slices.Contains([]string{"common", "organizations", "consumers"}, strings.ToLower(p))
	}):
		return nil, badSetting("this address is for everybody with a Microsoft account. It takes the one of your own tenant, with its ID in the place of common")
	case c.Preset != presetEntra && strings.EqualFold(issuer.Hostname(), "login.microsoftonline.com"):
		return nil, badSetting("that's Entra ID's address, so choose Entra ID as the provider")
	case c.Preset != presetGoogle && strings.EqualFold(issuer.Hostname(), "accounts.google.com"):
		return nil, badSetting("that's Google's address, so choose Google as the provider")
	case c.Preset == presetGoogle && c.Domain == "":
		return nil, badSetting("Google takes your company's domain. Without it, anybody with a Google account could ask to be let in")
	case c.Preset == presetGoogle && (c.GroupsClaim != "" || len(o.GetGroups()) > 0):
		return nil, badSetting("Google doesn't say which groups somebody is in")
	case c.Domain != "" && (len(c.Domain) > 253 || strings.ContainsAny(c.Domain, " /@:") || !strings.Contains(c.Domain, ".")):
		return nil, badSetting("the domain has to be like example.com")
	case len(c.GroupsClaim) > 200 || strings.ContainsFunc(c.GroupsClaim, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }):
		return nil, badSetting("the claim's name can't have spaces in it")
	case len(o.GetGroups()) > 0 && c.GroupsClaim == "":
		return nil, badSetting("to give roles by group, say which claim has the groups in it")
	case len(o.GetGroups()) > directory.MostMappings:
		return nil, badSetting("up to %d groups can give a role", directory.MostMappings)
	}
	if c.SecretEnds = strings.TrimSpace(o.GetSecretEnds()); c.SecretEnds != "" {
		if day, err := time.Parse(time.DateOnly, c.SecretEnds); err != nil || day.Year() < 2000 { // Postgres has no year 0
			return nil, badSetting("the day on which the secret ends has to be like 2027-12-24")
		}
	}
	if c.Hosts, err = cleanFew(o.GetHosts(), "other hosts", func(h string) bool {
		u, err := url.Parse("https://" + h)
		return err == nil && u.Host == h && u.Hostname() == h
	}); err != nil {
		return nil, err
	}
	if c.Scopes, err = cleanFew(o.GetScopes(), "scopes", func(s string) bool {
		return !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' || r == '"' || r == '\\' })
	}); err != nil {
		return nil, err
	}
	for _, g := range o.GetGroups() {
		role, name := roleCalled(g.GetRole()), strings.TrimSpace(g.GetName())
		switch {
		case role == "":
			return nil, errNoRole
		case name == "" || len(name) > 300 || strings.ContainsFunc(name, unicode.IsControl):
			return nil, badSetting("every group needs what the provider calls it")
		case slices.ContainsFunc(c.Groups, func(m directory.Mapping) bool { return m.ID == name }):
			return nil, badSetting("the group %s is there twice", cutTo(name, 100))
		}
		// There's no other ID of it than what's in the claim.
		c.Groups = append(c.Groups, directory.Mapping{Name: name, ID: name, Role: role, Administrators: role == roleAdmin && g.GetAdministrators()})
	}
	return c, nil
}

func cleanFew(given []string, what string, fits func(string) bool) (all []string, err error) {
	for _, one := range given {
		if one = strings.TrimSpace(one); one == "" || slices.Contains(all, one) {
			continue
		}
		if len(one) > 253 || !fits(one) {
			return nil, badSetting("one of the %s isn't right: %s", what, cutTo(strings.ToValidUTF8(one, ""), 100))
		}
		all = append(all, one)
	}
	if len(all) > maxHosts {
		return nil, badSetting("there can be up to %d %s", maxHosts, what)
	}
	return all, nil
}

func (c *ssoSettings) describe(name string) *apiv1.SignInDraftSettings {
	return &apiv1.SignInDraftSettings{Name: name, Kind: &apiv1.SignInDraftSettings_Oidc{Oidc: &apiv1.OidcSettings{
		Preset: presets[c.Preset], Issuer: c.Issuer, ClientId: c.ClientID, Hosts: c.Hosts, Scopes: c.Scopes, GroupsClaim: c.GroupsClaim, Domain: c.Domain, Groups: describeGroups(c.Groups), SecretEnds: c.SecretEnds,
	}}}
}

func (c *ssoSettings) facts(name string) facts {
	f := facts{"name": name, "kind": "OpenID Connect", "preset": c.Preset, "issuer": c.Issuer, "client_id": c.ClientID, "hosts": listOf(c.Hosts), "scopes": listOf(c.Scopes), "groups_claim": c.GroupsClaim, "domain": c.Domain, "secret_ends": c.SecretEnds}
	groupFacts(f, c.Groups)
	return f
}

// freshSecret refuses a new secret that would have ended already: the day is mostly the one of the secret before. It's over everywhere
// once it is where the day ends last.
func (c *ssoSettings) freshSecret(now time.Time) error {
	if c == nil || c.SecretEnds == "" || c.SecretEnds >= now.UTC().Add(-12*time.Hour).Format(time.DateOnly) {
		return nil
	}
	return badSetting("a secret that ended on %s doesn't work any more; say when the new one ends", c.SecretEnds)
}

// elsewhere reports whether the client's secret would go anywhere else than before.
func (c *ssoSettings) elsewhere(was *ssoSettings) bool {
	return c.Issuer != was.Issuer || c.ClientID != was.ClientID || slices.ContainsFunc(c.Hosts, func(h string) bool { return !slices.Contains(was.Hosts, h) })
}

// confirms reports whether somebody can prove at this provider that it's still them. Google only knows prompt=none, consent and
// select_account: https://developers.google.com/identity/openid-connect/openid-connect#authenticationuriparameters
func (c *ssoSettings) confirms() bool { return c.Preset != presetGoogle }

// leavesOutNone reports whether a missing claim means that somebody is in no group.
func (c *ssoSettings) leavesOutNone() bool {
	return c.Preset == presetEntra && (c.GroupsClaim == "roles" || c.GroupsClaim == "groups")
}

func (s *Server) returnAddress(id string) string {
	if s.cfg.ReturnURL == "" || id == "" {
		return ""
	}
	return s.cfg.ReturnURL + "/" + id
}

// provider makes one. It connects through the guard, which keeps it away from what's nobody's business.
func (s *Server) provider(c *ssoSettings, secret, id string) (*signon.Provider, error) {
	var guard *outbound.Guard
	if guard = s.cfg.Outbound; guard == nil {
		return nil, errors.New("there's no guard for connections to providers")
	}
	hosts := c.Hosts
	if c.Preset == presetGoogle {
		hosts = append(slices.Clone(hosts), googleHosts...)
	}
	return signon.New(signon.Config{
		Issuer: c.Issuer, ClientID: c.ClientID, ClientSecret: secret, Hosts: hosts, ReturnURL: s.returnAddress(id), Client: guard.Client(signOnTimeout, false), Now: s.now, Scopes: c.Scopes, Domain: c.Domain,
		// "Microsoft Entra ID doesn't return a claim with an empty value", so whoever is in no group has no claim:
		// https://learn.microsoft.com/en-us/entra/architecture/customize-tokens
		// That it's set up at all is for the test to show: see providersGroups.
		GroupsClaim: c.GroupsClaim, NoneIfMissing: c.leavesOutNone(),
	})
}

// madeProviders keeps the providers that are on, because each remembers what the provider says about itself.
type madeProviders struct {
	mu  sync.Mutex
	all map[string]signOn
}

// ownSignOns returns the providers from the page that are on, and the issuers of all of them: one that's off still keeps the
// one from files away, or turning it off would bring back what it had taken the place of.
func (s *Server) ownSignOns(ctx context.Context) (on []signOn, issuers []string, err error) {
	type row struct {
		OrgID, ID, Name, Issuer string
		Config, Secret          []byte
		Revision                int64
		On                      bool
	}
	rows, _ := s.pool.Query(ctx, `SELECT org_id, provider_id, name, issuer, config, secret, revision, off_since IS NULL FROM sign_on_providers WHERE kind = 'oidc' AND NOT from_files AND config IS NOT NULL AND removed_at IS NULL ORDER BY lower(name), provider_id`)
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return nil, nil, fmt.Errorf("listing the providers: %w", err)
	}
	s.made.mu.Lock()
	defer s.made.mu.Unlock()
	made := map[string]signOn{}
	for _, r := range all {
		issuers = append(issuers, r.Issuer)
		if !r.On {
			continue
		}
		p, ok := s.made.all[r.ID]
		if !ok || p.revision != r.Revision {
			c := &ssoSettings{}
			if err := json.Unmarshal(r.Config, c); err != nil {
				return nil, nil, fmt.Errorf("reading a provider: %w", err)
			}
			secret, err := s.directoryBox().Open(r.Secret, r.OrgID, r.ID)
			if err != nil {
				s.log.ErrorContext(ctx, "nobody can sign in through a provider, because its secret can't be read", "provider", r.Name, "error", err)
				continue
			}
			made1, err := s.provider(c, string(secret), r.ID)
			if err != nil {
				s.log.ErrorContext(ctx, "nobody can sign in through a provider", "provider", r.Name, "error", err)
				continue
			}
			p = signOn{id: r.ID, name: r.Name, Provider: made1, orgID: r.OrgID, row: r.ID, revision: r.Revision, settings: c}
		}
		made[r.ID] = p
		on = append(on, p)
	}
	s.made.all = made
	return on, issuers, nil
}

// still makes sure, in a transaction, that a provider is on and as it was when somebody left for it. That goes for the one from
// files as well: one from the page can have taken its place. Everybody locks it before any user.
func (p *signOn) still(ctx context.Context, tx pgx.Tx) error {
	var same bool
	if err := tx.QueryRow(ctx, `SELECT revision = $3 AND off_since IS NULL AND removed_at IS NULL FROM sign_on_providers WHERE org_id = $1 AND provider_id = $2 FOR SHARE`, p.orgID, p.row, p.revision).Scan(&same); err != nil {
		return fmt.Errorf("looking up a provider: %w", err)
	}
	if !same {
		return errNoProvider
	}
	return nil
}

// role is what somebody's groups give them here. If the provider hasn't said which these are, that's no answer.
func (p *signOn) role(id *signon.Identity) groupRole {
	if p.settings == nil || len(p.settings.Groups) == 0 {
		return groupRole{}
	}
	r := groupRole{mapped: true, clear: id.Groups.Known}
	if r.clear {
		r.role, r.group, r.id = highest(p.settings.Groups, id.Groups.Names)
	}
	return r
}

var errNoReturn = refuse(connect.CodeFailedPrecondition, "single sign-on needs the setting PANOPTES_PUBLIC_URL on the host: where people open Panoptes, such as https://panoptes.example.com")
