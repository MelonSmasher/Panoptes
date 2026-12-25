package natsauth_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

func newAccountKey(t *testing.T) (seed, public string) {
	t.Helper()
	key, err := nkeys.CreateAccount()
	if err != nil {
		t.Fatal(err)
	}
	b, err := key.Seed()
	if err != nil {
		t.Fatal(err)
	}
	public, err = key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return string(b), public
}

func TestParseKeyring(t *testing.T) {
	t.Parallel()
	seed1, pub1 := newAccountKey(t)
	seed2, pub2 := newAccountKey(t)
	for name, text := range map[string]string{
		"lines":      seed1 + "\n" + seed2 + "\n",
		"commas":     seed1 + "," + seed2,
		"public old": "  " + seed1 + " , " + pub2,
		"comments":   "# signs since May\n" + seed1 + " # new\r\n\n" + pub2 + "# old\n",
	} {
		ring, err := natsauth.ParseKeyring(text)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := ring.Public(); !slices.Equal(got, []string{pub1, pub2}) {
			t.Errorf("%s: the keys are %v, want %v", name, got, []string{pub1, pub2})
		}
		issuer, err := natsauth.NewIssuer(pub1, ring)
		if err != nil || issuer.PublicKey() != pub1 {
			t.Errorf("%s: the first key doesn't sign: %v", name, err)
		}
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			if out := fmt.Sprintf(format, ring); strings.Contains(out, seed1) || strings.Contains(out, seed2) {
				t.Errorf("%s: %s prints a seed", name, format)
			}
		}
	}

	user, userPublic := natstest.NewUser(t)
	userSeed, err := user.Seed()
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"nothing": "", "only a comment": "# " + seed1, "a user's seed": string(userSeed), "a user's key": userPublic,
		"half a seed": seed1[:40], "garbage after a key": seed1 + " " + seed2[:20], "twice": seed1 + " " + pub1,
	} {
		_, err := natsauth.ParseKeyring(text)
		if err == nil {
			t.Errorf("%s was taken for a keyring", name)
			continue
		}
		for _, secret := range []string{seed1[:20], seed2[:20], string(userSeed[:20])} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: the error quotes a secret: %v", name, err)
			}
		}
	}

	public, err := natsauth.ParseKeyring(pub1 + " " + seed2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := natsauth.NewIssuer(pub1, public); err == nil {
		t.Error("an issuer was made from a public key")
	}
}

func TestIssue(t *testing.T) {
	t.Parallel()
	seed, signing := newAccountKey(t)
	_, account := newAccountKey(t)
	ring, err := natsauth.ParseKeyring(seed)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := natsauth.NewIssuer(account, ring)
	if err != nil {
		t.Fatal(err)
	}
	_, nkey := natstest.NewUser(t)
	grant, err := permissions.Eye("acme", "hq", "east", nkey)
	if err != nil {
		t.Fatal(err)
	}
	token, err := issuer.Issue("east", nkey, grant)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := jwt.DecodeUserClaims(token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != nkey || claims.Issuer != signing || claims.IssuerAccount != account || claims.Name != "east" {
		t.Errorf("the JWT is for %s (%s), signed by %s for %s", claims.Subject, claims.Name, claims.Issuer, claims.IssuerAccount)
	}
	if left := time.Until(time.Unix(claims.Expires, 0)); left > 24*time.Hour || left < 24*time.Hour-time.Minute {
		t.Errorf("the JWT expires in %v, want a day", left)
	}
	if !claims.HasEmptyPermissions() || !slices.Equal(claims.Tags, []string{"org:acme", "site:hq", "eye:east"}) {
		t.Errorf("the JWT says %+v and has the tags %v, want only the tags", claims.UserPermissionLimits, claims.Tags)
	}

	service, err := permissions.Service(nkey, permissions.Relay)
	if err != nil {
		t.Fatal(err)
	}
	if token, err = issuer.Issue("relay", nkey, service); err != nil {
		t.Fatal(err)
	}
	if claims, err = jwt.DecodeUserClaims(token); err != nil {
		t.Fatal(err)
	}
	if claims.BearerToken || !slices.Equal(claims.Pub.Allow, service.Pub.Allow) || claims.Limits.Payload != service.Payload || len(claims.Tags) != 0 {
		t.Errorf("the JWT says %+v with the tags %v, want %+v", claims.UserPermissionLimits, claims.Tags, service)
	}

	// No permissions would mean every permission.
	for name, bad := range map[string]permissions.Grant{
		"nothing":      {},
		"no publish":   {UserPermissionLimits: jwt.UserPermissionLimits{Permissions: jwt.Permissions{Sub: service.Sub}}},
		"no subscribe": {UserPermissionLimits: jwt.UserPermissionLimits{Permissions: jwt.Permissions{Pub: service.Pub}}},
		// The server wouldn't let this one in.
		"tags too": {UserPermissionLimits: service.UserPermissionLimits, Tags: grant.Tags},
	} {
		if _, err := issuer.Issue("east", nkey, bad); err == nil {
			t.Errorf("%s: a JWT was issued", name)
		}
	}
	for _, bad := range []string{"", account, seed} {
		if _, err := issuer.Issue("east", bad, grant); err == nil {
			t.Error("a JWT was issued for something that isn't a user's public nkey")
		}
	}
}

// A scoped signer can already prevent bearer logins. The account itself must
// also forbid them, even for credentials issued without a template.
func TestAccountRestrictions(t *testing.T) {
	t.Parallel()
	keys := natstest.Start(t).Keys
	_, who := natstest.NewUser(t)
	since := time.Now().Truncate(time.Second)
	for _, account := range keys.Describe(nil, map[string]time.Time{who: since}) {
		token, err := keys.Operator.AccountJWT(account)
		if err != nil {
			t.Fatal(err)
		}
		claims, err := jwt.DecodeAccountClaims(token)
		if err != nil {
			t.Fatal(err)
		}
		if !claims.Limits.DisallowBearer || !claims.StrictSigningKeyUsage {
			t.Errorf("%s: disallow bearer = %t, strict signing = %t", account.Name, claims.Limits.DisallowBearer, claims.StrictSigningKeyUsage)
		}
		if account.Connections > 0 && claims.Limits.Conn != account.Connections {
			t.Errorf("%s: %d connections, want %d", account.Name, claims.Limits.Conn, account.Connections)
		}
		if account.Suspended != nil && (!claims.Revocations.IsRevoked(who, since) || claims.Revocations.IsRevoked(who, since.Add(time.Second))) {
			t.Errorf("%s: suspension did not distinguish the old login from a new one", account.Name)
		}
	}
}
