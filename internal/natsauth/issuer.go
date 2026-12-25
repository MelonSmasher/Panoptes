package natsauth

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

const (
	// UserTTL is how long a user's JWT is good for. A change in what an identity may do
	// reaches it within this time.
	UserTTL = 24 * time.Hour

	// RenewAfter is the age at which to replace a JWT. The rest of its life is for trying
	// again, if the api can't be reached.
	RenewAfter = UserTTL / 3
)

// Grant is what a JWT says about its holder. It has either permissions or tags.
type Grant struct {
	// The permissions and limits of a service, which its JWT carries.
	jwt.UserPermissionLimits
	// Tags say who an eye or a worker is, such as org:acme and eye:east. The server puts them into the
	// template of the key that signed the JWT, and that says what the holder may do. So whoever has
	// that key can't give anyone more than the template does.
	Tags []string
}

// Issuer signs the JWTs of one kind of identity.
type Issuer struct {
	account string
	key     nkeys.KeyPair
	public  string

	// TTL is UserTTL, unless a test needs one that expires.
	TTL time.Duration
}

// NewIssuer returns an issuer for the account with this public key. Each kind of identity has its own:
// see Accounts.
func NewIssuer(account string, keys Keyring) (*Issuer, error) {
	if !validPublic(account, nkeys.IsValidPublicAccountKey) {
		return nil, errors.New("natsauth: that isn't the public key of an account")
	}
	key, err := keys.signer()
	if err != nil {
		return nil, err
	}
	return &Issuer{account: account, key: key, public: keys.public[0], TTL: UserTTL}, nil
}

// PublicKey returns the key that it signs with.
func (i *Issuer) PublicKey() string { return i.public }

// Issue signs a JWT that lets the holder of an nkey log in, and do what grant says. The name
// is for people: the server shows it in its connection list.
func (i *Issuer) Issue(name, nkey string, grant Grant) (string, error) {
	if !validPublic(nkey, nkeys.IsValidPublicUserKey) {
		return "", errors.New("natsauth: that isn't a user's public nkey")
	}
	if len(grant.Tags) == 0 && (grant.Pub.Empty() || grant.Sub.Empty()) {
		return "", errors.New("natsauth: refusing to issue a JWT without permissions, because it would allow everything")
	}
	claims := jwt.NewUserClaims(nkey)
	claims.Name = name
	claims.IssuerAccount = i.account
	claims.Expires = time.Now().Add(i.TTL).Unix()
	claims.UserPermissionLimits = grant.UserPermissionLimits
	claims.Tags = slices.Clone(grant.Tags) // not with Add, which makes them lower case
	if len(grant.Tags) > 0 && !claims.HasEmptyPermissions() {
		return "", errors.New("natsauth: a JWT has either permissions or tags")
	}
	results := jwt.CreateValidationResults()
	claims.Validate(results)
	if err := errors.Join(results.Errors()...); err != nil {
		return "", fmt.Errorf("natsauth: the permissions of %s: %w", name, err)
	}
	token, err := claims.Encode(i.key)
	if err != nil {
		return "", fmt.Errorf("natsauth: signing the JWT of %s: %w", name, err)
	}
	return token, nil
}
