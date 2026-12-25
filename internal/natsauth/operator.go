package natsauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
)

// Operator holds the key that everything else derives its authority from. It signs the accounts: the
// three in Accounts, and the system account, whose one user hands the server new versions of those.
type Operator struct {
	key    nkeys.KeyPair
	system nkeys.KeyPair
	public string
	// systemPublic is the system account's public key.
	systemPublic string
}

// NewOperator takes the seeds of the operator and of the system account.
func NewOperator(operatorSeed, systemSeed string) (*Operator, error) {
	key, err := parseSeed(strings.TrimSpace(operatorSeed), nkeys.PrefixByteOperator)
	if err != nil {
		return nil, fmt.Errorf("natsauth: the operator's key: %w", err)
	}
	system, err := parseSeed(strings.TrimSpace(systemSeed), nkeys.PrefixByteAccount)
	if err != nil {
		return nil, fmt.Errorf("natsauth: the system account's key: %w", err)
	}
	o := &Operator{key: key, system: system}
	if o.public, err = key.PublicKey(); err != nil {
		return nil, fmt.Errorf("natsauth: the operator's key: %w", err)
	}
	if o.systemPublic, err = system.PublicKey(); err != nil {
		return nil, fmt.Errorf("natsauth: the system account's key: %w", err)
	}
	return o, nil
}

// PublicKey returns the operator's public key.
func (o *Operator) PublicKey() string { return o.public }

// SigningKey is a key that JWTs may be signed with.
type SigningKey struct {
	Public string
	Kind   Kind
	// Template is what the holder of any JWT that this key has signed may do, with the JWT's own tags
	// filled in. The JWT can't add to it. Without a template, a JWT may say anything, so the key is
	// worth as much as the whole bus.
	Template *jwt.UserPermissionLimits
}

// AccountJWT signs a new version of an account.
func (o *Operator) AccountJWT(a Account) (string, error) {
	if !validPublic(a.ID, nkeys.IsValidPublicAccountKey) {
		return "", errors.New("natsauth: that isn't the public key of an account")
	}
	if len(a.SigningKeys) == 0 {
		return "", errNoSigningKeys
	}
	claims := jwt.NewAccountClaims(a.ID)
	claims.Name = a.Name
	claims.Exports, claims.Imports = a.Exports, a.Imports
	for _, key := range a.SigningKeys {
		if key.Template == nil {
			claims.SigningKeys.Add(key.Public)
			continue
		}
		scope := jwt.NewUserScope()
		scope.Key, scope.Role, scope.Template = key.Public, string(key.Kind), *key.Template
		claims.SigningKeys.AddScopedSigner(scope)
	}
	// Without this, a JWT that has no permissions, from a key that has no template, could do
	// everything.
	claims.DefaultPermissions.Pub.Deny.Add(">")
	claims.DefaultPermissions.Sub.Deny.Add(">")
	// The account's own key signs nothing, so nobody has to keep it.
	claims.StrictSigningKeyUsage = true
	claims.Limits.DisallowBearer = true
	claims.Limits.LeafNodeConn = 0
	if a.Streams {
		claims.Limits.JetStreamLimits = jwt.JetStreamLimits{
			MemoryStorage: jwt.NoLimit, DiskStorage: jwt.NoLimit, Streams: jwt.NoLimit, Consumer: jwt.NoLimit,
		}
	}
	for nkey, since := range a.Suspended {
		claims.RevokeAt(nkey, since)
	}
	if a.Connections > 0 {
		claims.Limits.Conn = a.Connections
	}
	for _, nkey := range a.Revoked {
		// A revocation covers the JWTs issued up to a point in time. This one is a full
		// lifetime ahead, so it doesn't matter whose clock is off. A revoked key never comes
		// back: enrolling again makes a new one.
		claims.RevokeAt(nkey, time.Now().Add(UserTTL))
	}
	return o.signAccount(claims)
}

func (o *Operator) signAccount(claims *jwt.AccountClaims) (string, error) {
	results := jwt.CreateValidationResults()
	claims.Validate(results)
	if err := errors.Join(results.Errors()...); err != nil {
		return "", fmt.Errorf("natsauth: the account %s: %w", claims.Name, err)
	}
	token, err := claims.Encode(o.key)
	if err != nil {
		return "", fmt.Errorf("natsauth: signing the account %s: %w", claims.Name, err)
	}
	return token, nil
}

// ServerConfig returns the part of the NATS server's configuration that puts it in operator
// mode. There's nothing secret in it. It includes the JWTs of the accounts, by their public keys,
// which the server starts out with unless it already has newer versions in resolverDir. That
// directory is the server's own, and has to outlive its container.
func (o *Operator) ServerConfig(accounts map[string]string, resolverDir string) (string, error) {
	operator := jwt.NewOperatorClaims(o.public)
	operator.Name = "panoptes"
	operator.SystemAccount = o.systemPublic
	operatorJWT, err := operator.Encode(o.key)
	if err != nil {
		return "", fmt.Errorf("natsauth: signing the operator: %w", err)
	}
	system := jwt.NewAccountClaims(o.systemPublic)
	system.Name = "system"
	systemJWT, err := o.signAccount(system)
	if err != nil {
		return "", err
	}
	var preload strings.Builder
	for _, id := range slices.Sorted(maps.Keys(accounts)) {
		fmt.Fprintf(&preload, "\n  %s: %q", id, accounts[id])
	}
	return fmt.Sprintf(`# Who may connect: written by the panoptes role nats-auth, which replaces it whenever keys
# change or an identity is revoked. The server needn't be told, because it hears about that
# over its own connection. It reads this file when it starts.
operator: %q
system_account: %q
resolver {
  type: full
  dir: %q
  allow_delete: false
  interval: "2m"
}
resolver_preload {
  %s: %q%s
}
`, operatorJWT, o.systemPublic, resolverDir, o.systemPublic, systemJWT, preload.String()), nil
}

// SystemLogin returns the options to connect to the system account as a user that may do
// what grant says, given its public nkey. The user exists only for this connection, and
// gets a new JWT each time it connects.
func (o *Operator) SystemLogin(grant func(nkey string) (jwt.UserPermissionLimits, error)) ([]nats.Option, error) {
	user, err := nkeys.CreateUser()
	if err != nil {
		return nil, fmt.Errorf("natsauth: %w", err)
	}
	nkey, err := user.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("natsauth: %w", err)
	}
	limits, err := grant(nkey)
	if err != nil {
		return nil, err
	}
	issue := func() (string, error) {
		claims := jwt.NewUserClaims(nkey)
		claims.Name = "panoptes nats-auth"
		claims.Expires = time.Now().Add(UserTTL).Unix()
		claims.UserPermissionLimits = limits
		return claims.Encode(o.system)
	}
	return []nats.Option{nats.UserJWT(issue, user.Sign), nats.CustomInboxPrefix(InboxPrefix(nkey))}, nil
}

// UpdateAccount hands the server a new version of an account. In a cluster, they all hear
// it, and the first to answer speaks for the rest. Identities that have been revoked, or
// whose signing key is gone, are disconnected right away.
func UpdateAccount(ctx context.Context, system *nats.Conn, accountJWT string) error {
	msg, err := system.RequestWithContext(ctx, "$SYS.REQ.CLAIMS.UPDATE", []byte(accountJWT))
	if err != nil {
		return fmt.Errorf("natsauth: updating the account: %w", err)
	}
	var answer struct {
		Data  *struct{ Code int }
		Error *struct{ Description string }
	}
	if err := json.Unmarshal(msg.Data, &answer); err != nil {
		return fmt.Errorf("natsauth: updating the account: the server's answer: %w", err)
	}
	if answer.Error != nil {
		return fmt.Errorf("natsauth: the server refused the account: %s", answer.Error.Description)
	}
	if answer.Data == nil {
		return errors.New("natsauth: updating the account: the server's answer says nothing")
	}
	return nil
}
