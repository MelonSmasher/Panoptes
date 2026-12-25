package natsauth

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

// Accounts are the public keys of the three accounts on the bus. Nothing gets from one to another
// unless they say so, and what they say is in the permissions package.
type Accounts struct {
	// Central is for the central services. It has the streams, and nobody else does.
	Central string
	// Eyes and Workers are for those. Hosts that aren't ours to look after are in there.
	Eyes, Workers string
}

// Of returns the account of this kind of identity.
func (a Accounts) Of(kind Kind) string {
	return map[Kind]string{Eyes: a.Eyes, Workers: a.Workers, Services: a.Central}[kind]
}

// Text is what ParseAccount reads. The central account isn't in it: whoever signs JWTs for eyes and
// workers has nothing to do with that one.
func (a Accounts) Text() string {
	return fmt.Sprintf("%s %s\n%s %s\n", Eyes, a.Eyes, Workers, a.Workers)
}

// ParseAccount finds the account for one kind of identity in the text that the role nats-auth wrote
// for the enrollment endpoint.
func ParseAccount(text string, kind Kind) (string, error) {
	for line := range strings.Lines(text) {
		name, id, _ := strings.Cut(strings.TrimSpace(line), " ")
		if name != string(kind) {
			continue
		}
		if !validPublic(id, nkeys.IsValidPublicAccountKey) {
			return "", fmt.Errorf("natsauth: the account for %ss isn't the public key of one", kind)
		}
		return id, nil
	}
	return "", fmt.Errorf("natsauth: there's no account for %ss", kind)
}

// Account is what the server has to know about one of the accounts.
type Account struct {
	// ID is its public key.
	ID string
	// Name is for people.
	Name string
	// SigningKeys are the keys that JWTs for it may be signed with.
	SigningKeys []SigningKey
	// Revoked are the nkeys that may not log in any more, whatever JWT they have. A key
	// can be left out once every JWT it had has expired.
	Revoked []string
	// Suspended are nkeys whose JWTs from before that moment are no good. They can log in again with a
	// newer one.
	Suspended map[string]time.Time
	// Connections is how many there can be to this account at a time. 0: any number.
	Connections int64
	// Streams is whether it can have streams.
	Streams bool
	// Exports are what others may import from it, and Imports what it has from others.
	Exports jwt.Exports
	Imports jwt.Imports
}

var errNoSigningKeys = errors.New("natsauth: the account has no signing keys")
