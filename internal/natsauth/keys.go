package natsauth

import (
	"bufio"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/nats-io/nkeys"
)

// Kind is what an identity is. Each kind has signing keys of its own, so that one kind can
// be cut off, or its key replaced, without touching the others.
type Kind string

// The kinds of identities.
const (
	Eyes     Kind = "eye"
	Workers  Kind = "worker"
	Services Kind = "service"
)

// Kinds lists them.
func Kinds() []Kind { return []Kind{Eyes, Workers, Services} }

// Keyring is the signing keys of one kind of identity: keys of the account that it logs in to.
//
// To replace a key, put the new one first and keep the old one for a day, which is as long
// as the JWTs live that it has signed. To cut off everyone it has signed for, take it out
// right away. Eyes and workers then come back by themselves, with a new JWT.
type Keyring struct {
	seed   string // of the first key; empty if only the public key is known
	public []string
}

// ParseKeyring reads a list of keys, separated by spaces, commas or new lines. The first one
// signs, and JWTs that any of them has signed are good. A process that doesn't sign needs
// only the public keys. A line can end in a comment, after a #.
//
// Its errors never quote the text, because it holds secrets.
func ParseKeyring(text string) (Keyring, error) {
	var k Keyring
	lines := bufio.NewScanner(strings.NewReader(text))
	for lines.Scan() {
		line, _, _ := strings.Cut(lines.Text(), "#")
		for _, item := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\r' }) {
			public, err := publicAccountKey(item)
			if err != nil {
				return Keyring{}, fmt.Errorf("natsauth: key %d in the list: %w", len(k.public)+1, err)
			}
			if slices.Contains(k.public, public) {
				return Keyring{}, fmt.Errorf("natsauth: key %d in the list is there twice", len(k.public)+1)
			}
			if len(k.public) == 0 && public != item {
				k.seed = item
			}
			k.public = append(k.public, public)
		}
	}
	if err := lines.Err(); err != nil {
		return Keyring{}, errors.New("natsauth: the list of keys has a line that's too long")
	}
	if len(k.public) == 0 {
		return Keyring{}, errors.New("natsauth: the list of keys is empty")
	}
	return k, nil
}

// Public returns the public keys.
func (k Keyring) Public() []string { return slices.Clone(k.public) }

func (k Keyring) signer() (nkeys.KeyPair, error) {
	if k.seed == "" {
		return nil, errors.New("natsauth: the first key in the list is a public one, which can't sign")
	}
	return nkeys.FromSeed([]byte(k.seed))
}

// String keeps the seed out of logs.
func (k Keyring) String() string { return strings.Join(k.public, " ") }

// GoString does the same for %#v.
func (k Keyring) GoString() string { return "natsauth.Keyring{" + k.String() + "}" }

// publicAccountKey takes an account's public key or its seed.
func publicAccountKey(item string) (string, error) {
	if validPublic(item, nkeys.IsValidPublicAccountKey) {
		return item, nil
	}
	key, err := parseSeed(item, nkeys.PrefixByteAccount)
	if err != nil {
		return "", err
	}
	return key.PublicKey()
}

// validPublic takes Ed25519 keys only. The longer post-quantum ones don't fit in subjects or
// in the database.
func validPublic(key string, valid func(string) bool) bool { return len(key) == 56 && valid(key) }

func parseSeed(seed string, want nkeys.PrefixByte) (nkeys.KeyPair, error) {
	errBad := fmt.Errorf("it isn't the seed of an %s key", want)
	prefix, _, err := nkeys.DecodeSeed([]byte(seed))
	if err != nil || prefix != want {
		return nil, errBad // the library's error could quote it
	}
	key, err := nkeys.FromSeed([]byte(seed))
	if err != nil {
		return nil, errBad
	}
	return key, nil
}
