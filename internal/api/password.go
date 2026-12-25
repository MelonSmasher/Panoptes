package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// argonParams is how much work a password's hash takes.
type argonParams struct {
	memory  uint32 // KiB
	passes  uint32
	threads uint8
}

// strong is the second recommendation of RFC 9106, for when 2 GiB for one hash is too much.
// On a small server, it takes about a tenth of a second.
var strong = argonParams{memory: 64 << 10, passes: 3, threads: 4}

const (
	saltLength = 16
	hashLength = 32

	minPassword = 12
	maxPassword = 256

	// hashing is how many hashes can be worked on at the same time. Each one takes 64 MiB, and
	// anyone can ask for one by trying to sign in.
	hashing = 4
)

// passwords hashes and checks passwords.
type passwords struct {
	params argonParams
	slots  chan struct{}
	// nobody is a hash that no password matches. Checking against it takes as long as checking
	// against a real one, so the time doesn't tell whether a user exists.
	nobody string
}

func newPasswords(params argonParams) *passwords {
	p := &passwords{params: params, slots: make(chan struct{}, hashing)}
	random := make([]byte, saltLength+hashLength)
	_, _ = rand.Read(random) // never fails
	p.nobody = params.encode(random[:saltLength], random[saltLength:])
	return p
}

// checkNew says what's wrong with a password that somebody wants to have.
func checkNew(password string) error {
	switch n := utf8.RuneCountInString(password); {
	case !utf8.ValidString(password):
		return errors.New("the password isn't valid text")
	case n < minPassword:
		return fmt.Errorf("the password needs at least %d characters", minPassword)
	case n > maxPassword:
		return fmt.Errorf("the password can't have more than %d characters", maxPassword)
	}
	return nil
}

// hash returns what to store for a password.
func (p *passwords) hash(ctx context.Context, password string) (string, error) {
	salt := make([]byte, saltLength)
	_, _ = rand.Read(salt) // never fails
	key, err := p.derive(ctx, password, salt, p.params, hashLength)
	if err != nil {
		return "", err
	}
	return p.params.encode(salt, key), nil
}

// verify reports whether a password is the one behind a stored hash. An empty hash stands for
// a user who doesn't exist. outdated means that the hash was made with other parameters than
// new ones are.
func (p *passwords) verify(ctx context.Context, password, stored string) (ok, outdated bool, err error) {
	if stored == "" {
		stored = p.nobody
	}
	if len(password) > maxPassword*utf8.UTFMax {
		return false, false, nil
	}
	params, salt, want, err := decodeHash(stored)
	if err != nil {
		return false, false, err
	}
	got, err := p.derive(ctx, password, salt, params, uint32(len(want))) //nolint:gosec // decodeHash checks it
	if err != nil {
		return false, false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, params != p.params, nil
}

func (p *passwords) derive(ctx context.Context, password string, salt []byte, params argonParams, length uint32) ([]byte, error) {
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return argon2.IDKey([]byte(password), salt, params.passes, params.memory, params.threads, length), nil
}

var base64Raw = base64.RawStdEncoding.Strict()

func (a argonParams) encode(salt, key []byte) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, a.memory, a.passes, a.threads,
		base64Raw.EncodeToString(salt), base64Raw.EncodeToString(key))
}

var errBadHash = errors.New("a stored password hash can't be read")

func decodeHash(s string) (params argonParams, salt, key []byte, err error) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return params, nil, nil, errBadHash
	}
	if n, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &params.memory, &params.passes, &params.threads); n != 3 || err != nil {
		return params, nil, nil, errBadHash
	}
	salt, saltErr := base64Raw.DecodeString(parts[4])
	key, keyErr := base64Raw.DecodeString(parts[5])
	// The limits keep a damaged row from taking all of the memory, or from matching anything.
	if saltErr != nil || keyErr != nil || len(salt) < 8 || len(key) < 16 || len(key) > 64 ||
		params.passes < 1 || params.passes > 100 || params.threads < 1 || params.memory > 1<<20 {
		return params, nil, nil, errBadHash
	}
	return params, salt, key, nil
}
