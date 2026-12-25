// Package secrets encrypts what the database has to keep and mustn't give away, such as the
// password of a mail server. The key is held outside the database, in the setting
// PANOPTES_SECRETS_KEY, so that a copy of the database alone reveals nothing.
//
//	box := keys.For("notification channels")
//	sealed := box.Seal(password, orgID, channelID)
//	password, err := box.Open(sealed, orgID, channelID)
//
// Every purpose has a key of its own, derived from the installation's. What's sealed is also
// bound to the place it's kept in: copied to another row, it doesn't open.
//
// # Another key
//
// The setting takes several keys, one to a line. The first one seals, and all of them open.
// To replace a key, put a new one in front. Then whoever keeps secrets seals them again:
// everything for which Stale is true. Once nothing is, the old key can go.
package secrets

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/melonsmasher/panoptes/internal/roles"
)

// Setting is the name of the setting with the keys.
const Setting = "SECRETS_KEY"

// KeySize is the length of a key, in bytes. In the setting, it's written in hexadecimal.
const KeySize = 32

// ErrNoKey means that the installation has no key, and so can't keep secrets.
var ErrNoKey = errors.New("secrets: " + roles.EnvPrefix + Setting + " isn't set")

// ErrCantOpen means that something was sealed with another key or for another place, or that
// it was changed.
var ErrCantOpen = errors.New("secrets: this can't be opened with the keys at hand")

// Something sealed is a version, the key's ID, a random nonce, and the ciphertext.
const (
	version    = 1
	idSize     = 8
	headerSize = 1 + idSize
	nonceSize  = chacha20poly1305.NonceSizeX
)

// Keyring has the installation's keys.
type Keyring struct{ keys [][]byte }

// FromSettings reads the keys. It returns nil if the installation has none: a Keyring that's
// nil can't seal or open anything, and says so with ErrNoKey.
func FromSettings(s *roles.Settings) (*Keyring, error) {
	text := s.String(Setting, "")
	if text == "" {
		return nil, nil //nolint:nilnil // see above
	}
	return Parse(text)
}

// Parse reads keys, one to a line. Empty lines and those that start with a # don't count.
func Parse(text string) (*Keyring, error) {
	k := &Keyring{}
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		raw, err := hex.DecodeString(line)
		if err != nil || len(raw) != KeySize {
			// Without the line, which may be most of a key.
			return nil, fmt.Errorf("%s%s: every line has to be a key of %d hexadecimal digits, as from: openssl rand -hex %d",
				roles.EnvPrefix, Setting, 2*KeySize, KeySize)
		}
		k.keys = append(k.keys, raw)
	}
	if len(k.keys) == 0 {
		return nil, fmt.Errorf("%s%s has no key in it", roles.EnvPrefix, Setting)
	}
	return k, nil
}

// For returns the box for one purpose. The purpose is part of the key, so it can never
// change.
func (k *Keyring) For(purpose string) *Box {
	b := &Box{}
	if k == nil {
		return b
	}
	for _, raw := range k.keys {
		var o opener
		copy(o.id[:], derive(raw, "id", idSize))
		aead, err := chacha20poly1305.NewX(derive(raw, "purpose "+purpose, chacha20poly1305.KeySize))
		if err != nil {
			panic(err) // the key has the right length
		}
		o.aead = aead
		b.keys = append(b.keys, o)
	}
	return b
}

// Stamp returns 32 bytes that stand for data. They're the same whenever the data and the installation's first
// key are, and without the key, nobody can find out what the data was by trying: not even if it's a short
// password.
func (k *Keyring) Stamp(purpose string, data []byte) ([]byte, error) {
	if k == nil || len(k.keys) == 0 {
		return nil, ErrNoKey
	}
	mac := hmac.New(sha256.New, derive(k.keys[0], "stamp "+purpose, sha256.Size))
	mac.Write(data)
	return mac.Sum(nil), nil
}

func derive(key []byte, info string, size int) []byte {
	out, err := hkdf.Key(sha256.New, key, nil, "panoptes secrets v1 "+info, size)
	if err != nil {
		panic(err) // only if far more were asked for
	}
	return out
}

// Box seals and opens secrets for one purpose.
type Box struct{ keys []opener }

type opener struct {
	id   [idSize]byte
	aead cipher.AEAD
}

// Usable returns ErrNoKey if there's no key.
func (b *Box) Usable() error {
	if b == nil || len(b.keys) == 0 {
		return ErrNoKey
	}
	return nil
}

// Seal encrypts a secret that's kept in this place, such as the IDs that lead to its row.
func (b *Box) Seal(secret []byte, place ...string) ([]byte, error) {
	if err := b.Usable(); err != nil {
		return nil, err
	}
	k := b.keys[0]
	out := make([]byte, headerSize+nonceSize, headerSize+nonceSize+len(secret)+k.aead.Overhead())
	copy(out, header(k.id))
	nonce := out[headerSize:]
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return k.aead.Seal(out, nonce, secret, bound(out[:headerSize], place)), nil
}

// Open decrypts what Seal returned for the same place.
func (b *Box) Open(sealed []byte, place ...string) ([]byte, error) {
	if err := b.Usable(); err != nil {
		return nil, err
	}
	if len(sealed) < headerSize+nonceSize || sealed[0] != version {
		return nil, ErrCantOpen
	}
	head, nonce, text := sealed[:headerSize], sealed[headerSize:headerSize+nonceSize], sealed[headerSize+nonceSize:]
	for _, k := range b.keys {
		if string(k.id[:]) != string(head[1:]) {
			continue
		}
		if secret, err := k.aead.Open(nil, nonce, text, bound(head, place)); err == nil {
			return secret, nil
		}
	}
	return nil, ErrCantOpen
}

// Header is what everything starts with that was sealed with the current key. It's for
// finding what isn't:
//
//	WHERE substr(sealed, 1, length($1)) <> $1
func (b *Box) Header() []byte {
	if b.Usable() != nil {
		return nil
	}
	return header(b.keys[0].id)
}

// Stale reports whether something was sealed with a key that's on its way out.
func (b *Box) Stale(sealed []byte) bool {
	return b.Usable() == nil && !strings.HasPrefix(string(sealed), string(b.Header()))
}

func header(id [idSize]byte) []byte { return append([]byte{version}, id[:]...) }

// bound is what's authenticated along with a secret. Every part comes with its length, so
// that no two places look the same.
func bound(head []byte, place []string) []byte {
	out := append([]byte{}, head...)
	for _, p := range place {
		out = binary.BigEndian.AppendUint64(out, uint64(len(p)))
		out = append(out, p...)
	}
	return out
}
