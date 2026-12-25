package enroll

import (
	"errors"
	"fmt"

	"github.com/nats-io/nkeys"
)

// An eye or a worker proves who it is by signing with its nkey. It uses the same key to log in to NATS,
// where it signs whatever the server sends it. So everything signed here starts with a label
// of its own: a signature for one purpose is no use for another.

// EnrollProof is what an eye signs to enroll. It ties its two keys to each other and to the
// token.
func EnrollProof(tokenSecret []byte, nkey, curveKey string) []byte {
	return fmt.Appendf(nil, "panoptes enroll v1\n%x\n%s\n%s", SecretHash(tokenSecret), nkey, curveKey)
}

// WorkerProof is what a worker signs to enroll.
func WorkerProof(tokenSecret []byte, nkey string) []byte {
	return fmt.Appendf(nil, "panoptes enroll worker v1\n%x\n%s", SecretHash(tokenSecret), nkey)
}

// MaxGuardNetworks is how many networks a worker can say it gets into, or doesn't. If its host has more, it says
// nothing about that. The request has to stay well below what the server takes, because a worker that gets no
// answer connects to nothing.
const MaxGuardNetworks = 200

// WorkerCheckProof is what a worker signs to ask what it must leave alone.
func WorkerCheckProof(nonce []byte) []byte {
	return fmt.Appendf(nil, "panoptes worker check v1\n%x", nonce)
}

// RenewalProof is what either signs for a new JWT.
func RenewalProof(nonce []byte) []byte { return fmt.Appendf(nil, "panoptes renewal v1\n%x", nonce) }

// ErrBadProof means that a signature isn't by the key that it should be by.
var ErrBadProof = errors.New("the signature doesn't match the key")

// CheckProof checks a signature by a public nkey.
func CheckProof(nkey string, message, signature []byte) error {
	if !ValidNkey(nkey) {
		return errors.New("that isn't a user's public nkey")
	}
	key, err := nkeys.FromPublicKey(nkey)
	if err != nil {
		return errors.New("that isn't a user's public nkey")
	}
	if err := key.Verify(message, signature); err != nil {
		return ErrBadProof
	}
	return nil
}

// ValidNkey reports whether this is a user's public nkey, in the one length that the
// database takes.
func ValidNkey(key string) bool { return len(key) == 56 && nkeys.IsValidPublicUserKey(key) }
