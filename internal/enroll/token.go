package enroll

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
)

// Token is what an admin hands to a new eye. It works once.
type Token struct {
	// Secret shows the server that the eye was invited. The server only keeps its hash.
	Secret [32]byte
	// CAHash shows the eye that the server is the right one: it's the hash of the key of the
	// certificate authority that signed the server's certificate.
	CAHash [32]byte
}

// tokenPrefix says what this is and which format it's in.
const tokenPrefix = "panoptes1_" //nolint:gosec // not a secret

// NewToken makes a token for the installation with this certificate authority.
func NewToken(ca *x509.Certificate) Token {
	t := Token{CAHash: CAHash(ca)}
	_, _ = rand.Read(t.Secret[:]) // never fails
	return t
}

// CAHash is the SHA-256 of a certificate's public key, in its DER form. It stays the same if
// the certificate is renewed with the same key.
func CAHash(ca *x509.Certificate) [32]byte { return sha256.Sum256(ca.RawSubjectPublicKeyInfo) }

// Text is the token as an admin copies it.
func (t Token) Text() string {
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(append(t.Secret[:], t.CAHash[:]...))
}

// String keeps the token out of logs.
func (t Token) String() string { return "(an enrollment token)" }

// GoString does too.
func (t Token) GoString() string { return t.String() }

// SecretHash is what the server knows a token by.
func SecretHash(secret []byte) []byte {
	sum := sha256.Sum256(secret)
	return sum[:]
}

// ParseToken reads what Text wrote.
func ParseToken(text string) (Token, error) {
	encoded, ok := strings.CutPrefix(strings.TrimSpace(text), tokenPrefix)
	if !ok {
		return Token{}, errors.New("that isn't an enrollment token: it should start with " + tokenPrefix)
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	var t Token
	if err != nil || len(b) != len(t.Secret)+len(t.CAHash) {
		return Token{}, errors.New("the enrollment token is damaged; was all of it copied?")
	}
	copy(t.Secret[:], b)
	copy(t.CAHash[:], b[len(t.Secret):])
	return t, nil
}
