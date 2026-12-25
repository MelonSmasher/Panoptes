package enroll

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/nats-io/nkeys"
)

func TestTokens(t *testing.T) {
	t.Parallel()
	ca := &x509.Certificate{RawSubjectPublicKeyInfo: []byte("a key")}
	token := NewToken(ca)
	if token.CAHash != sha256.Sum256([]byte("a key")) {
		t.Error("the token has another hash")
	}
	if again := NewToken(ca); again.Secret == token.Secret || token.Secret == [32]byte{} {
		t.Error("the secret isn't random")
	}
	text := token.Text()
	for _, copied := range []string{text, " " + text + "\n"} {
		got, err := ParseToken(copied)
		if err != nil || got != token {
			t.Errorf("read back another token, with the error %v", err)
		}
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if out := fmt.Sprintf(format, token); strings.Contains(out, text) || strings.Contains(out, fmt.Sprint(token.Secret[0], " ", token.Secret[1])) {
			t.Errorf("%s prints the token: %s", format, out)
		}
	}
	for _, bad := range []string{"", "x", tokenPrefix, text[:len(text)-1], text + "A", text[1:], strings.ToUpper(text), text[:20] + "*" + text[21:]} {
		if _, err := ParseToken(bad); err == nil {
			t.Errorf("%q was taken for a token", bad)
		} else if len(bad) > 30 && strings.Contains(err.Error(), bad[12:]) {
			t.Errorf("the error quotes the token: %v", err)
		}
	}
}

func TestProofs(t *testing.T) {
	t.Parallel()
	user, err := nkeys.CreateUser()
	if err != nil {
		t.Fatal(err)
	}
	nkey, err := user.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	_, curveKey := newCurveKey(t)
	_, otherCurveKey := newCurveKey(t)
	message := EnrollProof([]byte("secret"), nkey, curveKey)
	signature, err := user.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckProof(nkey, message, signature); err != nil {
		t.Errorf("a good signature: %v", err)
	}
	if bytes.Contains(message, []byte("secret")) {
		t.Error("the token's secret is in what's signed")
	}
	for name, other := range map[string][]byte{
		"another token":     EnrollProof([]byte("other"), nkey, curveKey),
		"another curve key": EnrollProof([]byte("secret"), nkey, otherCurveKey),
		"a renewal":         RenewalProof([]byte("secret")),
		"a worker":          WorkerProof([]byte("secret"), nkey),
		"a worker's check":  WorkerCheckProof([]byte("secret")),
	} {
		if err := CheckProof(nkey, other, signature); !errors.Is(err, ErrBadProof) {
			t.Errorf("%s: the same signature is good for it: %v", name, err)
		}
	}
	// What NATS has an eye sign is a bare nonce. That must never pass for one of ours.
	nonce := []byte("bm9uY2Vub25jZW5vbmNl")
	bare, err := user.Sign(nonce)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckProof(nkey, RenewalProof(nonce), bare); !errors.Is(err, ErrBadProof) {
		t.Errorf("a signature for NATS is good for a renewal: %v", err)
	}
	for _, bad := range []string{"", curveKey, nkey[1:]} {
		if err := CheckProof(bad, message, signature); err == nil {
			t.Errorf("%q was taken for an nkey", bad)
		}
	}
}
