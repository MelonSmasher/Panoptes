package server

import (
	"slices"
	"testing"
	"time"

	"github.com/nats-io/nkeys"
)

func newServer(t *testing.T, secret string) *Server {
	t.Helper()
	s, err := New(Config{APICurveKey: publicCurveKey(t), NonceSecret: []byte(secret), NATSURLs: []string{"tls://nats.example"}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func publicCurveKey(t *testing.T) string {
	t.Helper()
	key, err := nkeys.CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return public
}

func TestNonces(t *testing.T) {
	t.Parallel()
	const secret = "what the instances share"
	s, replica, stranger := newServer(t, secret), newServer(t, secret), newServer(t, "what somebody else has")
	now := time.Now()
	nonce := s.nonce("UEAST", now.Add(nonceTTL))
	if slices.Equal(nonce, s.nonce("UEAST", now.Add(nonceTTL))) {
		t.Error("the same nonce was made twice")
	}
	if !s.checkNonce("UEAST", nonce, now) {
		t.Error("a good nonce was refused")
	}
	if !replica.checkNonce("UEAST", nonce, now.Add(nonceTTL-time.Second)) {
		t.Error("another instance refuses the nonce")
	}
	for name, ok := range map[string]bool{
		"another eye's":               s.checkNonce("UWEST", nonce, now),
		"after it expired":            s.checkNonce("UEAST", nonce, now.Add(nonceTTL+time.Second)),
		"from another installation":   stranger.checkNonce("UEAST", nonce, now),
		"cut short":                   s.checkNonce("UEAST", nonce[:len(nonce)-1], now),
		"empty":                       s.checkNonce("UEAST", nil, now),
		"with a later expiry":         s.checkNonce("UEAST", change(nonce, nonceRandom), now),
		"with another random part":    s.checkNonce("UEAST", change(nonce, 0), now),
		"with a different MAC":        s.checkNonce("UEAST", change(nonce, len(nonce)-1), now),
		"a random one of that length": s.checkNonce("UEAST", make([]byte, len(nonce)), now),
	} {
		if ok {
			t.Errorf("a nonce was taken: %s", name)
		}
	}
}

func change(nonce []byte, i int) []byte {
	changed := slices.Clone(nonce)
	changed[i] ^= 1
	return changed
}

func TestNewChecksItsConfig(t *testing.T) {
	t.Parallel()
	key, secret, urls := publicCurveKey(t), []byte("what the instances share"), []string{"tls://nats.example"}
	user, err := nkeys.CreateUser()
	if err != nil {
		t.Fatal(err)
	}
	userKey, err := user.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]Config{
		"nowhere to go":            {APICurveKey: key, NonceSecret: secret},
		"no curve key":             {NonceSecret: secret, NATSURLs: urls},
		"not a curve key":          {APICurveKey: userKey, NonceSecret: secret, NATSURLs: urls},
		"nonces that can be faked": {APICurveKey: key, NATSURLs: urls},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestNames(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"": true, "East wing": true, "Zürich 2. OG": true, "a\nb": false, "a\x00": false, "\u202eevil": false, "\xff": false,
	} {
		if validName(name) != want {
			t.Errorf("validName(%q) = %v", name, !want)
		}
	}
	if !validName(string(slices.Repeat([]rune{'é'}, maxName))) || validName(string(slices.Repeat([]rune{'é'}, maxName+1))) {
		t.Error("the length is counted wrong")
	}
}

func TestCheckNATSURLs(t *testing.T) {
	t.Parallel()
	if err := CheckNATSURLs([]string{"tls://nats.example:4222", "tls://[2001:db8::1]:4222"}); err != nil {
		t.Errorf("good URLs: %v", err)
	}
	for _, bad := range [][]string{
		nil, {""}, {"nats.example:4222"}, {"nats://nats.example"}, {"tls://"}, {"tls://user:secret@nats.example"},
		{"tls://nats.example", "nats://nats.example"},
	} {
		if err := CheckNATSURLs(bad); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}
