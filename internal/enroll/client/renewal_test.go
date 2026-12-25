package client

import (
	"bytes"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/internal/natsauth"
)

func TestRenewalIsDueAfterAThirdOfTheLife(t *testing.T) {
	t.Parallel()
	for lifetime, want := range map[time.Duration]time.Duration{
		natsauth.UserTTL: natsauth.RenewAfter,
		6 * time.Second:  2 * time.Second,
		0:                0,
	} {
		if got := renewAfter(lifetime); got != want {
			t.Errorf("a JWT that lives for %v is replaced after %v, want %v", lifetime, got, want)
		}
	}
}

// While NATS is away, each attempt to connect fails in the same way. That's logged once, and again
// now and then.
func TestTheSameTroubleIsLoggedOnce(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	e := &Eye{log: slog.New(slog.NewTextHandler(&log, nil)), early: make(chan struct{}, 1)}
	lines := func(what string, want int) {
		t.Helper()
		if n := strings.Count(log.String(), "\n"); n != want {
			t.Errorf("%s, there are %d lines, want %d:\n%s", what, n, want, log.String())
		}
	}
	for range 50 {
		e.natsFailed("NATS reported an error", nats.ErrAuthorization)
		e.natsFailed("can't connect to NATS; still trying", nats.ErrAuthorization)
		e.natsFailed("can't connect to NATS; still trying", io.EOF)
	}
	lines("after two kinds of trouble", 2)
	if len(e.early) != 1 {
		t.Error("the JWT isn't renewed, though NATS refuses it")
	}
	e.logged.forget() // which happens when it's connected
	e.natsFailed("disconnected from NATS", io.EOF)
	lines("with the same trouble after a connection", 3)

	var r repeats
	start := time.Now()
	if r.lately("x", start) || !r.lately("x", start.Add(repeatAfter-time.Second)) || r.lately("x", start.Add(repeatAfter)) {
		t.Error("what goes on for long isn't logged again after a while")
	}
}

// The connection is made again only if the new JWT lets the eye or worker do something else.
func TestSamePermissions(t *testing.T) {
	t.Parallel()
	public := func(pair nkeys.KeyPair, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		key, err := pair.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	signer, err := nkeys.CreateAccount()
	account, other, user := public(signer, err), public(nkeys.CreateAccount()), public(nkeys.CreateUser())
	token := func(issuer string, tags ...string) string {
		t.Helper()
		claims := jwt.NewUserClaims(user)
		claims.IssuerAccount, claims.Tags = issuer, tags
		claims.Expires = time.Now().Add(time.Duration(len(tags)) * time.Hour).Unix() // which doesn't matter
		text, err := claims.Encode(signer)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	have := token(account, "org:acme", "site:hq", "eye:east")
	for what, c := range map[string]struct {
		token string
		same  bool
	}{
		"a renewed one":            {token(account, "org:acme", "site:hq", "eye:east"), true},
		"in another order":         {token(account, "org:acme", "eye:east", "site:hq"), true},
		"another site":             {token(account, "org:acme", "site:lab", "eye:east"), false},
		"one address space less":   {token(account, "org:acme", "site:hq"), false},
		"another account":          {token(other, "org:acme", "site:hq", "eye:east"), false},
		"one that nobody can read": {"x", false},
	} {
		if got := samePermissions(have, c.token); got != c.same {
			t.Errorf("%s: %v, want %v", what, got, c.same)
		}
	}
}
