// Package signon signs people in through a provider of single sign-on, with OpenID Connect.
//
// It only knows the protocol: where to send the browser, and who somebody is when they come back. What an
// identity may do here is up to package api.
//
// What the provider says decides who gets in, so everything about it is checked: the addresses that it names
// have to be on its own host, or on one that an administrator listed. Nothing follows a redirect, no answer
// can be longer than 1 MiB, and only two ways of signing are good enough.
package signon

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	// maxAnswer is the most that's read of one answer.
	maxAnswer = 1 << 20
	// knownFor is how long to go by what the provider said about itself, and failedFor how long to wait
	// before asking again if that didn't work. askFor is how long it has for an answer.
	knownFor, failedFor, askFor = 24 * time.Hour, 5 * time.Second, 10 * time.Second
	// maxProblem is the most of an error that's worth writing down. It can have an answer of 1 MiB in it.
	maxProblem = 300
	// askedWithin is the oldest sign-in that the provider is to go by when it's told to ask again. It isn't 0:
	// Entra ID is known to end its ID token that long after the sign-in, so it would be over at once, and some
	// versions of Authentik take 0 for nothing.
	askedWithin = 5 * time.Minute
	// maxSubject is what OpenID Connect allows. The others are only shown.
	maxSubject, maxName, maxEmail = 255, 200, 254
)

// algorithms are the ways of signing that are good enough. Which one a token has isn't up to the token.
var algorithms = []string{oidc.RS256, oidc.ES256}

// Config is what an administrator says about the provider.
type Config struct {
	// Issuer is the provider's address, exactly as it says it itself.
	Issuer                 string
	ClientID, ClientSecret string
	// Hosts are those that the provider may have its addresses on, apart from the issuer's own.
	Hosts []string
	// ReturnURL is where the browser comes back to.
	ReturnURL string
	// Scopes are what to ask for besides openid, profile and email.
	Scopes []string
	// GroupsClaim is the claim of the ID token that has somebody's groups or roles, or empty. NoneIfMissing means that this
	// provider leaves it out for whoever has none. With all others, a missing one says nothing.
	GroupsClaim   string
	NoneIfMissing bool
	// Domain is the only one of the provider's domains that people can be from, or empty.
	Domain string
	// Client makes the connections. It mustn't follow redirects by itself.
	Client *http.Client
	// Now is the clock. Default time.Now.
	Now func() time.Time
}

// Provider is where people prove who they are.
type Provider struct {
	cfg    Config
	host   string
	client *http.Client

	// mu is never held while somebody waits for the provider.
	mu sync.Mutex
	// found is what the provider said about itself the last time that it said anything, and failed why it didn't
	// just now. until is when to ask again, and asking closes once somebody who's asking has an answer.
	found  *found
	failed error
	until  time.Time
	asking chan struct{}
}

type found struct {
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
}

// New returns a provider. It doesn't connect to it yet, so it doesn't matter whether that runs.
func New(cfg Config) (*Provider, error) {
	issuer, err := url.Parse(cfg.Issuer)
	switch {
	case err != nil, issuer.Scheme != "https", issuer.Hostname() == "", issuer.User != nil, issuer.RawQuery != "", issuer.Fragment != "":
		return nil, errors.New("the issuer has to be an address such as https://login.example.com")
	case cfg.ClientID == "" || cfg.ClientSecret == "":
		return nil, errors.New("it takes a client ID and a secret")
	}
	for _, h := range cfg.Hosts {
		if u, err := url.Parse("https://" + h); err != nil || u.Host != h || u.Hostname() != h || h == "" {
			return nil, fmt.Errorf("%q isn't the name of a host", h)
		}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	p := &Provider{cfg: cfg, host: issuer.Hostname()}
	client := *cfg.Client
	client.Transport = &narrow{p, cfg.Client.Transport}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	p.client = &client
	return p, nil
}

// Issuer is the provider's address.
func (p *Provider) Issuer() string { return p.cfg.Issuer }

// ReturnURL is where people come back to. The provider has to know it.
func (p *Provider) ReturnURL() string { return p.cfg.ReturnURL }

// ClientID is what the provider calls us.
func (p *Provider) ClientID() string { return p.cfg.ClientID }

// Host is the name of the provider's host.
func (p *Provider) Host() string { return p.host }

// allowed returns an error unless the provider may have something at an address.
func (p *Provider) allowed(what, address string) error {
	u, err := url.Parse(address)
	switch {
	case err != nil || u.Hostname() == "":
		return fmt.Errorf("the provider's %s isn't an address", what)
	case u.Scheme != "https":
		return fmt.Errorf("the provider's %s isn't at an https address", what)
	case u.User != nil:
		return fmt.Errorf("the provider's %s has a name or a password in its address", what)
	case !strings.EqualFold(u.Hostname(), p.host) && !slices.ContainsFunc(p.cfg.Hosts, func(h string) bool { return strings.EqualFold(h, u.Hostname()) }):
		return &ElsewhereError{what, line(u.Hostname(), 100)}
	}
	return nil
}

// narrow keeps connections to the provider's hosts, and answers short.
type narrow struct {
	p    *Provider
	next http.RoundTripper
}

// RoundTrip implements http.RoundTripper.
func (n *narrow) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := n.p.allowed("address", r.URL.String()); err != nil {
		return nil, err
	}
	resp, err := n.next.RoundTrip(r)
	if err != nil {
		return nil, err //nolint:wrapcheck // the client says what it was doing
	}
	resp.Body = &short{resp.Body, maxAnswer}
	return resp, nil
}

type short struct {
	io.ReadCloser
	left int64
}

var errLong = errors.New("the provider's answer is longer than 1 MiB")

// Read implements io.Reader. Cutting an answer off silently could change what it says.
func (s *short) Read(b []byte) (int, error) {
	if s.left < 0 {
		return 0, errLong
	}
	if int64(len(b)) > s.left+1 {
		b = b[:s.left+1]
	}
	n, err := s.ReadCloser.Read(b)
	if s.left -= int64(n); s.left < 0 {
		return 0, errLong
	}
	return n, err //nolint:wrapcheck // it's io.EOF, mostly
}

// discover returns what the provider says about itself. It asks when somebody first needs it, so that
// everything else works without the provider. Whoever comes while somebody asks waits for the same answer, for
// as long as they like.
func (p *Provider) discover(ctx context.Context) (*found, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("waiting for the provider: %w", err)
	}
	p.mu.Lock()
	if p.cfg.Now().Before(p.until) {
		defer p.mu.Unlock()
		return p.latest()
	}
	if p.asking == nil {
		p.asking = make(chan struct{})
		// It doesn't end with whoever came first: the others go on waiting for it.
		go p.refresh(context.WithoutCancel(ctx), p.asking)
	}
	asking := p.asking
	p.mu.Unlock()
	select {
	case <-asking:
	case <-ctx.Done():
		return nil, fmt.Errorf("waiting for the provider: %w", ctx.Err())
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.latest()
}

// latest is the answer to the last question. Without one, nobody is sent there: they'd rather hear it here.
func (p *Provider) latest() (*found, error) {
	if p.failed != nil {
		return nil, p.failed
	}
	return p.found, nil
}

// known is discover for somebody who's on their way back. What the provider said when they left is good enough,
// whether it answers such questions right now or not.
func (p *Provider) known(ctx context.Context) (*found, error) {
	p.mu.Lock()
	f := p.found
	p.mu.Unlock()
	if f != nil {
		return f, nil
	}
	return p.discover(ctx) // this server has started since
}

// refresh asks the provider, and closes done once there's an answer, or none.
func (p *Provider) refresh(ctx context.Context, done chan struct{}) {
	ctx, cancel := context.WithTimeout(ctx, askFor)
	defer cancel()
	f, err := p.ask(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	// From now on, and not from when it was asked: that can be longer ago than the pause is long.
	if now := p.cfg.Now(); err != nil {
		p.failed, p.until = err, now.Add(failedFor)
	} else {
		p.found, p.failed, p.until = f, nil, now.Add(knownFor)
	}
	p.asking = nil
	close(done)
}

func (p *Provider) ask(ctx context.Context) (f *found, err error) {
	// It's in a goroutine of its own, where nothing else would catch it. What the provider says could be anything.
	defer func() {
		if r := recover(); r != nil {
			f, err = nil, fmt.Errorf("a mistake in Panoptes while reading what the provider says: %T", r)
		}
	}()
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, p.client), p.cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errAsking, brief{err})
	}
	var says struct {
		Keys    string   `json:"jwks_uri"`
		Methods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err := provider.Claims(&says); err != nil {
		return nil, fmt.Errorf("reading what the provider says about itself: %w", err)
	}
	end := provider.Endpoint()
	// If it doesn't say, it's the first one. Trying both could use up the code.
	if end.AuthStyle = oauth2.AuthStyleInHeader; len(says.Methods) > 0 && !slices.Contains(says.Methods, "client_secret_basic") {
		end.AuthStyle = oauth2.AuthStyleInParams
	}
	for _, one := range []struct{ what, address string }{{"sign-in page", end.AuthURL}, {"token address", end.TokenURL}, {"key address", says.Keys}} {
		if err := p.allowed(one.what, one.address); err != nil {
			return nil, err
		}
	}
	return &found{
		oauth: oauth2.Config{ClientID: p.cfg.ClientID, ClientSecret: p.cfg.ClientSecret, Endpoint: end, RedirectURL: p.cfg.ReturnURL, Scopes: append([]string{oidc.ScopeOpenID, "profile", "email"}, p.cfg.Scopes...)},
		verifier: provider.VerifierContext(oidc.ClientContext(context.WithoutCancel(ctx), p.client),
			&oidc.Config{ClientID: p.cfg.ClientID, SupportedSigningAlgs: algorithms, Now: p.cfg.Now}),
	}, nil
}

// Trip is what to remember while somebody is at the provider. Whoever knows it could finish it, so only
// the browser gets the state, and nobody gets the rest.
type Trip struct{ State, Nonce, Verifier string }

// Start returns where to send the browser. With again, the provider is to ask people who they are even if they're
// signed in there. It may not do so: see Identity.SignedInAt.
func (p *Provider) Start(ctx context.Context, again bool) (address string, t Trip, err error) {
	f, err := p.discover(ctx)
	if err != nil {
		return "", t, err
	}
	// Each is as hard to guess as a key.
	t = Trip{State: oauth2.GenerateVerifier(), Nonce: oauth2.GenerateVerifier(), Verifier: oauth2.GenerateVerifier()}
	options := []oauth2.AuthCodeOption{oidc.Nonce(t.Nonce), oauth2.S256ChallengeOption(t.Verifier)}
	if p.cfg.Domain != "" {
		options = append(options, oauth2.SetAuthURLParam("hd", p.cfg.Domain)) // it only shows the right accounts: see inDomain
	}
	if again {
		// The first one is what has it ask. Whoever knows the second also has to say when somebody signed in.
		options = append(options, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", strconv.Itoa(int(askedWithin/time.Second))))
	}
	return f.oauth.AuthCodeURL(t.State, options...), t, nil
}

// Identity is somebody, as the provider knows them. Only the issuer and the subject say who it is. The
// others can change, and anybody could have chosen them.
type Identity struct {
	Issuer, Subject string
	// Username is what they're called there, and Name their name. Either can be empty.
	Username, Name string
	Email          string
	// EmailConfirmed means that the provider has checked that the address is theirs.
	EmailConfirmed bool
	// SignedInAt is when they last proved to the provider who they are. That can be long ago: whoever is
	// signed in there comes back without being asked for anything. It's zero if the provider doesn't say.
	SignedInAt time.Time
	// Groups are for roles, and Claims the names of everything that the provider said, for a test.
	Groups Groups
	Claims []string
}

// Finish finds out who has come back with a code. The verifier is that of the trip, and nonce the hash of
// its nonce.
func (p *Provider) Finish(ctx context.Context, code string, nonce []byte, verifier string) (*Identity, error) {
	f, err := p.known(ctx)
	if err != nil {
		return nil, err
	}
	token, err := f.oauth.Exchange(oidc.ClientContext(ctx, p.client), code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, fmt.Errorf("exchanging the code: %w", withoutAnswer(err))
	}
	raw, _ := token.Extra("id_token").(string)
	if raw == "" {
		return nil, errors.New("the provider's answer has no ID token")
	}
	id, err := f.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("checking the ID token: %w", brief{err})
	}
	if subtle.ConstantTimeCompare(Hash(id.Nonce), nonce) != 1 || id.Nonce == "" {
		return nil, errors.New("the ID token is from another sign-in")
	}
	var says struct {
		Party     string  `json:"azp"`
		Username  string  `json:"preferred_username"`
		Name      string  `json:"name"`
		Email     string  `json:"email"`
		Confirmed yesOrNo `json:"email_verified"`
		At        any     `json:"auth_time"`
	}
	if err := id.Claims(&says); err != nil {
		return nil, fmt.Errorf("reading the ID token: %w", err)
	}
	switch {
	case says.Party != "" && says.Party != p.cfg.ClientID, len(id.Audience) > 1 && says.Party == "":
		return nil, errors.New("the ID token was made for somebody else")
	case !fits(id.Subject, maxSubject) || id.Subject == "":
		return nil, errors.New("the ID token doesn't say who it is")
	}
	var claims map[string]json.RawMessage
	if err := id.Claims(&claims); err != nil {
		return nil, fmt.Errorf("reading the ID token: %w", err)
	}
	if err := p.cfg.inDomain(claims); err != nil {
		return nil, err
	}
	groups, err := p.cfg.groupsIn(claims)
	if err != nil {
		return nil, err
	}
	var at time.Time
	if seconds, ok := says.At.(float64); ok && seconds > 0 && seconds < 1<<40 {
		at = time.Unix(int64(seconds), 0)
	}
	return &Identity{
		SignedInAt: at, Groups: groups, Claims: claimNames(claims),
		Issuer: p.cfg.Issuer, Subject: id.Subject, Username: line(says.Username, maxName), Name: line(says.Name, maxName), Email: line(says.Email, maxEmail),
		EmailConfirmed: bool(says.Confirmed) && says.Email != "" && fits(says.Email, maxEmail),
	}, nil
}

// withoutAnswer leaves out the body of what the provider answered, which can have anything in it.
func withoutAnswer(err error) error {
	var answered *oauth2.RetrieveError
	if !errors.As(err, &answered) {
		return err
	}
	if answered.ErrorCode == "invalid_client" || answered.ErrorCode == "unauthorized_client" {
		return errClient
	}
	status := 0
	if answered.Response != nil {
		status = answered.Response.StatusCode
	}
	return fmt.Errorf("the provider answered with %d %s", status, line(answered.ErrorCode, 50))
}

// brief is an error that can have a whole answer of the provider in it. Only the beginning is for the log.
type brief struct{ error }

func (b brief) Error() string { return line(b.error.Error(), maxProblem) }
func (b brief) Unwrap() error { return b.error }

// yesOrNo is a boolean that some providers write as text.
type yesOrNo bool

// UnmarshalJSON implements json.Unmarshaler. Anything but a clear yes is a no.
func (y *yesOrNo) UnmarshalJSON(raw []byte) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return err //nolint:wrapcheck // the token was read already
	}
	*y = v == true || v == "true"
	return nil
}

// fits reports whether text is a line that isn't too long.
func fits(s string, most int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= most && !strings.ContainsFunc(s, unicode.IsControl)
}

// line makes text into one that fits. It's only for showing.
func line(s string, most int) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, strings.ToValidUTF8(s, "")))
	if r := []rune(s); len(r) > most {
		return string(r[:most-1]) + "…"
	}
	return s
}

// Hash is how a state and a nonce are kept: whoever reads the database can't finish somebody's trip.
func Hash(state string) []byte {
	sum := sha256.Sum256([]byte(state))
	return sum[:]
}

// Looks reports whether text could be a state of a trip, so that nobody has to look for anything else.
func Looks(state string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(state)
	return err == nil && len(raw) == 32
}
