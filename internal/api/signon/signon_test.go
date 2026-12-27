package signon

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"unicode"
	"unicode/utf8"
)

var now = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

// fake is a provider that says whatever a test wants it to.
type fake struct {
	t   *testing.T
	web *httptest.Server
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey

	mu    sync.Mutex
	asked map[string]int
	// form and header are what came to the token address.
	form   url.Values
	header http.Header
	// about changes what it says about itself, and claims what a token says.
	about func(map[string]any)
	// token makes the ID token.
	token func(claims map[string]any) string
	// long is the path whose answer is right, and far too long.
	long string
	// answer replaces everything at a path.
	answer map[string]http.HandlerFunc
}

const (
	client = "panoptes"
	secret = "the client's secret"
)

func newFake(t *testing.T) *fake {
	t.Helper()
	f := &fake{t: t, asked: map[string]int{}, answer: map[string]http.HandlerFunc{}}
	var err error
	if f.rsa, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if f.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	f.token = f.rs256
	f.web = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.web.Close)
	return f
}

func write(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	write := func(w http.ResponseWriter, v map[string]any) {
		if r.URL.Path == f.long {
			v["x"] = strings.Repeat("x", 2<<20)
		}
		write(w, v)
	}
	f.asked[r.URL.Path]++
	if h := f.answer[r.URL.Path]; h != nil {
		h(w, r)
		return
	}
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		about := map[string]any{"issuer": f.web.URL, "authorization_endpoint": f.web.URL + "/auth", "token_endpoint": f.web.URL + "/token", "jwks_uri": f.web.URL + "/keys"}
		if f.about != nil {
			f.about(about)
		}
		write(w, about)
	case "/keys":
		write(w, map[string]any{"keys": []any{
			map[string]any{"kty": "RSA", "kid": "r", "use": "sig", "alg": "RS256", "n": b64(f.rsa.N.Bytes()), "e": b64(big.NewInt(int64(f.rsa.E)).Bytes())},
			map[string]any{"kty": "EC", "kid": "e", "use": "sig", "alg": "ES256", "crv": "P-256", "x": b64(f.ec.X.FillBytes(make([]byte, 32))), "y": b64(f.ec.Y.FillBytes(make([]byte, 32)))},
		}})
	case "/token":
		_ = r.ParseForm()
		f.form, f.header = r.PostForm, r.Header.Clone()
		write(w, map[string]any{"access_token": "x", "token_type": "Bearer", "id_token": f.token(nil)})
	default:
		http.NotFound(w, r)
	}
}

func (f *fake) signed(alg, kid string, claims map[string]any, sign func([]byte) []byte) string {
	head, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	body, _ := json.Marshal(claims)
	text := b64(head) + "." + b64(body)
	return text + "." + b64(sign([]byte(text)))
}

func (f *fake) rs256(claims map[string]any) string {
	return f.signed("RS256", "r", claims, func(b []byte) []byte {
		sum := sha256.Sum256(b)
		sig, err := rsa.SignPKCS1v15(rand.Reader, f.rsa, crypto.SHA256, sum[:])
		if err != nil {
			f.t.Error(err)
		}
		return sig
	})
}

func (f *fake) es256(claims map[string]any) string {
	return f.signed("ES256", "e", claims, func(b []byte) []byte {
		sum := sha256.Sum256(b)
		r, s, err := ecdsa.Sign(rand.Reader, f.ec, sum[:])
		if err != nil {
			f.t.Error(err)
		}
		return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	})
}

func (f *fake) provider(edit ...func(*Config)) *Provider {
	f.t.Helper()
	c := Config{Issuer: f.web.URL, ClientID: client, ClientSecret: secret, ReturnURL: "https://panoptes.example.com/return", Client: f.web.Client(), Now: func() time.Time { return now }}
	for _, e := range edit {
		e(&c)
	}
	p, err := New(c)
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

// claims are those of a good token for a trip.
func (f *fake) claims(nonce string) map[string]any {
	return map[string]any{
		"iss": f.web.URL, "aud": client, "sub": "sub-1", "nonce": nonce, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"preferred_username": "sam", "name": "Sam Doe", "email": "sam@example.com", "email_verified": true,
	}
}

// trip goes there and back. edit changes what the token says.
func (f *fake) trip(p *Provider, edit func(map[string]any)) (*Identity, error) {
	f.t.Helper()
	address, trip, err := p.Start(f.t.Context(), false)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(address)
	if err != nil {
		f.t.Fatal(err)
	}
	sign := f.token
	f.mu.Lock()
	f.token = func(map[string]any) string {
		c := f.claims(u.Query().Get("nonce"))
		if edit != nil {
			edit(c)
		}
		return sign(c)
	}
	f.mu.Unlock()
	defer func() { f.mu.Lock(); f.token = sign; f.mu.Unlock() }()
	return p.Finish(f.t.Context(), "the code", Hash(trip.Nonce), trip.Verifier)
}

// withoutClaims leaves out what TestScopesAndClaims looks at.
func withoutClaims(id Identity) Identity {
	id.Claims = nil
	return id
}

func TestThereAndBack(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	p := f.provider()
	if len(f.asked) != 0 {
		t.Error("it asks before anybody needs it")
	}
	address, trip, err := p.Start(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(address)
	q := u.Query()
	sum := sha256.Sum256([]byte(trip.Verifier))
	for name, want := range map[string]string{
		"client_id": client, "response_type": "code", "redirect_uri": "https://panoptes.example.com/return", "scope": "openid profile email",
		"state": trip.State, "nonce": trip.Nonce, "code_challenge": b64(sum[:]), "code_challenge_method": "S256",
	} {
		if q.Get(name) != want {
			t.Errorf("%s is %q, want %q", name, q.Get(name), want)
		}
	}
	if !strings.HasPrefix(address, f.web.URL+"/auth?") || strings.Contains(address, trip.Verifier) || strings.Contains(address, url.QueryEscape(secret)) {
		t.Errorf("the browser goes to %s", address)
	}
	if again, _, err := p.Start(t.Context(), true); err != nil || strings.Contains(address, "prompt=") || !strings.Contains(again, "&prompt=login&") || !strings.Contains(again, "&max_age=300&") {
		t.Errorf("to ask again, the browser goes to %s, %v", again, err)
	}
	if !Looks(trip.State) || trip.State == trip.Nonce || trip.Nonce == trip.Verifier {
		t.Errorf("the trip is %+v", trip)
	}
	want := Identity{Issuer: f.web.URL, Subject: "sub-1", Username: "sam", Name: "Sam Doe", Email: "sam@example.com", EmailConfirmed: true}
	for name, sign := range map[string]func(map[string]any) string{"RS256": f.rs256, "ES256": f.es256} {
		f.token = sign
		if got, err := f.trip(p, nil); err != nil || !reflect.DeepEqual(withoutClaims(*got), want) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	if f.asked["/.well-known/openid-configuration"] != 1 || f.asked["/keys"] != 1 {
		t.Errorf("it asked %v", f.asked)
	}
	// The secret goes to the token address, and the verifier with it.
	user, pass, _ := (&http.Request{Header: f.header}).BasicAuth()
	if pass, _ = url.QueryUnescape(pass); user != client || pass != secret || f.form.Get("code") != "the code" || f.form.Get("code_verifier") == "" || f.form.Has("client_secret") {
		t.Errorf("the token address gets %v from %s", f.form, user)
	}
	// Some want it in the form.
	f.about = func(m map[string]any) { m["token_endpoint_auth_methods_supported"] = []string{"client_secret_post"} }
	if _, err := f.trip(f.provider(), nil); err != nil || f.form.Get("client_secret") != secret || f.header.Get("Authorization") != "" {
		t.Errorf("in the form: %v, %v", err, f.form)
	}
}

// Whatever a token says that isn't about this sign-in, here and now, nobody gets in with it.
func TestBadTokens(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	p := f.provider()
	set := func(name string, value any) func(map[string]any) { return func(m map[string]any) { m[name] = value } }
	for what, edit := range map[string]func(map[string]any){
		"another nonce": set("nonce", "x"), "no nonce": func(m map[string]any) { delete(m, "nonce") }, "an empty nonce": set("nonce", ""),
		"another audience": set("aud", "somebody else"), "no audience": func(m map[string]any) { delete(m, "aud") }, "several, and nobody it's for": set("aud", []string{client, "x"}),
		"made for another": func(m map[string]any) { m["aud"], m["azp"] = []string{client, "x"}, "x" }, "another issuer": set("iss", "https://evil.example.com"), "an issuer with a slash": set("iss", f.web.URL+"/"),
		"over": set("exp", now.Add(-time.Minute).Unix()), "no end": func(m map[string]any) { delete(m, "exp") }, "not yet": set("nbf", now.Add(time.Hour).Unix()),
		"no subject": func(m map[string]any) { delete(m, "sub") }, "an empty subject": set("sub", ""), "a long subject": set("sub", strings.Repeat("x", 256)), "a subject with a line break": set("sub", "a\nb"),
		"a subject that isn't text": set("sub", 5),
	} {
		if got, err := f.trip(p, edit); err == nil {
			t.Errorf("%s: %+v", what, got)
		}
	}
	good := func(m map[string]any) {
		m["aud"], m["azp"], m["sub"] = []string{client, "x"}, client, strings.Repeat("x", 255)
	}
	if _, err := f.trip(p, good); err != nil {
		t.Errorf("made for this one, with others: %v", err)
	}

	other := newFake(t)
	for what, sign := range map[string]func(map[string]any) string{
		"no signature": func(c map[string]any) string { return f.signed("none", "", c, func([]byte) []byte { return nil }) },
		"the public key as a secret": func(c map[string]any) string {
			return f.signed("HS256", "r", c, func(b []byte) []byte { h := hmac.New(sha256.New, f.rsa.N.Bytes()); h.Write(b); return h.Sum(nil) })
		},
		"the client's secret": func(c map[string]any) string {
			return f.signed("HS256", "r", c, func(b []byte) []byte { h := hmac.New(sha256.New, []byte(secret)); h.Write(b); return h.Sum(nil) })
		},
		"another's key": other.rs256,
		"RS384": func(c map[string]any) string {
			return f.signed("RS384", "r", c, func(b []byte) []byte {
				h := crypto.SHA384.New()
				h.Write(b)
				sig, _ := rsa.SignPKCS1v15(rand.Reader, f.rsa, crypto.SHA384, h.Sum(nil))
				return sig
			})
		},
		"changed afterwards": func(c map[string]any) string {
			parts := strings.Split(f.rs256(c), ".")
			c["sub"] = "sub-2"
			body, _ := json.Marshal(c)
			return parts[0] + "." + b64(body) + "." + parts[2]
		},
		"nothing": func(map[string]any) string { return "" }, "nonsense": func(map[string]any) string { return "a.b.c" },
	} {
		f.token = sign
		if got, err := f.trip(p, nil); err == nil {
			t.Errorf("signed with %s: %+v", what, got)
		}
	}
	f.token = f.rs256
	// A nonce that nobody made is none, whatever the token says.
	f.token = func(map[string]any) string { return f.rs256(f.claims("")) }
	if _, err := p.Finish(t.Context(), "x", Hash(""), "x"); err == nil {
		t.Error("an empty nonce fits an empty one")
	}
}

// Whoever comes back could have signed in there long ago. Only the provider knows.
func TestWhenTheySignedIn(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	p := f.provider()
	at := now.Add(-3 * time.Hour)
	for what, tt := range map[string]struct {
		says any
		want time.Time
	}{
		"hours ago": {at.Unix(), at}, "nothing": {nil, time.Time{}}, "text": {"yesterday", time.Time{}}, "zero": {0, time.Time{}}, "less than that": {-5, time.Time{}}, "something huge": {1e30, time.Time{}},
	} {
		got, err := f.trip(p, func(m map[string]any) {
			if m["auth_time"] = tt.says; tt.says == nil {
				delete(m, "auth_time")
			}
		})
		if err != nil || !got.SignedInAt.Equal(tt.want) {
			t.Errorf("%s: they signed in at %v, want %v, %v", what, got.SignedInAt, tt.want, err)
		}
	}
}

// What a token says about a person is only shown, but it's shown to administrators.
func TestWhatPeopleAreCalled(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	p := f.provider()
	got, err := f.trip(p, func(m map[string]any) {
		m["preferred_username"], m["name"], m["email"], m["email_verified"] = " ad\u202emin\n", strings.Repeat("語", 500), "sam@example.com\r\nBcc: x", "true"
	})
	if err != nil || got.Username != "admin" || len([]rune(got.Name)) != maxName || strings.ContainsAny(got.Email, "\r\n") || got.EmailConfirmed {
		t.Errorf("they're %+v, %v", got, err)
	}
	for v, want := range map[any]bool{true: true, "true": true, false: false, "false": false, "yes": false, 1: false, nil: false} {
		if got, err := f.trip(p, func(m map[string]any) { m["email_verified"] = v }); err != nil || got.EmailConfirmed != want {
			t.Errorf("email_verified %v: %+v, %v", v, got, err)
		}
	}
	if got, err := f.trip(p, func(m map[string]any) {
		for _, name := range []string{"preferred_username", "name", "email"} {
			delete(m, name)
		}
	}); err != nil || got.EmailConfirmed || got.Username+got.Name+got.Email != "" {
		t.Errorf("somebody without a name: %+v, %v", got, err)
	}
}

// The provider can only have its addresses where an administrator lets it.
func TestAddressesElsewhere(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri"} {
		for what, address := range map[string]string{
			"elsewhere": "https://accounts.example.net/x", "not encrypted": "http://127.0.0.1/x", "nowhere": "", "a script": "javascript:alert(1)", "a longer name": "https://127.0.0.1.example.net/x",
			"a name in front": "https://127.0.0.1@evil.example.net/x",
		} {
			f := newFake(t)
			f.about = func(m map[string]any) { m[name] = address }
			p := f.provider()
			_, _, err := p.Start(t.Context(), false)
			if err == nil {
				t.Errorf("%s is %s", name, what)
			} else if what == "elsewhere" && (!strings.Contains(err.Error(), `"accounts.example.net"`) || !strings.Contains(err.Error(), "PANOPTES_OIDC_HOSTS")) {
				t.Errorf("it doesn't say what's missing: %v", err)
			}
		}
	}
	f := newFake(t)
	f.about = func(m map[string]any) { m["authorization_endpoint"] = "https://Accounts.example.net/x" }
	if _, _, err := f.provider(func(c *Config) { c.Hosts = []string{"accounts.example.net"} }).Start(t.Context(), false); err != nil {
		t.Errorf("on a host that's listed: %v", err)
	}
	f.about = func(m map[string]any) {
		m["authorization_endpoint"] = strings.Replace(f.web.URL, "https://", "https://sam:x@", 1) + "/auth"
	}
	if _, _, err := f.provider().Start(t.Context(), false); err == nil || !strings.Contains(err.Error(), "a name or a password") {
		t.Errorf("with a name and a password in it: %v", err)
	}
	// Whatever asks for an address, the connection isn't made.
	other := newFake(t)
	for _, address := range []string{strings.Replace(other.web.URL, "127.0.0.1", "localhost", 1), strings.Replace(f.web.URL, "https:", "http:", 1)} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address+"/keys", nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := f.provider().client.Do(req); err == nil {
			_ = resp.Body.Close()
			t.Errorf("it connects to %s", address)
		}
	}
	// It says that it's somebody else.
	f.about = func(m map[string]any) { m["issuer"] = "https://login.example.com" }
	if _, _, err := f.provider().Start(t.Context(), false); err == nil {
		t.Error("the issuer is another one")
	}
}

// Answers that lead elsewhere, never end, or make no sense.
func TestBadAnswers(t *testing.T) {
	t.Parallel()
	other := newFake(t)
	for what, answer := range map[string]http.HandlerFunc{
		"a redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.web.URL+r.URL.Path, http.StatusFound)
		},
		"an error": func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "the body says "+secret, http.StatusInternalServerError)
		},
		"no JSON": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) },
		"a long one": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"x": "%s"}`, strings.Repeat("x", 2<<20))
		},
		"nothing": func(http.ResponseWriter, *http.Request) {},
		"an OAuth error": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error": "invalid_grant\nx", "error_description": "` + secret + `"}`))
		},
	} {
		for _, path := range []string{"/.well-known/openid-configuration", "/keys", "/token"} {
			f := newFake(t)
			f.answer[path] = answer
			got, err := f.trip(f.provider(), nil)
			if err == nil {
				t.Errorf("%s at %s: %+v", what, path, got)
				continue
			}
			if path == "/token" && strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "\n") && path == "/token" {
				t.Errorf("%s at %s: the error has what the provider said: %v", what, path, err)
			}
		}
	}
	for _, path := range []string{"/.well-known/openid-configuration", "/keys", "/token"} {
		f := newFake(t)
		f.long = path
		if got, err := f.trip(f.provider(), nil); err == nil {
			t.Errorf("2 MiB at %s: %+v", path, got)
		}
	}
	if len(other.asked) != 0 {
		t.Errorf("somebody followed a redirect to %v", other.asked)
	}
}

// If the provider isn't there, it's asked again, but not by everybody at once.
func TestTheProviderIsDown(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	const about = "/.well-known/openid-configuration"
	f.answer[about] = func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "x", http.StatusBadGateway) }
	at := now
	p := f.provider(func(c *Config) { c.Now = func() time.Time { return at } })
	for range 5 {
		if _, _, err := p.Start(t.Context(), false); err == nil {
			t.Fatal("it works")
		}
	}
	if f.asked[about] != 1 {
		t.Errorf("it was asked %d times", f.asked[about])
	}
	delete(f.answer, about)
	if at = at.Add(failedFor); f.asked[about] != 1 {
		t.Error("it was asked by itself")
	}
	if _, _, err := p.Start(t.Context(), false); err != nil {
		t.Errorf("once it's back: %v", err)
	}
	// Somebody who didn't wait says nothing about it.
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	p = f.provider()
	if _, _, err := p.Start(gone, false); err == nil {
		t.Error("it works without anybody waiting")
	}
	if _, _, err := p.Start(t.Context(), false); err != nil {
		t.Errorf("the next one: %v", err)
	}
	// Once a day, it's asked whether anything is different.
	before := f.asked[about]
	p = f.provider(func(c *Config) { c.Now = func() time.Time { return at } })
	for range 3 {
		_, _, _ = p.Start(t.Context(), false)
	}
	at = at.Add(knownFor)
	_, _, _ = p.Start(t.Context(), false)
	if n := f.asked[about] - before; n != 2 {
		t.Errorf("in a day and a bit, it was asked %d times", n)
	}
}

// hangs is a provider that takes connections, and never answers.
type hangs struct {
	mu    sync.Mutex
	asked int
}

func (h *hangs) RoundTrip(r *http.Request) (*http.Response, error) {
	h.mu.Lock()
	h.asked++
	h.mu.Unlock()
	<-r.Context().Done()
	return nil, r.Context().Err()
}

// While the provider hangs, one question is enough for everybody, nobody waits for longer than they want to, and
// after that there's a pause.
func TestAProviderThatHangs(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := &hangs{}
		p, err := New(Config{Issuer: "https://login.example.com", ClientID: client, ClientSecret: secret, ReturnURL: "https://panoptes.example.com/return", Client: &http.Client{Transport: h}})
		if err != nil {
			t.Fatal(err)
		}
		start := func(within time.Duration) (took time.Duration) {
			ctx, cancel := context.WithTimeout(t.Context(), within)
			defer cancel()
			since := time.Now()
			if _, _, err := p.Start(ctx, false); err == nil {
				t.Error("somebody gets there")
			}
			return time.Since(since)
		}
		var all sync.WaitGroup
		for n := range 10 {
			all.Go(func() {
				time.Sleep(time.Duration(n) * 100 * time.Millisecond) // the first one leaves first, and that's the one who asked
				want := time.Duration(n+1) * time.Second
				if n > 4 {
					want = time.Hour
				}
				took := start(want)
				if n > 4 {
					want = askFor - time.Duration(n)*100*time.Millisecond
				}
				if took != want {
					t.Errorf("number %d waits for %v, want %v", n, took, want)
				}
			})
		}
		all.Wait()
		if h.asked != 1 {
			t.Errorf("for ten people, it's asked %d times", h.asked)
		}
		for range 3 {
			time.Sleep(failedFor - time.Millisecond)
			if took := start(time.Hour); took != 0 {
				t.Errorf("during the pause, somebody waits for %v", took)
			}
			time.Sleep(time.Millisecond)
			if took := start(time.Hour); took != askFor {
				t.Errorf("after the pause, somebody waits for %v", took)
			}
		}
		if h.asked != 4 {
			t.Errorf("it's asked %d times", h.asked)
		}
	})
}

// It's asked anew once a day. If it doesn't answer then, what it said yesterday is still good for whoever is on
// their way back. Whoever starts now hears that it can't be reached.
func TestARefreshThatFails(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	const about = "/.well-known/openid-configuration"
	at := now
	p := f.provider(func(c *Config) { c.Now = func() time.Time { return at } })
	yesterday, trip, err := p.Start(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	f.answer[about] = func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "x", http.StatusBadGateway) }
	at = at.Add(knownFor)
	u, _ := url.Parse(yesterday)
	sign := f.token
	f.token = func(map[string]any) string {
		c := f.claims(u.Query().Get("nonce"))
		c["exp"] = at.Add(time.Minute).Unix()
		return sign(c)
	}
	if id, err := p.Finish(t.Context(), "the code", Hash(trip.Nonce), trip.Verifier); err != nil || id.Subject != "sub-1" {
		t.Errorf("coming back while it fails: %v, %v", id, err)
	}
	if n := f.asked[about]; n != 1 {
		t.Errorf("somebody who comes back has it asked again: %d times", n)
	}
	for range 3 {
		if address, _, err := p.Start(t.Context(), false); err == nil {
			t.Errorf("while it fails, somebody is sent to %s", address)
		}
	}
	if id, err := p.Finish(t.Context(), "the code", Hash(trip.Nonce), trip.Verifier); err != nil || id.Subject != "sub-1" {
		t.Errorf("coming back after it has failed: %v, %v", id, err)
	}
	if n := f.asked[about]; n != 2 {
		t.Errorf("it was asked %d times", n)
	}
	// It's back, and has moved its sign-in page.
	delete(f.answer, about)
	f.about = func(m map[string]any) { m["authorization_endpoint"] = f.web.URL + "/elsewhere" }
	at = at.Add(failedFor)
	if address, _, err := p.Start(t.Context(), false); err != nil || !strings.HasPrefix(address, f.web.URL+"/elsewhere?") {
		t.Errorf("once it's back: %s, %v", address, err)
	}
}

// The provider can answer with anything. That isn't for the log.
func TestLongErrors(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/.well-known/openid-configuration", "/keys"} {
		f := newFake(t)
		f.answer[path] = func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, strings.Repeat("all work and no play\n", 10_000), http.StatusInternalServerError)
		}
		if _, err := f.trip(f.provider(), nil); err == nil || len(err.Error()) > 2*maxProblem || strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), "500") {
			t.Errorf("%s: the error has %d bytes: %.400v", path, len(fmt.Sprint(err)), err)
		}
	}
}

// The provider has a new key.
func TestANewKey(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	p := f.provider()
	if _, err := f.trip(p, nil); err != nil {
		t.Fatal(err)
	}
	next, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.rsa = next
	f.mu.Unlock()
	if _, err := f.trip(p, nil); err != nil {
		t.Errorf("with a new key: %v", err)
	}
}

func TestConfig(t *testing.T) {
	t.Parallel()
	good := Config{Issuer: "https://login.example.com/realms/acme", ClientID: "x", ClientSecret: "y", ReturnURL: "https://panoptes.example.com/return", Hosts: []string{"accounts.example.com"}, Client: &http.Client{}}
	p, err := New(good)
	if err != nil || p.Issuer() != good.Issuer || p.Host() != "login.example.com" || p.ReturnURL() != good.ReturnURL {
		t.Fatalf("%v, %v", p, err)
	}
	for what, edit := range map[string]func(*Config){
		"not encrypted": func(c *Config) { c.Issuer = "http://login.example.com" }, "no address": func(c *Config) { c.Issuer = "login.example.com" }, "none": func(c *Config) { c.Issuer = "" },
		"a password in it": func(c *Config) { c.Issuer = "https://a:b@login.example.com" }, "a query": func(c *Config) { c.Issuer = "https://login.example.com?x=y" },
		"no client": func(c *Config) { c.ClientID = "" }, "no secret": func(c *Config) { c.ClientSecret = "" },
		"a host with a path": func(c *Config) { c.Hosts = []string{"accounts.example.com/x"} }, "an address as a host": func(c *Config) { c.Hosts = []string{"https://accounts.example.com"} }, "an empty host": func(c *Config) { c.Hosts = []string{""} },
	} {
		c := good
		edit(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: it takes %+v", what, c)
		}
	}
	for state, want := range map[string]bool{"": false, "x": false, strings.Repeat("A", 43): true, strings.Repeat("A", 44): false, strings.Repeat("!", 43): false} {
		if Looks(state) != want {
			t.Errorf("Looks(%q) = %v", state, !want)
		}
	}
}

func FuzzSignonInputs(f *testing.F) {
	f.Add("alice@example.com", "true", strings.Repeat("A", 43))
	f.Add("bad\x00\x1b[31m\xffname", `"true"`, "not-a-state")
	f.Add(strings.Repeat("x", 500), "false", "")
	f.Fuzz(func(t *testing.T, text, rawBool, state string) {
		if len(text) > 16<<10 || len(rawBool) > 4096 || len(state) > 4096 {
			return
		}
		got := line(text, maxName)
		if !fits(got, maxName) {
			t.Fatalf("line(%q) = %q fails fits", text, got)
		}
		if line(got, maxName) != got {
			t.Fatalf("line not idempotent: %q -> %q", got, line(got, maxName))
		}
		if !utf8.ValidString(got) || strings.ContainsFunc(got, unicode.IsControl) {
			t.Fatalf("unclean line: %q", got)
		}
		var y1, y2 yesOrNo
		e1 := json.Unmarshal([]byte(rawBool), &y1)
		e2 := json.Unmarshal([]byte(rawBool), &y2)
		if (e1 == nil) != (e2 == nil) || y1 != y2 {
			t.Fatalf("nondeterministic yesOrNo: (%v,%v) vs (%v,%v)", y1, e1, y2, e2)
		}
		if first, second := Looks(state), Looks(state); first != second {
			t.Fatalf("nondeterministic Looks(%q)", state)
		}
	})
}
