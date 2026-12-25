package permissions

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/internal/natsauth"
)

// A bus is an embedded NATS server in operator mode, with the three accounts.
type bus struct {
	srv      *server.Server
	accounts natsauth.Accounts
	signers  map[natsauth.Kind]nkeys.KeyPair // the accounts' signing keys
	system   string
	sysKey   nkeys.KeyPair
}

func startBus(t *testing.T) *bus {
	t.Helper()
	return startBusWith(t, func(subject string) string { return subject })
}

// startBusWith starts one where eyes and workers have other names for their subjects than natsauth says.
func startBusWith(t *testing.T, name func(string) string) *bus {
	t.Helper()
	rename := func(list jwt.StringList) (all jwt.StringList) {
		for _, subject := range list {
			all = append(all, name(subject))
		}
		return all
	}
	operator := newKey(t, nkeys.CreateOperator)
	account := func() string { return public(t, newKey(t, nkeys.CreateAccount)) }
	system := newKey(t, nkeys.CreateAccount)
	b := &bus{
		accounts: natsauth.Accounts{Central: account(), Eyes: account(), Workers: account()},
		signers:  map[natsauth.Kind]nkeys.KeyPair{}, system: public(t, system), sysKey: system,
	}
	for _, kind := range natsauth.Kinds() {
		b.signers[kind] = newKey(t, nkeys.CreateAccount)
	}

	operatorClaims := jwt.NewOperatorClaims(public(t, operator))
	operatorClaims.SystemAccount = b.system
	all := []*jwt.AccountClaims{jwt.NewAccountClaims(b.system)}
	central, eyes, workers := Accounts(b.accounts)
	for kind, account := range map[natsauth.Kind]natsauth.Account{natsauth.Services: central, natsauth.Eyes: eyes, natsauth.Workers: workers} {
		claims := jwt.NewAccountClaims(account.ID)
		claims.Exports, claims.Imports = account.Exports, account.Imports
		for _, e := range claims.Exports {
			e.Subject = jwt.Subject(name(string(e.Subject)))
		}
		for _, i := range claims.Imports {
			i.Subject, i.LocalSubject = jwt.Subject(name(string(i.Subject))), jwt.RenamingSubject(name(string(i.LocalSubject)))
		}
		scope := jwt.NewUserScope()
		scope.Key = public(t, b.signers[kind])
		switch kind {
		case natsauth.Services:
			claims.SigningKeys.Add(scope.Key)
			claims.Limits.JetStreamLimits = jwt.JetStreamLimits{
				MemoryStorage: jwt.NoLimit, DiskStorage: jwt.NoLimit, Streams: jwt.NoLimit, Consumer: jwt.NoLimit,
			}
		case natsauth.Eyes:
			scope.Template = EyeTemplate()
			scope.Template.Pub.Allow, scope.Template.Sub.Allow = rename(scope.Template.Pub.Allow), rename(scope.Template.Sub.Allow)
			claims.SigningKeys.AddScopedSigner(scope)
		case natsauth.Workers:
			scope.Template = WorkerTemplate()
			claims.SigningKeys.AddScopedSigner(scope)
		}
		all = append(all, claims)
	}

	resolver := &server.MemAccResolver{}
	for _, claims := range all {
		token, err := claims.Encode(operator)
		if err != nil {
			t.Fatal(err)
		}
		if err := resolver.Store(claims.Subject, token); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := server.NewServer(&server.Options{
		ServerName: "test", Host: "127.0.0.1", Port: server.RANDOM_PORT, NoLog: true, NoSigs: true,
		JetStream: true, StoreDir: t.TempDir(),
		TrustedOperators: []*jwt.OperatorClaims{operatorClaims}, SystemAccount: b.system, AccountResolver: resolver,
	})
	if err != nil {
		t.Fatal(err)
	}
	b.srv = srv
	go srv.Start()
	t.Cleanup(func() {
		srv.Shutdown()
		srv.WaitForShutdown()
	})
	if !srv.ReadyForConnections(20 * time.Second) {
		t.Fatal("the embedded NATS server didn't start")
	}
	return b
}

func newKey(t *testing.T, create func() (nkeys.KeyPair, error)) nkeys.KeyPair {
	t.Helper()
	key, err := create()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func public(t *testing.T, key nkeys.KeyPair) string {
	t.Helper()
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// A client is a connection with its own identity.
type client struct {
	*nats.Conn
	name string
	nkey string
	kind natsauth.Kind
}

// local is what this client calls a subject of the central account.
func (c *client) local(subject string) string {
	if strings.HasPrefix(subject, "$JS.") || strings.HasPrefix(subject, "_INBOX.") {
		return subject // the client library makes these up, or the server
	}
	switch c.kind {
	case natsauth.Eyes:
		return natsauth.EyeSubject(subject)
	case natsauth.Workers:
		return natsauth.WorkerSubject(subject)
	default:
		return subject
	}
}

// connect logs in with what grant returns for a new nkey, the way every client of the bus
// does: with its own inbox prefix.
func (b *bus) connect(t *testing.T, kind natsauth.Kind, name string, grant func(nkey string) (Grant, error)) *client {
	t.Helper()
	user := newKey(t, nkeys.CreateUser)
	g, err := grant(public(t, user))
	if err != nil {
		t.Fatal(err)
	}
	c := b.login(t, name, user, g, b.accounts.Of(kind), b.signers[kind])
	c.kind = kind
	return c
}

func (b *bus) login(t *testing.T, name string, user nkeys.KeyPair, g Grant, account string, signer nkeys.KeyPair) *client {
	t.Helper()
	claims := jwt.NewUserClaims(public(t, user))
	claims.Name = name
	claims.UserPermissionLimits, claims.Tags = g.UserPermissionLimits, g.Tags
	if public(t, signer) != account {
		claims.IssuerAccount = account
	}
	results := jwt.CreateValidationResults()
	claims.Validate(results)
	if !results.IsEmpty() {
		t.Fatalf("%s: the JWT library objects: %v", name, results.Issues)
	}
	token, err := claims.Encode(signer)
	if err != nil {
		t.Fatal(err)
	}
	nc, err := nats.Connect(b.srv.ClientURL(), nats.Name(name), nats.NoReconnect(),
		nats.CustomInboxPrefix(natsauth.InboxPrefix(claims.Subject)),
		nats.UserJWT(func() (string, error) { return token, nil }, user.Sign),
		nats.ErrorHandler(func(*nats.Conn, *nats.Subscription, error) {}), // the tests ask for it
	)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	t.Cleanup(nc.Close)
	return &client{Conn: nc, name: name, nkey: claims.Subject}
}

// admin may do everything in the central account. Only tests have one.
func (b *bus) admin(t *testing.T) *client {
	t.Helper()
	return b.connect(t, natsauth.Services, "admin", func(string) (Grant, error) {
		return Grant{UserPermissionLimits: jwt.NewUserClaims(b.system).UserPermissionLimits}, nil
	})
}

// forger has taken the key for this kind of identity, and written itself a JWT with these tags.
func (b *bus) forger(t *testing.T, kind natsauth.Kind, name string, tags ...string) *client {
	t.Helper()
	return b.connect(t, kind, name, func(string) (Grant, error) { return Grant{Tags: tags}, nil })
}

func (b *bus) eye(t *testing.T, site, eye string) *client {
	t.Helper()
	return b.connect(t, natsauth.Eyes, eye, func(nkey string) (Grant, error) { return Eye("acme", site, eye, nkey) })
}

func (b *bus) worker(t *testing.T, worker string, spaces ...string) *client {
	t.Helper()
	return b.connect(t, natsauth.Workers, worker, func(nkey string) (Grant, error) { return Worker("acme", worker, nkey, spaces) })
}

func (b *bus) service(t *testing.T, services ...string) *client {
	t.Helper()
	return b.connect(t, natsauth.Services, strings.Join(services, "+"), func(nkey string) (Grant, error) { return Service(nkey, services...) })
}

func (c *client) jetStream(t *testing.T) jetstream.JetStream {
	t.Helper()
	js, err := jetstream.New(c.Conn)
	if err != nil {
		t.Fatal(err)
	}
	return js
}

// refusedPublish reports whether the server has refused the client's last message, which was
// on this subject.
func (c *client) refusedPublish(t *testing.T, subject string) bool {
	t.Helper()
	return c.lastRefusal(t) == fmt.Sprintf("Permissions Violation for Publish to %q", subject)
}

// refusedSubscription is the same for its last subscription.
func (c *client) refusedSubscription(t *testing.T, subject, queue string) bool {
	t.Helper()
	want := fmt.Sprintf("Permissions Violation for Subscription to %q", subject)
	if queue != "" {
		want += fmt.Sprintf(" using queue %q", queue)
	}
	return c.lastRefusal(t) == want
}

// lastRefusal returns the last error that the server sent. The server answers in order, so
// by the time it has answered the flush, it has also refused whatever came before.
func (c *client) lastRefusal(t *testing.T) string {
	t.Helper()
	if err := c.FlushTimeout(10 * time.Second); err != nil {
		t.Fatalf("%s: %v", c.name, err)
	}
	if err := c.LastError(); err != nil {
		return strings.TrimPrefix(err.Error(), nats.ErrPermissionViolation.Error()+": ")
	}
	return ""
}
