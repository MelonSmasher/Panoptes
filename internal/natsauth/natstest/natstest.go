// Package natstest runs a NATS server for a test the way an installation does: in operator
// mode, with the accounts and signing keys that natsauth makes, and JetStream.
//
//	func TestSomething(t *testing.T) {
//		t.Parallel()
//		srv := natstest.Start(t)
//		relay := srv.Service(t, permissions.Relay)
//		eye := srv.Eye(t, "acme", "hq", "east")
//		...
//	}
package natstest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/keeper"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

// Server is a NATS server that can stop and come back with its data, at the same address.
type Server struct {
	// Keys are the installation's own.
	Keys keeper.Keys
	// Config is the server's configuration file.
	Config string

	auth  string // the directory that keeper.OpenKeys filled, if it was Start
	front net.Listener

	mu  sync.Mutex
	srv *server.Server // nil while it's down
}

// Start starts a server, and stops it when the test ends.
func Start(t testing.TB) *Server {
	t.Helper()
	dir := t.TempDir()
	keys, _, err := keeper.OpenKeys(filepath.Join(dir, "auth"))
	if err != nil {
		t.Fatal(err)
	}
	accounts := map[string]string{}
	for _, account := range keys.Describe(nil, nil) {
		if accounts[account.ID], err = keys.Operator.AccountJWT(account); err != nil {
			t.Fatal(err)
		}
	}
	auth, err := keys.Operator.ServerConfig(accounts, filepath.Join(dir, "accounts"))
	if err != nil {
		t.Fatal(err)
	}
	s := StartWith(t, keys, auth, dir)
	s.auth = filepath.Join(dir, "auth")
	return s
}

// StartWith starts a server that includes this configuration for authentication, and keeps
// its data in dir.
func StartWith(t testing.TB, keys keeper.Keys, auth, dir string) *Server {
	t.Helper()
	s := &Server{Keys: keys, Config: filepath.Join(dir, "server.conf")}
	s.Configure(t, fmt.Sprintf("server_name: test\nlisten: \"127.0.0.1:-1\"\njetstream { store_dir: %q }\n%s",
		filepath.Join(dir, "jetstream"), auth))
	var lc net.ListenConfig
	front, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.front = front
	go s.forward()
	t.Cleanup(func() {
		_ = front.Close()
		s.Stop()
	})
	s.Restart(t)
	return s
}

// Configure replaces the configuration file. The server reads it when it starts.
func (s *Server) Configure(t testing.TB, config string) {
	t.Helper()
	if err := os.WriteFile(s.Config, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
}

// URL is where clients connect. It stays the same when the server restarts.
func (s *Server) URL() string { return "nats://" + s.front.Addr().String() }

// forward passes connections on to whichever server is running. The address that clients
// know is this one, so no other test can take it while the server is down.
func (s *Server) forward() {
	for {
		client, err := s.front.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = client.Close() }()
			s.mu.Lock()
			srv := s.srv
			s.mu.Unlock()
			if srv == nil {
				return
			}
			dialer := net.Dialer{Timeout: 5 * time.Second}
			backend, err := dialer.DialContext(context.Background(), "tcp", srv.Addr().String())
			if err != nil {
				return
			}
			defer func() { _ = backend.Close() }()
			go func() {
				_, _ = io.Copy(backend, client)
				_ = backend.Close()
			}()
			_, _ = io.Copy(client, backend)
		}()
	}
}

// Stop stops the server. Its data stays.
func (s *Server) Stop() {
	s.mu.Lock()
	srv := s.srv
	s.srv = nil
	s.mu.Unlock()
	if srv != nil {
		srv.Shutdown()
		srv.WaitForShutdown()
	}
}

// Restart stops the server if it's running, and starts it again.
func (s *Server) Restart(t testing.TB) {
	t.Helper()
	s.Stop()
	opts, err := server.ProcessConfigFile(s.Config)
	if err != nil {
		t.Fatal(err)
	}
	opts.NoLog, opts.NoSigs = true, true
	srv, err := server.NewServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	if !srv.ReadyForConnections(20 * time.Second) {
		srv.Shutdown()
		t.Fatal("the embedded NATS server didn't start")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.srv = srv
}

// Update hands the running server new versions of accounts, the way the role nats-auth does.
func (s *Server) Update(t testing.TB, accounts ...natsauth.Account) {
	t.Helper()
	login, err := s.Keys.Operator.SystemLogin(permissions.AccountUpdater)
	if err != nil {
		t.Fatal(err)
	}
	system, err := nats.Connect(s.URL(), append(login, nats.Name("updater"))...)
	if err != nil {
		t.Fatal(err)
	}
	defer system.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, account := range accounts {
		token, err := s.Keys.Operator.AccountJWT(account)
		if err != nil {
			t.Fatal(err)
		}
		if err := natsauth.UpdateAccount(ctx, system, token); err != nil {
			t.Fatal(err)
		}
	}
}

// Issuer returns an issuer of JWTs for one kind of identity.
func (s *Server) Issuer(t testing.TB, kind natsauth.Kind) *natsauth.Issuer {
	t.Helper()
	ring := map[natsauth.Kind]natsauth.Keyring{
		natsauth.Eyes: s.Keys.Eyes, natsauth.Workers: s.Keys.Workers, natsauth.Services: s.Keys.Services,
	}[kind]
	issuer, err := natsauth.NewIssuer(s.Keys.Of(kind), ring)
	if err != nil {
		t.Fatal(err)
	}
	return issuer
}

// Forge signs a JWT for this nkey with the key for eyes or for workers, as somebody would who has
// stolen it from the enrollment endpoint. change says what's in it.
func (s *Server) Forge(t testing.TB, kind natsauth.Kind, nkey string, change func(*jwt.UserClaims)) string {
	t.Helper()
	seed, err := os.ReadFile(filepath.Join(s.auth, "issuer", string(kind)+".keys"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := nkeys.FromSeed(bytes.TrimSpace(seed))
	if err != nil {
		t.Fatal(err)
	}
	claims := jwt.NewUserClaims(nkey)
	claims.Name, claims.IssuerAccount, claims.UserPermissionLimits = "anybody", s.Keys.Of(kind), jwt.UserPermissionLimits{}
	change(claims)
	token, err := claims.Encode(key)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// Eye connects as an eye of this organization and site.
func (s *Server) Eye(t testing.TB, orgID, siteID, eyeID string, opts ...nats.Option) *nats.Conn {
	t.Helper()
	return s.connect(t, natsauth.Eyes, eyeID, func(nkey string) (permissions.Grant, error) {
		return permissions.Eye(orgID, siteID, eyeID, nkey)
	}, opts...)
}

// Worker connects as a worker of this organization that has been assigned these address
// spaces.
func (s *Server) Worker(t testing.TB, orgID, workerID string, addressSpaceIDs []string, opts ...nats.Option) *nats.Conn {
	t.Helper()
	return s.WorkerAt(t, orgID, workerID, addressSpaceIDs, nil, opts...)
}

// WorkerAt is Worker for one that's only for some sites.
func (s *Server) WorkerAt(t testing.TB, orgID, workerID string, addressSpaceIDs, siteIDs []string, opts ...nats.Option) *nats.Conn {
	t.Helper()
	return s.connect(t, natsauth.Workers, workerID, func(nkey string) (permissions.Grant, error) {
		return permissions.Worker(orgID, workerID, nkey, addressSpaceIDs, siteIDs...)
	}, opts...)
}

// Service connects as a process that runs these central services.
func (s *Server) Service(t testing.TB, services ...string) *nats.Conn {
	t.Helper()
	return s.connect(t, natsauth.Services, fmt.Sprint(services), func(nkey string) (permissions.Grant, error) {
		return permissions.Service(nkey, services...)
	})
}

// Admin connects as someone who may do everything in the account of the central services, which no
// real identity can. It's for looking at what the others did.
func (s *Server) Admin(t testing.TB) *nats.Conn {
	t.Helper()
	return s.connect(t, natsauth.Services, "admin", func(string) (permissions.Grant, error) {
		all := jwt.Permission{Allow: jwt.StringList{">"}}
		return permissions.Grant{UserPermissionLimits: jwt.UserPermissionLimits{
			Permissions: jwt.Permissions{Pub: all, Sub: all},
			Limits:      jwt.Limits{NatsLimits: jwt.NatsLimits{Subs: jwt.NoLimit, Data: jwt.NoLimit, Payload: jwt.NoLimit}},
		}}, nil
	})
}

func (s *Server) connect(
	t testing.TB, kind natsauth.Kind, name string, grant func(nkey string) (permissions.Grant, error), opts ...nats.Option,
) *nats.Conn {
	t.Helper()
	user, nkey := NewUser(t)
	g, err := grant(nkey)
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.Issuer(t, kind).Issue(name, nkey, g)
	if err != nil {
		t.Fatal(err)
	}
	nc, err := nats.Connect(s.URL(), append(Login(user, nkey, token), opts...)...)
	if err != nil {
		t.Fatalf("connecting as the %s %s: %v", kind, name, err)
	}
	t.Cleanup(nc.Close)
	return nc
}

// NewUser makes an nkey for an identity, and returns its public half too.
func NewUser(t testing.TB) (user nkeys.KeyPair, nkey string) {
	t.Helper()
	user, err := nkeys.CreateUser()
	if err != nil {
		t.Fatal(err)
	}
	nkey, err = user.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return user, nkey
}

// Login returns the options that a client with this nkey and JWT connects with.
func Login(user nkeys.KeyPair, nkey, token string) []nats.Option {
	return []nats.Option{
		nats.UserJWT(func() (string, error) { return token, nil }, user.Sign),
		nats.CustomInboxPrefix(natsauth.InboxPrefix(nkey)), nats.Timeout(20 * time.Second),
		nats.MaxReconnects(-1), nats.ReconnectWait(10 * time.Millisecond), nats.ReconnectJitter(0, 0),
	}
}

// Refused reports whether the error of nats.Connect says that the server turned the client
// away, and not that something else went wrong.
func Refused(err error) bool {
	return errors.Is(err, nats.ErrAuthorization) || errors.Is(err, nats.ErrAuthExpired) || errors.Is(err, nats.ErrAuthRevoked)
}
