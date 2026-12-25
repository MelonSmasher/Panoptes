package natsauth_test

import (
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

// These tests are about who gets in. What they may do then is tested with the permissions.

// An identity can log in more than once.
type identity struct {
	user  nkeys.KeyPair
	nkey  string
	grant permissions.Grant
}

func newEye(t *testing.T) identity {
	t.Helper()
	user, nkey := natstest.NewUser(t)
	grant, err := permissions.Eye("acme", "hq", "east", nkey)
	if err != nil {
		t.Fatal(err)
	}
	return identity{user, nkey, grant}
}

func (id identity) token(t *testing.T, issuer *natsauth.Issuer) string {
	t.Helper()
	token, err := issuer.Issue("east", id.nkey, id.grant)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// login tries once, and stays connected if it works.
func (id identity) login(t *testing.T, srv *natstest.Server, token string) (*nats.Conn, error) {
	t.Helper()
	nc, err := nats.Connect(srv.URL(), append(natstest.Login(id.user, id.nkey, token), nats.NoReconnect())...)
	if err == nil {
		t.Cleanup(nc.Close)
	}
	return nc, err
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestEveryKindLogsIn(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	for _, nc := range []*nats.Conn{
		srv.Eye(t, "acme", "hq", "east"), srv.Worker(t, "acme", "w1", []string{"home"}), srv.Service(t, permissions.Relay),
	} {
		if err := nc.FlushTimeout(10 * time.Second); err != nil {
			t.Error(err)
		}
	}
}

func TestStrangersStayOut(t *testing.T) {
	t.Parallel()
	srv, other := natstest.Start(t), natstest.Start(t)
	eye := newEye(t)

	if _, err := nats.Connect(srv.URL(), nats.NoReconnect()); !natstest.Refused(err) {
		t.Errorf("without a JWT: %v", err)
	}
	if _, err := eye.login(t, srv, eye.token(t, other.Issuer(t, natsauth.Eyes))); !natstest.Refused(err) {
		t.Errorf("with a JWT from another installation: %v", err)
	}
	// The right account's name, but a key that it doesn't list.
	seed, _ := newAccountKey(t)
	ring, err := natsauth.ParseKeyring(seed)
	if err != nil {
		t.Fatal(err)
	}
	forger, err := natsauth.NewIssuer(srv.Keys.Accounts.Eyes, ring)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eye.login(t, srv, eye.token(t, forger)); !natstest.Refused(err) {
		t.Errorf("with a forged JWT: %v", err)
	}
	// Someone else's JWT is no use without the nkey.
	thief := newEye(t)
	stolen := identity{thief.user, eye.nkey, eye.grant}
	if _, err := stolen.login(t, srv, eye.token(t, srv.Issuer(t, natsauth.Eyes))); !natstest.Refused(err) {
		t.Errorf("with a stolen JWT: %v", err)
	}
}

// TestStolenKeys is about somebody who has the keys that the enrollment endpoint signs JWTs with.
// What the templates let them do is tested with the permissions. This is about getting around those.
func TestStolenKeys(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	everything := jwt.NewUserClaims("x").UserPermissionLimits
	everything.Pub.Allow, everything.Sub.Allow = jwt.StringList{">"}, jwt.StringList{">"}
	for _, kind := range []natsauth.Kind{natsauth.Eyes, natsauth.Workers} {
		for name, change := range map[string]func(*jwt.UserClaims){
			"with permissions of its own": func(c *jwt.UserClaims) { c.UserPermissionLimits = everything },
			"with one more subject":       func(c *jwt.UserClaims) { c.Pub.Allow = jwt.StringList{"evt.>"} },
			"with a larger limit":         func(c *jwt.UserClaims) { c.Limits.Payload = jwt.NoLimit },
			"that works without the nkey": func(c *jwt.UserClaims) { c.BearerToken = true },
			"for no account":              func(c *jwt.UserClaims) { c.IssuerAccount = "" },
			"for the system account":      func(c *jwt.UserClaims) { c.IssuerAccount = systemAccount(t, srv) },
			"for the central account":     func(c *jwt.UserClaims) { c.IssuerAccount = srv.Keys.Central },
			"for each other's account": func(c *jwt.UserClaims) {
				c.IssuerAccount = map[natsauth.Kind]string{natsauth.Eyes: srv.Keys.Accounts.Workers, natsauth.Workers: srv.Keys.Accounts.Eyes}[kind]
			},
		} {
			user, nkey := natstest.NewUser(t)
			nc, err := nats.Connect(srv.URL(), append(natstest.Login(user, nkey, srv.Forge(t, kind, nkey, change)), nats.NoReconnect())...)
			if err == nil {
				nc.Close()
			}
			if !natstest.Refused(err) {
				t.Errorf("the key for %ss signed a JWT %s, and the server said: %v", kind, name, err)
			}
		}
		// This one gets in, but there's nothing to fill the template with.
		user, nkey := natstest.NewUser(t)
		var refused atomic.Int32
		nc, err := nats.Connect(srv.URL(), append(natstest.Login(user, nkey, srv.Forge(t, kind, nkey, func(*jwt.UserClaims) {})),
			nats.ErrorHandler(func(*nats.Conn, *nats.Subscription, error) { refused.Add(1) }))...)
		if err != nil {
			t.Fatal(err)
		}
		defer nc.Close()
		for _, subject := range []string{"obs.acme.hq.east.gap", "hb.acme.east", "results.acme.home.w1", "x"} {
			if err := nc.Publish(subject, nil); err != nil {
				t.Fatal(err)
			}
		}
		if err := nc.FlushTimeout(10 * time.Second); err != nil {
			t.Fatal(err)
		}
		eventually(t, "a JWT without tags is refused everything", func() bool { return refused.Load() == 4 })
	}
}

// TestRevocationInAFlood shuts out an eye that floods the server with requests that nobody will ever read
// the answers to.
func TestRevocationInAFlood(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	js, err := jetstream.New(srv.Service(t, permissions.Relay))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := js.CreateStream(t.Context(), jetstream.StreamConfig{Name: "OBS", Subjects: []string{"obs.>"}, MaxMsgsPerSubject: 1000}); err != nil {
		t.Fatal(err)
	}
	bad, good := newEye(t), newEye(t)
	issuer := srv.Issuer(t, natsauth.Eyes)
	token := bad.token(t, issuer)
	var sent atomic.Int64
	var flood sync.WaitGroup
	defer flood.Wait()
	var conns []*nats.Conn
	defer func() {
		for _, nc := range conns {
			nc.Close()
		}
	}()
	for range 4 {
		nc, err := bad.login(t, srv, token)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, nc)
		flood.Go(func() {
			for !nc.IsClosed() {
				for _, subject := range []string{
					natsauth.EyeSubject("obs.acme.hq.east.gap"), natsauth.EyeSubject("hb.acme.east"),
					"$JS.API.CONSUMER.MSG.NEXT.KV_eye-config.acme=east", "$JS.ACK.KV_eye-config.acme=east.1.1.1.1.0",
				} {
					if nc.PublishRequest(subject, "nobody.reads.this", []byte("x")) == nil {
						sent.Add(1)
					}
				}
			}
		})
	}
	other, err := good.login(t, srv, good.token(t, issuer))
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "the flood is running", func() bool { return sent.Load() > 200_000 })
	start := time.Now()
	srv.Update(t, srv.Keys.Describe([]string{bad.nkey}, nil)...)
	for _, nc := range conns {
		eventually(t, "the revoked eye is thrown out", nc.IsClosed)
	}
	t.Logf("shutting out an eye took %v", time.Since(start))
	if _, err := bad.login(t, srv, token); !natstest.Refused(err) {
		t.Errorf("the revoked eye logs in again, with the error %v", err)
	}
	if err := other.FlushTimeout(10 * time.Second); err != nil {
		t.Errorf("the other eye was thrown out too: %v", err)
	}
}

func systemAccount(t *testing.T, srv *natstest.Server) string {
	t.Helper()
	config, err := os.ReadFile(srv.Config)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(config), `system_account: "`)
	id, _, _ := strings.Cut(rest, `"`)
	return id
}

// TestNoTemplateNoPermissions has a key without a template sign a JWT without permissions. To NATS,
// that's somebody who may do everything, unless the account says otherwise.
func TestNoTemplateNoPermissions(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	accounts := srv.Keys.Describe(nil, nil)
	for _, account := range accounts {
		for i := range account.SigningKeys {
			account.SigningKeys[i].Template = nil
		}
	}
	srv.Update(t, accounts...)
	user, nkey := natstest.NewUser(t)
	refused := make(chan error, 10)
	token := srv.Forge(t, natsauth.Eyes, nkey, func(c *jwt.UserClaims) { c.UserPermissionLimits = jwt.NewUserClaims("x").UserPermissionLimits })
	nc, err := nats.Connect(srv.URL(), append(natstest.Login(user, nkey, token),
		nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) { refused <- err }))...)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	if err := nc.Publish("evt.acme.device.new", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-refused:
		if !errors.Is(err, nats.ErrPermissionViolation) {
			t.Errorf("the server objected to something else: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("a JWT without permissions may publish events")
	}
}

func TestExpiry(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	eye := newEye(t)
	issuer := srv.Issuer(t, natsauth.Eyes)
	issuer.TTL = 4 * time.Second
	token := eye.token(t, issuer)
	nc, err := eye.login(t, srv, token)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "the server ends the connection when the JWT expires", nc.IsClosed)
	// JWTs count in whole seconds, and the server still lets one in during its last. It then
	// ends that connection at once.
	time.Sleep(1100 * time.Millisecond)
	if _, err := eye.login(t, srv, token); !natstest.Refused(err) {
		t.Errorf("with an expired JWT: %v", err)
	}
	issuer.TTL = natsauth.UserTTL
	if _, err := eye.login(t, srv, eye.token(t, issuer)); err != nil {
		t.Errorf("with a new JWT for the same nkey: %v", err)
	}
}

func TestRevocation(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	issuer := srv.Issuer(t, natsauth.Eyes)
	bad, good := newEye(t), newEye(t)
	badToken, goodToken := bad.token(t, issuer), good.token(t, issuer)
	badConn, err := bad.login(t, srv, badToken)
	if err != nil {
		t.Fatal(err)
	}
	goodConn, err := good.login(t, srv, goodToken)
	if err != nil {
		t.Fatal(err)
	}

	// JWTs have whole seconds in them, and of two from the same one, the server can't tell
	// which is newer when it restarts.
	time.Sleep(1100 * time.Millisecond)
	srv.Update(t, srv.Keys.Describe([]string{bad.nkey}, nil)...)
	eventually(t, "the revoked eye is thrown out", badConn.IsClosed)
	check := func(when string) {
		t.Helper()
		if _, err := bad.login(t, srv, badToken); !natstest.Refused(err) {
			t.Errorf("%s, with the revoked JWT: %v", when, err)
		}
		// Even one that's issued by mistake afterwards.
		if _, err := bad.login(t, srv, bad.token(t, issuer)); !natstest.Refused(err) {
			t.Errorf("%s, with a new JWT for the revoked nkey: %v", when, err)
		}
		if _, err := good.login(t, srv, goodToken); err != nil {
			t.Errorf("%s, the other eye: %v", when, err)
		}
	}
	check("after the update")
	if !goodConn.IsConnected() {
		t.Error("the other eye was thrown out too")
	}

	// The configuration that the server starts with still has the account as it was at first.
	// The server knows better.
	srv.Restart(t)
	check("after a restart")
}

// TestRotation replaces the eyes' signing key, first with notice and then without.
func TestRotation(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	eye := newEye(t)
	oldToken := eye.token(t, srv.Issuer(t, natsauth.Eyes))
	oldConn, err := eye.login(t, srv, oldToken)
	if err != nil {
		t.Fatal(err)
	}
	worker := srv.Worker(t, "acme", "w1", []string{"home"}, nats.NoReconnect())
	relay := srv.Service(t, permissions.Relay)
	reconnects := func() uint64 { return relay.Stats().Reconnects }

	// Both keys are good for as long as JWTs from the old one are around.
	seed, public := newAccountKey(t)
	both, err := natsauth.ParseKeyring(seed + "\n" + srv.Keys.Eyes.Public()[0])
	if err != nil {
		t.Fatal(err)
	}
	oldKey := srv.Keys.Eyes.Public()[0]
	srv.Keys.Eyes = both
	srv.Update(t, srv.Keys.Describe(nil, nil)...)
	newToken := eye.token(t, srv.Issuer(t, natsauth.Eyes))
	claims, err := jwt.DecodeUserClaims(newToken)
	if err != nil || claims.Issuer != public {
		t.Fatalf("the new JWT is signed by %s, want the new key %s", claims.Issuer, public)
	}
	for name, token := range map[string]string{"old": oldToken, "new": newToken} {
		if _, err := eye.login(t, srv, token); err != nil {
			t.Errorf("with the %s key's JWT, while both are good: %v", name, err)
		}
	}
	if !oldConn.IsConnected() {
		t.Error("adding a key disconnected an eye")
	}

	// Then the old one goes, along with everyone who's still using it.
	accounts := srv.Keys.Describe(nil, nil)
	for i, account := range accounts {
		accounts[i].SigningKeys = slices.DeleteFunc(account.SigningKeys, func(k natsauth.SigningKey) bool { return k.Public == oldKey })
	}
	newConn, err := eye.login(t, srv, newToken)
	if err != nil {
		t.Fatal(err)
	}
	srv.Update(t, accounts...)
	eventually(t, "the connection with the old key's JWT ends", oldConn.IsClosed)
	if _, err := eye.login(t, srv, oldToken); !natstest.Refused(err) {
		t.Errorf("with the old key's JWT, after the key is gone: %v", err)
	}
	if err := newConn.FlushTimeout(10 * time.Second); err != nil {
		t.Errorf("the eye with the new key's JWT lost its connection: %v", err)
	}
	// The other kinds never noticed.
	if err := worker.FlushTimeout(10 * time.Second); err != nil {
		t.Errorf("the worker lost its connection: %v", err)
	}
	if err := relay.FlushTimeout(10 * time.Second); err != nil || reconnects() != 0 {
		t.Errorf("the relay lost its connection: %v", err)
	}
}

// TestUpdatesNeedTheOperator checks that the server takes accounts from nobody else, even
// over the system account.
func TestUpdatesNeedTheOperator(t *testing.T) {
	t.Parallel()
	srv, other := natstest.Start(t), natstest.Start(t)
	login, err := srv.Keys.Operator.SystemLogin(permissions.AccountUpdater)
	if err != nil {
		t.Fatal(err)
	}
	system, err := nats.Connect(srv.URL(), login...)
	if err != nil {
		t.Fatal(err)
	}
	defer system.Close()
	forged, err := other.Keys.Operator.AccountJWT(srv.Keys.Describe(nil, nil)[1])
	if err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{"another operator's": forged, "garbage": "x"} {
		if err := natsauth.UpdateAccount(t.Context(), system, token); err == nil {
			t.Errorf("the server took an account: %s", name)
		}
	}
	srv.Eye(t, "acme", "hq", "east")
}

func TestBadOperatorKeys(t *testing.T) {
	t.Parallel()
	accountSeed, accountPublic := newAccountKey(t)
	operator, err := nkeys.CreateOperator()
	if err != nil {
		t.Fatal(err)
	}
	operatorSeed, err := operator.Seed()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := natsauth.NewOperator(string(operatorSeed)+"\n", accountSeed+"\n"); err != nil {
		t.Errorf("good keys: %v", err)
	}
	for _, bad := range [][2]string{
		{"", accountSeed}, {accountSeed, accountSeed}, {string(operatorSeed), ""},
		{string(operatorSeed), string(operatorSeed)}, {string(operatorSeed), accountPublic},
	} {
		if _, err := natsauth.NewOperator(bad[0], bad[1]); err == nil {
			t.Error("bad keys were taken")
		}
	}
}
