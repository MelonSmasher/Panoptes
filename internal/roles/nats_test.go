package roles

import (
	"crypto/tls"
	"encoding/pem"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
)

// key makes an nkey and returns its public half too.
func key(t *testing.T, create func() (nkeys.KeyPair, error)) (nkeys.KeyPair, string) {
	t.Helper()
	kp, err := create()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := kp.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return kp, pub
}

// operatorNATS starts a NATS server in operator mode with one account, and returns its URL
// and the account's key.
func operatorNATS(t *testing.T) (string, nkeys.KeyPair) {
	t.Helper()
	operator, operatorID := key(t, nkeys.CreateOperator)
	account, accountID := key(t, nkeys.CreateAccount)
	token, err := jwt.NewAccountClaims(accountID).Encode(operator)
	if err != nil {
		t.Fatal(err)
	}
	resolver := &server.MemAccResolver{}
	if err := resolver.Store(accountID, token); err != nil {
		t.Fatal(err)
	}
	return startNATS(t, &server.Options{TrustedKeys: []string{operatorID}, AccountResolver: resolver}), account
}

func startNATS(t *testing.T, opts *server.Options) string {
	t.Helper()
	opts.ServerName, opts.Host, opts.Port = "test", "127.0.0.1", server.RANDOM_PORT
	opts.NoLog, opts.NoSigs = true, true
	srv, err := server.NewServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	t.Cleanup(func() { srv.Shutdown(); srv.WaitForShutdown() })
	if !srv.ReadyForConnections(20 * time.Second) {
		t.Fatal("the embedded NATS server didn't start")
	}
	return srv.Addr().String()
}

// credsFor returns a credentials file for user, signed by account.
func credsFor(t *testing.T, account, user nkeys.KeyPair, allow func(id string, p *jwt.Permissions)) string {
	t.Helper()
	id, err := user.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	claims := jwt.NewUserClaims(id)
	if allow != nil {
		allow(id, &claims.Permissions)
	}
	token, err := claims.Encode(account)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := user.Seed()
	if err != nil {
		t.Fatal(err)
	}
	creds, err := jwt.FormatUserConfig(token, seed)
	if err != nil {
		t.Fatal(err)
	}
	return string(creds)
}

func constant(s string) func() (string, error) { return func() (string, error) { return s, nil } }

func TestNATSUsesItsOwnInbox(t *testing.T) {
	t.Parallel()
	addr, account := operatorNATS(t)
	log := &logBuffer{}

	responder, _ := key(t, nkeys.CreateUser)
	echo, err := connectNATS("nats://"+addr, constant(credsFor(t, account, responder, nil)), "", log.logger())
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	eventually(t, "the responder is connected", echo.IsConnected)
	if _, err := echo.Subscribe("echo", func(m *nats.Msg) { _ = m.Respond(m.Data) }); err != nil {
		t.Fatal(err)
	}
	if err := echo.Flush(); err != nil {
		t.Fatal(err)
	}

	// This one may only listen on its own inbox, so it hears a reply only if it asks for it
	// there.
	user, _ := key(t, nkeys.CreateUser)
	nc, err := connectNATS("nats://"+addr, constant(credsFor(t, account, user, func(id string, p *jwt.Permissions) {
		p.Pub.Allow.Add("echo")
		p.Sub.Allow.Add("_INBOX." + id + ".>")
	})), "", log.logger())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	eventually(t, "the client is connected", nc.IsConnected)
	reply, err := nc.Request("echo", []byte("hello"), 10*time.Second)
	if err != nil {
		t.Fatalf("a request over the client's own inbox: %v", err)
	}
	if string(reply.Data) != "hello" {
		t.Errorf("the reply is %q, want hello", reply.Data)
	}
}

// After an outage of a day, the JWT has expired by the time the process reconnects. It has
// to keep trying until the file is renewed, and then pick the new JWT up.
func TestNATSPicksUpRenewedCredentials(t *testing.T) {
	t.Parallel()
	addr, account := operatorNATS(t)
	user, _ := key(t, nkeys.CreateUser)
	stranger, _ := key(t, nkeys.CreateAccount)

	var reads atomic.Int32
	var creds atomic.Value
	creds.Store(credsFor(t, stranger, user, nil)) // the server refuses it, like an expired one
	log := &logBuffer{}
	nc, err := connectNATS("nats://"+addr, func() (string, error) {
		reads.Add(1)
		return creds.Load().(string), nil
	}, "", log.logger())
	if err != nil {
		t.Fatalf("being refused must not be fatal: %v", err)
	}
	defer nc.Close()

	// Each attempt reads them twice, for the JWT and for the signature. After four attempts,
	// the client's default would long have given up.
	first := reads.Load()
	eventually(t, "the client has tried four more times", func() bool { return reads.Load() >= first+8 })
	if nc.IsConnected() || nc.IsClosed() {
		t.Fatalf("with refused credentials, the connection is %v, want it still trying", nc.Status())
	}
	if log.line("can't connect to NATS; still trying") == nil {
		t.Error("nothing in the log says why there's no connection")
	}

	creds.Store(credsFor(t, account, user, nil))
	eventually(t, "the client connects with the renewed credentials", nc.IsConnected)
}

func TestNATSOverTLS(t *testing.T) {
	t.Parallel()
	// Borrow a certificate for 127.0.0.1 from the standard library's test server.
	web := httptest.NewTLSServer(nil)
	cert, ca := web.TLS.Certificates[0], pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: web.Certificate().Raw})
	web.Close()
	addr := startNATS(t, &server.Options{
		TLSConfig:  &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		TLSTimeout: 20,
	})

	nc, err := connectNATS("nats://"+addr, nil, string(ca), (&logBuffer{}).logger())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	eventually(t, "the client that knows the authority connects", nc.IsConnected)
	if _, err := nc.TLSConnectionState(); err != nil {
		t.Errorf("the connection isn't encrypted: %v", err)
	}

	log := &logBuffer{}
	wary, err := connectNATS("nats://"+addr, nil, "", log.logger())
	if err != nil {
		t.Fatal(err)
	}
	defer wary.Close()
	eventually(t, "the client that doesn't know it says so", func() bool {
		return log.line("can't connect to NATS; still trying") != nil
	})
	if wary.IsConnected() {
		t.Error("a client connected to a server whose certificate it can't verify")
	}
}

func TestNATSRejectsBadSettings(t *testing.T) {
	t.Parallel()
	log := (&logBuffer{}).logger()
	if _, err := connectNATS("nats://127.0.0.1:1", constant("not credentials"), "", log); err == nil {
		t.Error("connectNATS accepted malformed credentials")
	}
	if _, err := connectNATS("nats://127.0.0.1:1", nil, "not a certificate", log); err == nil {
		t.Error("connectNATS accepted a malformed CA certificate")
	}
}
