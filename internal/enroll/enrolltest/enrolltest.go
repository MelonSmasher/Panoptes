// Package enrolltest runs a small installation for a test: a database, NATS with the
// accounts and permissions of a real one, the relay, and the enrollment endpoint behind a
// certificate authority of its own.
//
// It needs Postgres, so tests that use Start belong behind the integration build tag.
package enrolltest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1/enrollv1connect"
	"github.com/melonsmasher/panoptes/internal/blob"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/keeper"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// CA is a certificate authority.
type CA struct {
	Cert *x509.Certificate
	// PEM is the certificate.
	PEM string
	key *ecdsa.PrivateKey
}

// NewCA makes one.
func NewCA(t testing.TB) *CA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return NewCAWithKey(t, key)
}

// NewCAWithKey makes one with a key that's already there, as when a certificate is renewed.
func NewCAWithKey(t testing.TB, key *ecdsa.PrivateKey) *CA {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: serial(t), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &CA{Cert: cert, PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), key: key}
}

// Key returns the authority's key.
func (ca *CA) Key() *ecdsa.PrivateKey { return ca.key }

// Issue makes a server certificate for these names and addresses, that's good until then.
func (ca *CA) Issue(t testing.TB, until time.Time, hosts ...string) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: serial(t), Subject: pkix.Name{CommonName: "server"},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: until,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, host := range hosts {
		if ip := net.ParseIP(host); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, host)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func serial(t testing.TB) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Installation is everything an eye deals with. It has the organization acme, with the sites
// hq and lab, which share the address space home.
type Installation struct {
	// Inbox is where the endpoint puts what workers upload.
	Inbox blob.Store
	DB    *dbtest.DB
	NATS  *natstest.Server
	CA    *CA
	// URL is the enrollment endpoint's.
	URL string
	// Configs writes configs, as the api does.
	Configs server.Configs
	// API is a connection with the api's permissions.
	API *nats.Conn

	ln       *listener
	finisher *server.Finisher
	stopAPI  func() // nil while it isn't running
	apiUp    atomic.Bool
}

// Secrets returns the installation's keys for secrets. They're the same for every test.
func Secrets(t testing.TB) *secrets.Keyring {
	t.Helper()
	keys, err := secrets.Parse(strings.Repeat("5e", secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

// Options change what Start does.
type Options struct {
	// JWTTTL is how long the JWTs of eyes and workers live. Default a day for eyes, and
	// server.WorkerTTL for workers.
	JWTTTL time.Duration
	// NoWorkers leaves out the key that signs for workers.
	NoWorkers bool
	// OnePort has eyes and workers reach everything through this, and under the names EnrollName and BusName. The NATS server
	// has TLS then, as deploy/compose/nats has it.
	OnePort *OnePort
}

// Start starts an installation, and stops it when the test ends.
func Start(t testing.TB, opts Options) *Installation {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	i := &Installation{DB: dbtest.New(t), NATS: natstest.Start(t), CA: NewCA(t)}
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'home', 'Home'), ('acme', 'dmz', 'DMZ')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'home'), ('acme', 'lab', 'Lab', 'home')`,
	} {
		if _, err := i.DB.App.Exec(t.Context(), stmt); err != nil {
			t.Fatal(err)
		}
	}

	natsURL := i.NATS.URL()
	if opts.OnePort != nil {
		i.secureNATS(t)
		opts.OnePort.Route(BusName, strings.TrimPrefix(i.NATS.URL(), "nats://"))
		natsURL = "tls://" + net.JoinHostPort(BusName, opts.OnePort.Port())
	}

	curveKey, err := nkeys.CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	i.Configs = server.Configs{Key: curveKey, Secrets: Secrets(t), ReadsGear: true}
	i.API = i.NATS.Service(t, permissions.API)
	js, err := jetstream.New(i.API)
	if err != nil {
		t.Fatal(err)
	}
	consumers := &server.Consumers{JS: js, Pool: i.DB.App, Log: log, Every: 200 * time.Millisecond}
	i.finisher = &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: log, Consumers: consumers}
	issuer := i.NATS.Issuer(t, natsauth.Eyes)
	workerIssuer := i.NATS.Issuer(t, natsauth.Workers)
	workerIssuer.TTL = server.WorkerTTL
	if opts.JWTTTL > 0 {
		issuer.TTL, workerIssuer.TTL = opts.JWTTTL, opts.JWTTTL
	}
	if opts.NoWorkers {
		workerIssuer = nil
	}
	curvePublic, err := curveKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	inbox, err := blob.NewDisk(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	i.Inbox = inbox
	endpoint, err := server.New(server.Config{
		Inbox: inbox,
		Pool:  i.DB.Enrollment(t), Issuer: issuer, WorkerIssuer: workerIssuer, APICurveKey: curvePublic,
		NonceSecret: []byte("only for tests, and no secret"), NATSURLs: []string{natsURL}, Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := i.CA.Issue(t, i.CA.Cert.NotAfter, "127.0.0.1", EnrollName)
	cert, _, err := server.Certificate(certPEM, keyPEM, i.CA.PEM)
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	i.ln = &listener{Listener: ln, conns: map[net.Conn]struct{}{}}
	i.URL = "https://" + ln.Addr().String()
	if opts.OnePort != nil {
		opts.OnePort.Route(EnrollName, ln.Addr().String())
		i.URL = "https://" + net.JoinHostPort(EnrollName, opts.OnePort.Port())
	}

	relayer, err := relay.New(i.DB.App, i.NATS.Service(t, permissions.Relay), relay.Config{Poll: 10 * time.Millisecond}, log)
	if err != nil {
		t.Fatal(err)
	}
	// The part of the role nats-auth that passes revocations on.
	auth, err := keeper.New(keeper.Config{
		Keys: i.NATS.Keys, Dir: t.TempDir(), ResolverDir: "/unused",
		Revoked: keeper.RevokedKeys(i.DB.NATSAuth(t)), Poll: 20 * time.Millisecond, Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	login, err := auth.Options()
	if err != nil {
		t.Fatal(err)
	}
	system, err := nats.Connect(i.NATS.URL(), append(login, nats.ReconnectWait(10*time.Millisecond))...)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	for name, run := range map[string]func(context.Context) error{
		"the endpoint":  func(ctx context.Context) error { return i.serve(ctx, endpoint.Handler(), cert) },
		"the relay":     relayer.Run,
		"the consumers": consumers.Run,
		"the keeper":    func(ctx context.Context) error { return auth.Run(ctx, system) },
	} {
		running.Go(func() {
			if err := run(ctx); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		})
	}
	t.Cleanup(func() {
		i.SetAPI(false)
		cancel()
		running.Wait()
		system.Close()
	})
	i.SetAPI(true)
	return i
}

// secureNATS has the server do TLS, and restarts it. The central services of a test have no authority to trust, so they go without.
func (i *Installation) secureNATS(t testing.TB) {
	t.Helper()
	dir := t.TempDir()
	certPEM, keyPEM := i.CA.Issue(t, i.CA.Cert.NotAfter, BusName)
	cert, key := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	for path, content := range map[string]string{cert: certPEM, key: keyPEM} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	config, err := os.ReadFile(i.NATS.Config)
	if err != nil {
		t.Fatal(err)
	}
	i.NATS.Configure(t, fmt.Sprintf("%s\ntls { cert_file: %q, key_file: %q, handshake_first: \"200ms\" }\nallow_non_tls: true\n", config, cert, key))
	i.NATS.Restart(t)
}

// SetAPI stops or starts what the api does by itself about eyes that enroll: it writes their
// configs. It's on to begin with. Tests call it from one goroutine.
func (i *Installation) SetAPI(up bool) {
	switch {
	case up && i.stopAPI == nil:
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); i.finisher.Run(ctx) }()
		i.stopAPI = func() { cancel(); <-done }
		i.apiUp.Store(true)
	case !up && i.stopAPI != nil:
		i.apiUp.Store(false)
		i.stopAPI()
		i.stopAPI = nil
	}
}

// serve runs the endpoint. While the api is up, an eye that enrolls gets its answer once its first
// config is written. Otherwise a test that writes one right afterwards would be in a race with it.
func (i *Installation) serve(ctx context.Context, handler http.Handler, cert tls.Certificate) error {
	srv := &http.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		// As server.Serve has them.
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handler.ServeHTTP(w, r)
			waiting := r.URL.Path == enrollv1connect.EnrollmentServiceEnrollProcedure
			for deadline := time.Now().Add(10 * time.Second); waiting && i.apiUp.Load() && time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
				if i.DB.App.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM eyes WHERE config_incomplete_since IS NOT NULL)`).Scan(&waiting) != nil {
					return
				}
			}
		}),
	}
	defer context.AfterFunc(ctx, func() { _ = srv.Close() })()
	if err := srv.ServeTLS(i.ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Tx runs f in a transaction with the application's privileges.
func (i *Installation) Tx(t testing.TB, f func(pgx.Tx) error) {
	t.Helper()
	if err := pgx.BeginFunc(context.Background(), i.DB.App, f); err != nil {
		t.Fatal(err)
	}
}

// Token makes a token.
func (i *Installation) Token(t testing.TB, r server.TokenRequest) enroll.Token {
	t.Helper()
	r.OrgID = "acme"
	var made server.NewToken
	i.Tx(t, func(tx pgx.Tx) (err error) {
		made, err = server.CreateToken(context.Background(), tx, i.CA.Cert, r)
		return err
	})
	return made.Token
}

// Worker creates a worker for these address spaces, and a token for it.
func (i *Installation) Worker(t testing.TB, name string, addressSpaceIDs ...string) (workerID string, token enroll.Token) {
	t.Helper()
	i.Tx(t, func(tx pgx.Tx) (err error) {
		workerID, err = server.CreateWorker(context.Background(), tx, "acme", name, addressSpaceIDs)
		return err
	})
	return workerID, i.WorkerToken(t, workerID)
}

// WorkerToken makes a token for a worker that's there.
func (i *Installation) WorkerToken(t testing.TB, workerID string) enroll.Token {
	t.Helper()
	var made server.NewToken
	i.Tx(t, func(tx pgx.Tx) (err error) {
		made, err = server.CreateWorkerToken(context.Background(), tx, i.CA.Cert, "acme", workerID, 0)
		return err
	})
	return made.Token
}

// SetEndpoint makes the endpoint unreachable, or reachable again.
func (i *Installation) SetEndpoint(up bool) { i.ln.set(up) }

// listener drops every connection while it's down.
type listener struct {
	net.Listener

	mu    sync.Mutex
	down  bool
	conns map[net.Conn]struct{}
}

func (l *listener) set(up bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.down = !up
	if !up {
		for c := range l.conns {
			_ = c.Close()
		}
		clear(l.conns)
	}
}

func (l *listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.mu.Lock()
		if !l.down {
			l.conns[c] = struct{}{}
			l.mu.Unlock()
			return c, nil
		}
		l.mu.Unlock()
		_ = c.Close()
	}
}
