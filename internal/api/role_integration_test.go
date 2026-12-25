//go:build integration

package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nkeys"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	enroll "github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/relay"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// certificate makes a certificate for 127.0.0.1, and a pool that trusts it.
func certificate(t *testing.T) (certPEM, keyPEM string, roots *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	roots = x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(certPEM))
	return certPEM, keyPEM, roots
}

func orgOf(t *testing.T, d *dbtest.DB) (id string) {
	t.Helper()
	if err := d.App.QueryRow(t.Context(), `SELECT org_id FROM organizations`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// The whole role, with nothing but its settings: it comes up, says how to set it up, serves
// the UI, signs its first user in, and stops when it's told to.
func TestIntegrationRole(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	certPEM, keyPEM, roots := certificate(t)
	web := t.TempDir()
	if err := os.WriteFile(filepath.Join(web, "index.html"), []byte("the page"), 0o600); err != nil {
		t.Fatal(err)
	}
	bus, err := server.NewServer(&server.Options{ServerName: "test", Host: "127.0.0.1", Port: server.RANDOM_PORT, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	bus.Start()
	t.Cleanup(func() { bus.Shutdown(); bus.WaitForShutdown() })
	if !bus.ReadyForConnections(10 * time.Second) {
		t.Fatal("NATS didn't start")
	}
	curve, err := nkeys.CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	curveSeed, err := curve.Seed()
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"PANOPTES_NATS_URL": bus.ClientURL(), "PANOPTES_CURVE_KEY": string(curveSeed) + "\n", "PANOPTES_ENROLL_CA": certPEM, "PANOPTES_ENROLL_URL": "https://panoptes.example:8444",
		"PANOPTES_DB_URL": d.AppURL, "PANOPTES_HEALTH_ADDR": "127.0.0.1:0", "PANOPTES_API_ADDR": "127.0.0.1:0", "PANOPTES_WEB_DIR": web,
		"PANOPTES_API_TLS_CERT": certPEM, "PANOPTES_API_TLS_KEY": keyPEM, "PANOPTES_SECRETS_KEY": strings.Repeat("5e", 32),
	}
	log := &syncBuffer{}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	done := make(chan error, 1)
	go func() {
		settings := roles.NewSettings(func(name string) (string, bool) { v, ok := env[name]; return v, ok })
		done <- roles.Serve(ctx, []roles.Role{Role("v1.4.0", "")}, settings, slog.New(slog.NewJSONHandler(log, nil)))
	}()
	var addr, code string
	for deadline := time.Now().Add(30 * time.Second); addr == "" || code == ""; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("it didn't come up:\n%s", log)
		}
		for raw := range strings.Lines(log.String()) {
			var line struct {
				Msg, Addr string
				Code      string `json:"setup_code"`
			}
			if json.Unmarshal([]byte(raw), &line) != nil {
				continue
			}
			if line.Msg == "the api is listening" {
				addr = line.Addr
			}
			if line.Code != "" {
				code = line.Code
			}
		}
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, ForceAttemptHTTP2: true}}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+"/device/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(page) != "the page" {
		t.Errorf("the UI is %q", page)
	}
	session := apiv1connect.NewSessionServiceClient(client, "https://"+addr)
	if _, err := session.SetUp(t.Context(), connect.NewRequest(&apiv1.SetUpRequest{Code: code, Organization: "Example", Username: "sam", Password: password})); err != nil {
		t.Fatal(err)
	}
	who, err := session.GetSession(t.Context(), connect.NewRequest(&apiv1.GetSessionRequest{}))
	if err != nil || who.Msg.GetSession().GetUsername() != "sam" {
		t.Errorf("%v is signed in, %v", who, err)
	}
	// With its key and its certificate, it can take an eye in.
	site, err := apiv1connect.NewSettingsServiceClient(client, "https://"+addr).CreateSite(t.Context(), connect.NewRequest(&apiv1.CreateSiteRequest{Name: "Home"}))
	if err != nil {
		t.Fatal(err)
	}
	token, err := apiv1connect.NewEyeServiceClient(client, "https://"+addr).CreateEnrollmentToken(t.Context(), connect.NewRequest(&apiv1.CreateEnrollmentTokenRequest{
		For: &apiv1.CreateEnrollmentTokenRequest_SiteId{SiteId: site.Msg.GetSite().GetSiteId()},
	}))
	if err != nil || token.Msg.GetServerUrl() != "https://panoptes.example:8444" {
		t.Errorf("the token is %v, %v", token, err)
	}
	var partitions int
	if err := d.App.QueryRow(t.Context(), `SELECT count(*) FROM pg_inherits WHERE inhparent = 'lookup_log'::regclass`).Scan(&partitions); err != nil || partitions < 2 {
		t.Errorf("the log of lookups has %d partitions, %v", partitions, err)
	}

	// An eye has enrolled through the role that has no key for credentials. This one makes up for
	// that, without being asked.
	keys, err := secrets.Parse(strings.Repeat("5e", 32))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := enroll.NewDeviceSecrets(keys).SealCredentials(&enrollv1.SnmpCredentials{}, orgOf(t, d), "core")
	if err != nil {
		t.Fatal(err)
	}
	eyeCurve, err := nkeys.CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	eyePublic, err := eyeCurve.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	_, nkey := natstest.NewUser(t)
	nc, err := nats.Connect(bus.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.EnsureEyeConfigBucket(t.Context(), js, 1); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id, config_incomplete_since) SELECT org_id, 'east', site_id, 'East', address_space_id, now() FROM sites`, nil},
		{`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at) SELECT org_id, 'east', $1, $2, '2026-01-02' FROM sites`, []any{nkey, eyePublic}},
		{`INSERT INTO enrollment_tokens (org_id, token_id, site_id, eye_id, secret_hash, created_at, expires_at, used_at, used_by_eye_id)
			SELECT org_id, 'used', site_id, 'east', sha256('used'), '2026-01-01', '2026-01-03', '2026-01-02', 'east' FROM sites`, nil},
		{`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
			SELECT org_id, 'core', 'Core', '10.0.0.1', site_id, address_space_id, 'east' FROM sites`, nil},
		{`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version) SELECT org_id, 'core', $1, 'v2c' FROM sites`, []any{sealed}},
		{`SELECT pg_notify('eye_config_incomplete', '')`, nil},
	} {
		if _, err := d.App.Exec(t.Context(), stmt.sql, stmt.args...); err != nil {
			t.Fatalf("%s: %v", stmt.sql, err)
		}
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var written int
		if err := d.App.QueryRow(t.Context(), `SELECT count(*) FROM eye_configs WHERE eye_id = 'east' AND (SELECT config_incomplete_since IS NULL FROM eyes WHERE eye_id = 'east')`).Scan(&written); err != nil {
			t.Fatal(err)
		}
		if written == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the eye doesn't get the credentials of its switches:\n%s", log)
		}
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		_, err := js.Consumer(t.Context(), natsauth.EyeConfigStream, natsauth.EyeConfigConsumer(orgOf(t, d), "east"))
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the eye can't read its config: %v\n%s", err, log)
		}
	}

	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("it stopped with %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("it didn't stop")
	}
}
